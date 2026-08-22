#!/usr/bin/env python3
"""Read-only drift checker for the descriptive calibration registry.

This command never supplies an approval, runs a producer, imports evidence,
or writes to a ProofGraph workspace.  It checks a closed set of reviewed
package adapters and reports whether the descriptive registry still matches
their package and lock identities.  The exact locker source is checked before
import, but this remains reviewed-checkout tooling rather than a sandbox for
hostile repository code.
"""

from __future__ import annotations

import sys

# Set this before importing repository modules.  Registry checks must not
# leave bytecode in authority-sensitive package trees.
sys.dont_write_bytecode = True
# CPython's -B flag prevents writes but may still consume a timestamp-valid
# cache.  Redirect cache lookup before any repository import so the checker
# compiles reviewed source bytes instead of repository-local bytecode.
sys.pycache_prefix = "/dev/null/proofgraph-calibration-registry"

import argparse
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import stat
from typing import Any, Final, Mapping, Sequence


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
for _path in (DEFAULT_ROOT, DEFAULT_ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.calibration_registry import (  # noqa: E402
    CalibrationEntry,
    CalibrationRegistry,
    CalibrationRegistryError,
    FailureDisposition,
    parse_calibration_registry,
)
from proofgraph.canonical import (  # noqa: E402
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.manifest import load_problem_package  # noqa: E402


DEFAULT_REGISTRY = Path("calibrations/registry.json")
MAX_PACKAGE_RECORD_BYTES = 8 * 1024 * 1024
REPORT_TYPE = "proofgraph.calibration-registry-report/1"


class CalibrationRegistryCheckError(RuntimeError):
    """Base error for a read-only registry check."""


class CalibrationRegistryEnvironmentError(CalibrationRegistryCheckError):
    """The repository or an exact checked file could not be read safely."""


@dataclass(frozen=True)
class _Adapter:
    calibration_id: str
    family_id: str
    calibration_level: int
    package_path: str
    locker_module: str
    locker_path: str
    locker_digest: str
    case: str | None
    receipt_protocol: str
    route_polarity: str
    non_authorizing_levels: tuple[str, ...]
    declared_artifact_input_count: int
    expected_process_result: str
    visible_context: tuple[str, ...]
    withheld_context: tuple[str, ...]
    failure_controls: tuple[tuple[str, str], ...]


_ADAPTERS: Final[Mapping[str, _Adapter]] = {
    "generated-gf2-negative": _Adapter(
        calibration_id="generated-gf2-negative",
        family_id="generated-gf2",
        calibration_level=4,
        package_path="problems/generated_gf2_campaign_calibration/negative",
        locker_module="tools.lock_generated_gf2_package",
        locker_path="tools/lock_generated_gf2_package.py",
        locker_digest=(
            "sha256:ddc621ca37f9371d2117dc09cbabb1fa80c3bd29512f2f5e89e93b9740d29389"
        ),
        case="negative",
        receipt_protocol="producer_isolation_v2",
        route_polarity="refutes",
        non_authorizing_levels=(),
        declared_artifact_input_count=1,
        expected_process_result="succeeded/0",
        visible_context=(
            "canonical 478-byte statement Artifact",
            "embedded generic Gaussian elimination",
            "operation limit 1000",
            "output name",
            "sealed Python executable",
        ),
        withheld_context=(
            "ProofGraph repository",
            "generation seed",
            "known-answer oracle",
            "opposite calibration instance",
            "package validation sources",
        ),
        failure_controls=(
            ("malformed-candidate", "rejected_non_authorizing"),
            ("operation-limit-exhausted", "unresolved_result"),
            ("timeout-after-valid-output", "unresolved_result"),
            ("validator-disagreement", "rejected_non_authorizing"),
        ),
    ),
    "generated-gf2-positive": _Adapter(
        calibration_id="generated-gf2-positive",
        family_id="generated-gf2",
        calibration_level=4,
        package_path="problems/generated_gf2_campaign_calibration/positive",
        locker_module="tools.lock_generated_gf2_package",
        locker_path="tools/lock_generated_gf2_package.py",
        locker_digest=(
            "sha256:ddc621ca37f9371d2117dc09cbabb1fa80c3bd29512f2f5e89e93b9740d29389"
        ),
        case="positive",
        receipt_protocol="producer_isolation_v2",
        route_polarity="verified_by",
        non_authorizing_levels=(),
        declared_artifact_input_count=1,
        expected_process_result="succeeded/0",
        visible_context=(
            "canonical 478-byte statement Artifact",
            "embedded generic Gaussian elimination",
            "operation limit 1000",
            "output name",
            "sealed Python executable",
        ),
        withheld_context=(
            "ProofGraph repository",
            "generation seed",
            "known-answer oracle",
            "opposite calibration instance",
            "package validation sources",
        ),
        failure_controls=(
            ("malformed-candidate", "rejected_non_authorizing"),
            ("operation-limit-exhausted", "unresolved_result"),
            ("timeout-after-valid-output", "unresolved_result"),
            ("validator-disagreement", "rejected_non_authorizing"),
        ),
    ),
    "php54-negative": _Adapter(
        calibration_id="php54-negative",
        family_id="php54",
        calibration_level=3,
        package_path="problems/php54_sat_lrat_campaign_calibration",
        locker_module="tools.lock_php54_sat_lrat_package",
        locker_path="tools/lock_php54_sat_lrat_package.py",
        locker_digest=(
            "sha256:935526569aa6c837d299efc3ff233055494e226e18a8a318b3a96598848ec290"
        ),
        case=None,
        receipt_protocol="producer_isolation_v2",
        route_polarity="refutes",
        non_authorizing_levels=("post_discovery_exact_output_v2",),
        declared_artifact_input_count=1,
        expected_process_result="failed/20",
        visible_context=(
            "canonical 437-byte CNF Artifact",
            "output path",
            "sealed CaDiCaL executable",
        ),
        withheld_context=(
            "ProofGraph repository",
            "known LRAT proof",
            "package validation sources",
            "solver oracle data",
        ),
        failure_controls=(
            ("malformed-lrat", "rejected_non_authorizing"),
            ("timeout-after-valid-output", "unresolved_result"),
            ("validator-disagreement", "rejected_non_authorizing"),
        ),
    ),
    "ramsey-r33": _Adapter(
        calibration_id="ramsey-r33",
        family_id="ramsey-r33",
        calibration_level=1,
        package_path="problems/ramsey_r33_calibration",
        locker_module="tools.lock_ramsey_r33_package",
        locker_path="tools/lock_ramsey_r33_package.py",
        locker_digest=(
            "sha256:c36cc9e007541deceeb89e77df309c4256fca0026b874ea3bfcd249237511c09"
        ),
        case=None,
        receipt_protocol="none",
        route_polarity="compound",
        non_authorizing_levels=(),
        declared_artifact_input_count=0,
        expected_process_result="stage-specific",
        visible_context=(
            "known-answer producer programs",
            "published calibration package",
        ),
        withheld_context=(),
        failure_controls=(
            ("mutated-boundary-evidence", "rejected_non_authorizing"),
        ),
    ),
    "spider-s2x6": _Adapter(
        calibration_id="spider-s2x6",
        family_id="spider-s2x6",
        calibration_level=2,
        package_path="problems/spider_s2x6_discovery_calibration",
        locker_module="tools.lock_spider_s2x6_package",
        locker_path="tools/lock_spider_s2x6_package.py",
        locker_digest=(
            "sha256:be7f04604d0dbeba111a5b4db0d29399befe630d65b12345ea904529e9698c4b"
        ),
        case=None,
        receipt_protocol="producer_isolation_v1",
        route_polarity="verified_by",
        non_authorizing_levels=(),
        declared_artifact_input_count=0,
        expected_process_result="succeeded/0",
        visible_context=(
            "embedded exact singleton instance",
            "embedded reviewed DFS program",
            "node limit 1000",
            "output name",
        ),
        withheld_context=(
            "ProofGraph repository",
            "package validation sources",
            "precomputed witness",
        ),
        failure_controls=(
            ("malformed-candidate", "rejected_non_authorizing"),
            ("zero-node-budget", "unresolved_result"),
        ),
    ),
}

_PACKAGE_FILES: Final[Mapping[str, str]] = {
    "acceptance_policy": "acceptance_policy.yaml",
    "problem_manifest": "problem.yaml",
    "reproduction_lock": "reproduction_commands.lock.json",
    "toolchain_lock": "toolchain.lock.json",
    "validator_lock": "validator_implementations.lock.json",
    "validator_registry": "validator_registry.yaml",
}

_DECLARATIONS_NOT_INFERRED: Final[tuple[str, ...]] = (
    "classification",
    "failure_control_outcomes",
    "lifecycle_state",
    "mathematical_novelty",
    "originality",
    "producer_context_declarations",
    "rehearsed_status",
    "title",
    "validator_independence",
)


@dataclass(frozen=True)
class CalibrationEntryReport:
    calibration_id: str
    drift_status: str
    errors: tuple[str, ...]
    package_eligible_for_search: bool
    mechanically_verified: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "calibration_id": self.calibration_id,
            "drift_status": self.drift_status,
            "errors": list(self.errors),
            "mechanically_verified": list(self.mechanically_verified),
            "package_eligible_for_search": self.package_eligible_for_search,
        }


@dataclass(frozen=True)
class CalibrationRegistryReport:
    schema_version: int
    registry_digest: str
    authority_effect: str
    valid: bool
    coverage: Mapping[str, int]
    entries: tuple[CalibrationEntryReport, ...]
    errors: tuple[str, ...]
    declarations_not_mechanically_inferred: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "authority_effect": self.authority_effect,
            "command": "calibration-registry.check",
            "coverage": dict(self.coverage),
            "declarations_not_mechanically_inferred": list(
                self.declarations_not_mechanically_inferred
            ),
            "entries": [entry.to_dict() for entry in self.entries],
            "errors": list(self.errors),
            "registry_digest": self.registry_digest,
            "schema_version": self.schema_version,
            "type": REPORT_TYPE,
            "valid": self.valid,
        }


def _resolve_root(root: Path) -> Path:
    if root.is_symlink():
        raise CalibrationRegistryEnvironmentError(
            "repository root must not be a symbolic link"
        )
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise CalibrationRegistryEnvironmentError(
            f"repository root does not exist: {root}"
        ) from exc
    if not resolved.is_dir():
        raise CalibrationRegistryEnvironmentError(
            "repository root must be a directory"
        )
    reviewed_root = DEFAULT_ROOT.resolve(strict=True)
    if resolved != reviewed_root:
        raise CalibrationRegistryEnvironmentError(
            "registry checks are restricted to the reviewed checker checkout"
        )
    return resolved


def _read_regular(path: Path, *, label: str, cap: int = MAX_PACKAGE_RECORD_BYTES) -> bytes:
    if path.is_symlink():
        raise CalibrationRegistryEnvironmentError(f"{label} must not be a symlink")
    try:
        metadata = path.stat()
    except OSError as exc:
        raise CalibrationRegistryEnvironmentError(f"cannot stat {label}: {path}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise CalibrationRegistryEnvironmentError(f"{label} must be a regular file")
    if metadata.st_size < 1 or metadata.st_size > cap:
        raise CalibrationRegistryEnvironmentError(
            f"{label} must contain 1..{cap} bytes"
        )
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise CalibrationRegistryEnvironmentError(f"cannot read {label}: {path}") from exc
    if len(payload) != metadata.st_size:
        raise CalibrationRegistryEnvironmentError(f"{label} changed while being read")
    return payload


def _package_root(repository: Path, relative: str) -> Path:
    cursor = repository
    for part in Path(relative).parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise CalibrationRegistryEnvironmentError(
                f"package path contains a symbolic link: {relative}"
            )
    try:
        resolved = cursor.resolve(strict=True)
    except OSError as exc:
        raise CalibrationRegistryEnvironmentError(
            f"package path does not exist: {relative}"
        ) from exc
    try:
        resolved.relative_to(repository)
    except ValueError as exc:
        raise CalibrationRegistryEnvironmentError(
            f"package path escapes repository root: {relative}"
        ) from exc
    if not resolved.is_dir():
        raise CalibrationRegistryEnvironmentError(
            f"package path is not a directory: {relative}"
        )
    return resolved


def _strict_canonical_object(payload: bytes, *, label: str) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CalibrationRegistryCheckError(
                    f"{label} contains duplicate key {key!r}"
                )
            result[key] = value
        return result

    try:
        text = payload.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                CalibrationRegistryCheckError(
                    f"{label} contains non-finite token {token!r}"
                )
            ),
        )
    except CalibrationRegistryCheckError:
        raise
    except (
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
        TypeError,
        ValueError,
    ) as exc:
        raise CalibrationRegistryCheckError(f"invalid {label}: {exc}") from exc
    if not isinstance(value, dict):
        raise CalibrationRegistryCheckError(f"{label} must be a JSON object")
    if canonical_json_bytes(value) != payload:
        raise CalibrationRegistryCheckError(f"{label} is not canonical JSON")
    return value


def _locker_result(module: Any, repository: Path) -> tuple[str, ...]:
    checker = getattr(module, "check_outputs", None)
    if not callable(checker):
        return (f"{module.__name__} exposes no callable check_outputs",)
    try:
        result = checker(repository)
    except Exception as exc:
        return (
            "lock derivation unavailable: "
            f"{type(exc).__name__}: {exc}",
        )
    if not isinstance(result, tuple) or any(not isinstance(item, str) for item in result):
        return (f"{module.__name__}.check_outputs returned an invalid result",)
    return result


def _payload_digest(repository: Path, declaration: str) -> str:
    return sha256_digest(
        _read_regular(repository / declaration, label=f"bound file {declaration}")
    )


def _import_bound_locker(repository: Path, adapter: _Adapter) -> Any:
    """Import reviewed locker bytes without replacing a caller's module object.

    ``importlib.reload`` mutates the process-global module in place.  A library
    caller that already imported a locker's exception classes would then hold
    stale class identities, making ordinary ``except LockError`` handlers miss
    exceptions raised after a registry check.  Load the digest-preflighted file
    under a checker-private name instead.  The private entry is removed from
    ``sys.modules`` immediately after execution, while the returned module
    remains usable for this read-only check.
    """

    source = (repository / adapter.locker_path).resolve(strict=True)
    private_name = (
        "_proofgraph_calibration_locker_"
        + adapter.locker_module.replace(".", "_")
    )
    if private_name in sys.modules:
        raise CalibrationRegistryEnvironmentError(
            f"private locker module name is already in use: {private_name}"
        )
    spec = importlib.util.spec_from_file_location(private_name, source)
    if spec is None or spec.loader is None:
        raise CalibrationRegistryEnvironmentError(
            f"cannot create an import spec for {adapter.locker_path}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(private_name, None)
    return module


def _derived_auxiliary(
    repository: Path, adapter: _Adapter, locker: Any
) -> tuple[tuple[str, str], ...]:
    locker_path = Path(locker.__file__).resolve(strict=True)
    try:
        locker_declaration = locker_path.relative_to(DEFAULT_ROOT.resolve(strict=True))
    except ValueError as exc:  # pragma: no cover - closed imports live in this checkout
        raise CalibrationRegistryEnvironmentError(
            f"locker module is outside the reviewed checkout: {locker_path}"
        ) from exc
    result: dict[str, str] = {
        "locker_payload": sha256_digest(
            _read_regular(
                repository / locker_declaration,
                label=f"{adapter.calibration_id} locker",
            )
        )
    }
    if adapter.calibration_id == "ramsey-r33":
        result.update(
            {
                "lower_producer_source": _payload_digest(
                    repository, locker.DISCOVER_LOWER_PATH
                ),
                "upper_producer_source": _payload_digest(
                    repository, locker.DISCOVER_UPPER_PATH
                ),
            }
        )
    elif adapter.calibration_id == "spider-s2x6":
        command = locker.discovery_command_spec(repository)
        profile = locker.production_profile(repository)
        result.update(
            {
                "embedded_instance_payload": sha256_digest(
                    canonical_json_bytes(locker.INSTANCE)
                ),
                "producer_command": command.digest,
                "producer_source_payload": _payload_digest(
                    repository, locker.DISCOVER_PATH
                ),
                "production_profile": profile.digest,
            }
        )
    elif adapter.calibration_id.startswith("generated-gf2-"):
        assert adapter.case is not None
        statement = locker.statement_artifact(repository, adapter.case)
        command = locker.discovery_command_spec(repository, adapter.case, statement)
        profile = locker.production_profile(repository, adapter.case, statement)
        result.update(
            {
                "declared_input_artifact": statement.artifact_digest,
                "declared_input_payload": statement.payload_digest,
                "producer_command": command.digest,
                "production_profile": profile.digest,
            }
        )
    elif adapter.calibration_id == "php54-negative":
        statement = locker.statement_artifact(repository)
        command = locker.discovery_command_spec(repository, statement)
        profile = locker.production_profile(repository, statement)
        result.update(
            {
                "declared_input_artifact": statement.artifact_digest,
                "declared_input_payload": statement.payload_digest,
                "producer_command": command.digest,
                "production_profile": profile.digest,
                "sealed_executable": locker.CADICAL_EXECUTABLE_DIGEST,
            }
        )
    else:  # pragma: no cover - guarded by the closed adapter table
        raise AssertionError(adapter.calibration_id)
    return tuple(sorted(result.items()))


def _command_boundary_errors(
    entry: CalibrationEntry,
    adapter: _Adapter,
    locker: Any,
    repository: Path,
) -> list[str]:
    errors: list[str] = []
    if entry.producer_boundary.receipt_protocol.value != adapter.receipt_protocol:
        errors.append("receipt protocol differs from the closed adapter")
    if entry.route_polarity.value != adapter.route_polarity:
        errors.append("route polarity differs from the closed adapter")
    if entry.reproduction.non_authorizing_levels != adapter.non_authorizing_levels:
        errors.append("non-authorizing reproduction levels differ from the closed adapter")
    if (
        entry.producer_boundary.declared_artifact_input_count
        != adapter.declared_artifact_input_count
    ):
        errors.append("declared Artifact input count differs from the closed adapter")
    if (
        entry.producer_boundary.expected_process_result
        != adapter.expected_process_result
    ):
        errors.append("expected process result differs from the closed adapter")
    if entry.producer_boundary.visible_context != adapter.visible_context:
        errors.append("visible producer context differs from the closed adapter")
    if entry.producer_boundary.withheld_context != adapter.withheld_context:
        errors.append("withheld producer context differs from the closed adapter")
    if adapter.calibration_id == "ramsey-r33":
        return errors
    try:
        if adapter.calibration_id == "spider-s2x6":
            command = locker.discovery_command_spec(repository)
            input_count = 0
            exit_code = 0
        elif adapter.calibration_id.startswith("generated-gf2-"):
            assert adapter.case is not None
            statement = locker.statement_artifact(repository, adapter.case)
            command = locker.discovery_command_spec(
                repository, adapter.case, statement
            )
            input_count = len(command.declared_problem_inputs)
            exit_code = command.expected_exit_code
        else:
            statement = locker.statement_artifact(repository)
            command = locker.discovery_command_spec(repository, statement)
            input_count = len(command.declared_problem_inputs)
            exit_code = command.expected_exit_code
    except Exception as exc:
        errors.append(
            "exact producer command boundary unavailable: "
            f"{type(exc).__name__}: {exc}"
        )
        return errors
    declared = entry.producer_boundary
    if declared.declared_artifact_input_count != input_count:
        errors.append("declared Artifact input count differs from producer command")
    expected_result = "succeeded/0" if exit_code == 0 else f"failed/{exit_code}"
    if declared.expected_process_result != expected_result:
        errors.append("expected process result differs from producer command")
    network_mode = command.node_spec.network_policy["mode"]
    if declared.network_mode != network_mode:
        errors.append("network mode differs from producer command")
    process_limit = command.node_spec.resource_limits["process_limit"]
    if declared.process_limit != process_limit:
        errors.append("process limit differs from producer command")
    return errors


def _check_entry(
    repository: Path,
    entry: CalibrationEntry,
    adapter: _Adapter,
    locker: Any,
    locker_failures: tuple[str, ...],
) -> CalibrationEntryReport:
    errors: list[str] = []
    verified: list[str] = []
    if entry.package_binding.package_path != adapter.package_path:
        errors.append("package path differs from the closed adapter")
        return CalibrationEntryReport(
            calibration_id=entry.calibration_id,
            drift_status="drift",
            errors=tuple(errors),
            package_eligible_for_search=False,
            mechanically_verified=(),
        )
    if entry.family_id != adapter.family_id:
        errors.append("family id differs from the closed adapter")
    if entry.calibration_level != adapter.calibration_level:
        errors.append("calibration level differs from the closed adapter")
    controls = tuple(
        (control.control_id, control.disposition.value)
        for control in entry.failure_controls
    )
    if controls != adapter.failure_controls:
        errors.append("failure controls differ from the closed adapter")
    package_root = _package_root(repository, adapter.package_path)
    if locker_failures:
        errors.extend(f"official locker: {failure}" for failure in locker_failures)
    else:
        verified.append("official_locker_current")

    try:
        loaded = load_problem_package(package_root)
    except Exception as exc:
        errors.append(f"package load failed: {type(exc).__name__}: {exc}")
        return CalibrationEntryReport(
            calibration_id=entry.calibration_id,
            drift_status="drift",
            errors=tuple(sorted(errors)),
            package_eligible_for_search=False,
            mechanically_verified=tuple(sorted(verified)),
        )
    if loaded.approval is not None:
        errors.append("authority-inert package load unexpectedly contains approval")
    if loaded.eligible_for_search:
        errors.append("authority-inert package load is unexpectedly search-eligible")
    else:
        verified.append("no_approval_supplied_to_package_load")

    binding = entry.package_binding
    comparisons = (
        ("package id", binding.package_id, loaded.manifest.id),
        ("package version", binding.package_version, loaded.manifest.version),
        ("semantic fingerprint", binding.semantic_fingerprint, loaded.semantic_fingerprint),
        (
            "acceptance policy digest",
            binding.acceptance_policy_digest,
            loaded.acceptance_policy.digest,
        ),
        (
            "validator registry digest",
            binding.validator_registry_digest,
            loaded.validator_registry.digest,
        ),
    )
    for label, declared, actual in comparisons:
        if declared != actual:
            errors.append(f"{label} drift")
    if not any("drift" in item for item in errors):
        verified.append("semantic_package_binding")

    declared_files = {item.role: item for item in binding.files}
    for role, relative in _PACKAGE_FILES.items():
        declaration = declared_files[role]
        if declaration.relative_path != relative:
            errors.append(f"{role} relative path drift")
            continue
        payload = _read_regular(package_root / relative, label=f"{entry.calibration_id} {role}")
        if declaration.payload_digest != sha256_digest(payload):
            errors.append(f"{role} payload digest drift")
    if not any("payload digest drift" in item or "relative path drift" in item for item in errors):
        verified.append("six_exact_package_files")

    validator_payload = _read_regular(
        package_root / "validator_implementations.lock.json",
        label=f"{entry.calibration_id} validator lock",
    )
    reproduction_payload = _read_regular(
        package_root / "reproduction_commands.lock.json",
        label=f"{entry.calibration_id} reproduction lock",
    )
    validator_lock = _strict_canonical_object(
        validator_payload, label=f"{entry.calibration_id} validator lock"
    )
    reproduction_lock = _strict_canonical_object(
        reproduction_payload, label=f"{entry.calibration_id} reproduction lock"
    )
    for label, value, declared in (
        ("validator lock", validator_lock, binding.validator_lock_digest),
        ("reproduction lock", reproduction_lock, binding.reproduction_lock_digest),
    ):
        actual = value.get("digest")
        if not isinstance(actual, str) or actual != record_digest(value):
            errors.append(f"{label} has an invalid self-digest")
        if actual != declared:
            errors.append(f"{label} record digest drift")
        if value.get("package_id") != binding.package_id:
            errors.append(f"{label} package id drift")
    if not any("lock" in item and ("invalid" in item or "drift" in item) for item in errors):
        verified.append("implementation_and_reproduction_locks")

    capabilities = tuple(
        sorted(item.capability for item in loaded.validator_registry.validator_entries)
    )
    if capabilities != entry.validation.validator_capabilities:
        errors.append("validator capability projection drift")
    policy = loaded.acceptance_policy
    if (
        policy.minimum_trust_classification.value
        != entry.validation.minimum_trust_classification
    ):
        errors.append("minimum trust classification drift")
    if (
        policy.independent_second_check_required
        != entry.validation.independent_second_check_required
    ):
        errors.append("independent-check policy drift")
    if policy.native_decide.value != entry.validation.native_decide:
        errors.append("native-decide policy drift")
    levels = tuple(
        sorted(item.level.value for item in loaded.validator_registry.reproducer_entries)
    )
    if levels != entry.reproduction.closure_required_levels:
        errors.append("closure reproduction-level projection drift")
    policy_levels: list[str] = []
    if policy.build_reproduction_required:
        policy_levels.append("build_reproduction")
    if policy.result_verification_required:
        policy_levels.append("result_verification")
    if tuple(sorted(policy_levels)) != entry.reproduction.closure_required_levels:
        errors.append("closure reproduction policy drift")
    if not any("projection drift" in item or "policy drift" in item for item in errors):
        verified.append("policy_capability_and_reproduction_projection")

    try:
        actual_auxiliary = _derived_auxiliary(repository, adapter, locker)
    except Exception as exc:
        errors.append(
            "exact auxiliary binding derivation unavailable: "
            f"{type(exc).__name__}: {exc}"
        )
    else:
        declared_auxiliary = tuple(
            (item.name, item.digest) for item in binding.auxiliary_bindings
        )
        if actual_auxiliary != declared_auxiliary:
            errors.append("auxiliary command/profile/input/tool binding drift")
        else:
            verified.append("auxiliary_producer_bindings")
    try:
        boundary_errors = _command_boundary_errors(
            entry, adapter, locker, repository
        )
    except Exception as exc:
        errors.append(
            "exact producer command boundary unavailable: "
            f"{type(exc).__name__}: {exc}"
        )
    else:
        errors.extend(boundary_errors)
        if adapter.calibration_id != "ramsey-r33" and not boundary_errors:
            verified.append("producer_command_boundary")

    return CalibrationEntryReport(
        calibration_id=entry.calibration_id,
        drift_status="current" if not errors else "drift",
        errors=tuple(sorted(set(errors))),
        package_eligible_for_search=loaded.eligible_for_search,
        mechanically_verified=tuple(sorted(set(verified))),
    )


def check_calibration_registry(
    root: Path, registry_path: Path
) -> CalibrationRegistryReport:
    """Check one registry against the five hardcoded calibration adapters."""

    repository = _resolve_root(root)
    if registry_path.is_absolute():
        registry_file = registry_path
    else:
        registry_file = repository / registry_path
    registry = parse_calibration_registry(
        _read_regular(registry_file, label="calibration registry", cap=1_048_576)
    )
    errors: list[str] = []
    actual_ids = {entry.calibration_id for entry in registry.entries}
    expected_ids = set(_ADAPTERS)
    for missing in sorted(expected_ids - actual_ids):
        errors.append(f"missing closed calibration adapter entry {missing}")
    for extra in sorted(actual_ids - expected_ids):
        errors.append(f"no closed calibration adapter exists for {extra}")
    reports: list[CalibrationEntryReport] = []
    locker_preflight: dict[str, list[str]] = {}
    for entry in registry.entries:
        adapter = _ADAPTERS.get(entry.calibration_id)
        if adapter is None:
            continue
        declared = {
            item.name: item.digest
            for item in entry.package_binding.auxiliary_bindings
        }.get("locker_payload")
        try:
            actual = _payload_digest(repository, adapter.locker_path)
        except CalibrationRegistryEnvironmentError:
            raise
        module_errors = locker_preflight.setdefault(adapter.locker_module, [])
        if actual != adapter.locker_digest:
            module_errors.append(
                f"{entry.calibration_id} closed-adapter locker digest drift; import refused"
            )
        if declared is None:
            module_errors.append(
                f"{entry.calibration_id} has no declared locker payload binding"
            )
        elif declared != adapter.locker_digest:
            module_errors.append(
                f"{entry.calibration_id} locker payload drift; import refused"
            )
    locker_context: dict[str, tuple[Any, tuple[str, ...]]] = {}
    for entry in registry.entries:
        adapter = _ADAPTERS.get(entry.calibration_id)
        if adapter is None:
            reports.append(
                CalibrationEntryReport(
                    calibration_id=entry.calibration_id,
                    drift_status="drift",
                    errors=("no closed calibration adapter",),
                    package_eligible_for_search=False,
                    mechanically_verified=(),
                )
            )
            continue
        try:
            preflight_errors = locker_preflight.get(adapter.locker_module, [])
            if preflight_errors:
                reports.append(
                    CalibrationEntryReport(
                        calibration_id=entry.calibration_id,
                        drift_status="drift",
                        errors=tuple(sorted(set(preflight_errors))),
                        package_eligible_for_search=False,
                        mechanically_verified=(),
                    )
                )
                continue
            context = locker_context.get(adapter.locker_module)
            if context is None:
                locker = _import_bound_locker(repository, adapter)
                context = (locker, _locker_result(locker, repository))
                locker_context[adapter.locker_module] = context
            locker, locker_failures = context
            reports.append(
                _check_entry(
                    repository,
                    entry,
                    adapter,
                    locker,
                    locker_failures,
                )
            )
        except CalibrationRegistryEnvironmentError:
            raise
        except Exception as exc:
            reports.append(
                CalibrationEntryReport(
                    calibration_id=entry.calibration_id,
                    drift_status="drift",
                    errors=(f"adapter check failed: {type(exc).__name__}: {exc}",),
                    package_eligible_for_search=False,
                    mechanically_verified=(),
                )
            )
    statuses = {"proved": 0, "disproved": 0}
    unresolved_controls = 0
    for entry in registry.entries:
        statuses[entry.rehearsed_status.value] += 1
        unresolved_controls += sum(
            control.disposition is FailureDisposition.UNRESOLVED_RESULT
            for control in entry.failure_controls
        )
    coverage = {
        "disproved_entries": statuses["disproved"],
        "entry_count": len(registry.entries),
        "family_count": len({entry.family_id for entry in registry.entries}),
        "proved_entries": statuses["proved"],
        "unresolved_controls": unresolved_controls,
    }
    valid = not errors and all(item.drift_status == "current" for item in reports)
    return CalibrationRegistryReport(
        schema_version=1,
        registry_digest=registry.registry_digest,
        authority_effect="none",
        valid=valid,
        coverage=coverage,
        entries=tuple(reports),
        errors=tuple(sorted(errors)),
        declarations_not_mechanically_inferred=_DECLARATIONS_NOT_INFERRED,
    )


def render_registry_report(report: CalibrationRegistryReport) -> bytes:
    """Render one deterministic, single-line registry report."""

    if not isinstance(report, CalibrationRegistryReport):
        raise TypeError("report must be a CalibrationRegistryReport")
    return canonical_json_bytes(report.to_dict()) + b"\n"


def _error_report(*, category: str, message: str) -> bytes:
    safe_message = message.encode("utf-8", errors="backslashreplace").decode("utf-8")
    return canonical_json_bytes(
        {
            "authority_effect": "none",
            "command": "calibration-registry.check",
            "error_category": category,
            "errors": [safe_message],
            "schema_version": 1,
            "type": REPORT_TYPE,
            "valid": False,
        }
    ) + b"\n"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="check the authority-inert calibration registry"
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help="repository root (default: checkout containing this tool)",
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY,
        help="registry path, relative to --root unless absolute",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        report = check_calibration_registry(args.root, args.registry)
    except CalibrationRegistryError as exc:
        sys.stdout.buffer.write(
            _error_report(category="schema_or_digest", message=str(exc))
        )
        return 3
    except CalibrationRegistryEnvironmentError as exc:
        sys.stdout.buffer.write(_error_report(category="environment", message=str(exc)))
        return 4
    sys.stdout.buffer.write(render_registry_report(report))
    return 0 if report.valid else 3


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "CalibrationEntryReport",
    "CalibrationRegistryCheckError",
    "CalibrationRegistryEnvironmentError",
    "CalibrationRegistryReport",
    "check_calibration_registry",
    "main",
    "render_registry_report",
]
