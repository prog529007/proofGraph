"""Authority-integrated reproduction evidence over production V2 executions.

``reproduction_v2`` established the semantic command contract, including the
important case where a successful reproduction has a nonzero *semantic* exit
code.  The production verifier runtime, correctly, only returns evidence when
its outer process exits successfully.  This module joins those contracts
without conflating the two exits: an explicitly V3-aware, qualified reproducer
returns a canonical semantic result envelope while the V2 runtime records an
outer exit code of zero.

Legacy commands are not silently promoted.  A bundle must opt in through
``reproduction_command_v3_digest`` provenance, the selected executable must be
the exact qualified runner, and the runtime invocation/input/output layout is
fixed here.  The resulting records and snapshots are authority-inert: they do
not approve or activate a verifier and do not mutate closure state.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, fields
import hmac
import json
from pathlib import Path
import re
import threading
from types import MappingProxyType
from typing import Any, ClassVar
import weakref

from .bundle import BundleCommand, VerifiedReproductionBundle
from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import (
    AcceptancePolicy,
    ClosureRouteSubject,
    ReproducerEntry,
    ReproductionLevel,
    ReproductionRecord,
    StrictModel,
    ValidatorRegistry,
)
from .verification_reproducer_binding_v2 import ReproducerExecutableBindingV2
from .reproduction_v2 import (
    BundleCommandV2,
    ReproductionOutputSpecV2,
    canonical_reproduction_log_v2,
    canonical_reproduction_output_manifest_v2,
)
from .verification_authority import (
    ActiveVerifierV2,
    VerifierOperatingSystem,
    require_resolver_issued_active_verifier,
)
from .verification_runtime_v2 import (
    LOCAL_LINUX_EXECUTION_ORIGIN_V2,
    MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
    NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
    CapturedVerifierFileV2,
    RawVerifierExecutionV2,
    require_runtime_issued_raw_execution,
)


REPRODUCTION_V3_GENERATION = "proofgraph.reproduction/3"
REPRODUCTION_EXECUTION_V4_RECORD_TYPE = "proofgraph.reproduction-execution/4"
REPRODUCTION_REQUEST_V3_RECORD_TYPE = "proofgraph.reproduction-request/3"
REPRODUCTION_RESULT_V3_RECORD_TYPE = "proofgraph.reproduction-result/3"
REPRODUCTION_V3_STAGE = "reproduction-v3"
REPRODUCTION_V3_PROTOCOL_ARGUMENT = "--proofgraph-reproduction-v3"
REPRODUCTION_V3_COMMAND_PROVENANCE_KEY = "reproduction_command_v3_digest"

REPRODUCTION_V3_BUNDLE_INPUT_PATH = ".proofgraph/reproduction-v3/bundle.tar"
REPRODUCTION_V3_REQUEST_INPUT_PATH = ".proofgraph/reproduction-v3/request.json"
REPRODUCTION_V3_RESULT_OUTPUT_PATH = ".proofgraph/reproduction-v3/result.json"
REPRODUCTION_V3_STDOUT_OUTPUT_PATH = ".proofgraph/reproduction-v3/stdout.bin"
REPRODUCTION_V3_STDERR_OUTPUT_PATH = ".proofgraph/reproduction-v3/stderr.bin"
REPRODUCTION_V3_ARTIFACT_PREFIX = "artifacts/"

_ISSUANCE_FACTORY_TOKEN = object()
_SNAPSHOT_FACTORY_TOKEN = object()
_TIMESTAMP = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_ISSUER_SOURCE_NAMES = (
    "bundle.py",
    "canonical.py",
    "errors.py",
    "models.py",
    "reproduction_v2.py",
    "reproduction_v3.py",
    "verification_authority.py",
    "verification_authority_state_v2.py",
    "verification_deployment_review_v2.py",
    "verification_native_darwin_deployment_v2.py",
    "verification_reproducer_binding_v2.py",
    "verification_runtime_v2.py",
    "verification_vm_runtime_v2.py",
)


class ReproductionExecutionErrorV3(IntegrityError):
    """A run cannot issue or resolve generation-3 reproduction evidence."""


def _require_digest(value: object, field: str, *, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"{field} must be a canonical digest") from exc


def _require_timestamp(value: object, field: str) -> str:
    if type(value) is not str or _TIMESTAMP.fullmatch(value) is None:
        raise SchemaValidationError(f"{field} must be an RFC 3339 UTC timestamp")
    return value


def _require_exact_digest_model(value: object, expected_type: type[Any]) -> Any:
    if type(value) is not expected_type:
        raise ReproductionExecutionErrorV3(
            f"expected exact {expected_type.__name__}, got {type(value).__name__}"
        )
    try:
        value.require_valid_digest()
        reparsed = expected_type.from_dict(value.to_dict())
    except Exception as exc:
        raise ReproductionExecutionErrorV3(
            f"{expected_type.__name__} is not one canonical digest-bearing record"
        ) from exc
    if reparsed != value:
        raise ReproductionExecutionErrorV3(
            f"{expected_type.__name__} differs after an exact schema round-trip"
        )
    return value


def _require_exact_entry(value: object) -> ReproducerEntry:
    if type(value) is not ReproducerEntry:
        raise ReproductionExecutionErrorV3(
            "reproducer entry must have the exact ReproducerEntry generation"
        )
    try:
        reparsed = ReproducerEntry.from_dict(value.to_dict())
    except Exception as exc:
        raise ReproductionExecutionErrorV3("reproducer entry is not canonical") from exc
    if reparsed != value:
        raise ReproductionExecutionErrorV3("reproducer entry changed on round-trip")
    return value


def _reproducer_entry_digest(entry: ReproducerEntry) -> str:
    return sha256_digest(canonical_json_bytes(entry.to_dict()))


def reproduction_v3_issuer_implementation_digest() -> str:
    """Return a fresh identity for the complete direct issuer source closure."""

    module_root = Path(__file__).resolve().parent
    try:
        source_digests = {
            name: sha256_digest((module_root / name).read_bytes())
            for name in _ISSUER_SOURCE_NAMES
        }
    except OSError as exc:
        raise ReproductionExecutionErrorV3(
            "the reproduction V3 issuer source closure is unavailable"
        ) from exc
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "generation": REPRODUCTION_V3_GENERATION,
                "source_digests": source_digests,
            }
        )
    )


def reproduction_v3_runtime_command(command: BundleCommandV2) -> tuple[str, ...]:
    """Return the only outer runtime command accepted for a V3 semantic run."""

    _require_exact_digest_model(command, BundleCommandV2)
    return (
        command.executable_alias,
        REPRODUCTION_V3_PROTOCOL_ARGUMENT,
        REPRODUCTION_V3_REQUEST_INPUT_PATH,
        REPRODUCTION_V3_BUNDLE_INPUT_PATH,
    )


def _artifact_output_path(spec: ReproductionOutputSpecV2) -> str:
    return f"{REPRODUCTION_V3_ARTIFACT_PREFIX}{spec.relative_path}"


def _carrier_projection(command: BundleCommandV2, carrier: BundleCommand) -> None:
    expected = {
        "level": command.level,
        "argv": command.argv_template,
        "executable_digest": command.executable_digest,
        "cwd": command.cwd,
        "expected_exit_code": command.expected_exit_code,
        "timeout_seconds": command.timeout_seconds,
        "memory_bytes": command.memory_bytes,
        "process_limit": command.process_limit,
    }
    for field, expected_value in expected.items():
        if getattr(carrier, field) != expected_value:
            raise ReproductionExecutionErrorV3(
                f"bundle carrier differs from BundleCommandV2.{field}"
            )


def _verified_bundle(value: object) -> VerifiedReproductionBundle:
    if type(value) is not VerifiedReproductionBundle:
        raise ReproductionExecutionErrorV3(
            "reproduction V3 requires an exact VerifiedReproductionBundle; "
            "raw bundle bytes and earlier-generation wrappers are rejected"
        )
    try:
        current = value.reverify()
    except Exception as exc:
        raise ReproductionExecutionErrorV3(
            "verified reproduction bundle no longer matches its exact bytes"
        ) from exc
    if current != value:
        raise ReproductionExecutionErrorV3(
            "verified reproduction bundle differs after exact re-verification"
        )
    return value


@dataclass(frozen=True, slots=True)
class _ContextV3:
    bundle: VerifiedReproductionBundle
    command: BundleCommandV2
    route_subject: ClosureRouteSubject
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ReproducerEntry
    carrier: BundleCommand
    problem_manifest_digest: str
    entry_digest: str


def _require_context(
    *,
    bundle: object,
    command: object,
    route_subject: object,
    problem_manifest_digest: object,
    policy: object,
    registry: object,
    entry: object,
) -> _ContextV3:
    verified = _verified_bundle(bundle)
    selected_command = _require_exact_digest_model(command, BundleCommandV2)
    route = _require_exact_digest_model(route_subject, ClosureRouteSubject)
    selected_policy = _require_exact_digest_model(policy, AcceptancePolicy)
    selected_registry = _require_exact_digest_model(registry, ValidatorRegistry)
    selected_entry = _require_exact_entry(entry)
    manifest_digest = _require_digest(
        problem_manifest_digest, "problem_manifest_digest"
    )

    if route.problem_manifest_digest != manifest_digest:
        raise ReproductionExecutionErrorV3(
            "route subject is bound to another ProblemManifest"
        )
    if route.acceptance_policy_digest != selected_policy.digest:
        raise ReproductionExecutionErrorV3("route subject is bound to another policy")
    if selected_policy.validator_registry_digest != selected_registry.digest:
        raise ReproductionExecutionErrorV3("policy is bound to another registry")
    matches = tuple(
        candidate
        for candidate in selected_registry.reproducer_entries
        if candidate == selected_entry
    )
    if matches != (selected_entry,):
        raise ReproductionExecutionErrorV3(
            "selected reproducer must occur exactly once in the frozen registry"
        )
    if selected_entry.level is not selected_command.level:
        raise ReproductionExecutionErrorV3(
            "reproducer level differs from the V3 command"
        )
    issuer_digest = reproduction_v3_issuer_implementation_digest()
    if selected_entry.implementation_digest != issuer_digest:
        raise ReproductionExecutionErrorV3(
            "reproducer implementation is not the exact reproduction V3 issuer"
        )
    if selected_entry.allowed_command_digests.count(
        selected_command.command_digest
    ) != 1:
        raise ReproductionExecutionErrorV3(
            "V3 command does not occur exactly once in the reproducer allowlist"
        )
    manifest = verified.manifest
    if (
        manifest.subject_digest != route.digest
        or manifest.problem_manifest_digest != manifest_digest
        or manifest.acceptance_policy_digest != selected_policy.digest
        or manifest.toolchain_digest != selected_entry.toolchain_digest
    ):
        raise ReproductionExecutionErrorV3(
            "bundle semantic, policy, or toolchain context differs"
        )
    if (
        manifest.provenance.get(REPRODUCTION_V3_COMMAND_PROVENANCE_KEY)
        != selected_command.command_digest
    ):
        raise ReproductionExecutionErrorV3(
            "bundle provenance does not opt in to the exact reproduction V3 command"
        )
    carriers = tuple(
        candidate
        for candidate in manifest.commands
        if candidate.command_digest == selected_command.carrier_command_digest
    )
    if len(carriers) != 1:
        raise ReproductionExecutionErrorV3(
            "V3 carrier digest does not identify exactly one bundle command"
        )
    carrier = carriers[0]
    same_level = tuple(
        candidate
        for candidate in manifest.commands
        if candidate.level is selected_command.level
    )
    if same_level != (carrier,):
        raise ReproductionExecutionErrorV3(
            "bundle must contain exactly one command at the selected V3 level"
        )
    carrier.require_valid_digest()
    _carrier_projection(selected_command, carrier)
    return _ContextV3(
        bundle=verified,
        command=selected_command,
        route_subject=route,
        policy=selected_policy,
        registry=selected_registry,
        entry=selected_entry,
        carrier=carrier,
        problem_manifest_digest=manifest_digest,
        entry_digest=_reproducer_entry_digest(selected_entry),
    )


def canonical_reproduction_request_v3(
    *,
    bundle: VerifiedReproductionBundle,
    command: BundleCommandV2,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
) -> bytes:
    """Encode the complete exact semantic request consumed by a V3 runner."""

    context = _require_context(
        bundle=bundle,
        command=command,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    return canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": REPRODUCTION_REQUEST_V3_RECORD_TYPE,
            "generation": REPRODUCTION_V3_GENERATION,
            "bundle_digest": context.bundle.bundle_digest,
            "bundle_manifest_digest": context.bundle.manifest.digest,
            "route_subject_digest": context.route_subject.digest,
            "problem_manifest_digest": context.problem_manifest_digest,
            "acceptance_policy_digest": context.policy.digest,
            "validator_registry_digest": context.registry.digest,
            "reproducer_entry_digest": context.entry_digest,
            "bundle_command_v2": context.command.to_dict(),
            "carrier_command_digest": context.carrier.command_digest,
            "artifact_output_prefix": REPRODUCTION_V3_ARTIFACT_PREFIX,
            "result_output_path": REPRODUCTION_V3_RESULT_OUTPUT_PATH,
            "semantic_stdout_output_path": REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
            "semantic_stderr_output_path": REPRODUCTION_V3_STDERR_OUTPUT_PATH,
        }
    )


def _validated_output_items(
    command: BundleCommandV2,
    output_items: object,
) -> tuple[tuple[str, bytes], ...]:
    if type(output_items) is not tuple:
        raise ReproductionExecutionErrorV3("semantic output items must be an exact tuple")
    if len(output_items) != len(command.outputs):
        raise ReproductionExecutionErrorV3(
            "semantic output item count differs from BundleCommandV2"
        )
    normalized: list[tuple[str, bytes]] = []
    for index, (spec, item) in enumerate(zip(command.outputs, output_items, strict=True)):
        if type(item) is not tuple or len(item) != 2:
            raise ReproductionExecutionErrorV3(
                f"semantic output item {index} is malformed"
            )
        role, payload = item
        if type(role) is not str or type(payload) is not bytes or role != spec.role:
            raise ReproductionExecutionErrorV3(
                f"semantic output item {index} has the wrong role or type"
            )
        if len(payload) != spec.size_bytes or not hmac.compare_digest(
            sha256_digest(payload), spec.payload_digest
        ):
            raise ReproductionExecutionErrorV3(
                f"semantic output payload differs for role {spec.role!r}"
            )
        normalized.append((role, payload))
    return tuple(normalized)


def canonical_reproduction_result_v3(
    *,
    request_bytes: bytes,
    command: BundleCommandV2,
    semantic_exit_code: int,
    semantic_stdout: bytes,
    semantic_stderr: bytes,
    output_items: tuple[tuple[str, bytes], ...],
) -> bytes:
    """Encode the canonical V3 semantic result emitted before outer exit zero."""

    if type(request_bytes) is not bytes:
        raise ReproductionExecutionErrorV3("V3 request evidence must be exact bytes")
    _require_exact_digest_model(command, BundleCommandV2)
    if type(semantic_exit_code) is not int or semantic_exit_code != (
        command.expected_exit_code
    ):
        raise ReproductionExecutionErrorV3(
            "semantic exit code differs from BundleCommandV2"
        )
    if type(semantic_stdout) is not bytes or type(semantic_stderr) is not bytes:
        raise ReproductionExecutionErrorV3("semantic channels must be exact bytes")
    if (
        len(semantic_stdout) > command.max_stdout_bytes
        or len(semantic_stderr) > command.max_stderr_bytes
        or sha256_digest(semantic_stdout) != command.expected_stdout_digest
        or sha256_digest(semantic_stderr) != command.expected_stderr_digest
    ):
        raise ReproductionExecutionErrorV3(
            "semantic channels differ from the bounded command contract"
        )
    checked = _validated_output_items(command, output_items)
    output_manifest = canonical_reproduction_output_manifest_v2(
        command.outputs, checked
    )
    return canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": REPRODUCTION_RESULT_V3_RECORD_TYPE,
            "generation": REPRODUCTION_V3_GENERATION,
            "request_digest": sha256_digest(request_bytes),
            "command_digest": command.command_digest,
            "semantic_exit_code": semantic_exit_code,
            "semantic_exit_status": (
                "succeeded" if semantic_exit_code == 0 else "failed"
            ),
            "semantic_result": "passed",
            "semantic_stdout_digest": sha256_digest(semantic_stdout),
            "semantic_stdout_size_bytes": len(semantic_stdout),
            "semantic_stderr_digest": sha256_digest(semantic_stderr),
            "semantic_stderr_size_bytes": len(semantic_stderr),
            "semantic_output_manifest_digest": sha256_digest(output_manifest),
            "semantic_outputs": [
                {
                    "role": spec.role,
                    "relative_path": spec.relative_path,
                    "runtime_relative_path": _artifact_output_path(spec),
                    "media_type": spec.media_type,
                    "size_bytes": spec.size_bytes,
                    "payload_digest": spec.payload_digest,
                }
                for spec in command.outputs
            ],
        }
    )


def canonical_reproduction_environment_v3(
    *,
    raw_execution: RawVerifierExecutionV2,
    command: BundleCommandV2,
    _archived_review: bool = False,
) -> bytes:
    """Bind the logical V3 environment without retaining a random host path."""

    if _archived_review:
        if type(raw_execution) is not RawVerifierExecutionV2:
            raise ReproductionExecutionErrorV3(
                "archived raw execution has the wrong exact generation"
            )
        raw_execution.require_valid()
        checked = raw_execution
    else:
        checked = require_runtime_issued_raw_execution(raw_execution)
    _require_exact_digest_model(command, BundleCommandV2)
    declared_environment = dict(checked.run_configuration.request_environment)
    if declared_environment != dict(command.environment):
        raise ReproductionExecutionErrorV3(
            "V3 raw declared environment differs from BundleCommandV2"
        )
    return canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "generation": REPRODUCTION_V3_GENERATION,
            "command_environment": declared_environment,
            # The raw execution independently binds the exact fresh nonce and
            # its effective environment digest.  Replay semantics bind the
            # stable executor-owned source contract so a required fresh nonce
            # does not make two otherwise identical reproductions unequal.
            "runtime_reserved_environment": {
                "PROOFGRAPH_RUN_NONCE": "execution-request.attempt_id"
            },
            "run_configuration_digest": checked.run_configuration_digest,
            "environment_manifest_digest": checked.environment_manifest_digest,
            "toolchain_manifest_digest": checked.toolchain_manifest_digest,
            "executor_configuration_digest": checked.executor_configuration_digest,
        }
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproductionExecutionRecordV4(StrictModel):
    """Content-addressed authority receipt for one exact production V2 run."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    record_type: str = REPRODUCTION_EXECUTION_V4_RECORD_TYPE
    generation: str = REPRODUCTION_V3_GENERATION
    reproduction_record_digest: str
    route_subject_digest: str
    problem_manifest_digest: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    reproducer_entry_digest: str
    bundle_digest: str
    bundle_manifest_digest: str
    bundle_command_v2_digest: str
    carrier_command_digest: str
    level: ReproductionLevel
    runner_digest: str
    issuer_implementation_digest: str
    executable_digest: str
    profile_digest: str
    deployment_review_digest: str
    approval_digest: str
    certification_scope_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    runtime_execution_digest: str
    runtime_command_digest: str
    runtime_run_configuration_digest: str
    runtime_input_tree_digest: str
    runtime_output_tree_digest: str
    runtime_stdout_digest: str
    runtime_stderr_digest: str
    executor_interface_digest: str
    executor_implementation_digest: str
    runtime_implementation_digest: str
    executor_configuration_digest: str
    deployment_configuration_digest: str
    capability_report_digest: str
    isolation_backend: str
    semantic_exit_code: int
    semantic_exit_status: str
    semantic_result: str
    semantic_stdout_digest: str
    semantic_stderr_digest: str
    semantic_output_blob_digests: tuple[str, ...]
    semantic_output_manifest_digest: str
    semantic_log_digest: str
    semantic_environment_digest: str
    replay_equivalence_digest: str
    timestamp: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != REPRODUCTION_EXECUTION_V4_RECORD_TYPE:
            raise SchemaValidationError(f"{name}.record_type has the wrong generation")
        if self.generation != REPRODUCTION_V3_GENERATION:
            raise SchemaValidationError(f"{name}.generation must be reproduction/3")
        for field in fields(self):
            if field.name == "digest":
                _require_digest(self.digest, f"{name}.digest", draft=True)
            elif field.name.endswith("_digest"):
                _require_digest(getattr(self, field.name), f"{name}.{field.name}")
        if type(self.semantic_exit_code) is not int or not (
            0 <= self.semantic_exit_code <= 255
        ):
            raise SchemaValidationError(f"{name}.semantic_exit_code must be 0..255")
        expected_status = "succeeded" if self.semantic_exit_code == 0 else "failed"
        if self.semantic_exit_status != expected_status:
            raise SchemaValidationError(f"{name} semantic exit/status is inconsistent")
        if self.semantic_result != "passed":
            raise SchemaValidationError(f"{name}.semantic_result must be exactly passed")
        if type(self.semantic_output_blob_digests) is not tuple:
            raise SchemaValidationError(
                f"{name}.semantic_output_blob_digests must be an exact tuple"
            )
        for value in self.semantic_output_blob_digests:
            _require_digest(value, f"{name}.semantic_output_blob_digests")
        if len(self.semantic_output_blob_digests) != len(
            set(self.semantic_output_blob_digests)
        ):
            raise SchemaValidationError(
                f"{name}.semantic_output_blob_digests must be unique"
            )
        if type(self.isolation_backend) is not str or not self.isolation_backend:
            raise SchemaValidationError(f"{name}.isolation_backend must be nonempty")
        _require_timestamp(self.timestamp, f"{name}.timestamp")
        expected_replay = _record_replay_equivalence_digest(self)
        if not hmac.compare_digest(expected_replay, self.replay_equivalence_digest):
            raise SchemaValidationError(
                f"{name}.replay_equivalence_digest does not match its projection"
            )


def _record_replay_equivalence_digest(record: ReproductionExecutionRecordV4) -> str:
    values = record.to_dict()
    for field in (
        "digest",
        "reproduction_record_digest",
        "runtime_execution_digest",
        "replay_equivalence_digest",
        "timestamp",
    ):
        values.pop(field, None)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "generation": REPRODUCTION_V3_GENERATION,
                "replay_projection": values,
            }
        )
    )


def _replay_digest_from_values(values: Mapping[str, Any]) -> str:
    projection = {"schema_version": SCHEMA_VERSION, **dict(values)}
    for field in (
        "reproduction_record_digest",
        "runtime_execution_digest",
        "replay_equivalence_digest",
        "timestamp",
    ):
        projection.pop(field, None)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "generation": REPRODUCTION_V3_GENERATION,
                "replay_projection": projection,
            }
        )
    )


def _reproduction_semantic_equivalence_digest(
    record: ReproductionRecord,
) -> str:
    """Project a publication record onto reproducible semantics.

    ``ReproductionRecord.timestamp`` is the finalized authority observation of
    one occurrence.  It remains in each content-addressed record and receipt,
    but it is not a reproducible subject/result field: a mandatory fresh replay
    necessarily observes authority later.  Only the digest and that occurrence
    timestamp are excluded here; subject, policy, bundle, command, result,
    output/log, environment, toolchain, and exit semantics all remain exact.
    """

    exact = _require_exact_digest_model(record, ReproductionRecord)
    values = exact.to_dict()
    values.pop("digest", None)
    values.pop("timestamp", None)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "generation": REPRODUCTION_V3_GENERATION,
                "semantic_reproduction": values,
            }
        )
    )


@dataclass(frozen=True, slots=True)
class _DerivedV3:
    context: _ContextV3
    active: ActiveVerifierV2
    raw: RawVerifierExecutionV2
    request_bytes: bytes
    result_bytes: bytes
    semantic_stdout: bytes
    semantic_stderr: bytes
    output_items: tuple[tuple[str, bytes], ...]
    environment_bytes: bytes
    log_bytes: bytes
    output_manifest_bytes: bytes
    reproduction_record: ReproductionRecord
    execution_record: ReproductionExecutionRecordV4


def _qualified_execution_platform_v3(
    active: ActiveVerifierV2,
    raw: RawVerifierExecutionV2,
) -> tuple[str, str]:
    """Return the bundle platform for one already-validated authority run."""

    if raw.execution_origin == LOCAL_LINUX_EXECUTION_ORIGIN_V2:
        if active.profile.operating_system is not VerifierOperatingSystem.LINUX:
            raise ReproductionExecutionErrorV3(
                "local reproduction requires a Linux verifier profile"
            )
        if raw.executor_configuration_digest != raw.deployment_configuration_digest:
            raise ReproductionExecutionErrorV3(
                "local runtime executor configuration differs from the active deployment"
            )
        return "Linux", active.profile.architecture
    if raw.execution_origin == NATIVE_DARWIN_EXECUTION_ORIGIN_V2:
        if (
            active.profile.operating_system is not VerifierOperatingSystem.DARWIN
            or raw.capability_report.machine != active.profile.architecture
            or raw.executor_configuration_digest
            != raw.deployment_configuration_digest
        ):
            raise ReproductionExecutionErrorV3(
                "native Darwin reproduction has an inconsistent execution boundary"
            )
        return "Darwin", active.profile.architecture
    if raw.execution_origin == MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2:
        if (
            active.profile.operating_system is not VerifierOperatingSystem.DARWIN
            or raw.host_operating_system != "darwin"
            or raw.host_architecture != active.profile.architecture
            or raw.host_configuration_digest
            != active.deployment_review.deployment_configuration_digest
            or raw.guest_operating_system != "linux"
            or raw.guest_architecture not in {"aarch64", "x86_64"}
            or raw.guest_isolation_backend is None
        ):
            raise ReproductionExecutionErrorV3(
                "Mac-hosted reproduction has an inconsistent Darwin-host/Linux-guest boundary"
            )
        return "Linux", raw.guest_architecture
    raise ReproductionExecutionErrorV3(
        "raw reproduction execution origin is unsupported"
    )


def _require_active_raw_binding(
    context: _ContextV3,
    active_value: object,
    raw_value: object,
    *,
    archived_review: bool = False,
) -> tuple[ActiveVerifierV2, RawVerifierExecutionV2]:
    try:
        active = require_resolver_issued_active_verifier(active_value)
    except Exception as exc:
        raise ReproductionExecutionErrorV3(
            "reproduction V3 requires an exact resolver-issued ActiveVerifierV2"
        ) from exc
    if archived_review:
        if type(raw_value) is not RawVerifierExecutionV2:
            raise ReproductionExecutionErrorV3(
                "archived reproduction has the wrong raw execution generation"
            )
        try:
            raw_value.require_valid()
        except Exception as exc:
            raise ReproductionExecutionErrorV3(
                "archived reproduction raw execution is invalid"
            ) from exc
        raw = raw_value
    else:
        try:
            raw = require_runtime_issued_raw_execution(raw_value)
        except Exception as exc:
            raise ReproductionExecutionErrorV3(
                "reproduction V3 requires an exact runtime-issued RawVerifierExecutionV2"
            ) from exc
    if archived_review and not active.historical_resolution:
        raise ReproductionExecutionErrorV3(
            "durable reproduction review requires historical authority resolution"
        )
    if not archived_review and active.historical_resolution:
        raise ReproductionExecutionErrorV3(
            "historical authority cannot issue new reproduction evidence"
        )
    expected_chain = {
        "profile_digest": active.profile.profile_digest,
        "deployment_review_digest": (
            active.deployment_review.deployment_review_digest
        ),
        "approval_digest": active.approval.approval_digest,
        "certification_scope_digest": active.approval.certification_scope_digest,
        "authority_timestamp": active.authority_timestamp,
        "checker_identity_digests": active.profile.checker_identity_digests,
        "toolchain_manifest_digest": active.profile.toolchain_manifest_digest,
        "environment_manifest_digest": (
            active.deployment_review.environment_manifest_digest
        ),
        "deployment_configuration_digest": (
            active.deployment_review.deployment_configuration_digest
        ),
        "run_configuration_digest": active.approval.run_configuration_digest,
        "executor_interface_digest": active.profile.executor_interface_digest,
        "executor_implementation_digest": (
            active.profile.executor_implementation_digest
        ),
        "runtime_implementation_digest": (
            active.profile.runner_implementation_digest
        ),
        "capability_report_digest": (
            active.deployment_review.capability_report_digest
        ),
        "required_capabilities": active.profile.required_capabilities,
        "verified_capabilities": active.deployment_review.verified_capabilities,
        "isolation_backend": active.profile.isolation_backend,
    }
    for field, expected in expected_chain.items():
        if getattr(raw, field) != expected:
            raise ReproductionExecutionErrorV3(
                f"raw execution {field} differs from the active authority chain"
            )
    expected_bundle_system, expected_bundle_machine = (
        _qualified_execution_platform_v3(active, raw)
    )
    if active.profile.validator_registry_digest != context.registry.digest:
        raise ReproductionExecutionErrorV3(
            "active verifier is bound to another validator registry"
        )
    if active.profile.verification_policy_digest != context.policy.digest:
        raise ReproductionExecutionErrorV3(
            "active verifier is bound to another acceptance policy"
        )
    issuer_digest = reproduction_v3_issuer_implementation_digest()
    if active.profile.critical_component_digests.count(issuer_digest) != 1:
        raise ReproductionExecutionErrorV3(
            "active profile does not bind the exact reproduction V3 issuer"
        )
    if (
        context.entry.implementation_digest != issuer_digest
        or raw.executable_digest != context.command.executable_digest
    ):
        raise ReproductionExecutionErrorV3(
            "reproducer implementation, command, and qualified executable "
            "identities differ"
        )
    candidate = getattr(active.deployment_review, "candidate", None)
    runner_bindings = getattr(candidate, "reproducer_executable_bindings", None)
    if runner_bindings is None:
        # Compatibility for already-authored V2 candidates.  Their historical
        # contract used runner_digest as executable bytes.
        if context.entry.runner_digest != context.command.executable_digest:
            raise ReproductionExecutionErrorV3(
                "legacy reproducer runner/executable identity differs"
            )
    else:
        matches = tuple(
            item
            for item in runner_bindings
            if type(item) is ReproducerExecutableBindingV2
            and item.runner_digest == context.entry.runner_digest
        )
        if (
            len(matches) != 1
            or matches[0].executable_alias != context.command.executable_alias
            or matches[0].executable_digest != context.command.executable_digest
        ):
            raise ReproductionExecutionErrorV3(
                "logical reproducer runner is not bound to the qualified "
                "command executable"
            )
    if not (
        context.entry.toolchain_digest
        == context.bundle.manifest.toolchain_digest
        == active.profile.toolchain_manifest_digest
        == raw.toolchain_manifest_digest
    ):
        raise ReproductionExecutionErrorV3(
            "reproducer, bundle, profile, and run toolchain identities differ"
        )
    required_platform = context.bundle.manifest.required_platform
    if (
        required_platform.get("system") != expected_bundle_system
        or required_platform.get("machine") != expected_bundle_machine
    ):
        if expected_bundle_system == "Linux":
            message = (
                "bundle platform does not match the qualified Linux execution "
                "environment"
            )
        else:
            message = (
                "bundle platform does not match the qualified Darwin execution "
                "environment"
            )
        raise ReproductionExecutionErrorV3(
            message
        )
    if raw.subject_digest != context.route_subject.digest:
        raise ReproductionExecutionErrorV3(
            "raw execution is bound to another closure-route subject"
        )
    if raw.stage != REPRODUCTION_V3_STAGE:
        raise ReproductionExecutionErrorV3(
            "raw execution has the wrong exact verifier stage"
        )
    expected_runtime_command = reproduction_v3_runtime_command(context.command)
    if raw.run_configuration.command != expected_runtime_command:
        raise ReproductionExecutionErrorV3(
            "raw execution used a different V3 runtime command"
        )
    if raw.command_digest != sha256_digest(
        canonical_json_bytes(list(expected_runtime_command))
    ):
        raise ReproductionExecutionErrorV3("raw runtime command digest differs")
    run = raw.run_configuration
    if (
        run.timeout_seconds != context.command.timeout_seconds
        or run.memory_bytes != context.command.memory_bytes
        or run.process_limit != 1
        or run.network_policy != "disabled"
        or dict(run.request_environment) != dict(context.command.environment)
        or run.cache_policy != "disabled"
        or run.fresh_nonce_required is not True
    ):
        raise ReproductionExecutionErrorV3(
            "raw execution limits or freshness policy differ from BundleCommandV2"
        )
    for run_field, command_field in (
        ("max_stdout_bytes", "max_stdout_bytes"),
        ("max_stderr_bytes", "max_stderr_bytes"),
        ("max_output_file_bytes", "max_output_file_bytes"),
        ("max_aggregate_output_bytes", "max_aggregate_output_bytes"),
        ("max_output_entries", "max_output_entries"),
    ):
        if getattr(run, run_field) < getattr(context.command, command_field):
            raise ReproductionExecutionErrorV3(
                f"runtime {run_field} is narrower than BundleCommandV2"
            )
    if (
        raw.exit_code != 0
        or raw.exit_status != "succeeded"
        or raw.cache_used is not False
        or raw.stdout != b""
        or raw.stderr != b""
    ):
        raise ReproductionExecutionErrorV3(
            "outer V3 runtime must be fresh, uncached, silent, and successful"
        )
    return active, raw


def _raw_file_map(
    files: tuple[CapturedVerifierFileV2, ...], label: str
) -> Mapping[str, CapturedVerifierFileV2]:
    result = {item.relative_path: item for item in files}
    if len(result) != len(files):
        raise ReproductionExecutionErrorV3(f"raw {label} paths are not unique")
    return MappingProxyType(result)


def _derive(
    *,
    active_verifier: object,
    raw_execution: object,
    context: _ContextV3,
    _archived_review: bool = False,
) -> _DerivedV3:
    active, raw = _require_active_raw_binding(
        context,
        active_verifier,
        raw_execution,
        archived_review=_archived_review,
    )
    request_bytes = canonical_reproduction_request_v3(
        bundle=context.bundle,
        command=context.command,
        route_subject=context.route_subject,
        problem_manifest_digest=context.problem_manifest_digest,
        policy=context.policy,
        registry=context.registry,
        entry=context.entry,
    )
    expected_inputs = {
        REPRODUCTION_V3_BUNDLE_INPUT_PATH: context.bundle.archive_bytes,
        REPRODUCTION_V3_REQUEST_INPUT_PATH: request_bytes,
    }
    observed_inputs = _raw_file_map(raw.inputs, "input")
    if tuple(observed_inputs) != tuple(sorted(expected_inputs)):
        raise ReproductionExecutionErrorV3(
            "raw input layout is not the exact V3 request and bundle pair"
        )
    for path, payload in expected_inputs.items():
        item = observed_inputs[path]
        if item.payload is not payload and not hmac.compare_digest(item.payload, payload):
            raise ReproductionExecutionErrorV3(f"raw input bytes differ at {path!r}")

    observed_outputs = _raw_file_map(raw.outputs, "output")
    expected_output_paths = {
        REPRODUCTION_V3_RESULT_OUTPUT_PATH,
        REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
        REPRODUCTION_V3_STDERR_OUTPUT_PATH,
        *(_artifact_output_path(spec) for spec in context.command.outputs),
    }
    if set(observed_outputs) != expected_output_paths:
        raise ReproductionExecutionErrorV3(
            "raw output layout contains missing or undeclared V3 files"
        )
    semantic_stdout = observed_outputs[REPRODUCTION_V3_STDOUT_OUTPUT_PATH].payload
    semantic_stderr = observed_outputs[REPRODUCTION_V3_STDERR_OUTPUT_PATH].payload
    output_items = tuple(
        (spec.role, observed_outputs[_artifact_output_path(spec)].payload)
        for spec in context.command.outputs
    )
    checked_outputs = _validated_output_items(context.command, output_items)
    expected_result = canonical_reproduction_result_v3(
        request_bytes=request_bytes,
        command=context.command,
        semantic_exit_code=context.command.expected_exit_code,
        semantic_stdout=semantic_stdout,
        semantic_stderr=semantic_stderr,
        output_items=checked_outputs,
    )
    result_bytes = observed_outputs[REPRODUCTION_V3_RESULT_OUTPUT_PATH].payload
    try:
        decoded = json.loads(result_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReproductionExecutionErrorV3(
            "V3 result envelope is not strict canonical JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != result_bytes:
        raise ReproductionExecutionErrorV3(
            "V3 result envelope is not in canonical exact-byte form"
        )
    if not hmac.compare_digest(result_bytes, expected_result):
        raise ReproductionExecutionErrorV3(
            "V3 result envelope differs from the exact retained semantic bytes"
        )

    environment_bytes = canonical_reproduction_environment_v3(
        raw_execution=raw,
        command=context.command,
        _archived_review=_archived_review,
    )
    output_manifest_bytes = canonical_reproduction_output_manifest_v2(
        context.command.outputs, checked_outputs
    )
    log_bytes = canonical_reproduction_log_v2(
        command=context.command,
        exit_code=context.command.expected_exit_code,
        exit_status=context.command.expected_exit_status,
        result="passed",
        stdout=semantic_stdout,
        stderr=semantic_stderr,
        output_items=checked_outputs,
    )
    output_digests = tuple(spec.payload_digest for spec in context.command.outputs)
    if len(output_digests) != len(set(output_digests)):
        raise ReproductionExecutionErrorV3(
            "V3 semantic output payload digests must be unique"
        )
    reproduction = ReproductionRecord(
        subject_digest=context.route_subject.digest,
        acceptance_policy_digest=context.policy.digest,
        level=context.entry.level,
        result="passed",
        bundle_digest=context.bundle.bundle_digest,
        runner_digest=context.entry.runner_digest,
        command_digest=context.command.command_digest,
        log_digest=sha256_digest(log_bytes),
        exit_code=context.command.expected_exit_code,
        environment_digest=sha256_digest(environment_bytes),
        toolchain_digest=context.entry.toolchain_digest,
        timestamp=raw.authority_timestamp,
    ).with_digest()
    receipt_values: dict[str, Any] = {
        "record_type": REPRODUCTION_EXECUTION_V4_RECORD_TYPE,
        "generation": REPRODUCTION_V3_GENERATION,
        "reproduction_record_digest": reproduction.digest,
        "route_subject_digest": context.route_subject.digest,
        "problem_manifest_digest": context.problem_manifest_digest,
        "acceptance_policy_digest": context.policy.digest,
        "validator_registry_digest": context.registry.digest,
        "reproducer_entry_digest": context.entry_digest,
        "bundle_digest": context.bundle.bundle_digest,
        "bundle_manifest_digest": context.bundle.manifest.digest,
        "bundle_command_v2_digest": context.command.command_digest,
        "carrier_command_digest": context.carrier.command_digest,
        "level": context.entry.level,
        "runner_digest": context.entry.runner_digest,
        "issuer_implementation_digest": reproduction_v3_issuer_implementation_digest(),
        "executable_digest": context.command.executable_digest,
        "profile_digest": raw.profile_digest,
        "deployment_review_digest": raw.deployment_review_digest,
        "approval_digest": raw.approval_digest,
        "certification_scope_digest": raw.certification_scope_digest,
        "environment_manifest_digest": raw.environment_manifest_digest,
        "toolchain_manifest_digest": raw.toolchain_manifest_digest,
        "runtime_execution_digest": raw.snapshot_digest,
        "runtime_command_digest": raw.command_digest,
        "runtime_run_configuration_digest": raw.run_configuration_digest,
        "runtime_input_tree_digest": raw.input_tree_digest_before,
        "runtime_output_tree_digest": raw.output_tree_digest,
        "runtime_stdout_digest": raw.stdout_digest,
        "runtime_stderr_digest": raw.stderr_digest,
        "executor_interface_digest": raw.executor_interface_digest,
        "executor_implementation_digest": raw.executor_implementation_digest,
        "runtime_implementation_digest": raw.runtime_implementation_digest,
        "executor_configuration_digest": raw.executor_configuration_digest,
        "deployment_configuration_digest": raw.deployment_configuration_digest,
        "capability_report_digest": raw.capability_report_digest,
        "isolation_backend": raw.isolation_backend,
        "semantic_exit_code": context.command.expected_exit_code,
        "semantic_exit_status": context.command.expected_exit_status,
        "semantic_result": "passed",
        "semantic_stdout_digest": sha256_digest(semantic_stdout),
        "semantic_stderr_digest": sha256_digest(semantic_stderr),
        "semantic_output_blob_digests": output_digests,
        "semantic_output_manifest_digest": sha256_digest(output_manifest_bytes),
        "semantic_log_digest": sha256_digest(log_bytes),
        "semantic_environment_digest": sha256_digest(environment_bytes),
        "timestamp": raw.authority_timestamp,
    }
    receipt_values["replay_equivalence_digest"] = _replay_digest_from_values(
        receipt_values
    )
    receipt = ReproductionExecutionRecordV4(**receipt_values).with_digest()
    return _DerivedV3(
        context=context,
        active=active,
        raw=raw,
        request_bytes=request_bytes,
        result_bytes=result_bytes,
        semantic_stdout=semantic_stdout,
        semantic_stderr=semantic_stderr,
        output_items=checked_outputs,
        environment_bytes=environment_bytes,
        log_bytes=log_bytes,
        output_manifest_bytes=output_manifest_bytes,
        reproduction_record=reproduction,
        execution_record=receipt,
    )


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class ReproductionIssuanceV3:
    """Identity-sealed retained bytes behind one V3 receipt."""

    reproduction_record: ReproductionRecord
    execution_record: ReproductionExecutionRecordV4
    active_verifier: ActiveVerifierV2
    raw_execution: RawVerifierExecutionV2
    bundle: VerifiedReproductionBundle
    command: BundleCommandV2
    route_subject: ClosureRouteSubject
    policy: AcceptancePolicy
    registry: ValidatorRegistry
    entry: ReproducerEntry
    request_bytes: bytes
    result_bytes: bytes
    semantic_stdout: bytes
    semantic_stderr: bytes
    output_items: tuple[tuple[str, bytes], ...]
    environment_bytes: bytes
    log_bytes: bytes
    output_manifest_bytes: bytes

    def __init__(self, *, _factory_token: object, derived: _DerivedV3) -> None:
        if _factory_token is not _ISSUANCE_FACTORY_TOKEN:
            raise TypeError(
                "ReproductionIssuanceV3 can only be created from sealed V2 evidence"
            )
        values = {
            "reproduction_record": derived.reproduction_record,
            "execution_record": derived.execution_record,
            "active_verifier": derived.active,
            "raw_execution": derived.raw,
            "bundle": derived.context.bundle,
            "command": derived.context.command,
            "route_subject": derived.context.route_subject,
            "policy": derived.context.policy,
            "registry": derived.context.registry,
            "entry": derived.context.entry,
            "request_bytes": derived.request_bytes,
            "result_bytes": derived.result_bytes,
            "semantic_stdout": derived.semantic_stdout,
            "semantic_stderr": derived.semantic_stderr,
            "output_items": derived.output_items,
            "environment_bytes": derived.environment_bytes,
            "log_bytes": derived.log_bytes,
            "output_manifest_bytes": derived.output_manifest_bytes,
        }
        for name, value in values.items():
            object.__setattr__(self, name, value)

    def snapshot(self) -> "ReproductionExecutionSnapshotV4":
        return ReproductionExecutionSnapshotV4.from_issuances((self,))


@dataclass(frozen=True, slots=True)
class _IssuanceIdentitySeal:
    reference: weakref.ReferenceType[ReproductionIssuanceV3]
    nested_identities: tuple[int, ...]
    reproduction_record_digest: str
    execution_record_digest: str
    raw_execution_digest: str


_ISSUANCE_LOCK = threading.Lock()
_ISSUANCES: dict[int, _IssuanceIdentitySeal] = {}


def _register_issuance(issuance: ReproductionIssuanceV3) -> ReproductionIssuanceV3:
    identity = id(issuance)

    def discard(reference: weakref.ReferenceType[ReproductionIssuanceV3]) -> None:
        with _ISSUANCE_LOCK:
            current = _ISSUANCES.get(identity)
            if current is not None and current.reference is reference:
                del _ISSUANCES[identity]

    reference = weakref.ref(issuance, discard)
    nested = tuple(id(getattr(issuance, field.name)) for field in fields(issuance))
    seal = _IssuanceIdentitySeal(
        reference=reference,
        nested_identities=nested,
        reproduction_record_digest=issuance.reproduction_record.digest,
        execution_record_digest=issuance.execution_record.digest,
        raw_execution_digest=issuance.raw_execution.snapshot_digest,
    )
    with _ISSUANCE_LOCK:
        if identity in _ISSUANCES and _ISSUANCES[identity].reference() is not None:
            raise ReproductionExecutionErrorV3("issuance identity collision")
        _ISSUANCES[identity] = seal
    return issuance


def _require_issued_issuance(value: object) -> ReproductionIssuanceV3:
    if type(value) is not ReproductionIssuanceV3:
        raise ReproductionExecutionErrorV3(
            "snapshot requires the exact reproduction/3 issuance generation"
        )
    with _ISSUANCE_LOCK:
        seal = _ISSUANCES.get(id(value))
    if seal is None or seal.reference() is not value:
        raise ReproductionExecutionErrorV3(
            "reproduction V3 issuance was not created by the trusted factory"
        )
    if tuple(id(getattr(value, field.name)) for field in fields(value)) != (
        seal.nested_identities
    ):
        raise ReproductionExecutionErrorV3("reproduction V3 issuance was mutated")
    if (
        value.reproduction_record.digest != seal.reproduction_record_digest
        or value.execution_record.digest != seal.execution_record_digest
        or value.raw_execution.snapshot_digest != seal.raw_execution_digest
    ):
        raise ReproductionExecutionErrorV3(
            "reproduction V3 issuance differs from its identity seal"
        )
    return value


def _verify_issuance(issuance_value: object) -> ReproductionExecutionRecordV4:
    issuance = _require_issued_issuance(issuance_value)
    context = _require_context(
        bundle=issuance.bundle,
        command=issuance.command,
        route_subject=issuance.route_subject,
        problem_manifest_digest=issuance.route_subject.problem_manifest_digest,
        policy=issuance.policy,
        registry=issuance.registry,
        entry=issuance.entry,
    )
    derived = _derive(
        active_verifier=issuance.active_verifier,
        raw_execution=issuance.raw_execution,
        context=context,
    )
    comparisons = (
        (issuance.reproduction_record, derived.reproduction_record, "record"),
        (issuance.execution_record, derived.execution_record, "receipt"),
        (issuance.request_bytes, derived.request_bytes, "request bytes"),
        (issuance.result_bytes, derived.result_bytes, "result bytes"),
        (issuance.semantic_stdout, derived.semantic_stdout, "semantic stdout"),
        (issuance.semantic_stderr, derived.semantic_stderr, "semantic stderr"),
        (issuance.output_items, derived.output_items, "semantic outputs"),
        (issuance.environment_bytes, derived.environment_bytes, "environment bytes"),
        (issuance.log_bytes, derived.log_bytes, "log bytes"),
        (
            issuance.output_manifest_bytes,
            derived.output_manifest_bytes,
            "output manifest bytes",
        ),
    )
    for observed, expected, label in comparisons:
        if observed != expected:
            raise ReproductionExecutionErrorV3(
                f"retained V3 {label} differs from sealed execution evidence"
            )
    return issuance.execution_record


def issue_reproduction_v3(
    *,
    active_verifier: ActiveVerifierV2,
    raw_execution: RawVerifierExecutionV2,
    bundle: VerifiedReproductionBundle,
    command: BundleCommandV2,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
) -> ReproductionIssuanceV3:
    """Issue V3 evidence; never approve, activate, or mutate a closure."""

    context = _require_context(
        bundle=bundle,
        command=command,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    derived = _derive(
        active_verifier=active_verifier,
        raw_execution=raw_execution,
        context=context,
    )
    issuance = ReproductionIssuanceV3(
        _factory_token=_ISSUANCE_FACTORY_TOKEN,
        derived=derived,
    )
    _register_issuance(issuance)
    _verify_issuance(issuance)
    return issuance


@dataclass(frozen=True, slots=True, init=False, eq=False, weakref_slot=True)
class ReproductionExecutionSnapshotV4:
    """Deep-verifying in-memory resolver for exact generation-3 issuances."""

    _issuances_by_record: Mapping[str, ReproductionIssuanceV3]

    def __init__(
        self,
        *,
        _factory_token: object,
        issuances_by_record: Mapping[str, ReproductionIssuanceV3],
    ) -> None:
        if _factory_token is not _SNAPSHOT_FACTORY_TOKEN:
            raise TypeError("ReproductionExecutionSnapshotV4 requires verified issuances")
        object.__setattr__(
            self,
            "_issuances_by_record",
            MappingProxyType(dict(issuances_by_record)),
        )

    @classmethod
    def from_issuances(
        cls, issuances: Iterable[ReproductionIssuanceV3]
    ) -> "ReproductionExecutionSnapshotV4":
        if isinstance(issuances, (str, bytes, Mapping)):
            raise TypeError("reproduction/3 issuances must be an iterable")
        try:
            values = tuple(issuances)
        except TypeError as exc:
            raise TypeError("reproduction/3 issuances must be iterable") from exc
        indexed: dict[str, ReproductionIssuanceV3] = {}
        for issuance in values:
            receipt = _verify_issuance(issuance)
            key = receipt.reproduction_record_digest
            if key in indexed:
                raise ReproductionExecutionErrorV3(
                    "a reproduction/3 record must have exactly one live receipt"
                )
            indexed[key] = issuance
        snapshot = cls(
            _factory_token=_SNAPSHOT_FACTORY_TOKEN,
            issuances_by_record=indexed,
        )
        return _register_snapshot(snapshot)

    @classmethod
    def _from_semantic_replay(
        cls,
        *,
        expected_record: ReproductionRecord,
        fresh_issuance: ReproductionIssuanceV3,
    ) -> "ReproductionExecutionSnapshotV4":
        """Index one independently verified fresh occurrence by prior semantics."""

        expected = _require_exact_digest_model(expected_record, ReproductionRecord)
        issuance = _require_issued_issuance(fresh_issuance)
        _verify_issuance(issuance)
        if not hmac.compare_digest(
            _reproduction_semantic_equivalence_digest(expected),
            _reproduction_semantic_equivalence_digest(
                issuance.reproduction_record
            ),
        ):
            raise ReproductionExecutionErrorV3(
                "fresh V3 replay differs from the persisted reproduction semantics"
            )
        snapshot = cls(
            _factory_token=_SNAPSHOT_FACTORY_TOKEN,
            issuances_by_record={expected.digest: issuance},
        )
        return _register_snapshot(snapshot)

    def receipts_for(
        self, reproduction_record_digest: str
    ) -> tuple[ReproductionExecutionRecordV4, ...]:
        _require_snapshot(self)
        digest = _require_digest(
            reproduction_record_digest, "reproduction_record_digest"
        )
        issuance = self._issuances_by_record.get(digest)
        if issuance is None:
            return ()
        return (_verify_issuance(issuance),)

    def lookup(
        self, reproduction_record_digest: str
    ) -> ReproductionExecutionRecordV4:
        receipts = self.receipts_for(reproduction_record_digest)
        if len(receipts) != 1:
            raise ReproductionExecutionErrorV3(
                "reproduction/3 record does not resolve to exactly one receipt"
            )
        return receipts[0]

    def require_execution(
        self,
        record: ReproductionRecord,
        *,
        route_subject: ClosureRouteSubject,
        problem_manifest_digest: str,
        bundle: VerifiedReproductionBundle,
        command: BundleCommandV2,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ReproducerEntry,
    ) -> ReproductionExecutionRecordV4:
        _require_snapshot(self)
        expected_record = _require_exact_digest_model(record, ReproductionRecord)
        try:
            issuance = self._issuances_by_record[expected_record.digest]
        except KeyError as exc:
            raise ReproductionExecutionErrorV3(
                "reproduction/3 record has no sealed execution receipt"
            ) from exc
        receipt = _verify_issuance(issuance)
        expected_context = _require_context(
            bundle=bundle,
            command=command,
            route_subject=route_subject,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=entry,
        )
        if (
            not hmac.compare_digest(
                _reproduction_semantic_equivalence_digest(
                    issuance.reproduction_record
                ),
                _reproduction_semantic_equivalence_digest(expected_record),
            )
            or issuance.bundle is not expected_context.bundle
            or issuance.command is not expected_context.command
            or issuance.route_subject is not expected_context.route_subject
            or issuance.policy is not expected_context.policy
            or issuance.registry is not expected_context.registry
            or issuance.entry is not expected_context.entry
        ):
            raise ReproductionExecutionErrorV3(
                "snapshot context differs from the exact requested V3 context"
            )
        return receipt


@dataclass(frozen=True, slots=True)
class _SnapshotIdentitySeal:
    reference: weakref.ReferenceType[ReproductionExecutionSnapshotV4]
    mapping_identity: int
    keys: tuple[str, ...]
    issuance_identities: tuple[int, ...]


_SNAPSHOT_LOCK = threading.Lock()
_SNAPSHOTS: dict[int, _SnapshotIdentitySeal] = {}


def _register_snapshot(
    snapshot: ReproductionExecutionSnapshotV4,
) -> ReproductionExecutionSnapshotV4:
    identity = id(snapshot)

    def discard(
        reference: weakref.ReferenceType[ReproductionExecutionSnapshotV4],
    ) -> None:
        with _SNAPSHOT_LOCK:
            current = _SNAPSHOTS.get(identity)
            if current is not None and current.reference is reference:
                del _SNAPSHOTS[identity]

    reference = weakref.ref(snapshot, discard)
    keys = tuple(snapshot._issuances_by_record)
    seal = _SnapshotIdentitySeal(
        reference=reference,
        mapping_identity=id(snapshot._issuances_by_record),
        keys=keys,
        issuance_identities=tuple(
            id(snapshot._issuances_by_record[key]) for key in keys
        ),
    )
    with _SNAPSHOT_LOCK:
        if identity in _SNAPSHOTS and _SNAPSHOTS[identity].reference() is not None:
            raise ReproductionExecutionErrorV3("snapshot identity collision")
        _SNAPSHOTS[identity] = seal
    return snapshot


def _require_snapshot(value: object) -> ReproductionExecutionSnapshotV4:
    if type(value) is not ReproductionExecutionSnapshotV4:
        raise ReproductionExecutionErrorV3(
            "eligibility requires the exact reproduction V4 execution snapshot"
        )
    with _SNAPSHOT_LOCK:
        seal = _SNAPSHOTS.get(id(value))
    if seal is None or seal.reference() is not value:
        raise ReproductionExecutionErrorV3(
            "reproduction V4 execution snapshot was not created by its trusted factory"
        )
    keys = tuple(value._issuances_by_record)
    if (
        id(value._issuances_by_record) != seal.mapping_identity
        or keys != seal.keys
        or tuple(id(value._issuances_by_record[key]) for key in keys)
        != seal.issuance_identities
    ):
        raise ReproductionExecutionErrorV3(
            "reproduction V4 execution snapshot was mutated"
        )
    return value


def require_reproduction_v3_eligible(
    record: ReproductionRecord,
    *,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    bundle: VerifiedReproductionBundle,
    command: BundleCommandV2,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    execution_resolver: ReproductionExecutionSnapshotV4,
) -> ReproducerEntry:
    """Resolve exact V3 evidence without changing approval or closure state."""

    selected_record = _require_exact_digest_model(record, ReproductionRecord)
    snapshot = _require_snapshot(execution_resolver)
    selected_registry = _require_exact_digest_model(registry, ValidatorRegistry)
    matches = tuple(
        entry
        for entry in selected_registry.reproducer_entries
        if entry.level is selected_record.level
        and entry.runner_digest == selected_record.runner_digest
        and entry.toolchain_digest == selected_record.toolchain_digest
        and entry.allowed_command_digests.count(selected_record.command_digest) == 1
    )
    if len(matches) != 1:
        raise ReproductionExecutionErrorV3(
            "reproduction/3 record does not resolve to one frozen reproducer"
        )
    selected_entry = matches[0]
    snapshot.require_execution(
        selected_record,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        bundle=bundle,
        command=command,
        policy=policy,
        registry=selected_registry,
        entry=selected_entry,
    )
    return selected_entry


def replay_and_resolve_v3(
    expected_record: ReproductionRecord,
    expected_receipt: ReproductionExecutionRecordV4,
    *,
    active_verifier: ActiveVerifierV2,
    fresh_raw_execution: RawVerifierExecutionV2,
    bundle: VerifiedReproductionBundle,
    command: BundleCommandV2,
    route_subject: ClosureRouteSubject,
    problem_manifest_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    entry: ReproducerEntry,
) -> ReproductionExecutionSnapshotV4:
    """Resolve a fresh run only when its complete stable projection replays."""

    persisted_record = _require_exact_digest_model(expected_record, ReproductionRecord)
    persisted_receipt = _require_exact_digest_model(
        expected_receipt, ReproductionExecutionRecordV4
    )
    if persisted_receipt.generation != REPRODUCTION_V3_GENERATION:
        raise ReproductionExecutionErrorV3("persisted receipt is not reproduction/3")
    if persisted_receipt.reproduction_record_digest != persisted_record.digest:
        raise ReproductionExecutionErrorV3(
            "persisted V3 receipt names another ReproductionRecord"
        )
    issuance = issue_reproduction_v3(
        active_verifier=active_verifier,
        raw_execution=fresh_raw_execution,
        bundle=bundle,
        command=command,
        route_subject=route_subject,
        problem_manifest_digest=problem_manifest_digest,
        policy=policy,
        registry=registry,
        entry=entry,
    )
    if not hmac.compare_digest(
        _reproduction_semantic_equivalence_digest(issuance.reproduction_record),
        _reproduction_semantic_equivalence_digest(persisted_record),
    ):
        raise ReproductionExecutionErrorV3(
            "fresh V3 replay differs from the persisted reproduction semantics"
        )
    if issuance.execution_record.replay_equivalence_digest != (
        persisted_receipt.replay_equivalence_digest
    ):
        raise ReproductionExecutionErrorV3(
            "fresh V3 replay differs from the persisted stable reproducibility "
            "projection"
        )
    if issuance.execution_record.runtime_execution_digest == (
        persisted_receipt.runtime_execution_digest
    ):
        raise ReproductionExecutionErrorV3(
            "V3 replay requires a distinct fresh runtime execution"
        )
    return ReproductionExecutionSnapshotV4._from_semantic_replay(
        expected_record=persisted_record,
        fresh_issuance=issuance,
    )


__all__ = [
    "REPRODUCTION_EXECUTION_V4_RECORD_TYPE",
    "REPRODUCTION_REQUEST_V3_RECORD_TYPE",
    "REPRODUCTION_RESULT_V3_RECORD_TYPE",
    "REPRODUCTION_V3_ARTIFACT_PREFIX",
    "REPRODUCTION_V3_BUNDLE_INPUT_PATH",
    "REPRODUCTION_V3_COMMAND_PROVENANCE_KEY",
    "REPRODUCTION_V3_GENERATION",
    "REPRODUCTION_V3_PROTOCOL_ARGUMENT",
    "REPRODUCTION_V3_REQUEST_INPUT_PATH",
    "REPRODUCTION_V3_RESULT_OUTPUT_PATH",
    "REPRODUCTION_V3_STAGE",
    "REPRODUCTION_V3_STDERR_OUTPUT_PATH",
    "REPRODUCTION_V3_STDOUT_OUTPUT_PATH",
    "ReproductionExecutionErrorV3",
    "ReproductionExecutionRecordV4",
    "ReproductionExecutionSnapshotV4",
    "ReproductionIssuanceV3",
    "canonical_reproduction_environment_v3",
    "canonical_reproduction_request_v3",
    "canonical_reproduction_result_v3",
    "issue_reproduction_v3",
    "replay_and_resolve_v3",
    "reproduction_v3_issuer_implementation_digest",
    "reproduction_v3_runtime_command",
    "require_reproduction_v3_eligible",
]
