"""Versioned Phase-1 runtime workspace and auditable execution orchestration.

The execution path deliberately stops at candidate production.  Raw process
output is quarantined, and importing a schema-valid :class:`Artifact` is an
explicit operation that does not make any acceptance or claim-closure
decision.  The workspace can also durably store already-derived strict records;
that persistence boundary validates identities and references but derives no
mathematical status.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import stat
import time
from types import MappingProxyType
from typing import Any, ClassVar, TypeVar, cast

from .bundle import ReproductionBundleManifest
from .canonical import (
    DigestValidationError,
    FrozenDict,
    SCHEMA_VERSION,
    canonical_json_bytes,
    freeze_json,
    sha256_digest,
    validate_digest,
)
from .errors import ConflictError, IntegrityError, ProofGraphError, SchemaError
from .executor import LocalExecutor
from .graph import DependencyClosure
from .interfaces import ExecutionRequest, ExecutionResult, Executor
from .ledger import AttemptEvent as LedgerAttemptEvent
from .ledger import CanonicalRecord, SQLiteLedger
from .manifest import SemanticLockApproval
from .models import (
    AcceptancePolicy,
    Artifact,
    AttemptEvent,
    AttemptRecord,
    AttemptTelemetry,
    AuditRecord,
    CampaignActivationRecord,
    CampaignSpec,
    CampaignTraceIndex,
    Claim,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    HumanDecision,
    NodeSpec,
    PolicyComparison,
    PolicyComparisonRecord,
    PolicyVersionRecord,
    ProblemManifest,
    ReproductionExecutionRecord,
    ReproductionRecord,
    ScopeRef,
    StalenessRecord,
    StrictModel,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorRegistry,
    ValidatorEntry,
    ValidatorExecutionRecord,
    ValidatorInputBinding,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorStorageClass,
    ValidatorUpstreamChannel,
    ValidatorWorkflowSpec,
)
from .policy import compare_acceptance_policies
from .storage import FilesystemStorage


RUNTIME_INTERFACE_VERSION = "core.runtime/1"
RUNTIME_LAYOUT_VERSION = 1

NODE_SPEC_RECORD_TYPE = "NodeSpec"
CONFIGURATION_RECORD_TYPE = "RuntimeConfiguration"
ENVIRONMENT_RECORD_TYPE = "RuntimeEnvironment"
TELEMETRY_RECORD_TYPE = "AttemptTelemetry"
ARTIFACT_RECORD_TYPE = "Artifact"
CACHE_RECORD_TYPE = "ExecutionCacheEntry"

# Configuration and environment keys belong to executors and may themselves
# use names such as ``schema_version``.  Keep them opaque beneath a closed
# versioned envelope instead of injecting runtime metadata into user mappings.
_RUNTIME_MAPPING_PAYLOAD_FIELDS: Mapping[str, str] = MappingProxyType(
    {
        CONFIGURATION_RECORD_TYPE: "configuration",
        ENVIRONMENT_RECORD_TYPE: "environment",
    }
)

# Persisted Phase-1 semantic records use an exact, closed class-to-kind map.
# In particular, subclasses and arbitrary ``StrictModel`` instances are not
# accepted: a durable kind must have one unambiguous strict parser on reopen.
TYPED_RECORD_KINDS: Mapping[type[StrictModel], str] = MappingProxyType(
    {
        SemanticLockApproval: "SemanticLockApproval",
        ProblemManifest: "ProblemManifest",
        AcceptancePolicy: "AcceptancePolicy",
        ValidatorRegistry: "ValidatorRegistry",
        PolicyComparisonRecord: "PolicyComparisonRecord",
        CampaignSpec: "CampaignSpec",
        CampaignActivationRecord: "CampaignActivationRecord",
        CampaignTraceIndex: "CampaignTraceIndex",
        Artifact: ARTIFACT_RECORD_TYPE,
        Claim: "Claim",
        EvidenceEdge: "EvidenceEdge",
        DependencyClosure: "DependencyClosure",
        ValidationRecord: "ValidationRecord",
        AuditRecord: "AuditRecord",
        ReproductionRecord: "ReproductionRecord",
        ReproductionExecutionRecord: "ReproductionExecutionRecord",
        ReproductionBundleManifest: "ReproductionBundleManifest",
        ClosureRecord: "ClosureRecord",
        ClosureRouteSubject: "ClosureRouteSubject",
        ValidatorCommandSpec: "ValidatorCommandSpec",
        ValidatorWorkflowSpec: "ValidatorWorkflowSpec",
        ValidatorExecutionRecord: "ValidatorExecutionRecord",
        HumanDecision: "HumanDecision",
        PolicyVersionRecord: "PolicyVersionRecord",
        StalenessRecord: "StalenessRecord",
    }
)
_TYPED_RECORD_TYPES: Mapping[str, type[StrictModel]] = MappingProxyType(
    {kind: record_type for record_type, kind in TYPED_RECORD_KINDS.items()}
)
if len(_TYPED_RECORD_TYPES) != len(TYPED_RECORD_KINDS):  # pragma: no cover
    raise RuntimeError("typed record kinds must be one-to-one")

_TypedRecordT = TypeVar("_TypedRecordT", bound=StrictModel)

_TERMINAL_EVENT_TYPES = frozenset(
    {
        "cache_hit",
        "executor_crashed",
        "failed",
        "invalid_output",
        "sandbox_failure",
        "signaled",
        "succeeded",
        "timed_out",
    }
)
_EXECUTOR_EXIT_STATUSES = frozenset(
    {"failed", "invalid_output", "sandbox_failure", "signaled", "succeeded", "timed_out"}
)
_TERMINAL_RESOURCE_FIELDS = frozenset(
    {
        "cache_hit",
        "exit_code",
        "isolation_backend",
        "peak_memory_bytes",
        "telemetry_record_digest",
        "timed_out",
        "wall_time_seconds",
    }
)
_CACHE_FIELDS = frozenset(
    {
        "schema_version",
        "cache_key",
        "node_spec_digest",
        "configuration_digest",
        "environment_digest",
        "input_artifact_digests",
        "source_attempt_id",
        "source_terminal_event_digest",
        "output_blob_digests",
        "stdout_digest",
        "stderr_digest",
    }
)


class RuntimeWorkspaceError(ProofGraphError):
    """Base class for runtime orchestration failures."""


class RuntimeReferenceError(RuntimeWorkspaceError, IntegrityError):
    """Raised when an immutable attempt or artifact reference is dangling."""


class AttemptStateError(RuntimeWorkspaceError, ConflictError):
    """Raised when run/resume is incompatible with the derived attempt state."""


class CacheIntegrityError(RuntimeWorkspaceError, IntegrityError):
    """Raised instead of using or bypassing corrupt deterministic cache state."""


class ValidationExecutionError(RuntimeWorkspaceError, IntegrityError):
    """Raised when validator execution authority is absent or inconsistent."""


class IncompleteTelemetryError(RuntimeWorkspaceError, SchemaError):
    """Raised before execution when required caller telemetry is incomplete."""


class CandidateImportError(RuntimeWorkspaceError):
    """An explicitly proposed artifact failed quarantine/import checks."""

    def __init__(
        self,
        message: str,
        *,
        quarantined_envelope_digest: str,
        quarantined_payload_digest: str,
    ) -> None:
        super().__init__(message)
        self.quarantined_envelope_digest = quarantined_envelope_digest
        self.quarantined_payload_digest = quarantined_payload_digest


def _nonempty(name: str, value: object) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise IncompleteTelemetryError(f"{name} must be a non-empty trimmed string")
    return value


def _digest(name: str, value: object) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (DigestValidationError, TypeError) as exc:
        raise IncompleteTelemetryError(f"{name} must be a canonical digest") from exc


def _digest_tuple(name: str, values: object) -> tuple[str, ...]:
    if not isinstance(values, tuple):
        raise IncompleteTelemetryError(f"{name} must be a tuple of digests")
    return tuple(_digest(f"{name}[{index}]", value) for index, value in enumerate(values))


def _frozen_mapping(name: str, value: object) -> FrozenDict:
    if not isinstance(value, Mapping):
        raise IncompleteTelemetryError(f"{name} must be a mapping")
    try:
        frozen = freeze_json(value)
    except ValueError as exc:
        raise IncompleteTelemetryError(f"{name} must contain JSON values") from exc
    assert isinstance(frozen, FrozenDict)
    return frozen


@dataclass(frozen=True, slots=True, kw_only=True)
class TelemetryContext:
    """Caller-owned semantic and accounting facts needed for complete telemetry.

    The runtime supplies attempt bindings and facts measured by the executor.
    Feature extractor IDs, scheduler facts, classifications, and costs remain
    explicit caller inputs and are never guessed by the runtime.
    """

    problem_version: str
    claim_digest: str
    problem_features: Mapping[str, Any]
    problem_feature_extractor_digest: str
    claim_features: Mapping[str, Any]
    claim_feature_extractor_digest: str
    representation_ids: tuple[str, ...]
    strategy_id: str
    scheduler_policy_digest: str
    candidate_action_digests: tuple[str, ...]
    selected_action_digest: str
    selection_probability: float
    budget_state_before: Mapping[str, Any]
    budget_state_after: Mapping[str, Any]
    tool_and_model_versions: Mapping[str, Any]
    validator_digest: str
    random_seed: int
    diagnostic_class: str
    diagnostic_classifier_digest: str
    coverage_delta: Mapping[str, Any]
    reused_artifacts: tuple[str, ...]
    human_interventions: tuple[Any, ...]
    token_cost: int
    compute_cost: float
    peak_memory_bytes: int

    def __post_init__(self) -> None:
        for name in ("problem_version", "strategy_id", "diagnostic_class"):
            object.__setattr__(self, name, _nonempty(name, getattr(self, name)))
        for name in (
            "claim_digest",
            "problem_feature_extractor_digest",
            "claim_feature_extractor_digest",
            "scheduler_policy_digest",
            "selected_action_digest",
            "validator_digest",
            "diagnostic_classifier_digest",
        ):
            object.__setattr__(self, name, _digest(name, getattr(self, name)))
        for name in (
            "candidate_action_digests",
            "reused_artifacts",
        ):
            object.__setattr__(self, name, _digest_tuple(name, getattr(self, name)))
        if not isinstance(self.representation_ids, tuple) or any(
            not isinstance(value, str) or not value for value in self.representation_ids
        ):
            raise IncompleteTelemetryError(
                "representation_ids must be a tuple of non-empty strings"
            )
        if not isinstance(self.human_interventions, tuple):
            raise IncompleteTelemetryError("human_interventions must be a tuple")
        object.__setattr__(
            self,
            "human_interventions",
            tuple(freeze_json(value) for value in self.human_interventions),
        )
        for name in (
            "problem_features",
            "claim_features",
            "budget_state_before",
            "budget_state_after",
            "tool_and_model_versions",
            "coverage_delta",
        ):
            object.__setattr__(self, name, _frozen_mapping(name, getattr(self, name)))
        if isinstance(self.random_seed, bool) or not isinstance(self.random_seed, int):
            raise IncompleteTelemetryError("random_seed must be an integer")
        if isinstance(self.token_cost, bool) or not isinstance(self.token_cost, int):
            raise IncompleteTelemetryError("token_cost must be an integer")
        if self.token_cost < 0:
            raise IncompleteTelemetryError("token_cost must be non-negative")
        if isinstance(self.peak_memory_bytes, bool) or not isinstance(
            self.peak_memory_bytes, int
        ):
            raise IncompleteTelemetryError("peak_memory_bytes must be an integer")
        if self.peak_memory_bytes < 0:
            raise IncompleteTelemetryError("peak_memory_bytes must be non-negative")
        if isinstance(self.compute_cost, bool) or not isinstance(
            self.compute_cost, (int, float)
        ):
            raise IncompleteTelemetryError("compute_cost must be numeric")
        if not math.isfinite(float(self.compute_cost)) or self.compute_cost < 0:
            raise IncompleteTelemetryError("compute_cost must be finite and non-negative")
        if isinstance(self.selection_probability, bool) or not isinstance(
            self.selection_probability, (int, float)
        ):
            raise IncompleteTelemetryError("selection_probability must be numeric")
        probability = float(self.selection_probability)
        if not math.isfinite(probability) or not 0.0 <= probability <= 1.0:
            raise IncompleteTelemetryError(
                "selection_probability must be finite and between zero and one"
            )
        object.__setattr__(self, "selection_probability", probability)
        object.__setattr__(self, "compute_cost", float(self.compute_cost))


@dataclass(frozen=True, slots=True)
class DerivedAttemptState:
    attempt_id: str
    status: str
    last_sequence: int | None
    terminal_event_digest: str | None
    imported_artifact_digests: tuple[str, ...]
    recovery_count: int
    cache_hit: bool


@dataclass(frozen=True, slots=True)
class AttemptRunResult:
    attempt: AttemptRecord
    execution: ExecutionResult
    terminal_event: AttemptEvent
    telemetry: AttemptTelemetry
    telemetry_record_digest: str
    quarantined_stdout_digest: str
    quarantined_stderr_digest: str
    quarantined_output_digests: tuple[str, ...]
    cache_hit: bool


@dataclass(frozen=True, slots=True)
class ValidatorStageRun:
    """In-memory result of one authority-eligible LocalExecutor stage."""

    artifact_digest: str
    capability: str
    campaign_activation_digest: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    validator_digest: str
    workflow_spec_digest: str
    command_spec_digest: str
    input_bindings: tuple[ValidatorInputBinding, ...]
    resolved_executable_path: str
    executable_digest: str
    executor_authority_digest: str
    attempt_run: AttemptRunResult


@dataclass(frozen=True, slots=True)
class _ValidatorExecutionEvidence:
    attempt: AttemptRecord
    attempt_record_digest: str
    terminal_event: AttemptEvent
    node_spec: NodeSpec
    configuration: Mapping[str, Any]
    environment: Mapping[str, str]
    activation: CampaignActivationRecord
    campaign: CampaignSpec
    input_bytes: Mapping[tuple[ValidatorStorageClass, str], bytes]
    stdout: bytes
    stderr: bytes
    result: bytes
    attempt_canonical_bytes: bytes
    terminal_canonical_bytes: bytes
    node_canonical_bytes: bytes
    configuration_canonical_bytes: bytes
    environment_canonical_bytes: bytes
    executable_bytes: bytes


def _decode_validator_result(
    protocol: ValidatorResultProtocol,
    payload: bytes,
    *,
    final_stage: bool,
) -> bool | str | None:
    if protocol is ValidatorResultProtocol.OPAQUE_SUCCESS:
        if final_stage:
            raise ValidationExecutionError(
                "a final validator stage cannot use opaque-success/1"
            )
        return None
    if not payload.endswith(b"\n") or payload[:-1].find(b"\n") >= 0:
        raise ValidationExecutionError(
            "validator JSON result must be exactly one LF-terminated line"
        )
    body = payload[:-1]
    try:
        decoded = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValidationExecutionError("validator result is not UTF-8 JSON") from exc
    if canonical_json_bytes(decoded) != body:
        raise ValidationExecutionError("validator result JSON is not canonical")
    if protocol is ValidatorResultProtocol.CANONICAL_JSON_INLINE:
        if not final_stage:
            raise ValidationExecutionError(
                "canonical-json-inline/1 is only valid for the final validator stage"
            )
        return body.decode("utf-8")
    if not isinstance(decoded, dict):
        raise ValidationExecutionError(
            "canonical-json-accepted/1 requires a JSON object"
        )
    if (
        not {"schema_version", "accepted"}.issubset(decoded)
        or type(decoded.get("schema_version")) is not int
        or decoded.get("schema_version") != SCHEMA_VERSION
        or type(decoded.get("accepted")) is not bool
    ):
        raise ValidationExecutionError(
            "canonical-json-accepted/1 requires schema_version=1 and boolean accepted"
        )
    accepted = cast(bool, decoded["accepted"])
    if not final_stage and not accepted:
        raise ValidationExecutionError(
            "a non-final validator stage reported accepted=false"
        )
    return accepted


_VALIDATION_SNAPSHOT_FACTORY_TOKEN = object()


@dataclass(frozen=True, slots=True, init=False)
class ValidationExecutionSnapshot:
    """Closed immutable view of validator workflows and exact runtime evidence."""

    _workflows: Mapping[str, ValidatorWorkflowSpec]
    _command_specs: Mapping[str, ValidatorCommandSpec]
    _executions_by_validation: Mapping[str, tuple[ValidatorExecutionRecord, ...]]
    _evidence: Mapping[str, _ValidatorExecutionEvidence]

    def __init__(
        self,
        *,
        _factory_token: object,
        workflows: Mapping[str, ValidatorWorkflowSpec],
        command_specs: Mapping[str, ValidatorCommandSpec],
        executions_by_validation: Mapping[
            str, tuple[ValidatorExecutionRecord, ...]
        ],
        evidence: Mapping[str, _ValidatorExecutionEvidence],
    ) -> None:
        if _factory_token is not _VALIDATION_SNAPSHOT_FACTORY_TOKEN:
            raise TypeError(
                "ValidationExecutionSnapshot can only be created by a verified runtime factory"
            )
        object.__setattr__(self, "_workflows", MappingProxyType(dict(workflows)))
        object.__setattr__(
            self, "_command_specs", MappingProxyType(dict(command_specs))
        )
        object.__setattr__(
            self,
            "_executions_by_validation",
            MappingProxyType(
                {key: tuple(value) for key, value in executions_by_validation.items()}
            ),
        )
        object.__setattr__(self, "_evidence", MappingProxyType(dict(evidence)))

    def workflow(self, implementation_digest: str) -> ValidatorWorkflowSpec:
        lookup_digest = validate_digest(implementation_digest)
        try:
            workflow = self._workflows[lookup_digest]
        except Exception as exc:
            raise ValidationExecutionError(
                f"missing validator workflow {implementation_digest!r}"
            ) from exc
        workflow.require_valid_digest()
        if workflow.digest != lookup_digest:
            raise ValidationExecutionError(
                "validator workflow lookup key differs from record identity"
            )
        return workflow

    def command_spec(self, digest: str) -> ValidatorCommandSpec:
        lookup_digest = validate_digest(digest)
        try:
            spec = self._command_specs[lookup_digest]
        except Exception as exc:
            raise ValidationExecutionError(
                f"missing validator command spec {digest!r}"
            ) from exc
        spec.require_valid_digest()
        if spec.digest != lookup_digest:
            raise ValidationExecutionError(
                "validator command lookup key differs from record identity"
            )
        return spec

    def executions_for(
        self, validation_record_digest: str
    ) -> tuple[ValidatorExecutionRecord, ...]:
        try:
            digest = validate_digest(validation_record_digest)
        except Exception as exc:
            raise ValidationExecutionError("invalid ValidationRecord digest") from exc
        return self._executions_by_validation.get(digest, ())

    def result_bytes(self, execution: ValidatorExecutionRecord) -> bytes:
        execution.require_valid_digest()
        try:
            evidence = self._evidence[execution.digest]
        except KeyError as exc:
            raise ValidationExecutionError(
                "execution has no resolved immutable runtime evidence"
            ) from exc
        if sha256_digest(evidence.result) != execution.result_blob_digest:
            raise ValidationExecutionError("resolved result bytes differ from receipt")
        return evidence.result

    def require_chain(
        self,
        validation_record: ValidationRecord,
        artifact: Artifact,
        capability: str,
        policy: AcceptancePolicy,
        registry: ValidatorRegistry,
        entry: ValidatorEntry,
        problem_manifest_digest: str,
    ) -> tuple[ValidatorExecutionRecord, ...]:
        """Resolve and revalidate the exact ordered authority chain."""

        validation_record.require_valid_digest()
        artifact.require_valid_digest()
        policy.require_valid_digest()
        registry.require_valid_digest()
        try:
            validated_manifest_digest = validate_digest(problem_manifest_digest)
        except Exception as exc:
            raise ValidationExecutionError(
                "problem manifest identity is invalid"
            ) from exc
        if policy.validator_registry_digest != registry.digest:
            raise ValidationExecutionError("policy does not bind the supplied registry")
        matches = tuple(
            candidate
            for candidate in registry.validator_entries
            if candidate.capability == capability
        )
        if len(matches) != 1 or matches[0] != entry:
            raise ValidationExecutionError(
                "capability does not resolve to the exact supplied ValidatorEntry"
            )
        if (
            validation_record.artifact_digest != artifact.artifact_digest
            or validation_record.acceptance_policy_digest != policy.digest
            or validation_record.validator_digest != entry.validator_digest
            or validation_record.toolchain_digest != entry.toolchain_digest
        ):
            raise ValidationExecutionError(
                "ValidationRecord does not bind artifact, policy, and validator entry"
            )

        workflow = self.workflow(entry.implementation_digest)
        if (
            workflow.digest != entry.implementation_digest
            or workflow.validator_digest != entry.validator_digest
            or workflow.toolchain_digest != entry.toolchain_digest
        ):
            raise ValidationExecutionError(
                "ValidatorWorkflowSpec does not realize the registry implementation"
            )
        command_specs = tuple(
            self.command_spec(digest) for digest in workflow.command_spec_digests
        )
        stage_names = tuple(spec.stage for spec in command_specs)
        if len(stage_names) != len(set(stage_names)):
            raise ValidationExecutionError("validator workflow has duplicate stages")
        stage_positions = {stage: index for index, stage in enumerate(stage_names)}
        for index, spec in enumerate(command_specs):
            for binding in spec.required_upstream_bindings.values():
                if stage_positions.get(binding.stage, index) >= index:
                    raise ValidationExecutionError(
                        "validator workflow is not in dependency-topological order"
                    )
        if command_specs[-1].result_protocol is ValidatorResultProtocol.OPAQUE_SUCCESS:
            raise ValidationExecutionError(
                "validator workflow final stage cannot use opaque-success/1"
            )

        candidates = self.executions_for(validation_record.digest)
        by_stage: dict[str, ValidatorExecutionRecord] = {}
        for execution in candidates:
            if execution.stage in by_stage:
                raise ValidationExecutionError(
                    "ValidationRecord has duplicate execution stages"
                )
            by_stage[execution.stage] = execution
        if set(by_stage) != set(stage_names):
            raise ValidationExecutionError(
                "ValidationRecord execution stages do not exactly match its workflow"
            )
        ordered = tuple(by_stage[stage] for stage in stage_names)
        first_evidence = self._evidence.get(ordered[0].digest)
        if first_evidence is None:
            raise ValidationExecutionError(
                "validator execution has no exact first-stage evidence"
            )
        required_activation_digest = first_evidence.activation.digest
        if (
            first_evidence.activation.problem_manifest_digest
            != validated_manifest_digest
        ):
            raise ValidationExecutionError(
                "validator activation is bound to another ProblemManifest"
            )
        prior: dict[str, ValidatorExecutionRecord] = {}
        for index, (spec, execution) in enumerate(zip(command_specs, ordered, strict=True)):
            evidence = self._evidence.get(execution.digest)
            if evidence is None:
                raise ValidationExecutionError(
                    "validator execution has no exact runtime evidence"
                )
            if evidence.activation.digest != required_activation_digest:
                raise ValidationExecutionError(
                    "validator execution stages mix campaign activations"
                )
            if (
                evidence.activation.problem_manifest_digest
                != validated_manifest_digest
            ):
                raise ValidationExecutionError(
                    "validator execution stage is bound to another ProblemManifest"
                )
            if (
                sha256_digest(evidence.attempt_canonical_bytes)
                != execution.attempt_record_digest
            ):
                raise ValidationExecutionError(
                    "validator AttemptRecord envelope bytes were substituted"
                )
            reparsed_attempt = AttemptRecord.from_dict(
                _exact_json_object(evidence.attempt_canonical_bytes)
            )
            reparsed_terminal = AttemptEvent.from_dict(
                _exact_json_object(evidence.terminal_canonical_bytes)
            )
            reparsed_node = NodeSpec.from_dict(
                _exact_json_object(evidence.node_canonical_bytes)
            )
            assert isinstance(reparsed_attempt, AttemptRecord)
            assert isinstance(reparsed_terminal, AttemptEvent)
            assert isinstance(reparsed_node, NodeSpec)
            reparsed_terminal.require_valid_digest()
            if (
                reparsed_attempt != evidence.attempt
                or reparsed_terminal != evidence.terminal_event
                or reparsed_node != evidence.node_spec
                or execution.attempt_id != reparsed_attempt.attempt_id
                or reparsed_terminal.attempt_id != reparsed_attempt.attempt_id
                or reparsed_terminal.digest != execution.terminal_event_digest
                or sha256_digest(evidence.node_canonical_bytes)
                != reparsed_attempt.node_spec_digest
            ):
                raise ValidationExecutionError(
                    "validator attempt/event/node canonical evidence is inconsistent"
                )
            for payload, kind, field, expected_value in (
                (
                    evidence.configuration_canonical_bytes,
                    CONFIGURATION_RECORD_TYPE,
                    "configuration",
                    evidence.configuration,
                ),
                (
                    evidence.environment_canonical_bytes,
                    ENVIRONMENT_RECORD_TYPE,
                    "environment",
                    evidence.environment,
                ),
            ):
                envelope = _exact_json_object(payload)
                if (
                    set(envelope) != {"schema_version", "record_type", field}
                    or type(envelope["schema_version"]) is not int
                    or envelope["schema_version"] != SCHEMA_VERSION
                    or envelope["record_type"] != kind
                    or canonical_json_bytes(envelope[field])
                    != canonical_json_bytes(expected_value)
                ):
                    raise ValidationExecutionError(
                        f"validator {kind} canonical evidence is inconsistent"
                    )
            if (
                sha256_digest(evidence.configuration_canonical_bytes)
                != reparsed_attempt.configuration_digest
                or sha256_digest(evidence.environment_canonical_bytes)
                != reparsed_attempt.environment_digest
            ):
                raise ValidationExecutionError(
                    "validator configuration/environment digest was substituted"
                )
            evidence.activation.require_valid_digest()
            evidence.campaign.require_valid_digest()
            if (
                reparsed_attempt.campaign_activation_digest
                != evidence.activation.digest
                or reparsed_attempt.campaign_spec_digest != evidence.campaign.digest
                or evidence.activation.campaign_spec_digest != evidence.campaign.digest
                or reparsed_attempt.campaign_id != evidence.campaign.campaign_id
                or reparsed_attempt.input_artifact_digests
                != (artifact.artifact_digest,)
                or evidence.activation.acceptance_policy_digest != policy.digest
                or evidence.activation.validator_registry_digest != registry.digest
            ):
                raise ValidationExecutionError(
                    "validator execution activation/campaign evidence is inconsistent"
                )
            if (
                sha256_digest(evidence.executable_bytes)
                != execution.executable_digest
                or execution.executor_authority_digest
                != LocalExecutor.authority_digest()
                or execution.executor_interface_version
                != LocalExecutor.interface_version
                or execution.isolation_backend != LocalExecutor.isolation_backend
            ):
                raise ValidationExecutionError(
                    "validator executable or LocalExecutor authority was substituted"
                )
            expected_roles = tuple(sorted(spec.input_layout))
            if tuple(binding.role for binding in execution.input_bindings) != expected_roles:
                raise ValidationExecutionError(
                    "validator input bindings do not exactly cover command roles"
                )
            expected_input_keys = {
                (binding.storage_class, binding.blob_digest)
                for binding in execution.input_bindings
            }
            if set(evidence.input_bytes) != expected_input_keys:
                raise ValidationExecutionError(
                    "validator resolved input evidence has missing or extra bytes"
                )
            for binding in execution.input_bindings:
                if binding.relative_path != spec.input_layout[binding.role]:
                    raise ValidationExecutionError(
                        "validator input path differs from command specification"
                    )
                if binding.role in spec.fixed_input_digests:
                    if (
                        binding.storage_class is not ValidatorStorageClass.ORDINARY
                        or binding.blob_digest
                        != spec.fixed_input_digests[binding.role]
                    ):
                        raise ValidationExecutionError(
                            "validator fixed input binding was substituted"
                        )
                elif binding.role in spec.required_upstream_bindings:
                    if binding.storage_class is not ValidatorStorageClass.QUARANTINE:
                        raise ValidationExecutionError(
                            "validator upstream input is not quarantined execution output"
                        )
                elif binding.role not in spec.dynamic_input_roles:
                    raise ValidationExecutionError(
                        "validator input role has no declared source"
                    )
                key = (binding.storage_class, binding.blob_digest)
                payload = evidence.input_bytes.get(key)
                if payload is None or sha256_digest(payload) != binding.blob_digest:
                    raise ValidationExecutionError(
                        "validator input bytes are absent or digest-inconsistent"
                    )
            artifact_bindings = {
                binding.role: binding for binding in execution.input_bindings
            }
            envelope_binding = artifact_bindings.get("artifact_envelope")
            payload_binding = artifact_bindings.get("artifact_payload")
            if spec.stage == "artifact_binding":
                if envelope_binding is None or payload_binding is None:
                    raise ValidationExecutionError(
                        "artifact_binding omits artifact envelope or payload"
                    )
                envelope_bytes = evidence.input_bytes[
                    (
                        envelope_binding.storage_class,
                        envelope_binding.blob_digest,
                    )
                ]
                reparsed_artifact = Artifact.from_dict(
                    _exact_json_object(envelope_bytes)
                )
                assert isinstance(reparsed_artifact, Artifact)
                if (
                    reparsed_artifact != artifact
                    or sha256_digest(envelope_bytes)
                    != envelope_binding.blob_digest
                    or sha256_digest(
                        evidence.input_bytes[
                            (
                                payload_binding.storage_class,
                                payload_binding.blob_digest,
                            )
                        ]
                    )
                    != artifact.payload_digest
                ):
                    raise ValidationExecutionError(
                        "artifact envelope/payload bytes differ from the Artifact"
                    )
            if (
                sha256_digest(evidence.stdout) != execution.stdout_digest
                or sha256_digest(evidence.stderr) != execution.stderr_digest
                or sha256_digest(evidence.result) != execution.result_blob_digest
            ):
                raise ValidationExecutionError(
                    "validator terminal channel bytes differ from receipt"
                )
            if spec.result_channel is ValidatorResultChannel.STDOUT:
                expected_result_digest = execution.stdout_digest
                expected_result_bytes = evidence.stdout
            elif spec.result_channel is ValidatorResultChannel.STDERR:
                expected_result_digest = execution.stderr_digest
                expected_result_bytes = evidence.stderr
            else:
                outputs = evidence.terminal_event.output_blob_digests or ()
                if len(outputs) != 1:
                    raise ValidationExecutionError(
                        "validator output result channel is not uniquely framed"
                    )
                expected_result_digest = outputs[0]
                expected_result_bytes = evidence.result
            if (
                execution.result_blob_digest != expected_result_digest
                or evidence.result != expected_result_bytes
            ):
                raise ValidationExecutionError(
                    "validator result bytes do not come from the declared channel"
                )
            terminal = evidence.terminal_event
            diagnostics = terminal.diagnostic_blob_digests
            usage = terminal.resource_usage
            expected_status = (
                "succeeded" if spec.expected_exit_code == 0 else "failed"
            )
            expected_outputs_ok = (
                len(terminal.output_blob_digests or ()) == 1
                if spec.result_channel is ValidatorResultChannel.OUTPUT
                else terminal.output_blob_digests == ()
            )
            if (
                diagnostics != (execution.stdout_digest, execution.stderr_digest)
                or not expected_outputs_ok
                or usage is None
                or usage.get("cache_hit") is not False
                or usage.get("timed_out") is not False
                or usage.get("exit_code") != spec.expected_exit_code
                or usage.get("isolation_backend") != LocalExecutor.isolation_backend
                or terminal.event_type != expected_status
                or terminal.exit_status != expected_status
            ):
                raise ValidationExecutionError(
                    "validator terminal status/diagnostic facts are inconsistent"
                )
            expected_common = {
                "validation_record_digest": validation_record.digest,
                "artifact_digest": artifact.artifact_digest,
                "capability": capability,
                "acceptance_policy_digest": policy.digest,
                "validator_registry_digest": registry.digest,
                "validator_digest": entry.validator_digest,
                "validator_implementation_digest": entry.implementation_digest,
                "validator_toolchain_digest": entry.toolchain_digest,
                "workflow_spec_digest": workflow.digest,
                "command_spec_digest": spec.digest,
                "stage": spec.stage,
                "stage_implementation_digest": spec.stage_implementation_digest,
                "stage_toolchain_digest": spec.stage_toolchain_digest,
                "executable_alias": spec.executable_alias,
                "executable_digest": spec.executable_digest,
            }
            for name, expected in expected_common.items():
                if getattr(execution, name) != expected:
                    raise ValidationExecutionError(
                        f"ValidatorExecutionRecord.{name} disagrees with its chain"
                    )
            expected_node = NodeSpec(
                id=f"core.validator-stage:{capability}:{spec.stage}",
                version="1",
                implementation_digest=spec.stage_implementation_digest,
                domain_pack_and_version=artifact.domain_pack_and_version,
                input_types=(artifact.kind,),
                output_types=(),
                deterministic=False,
                resource_limits={
                    "wall_seconds": spec.resource_limits["timeout_seconds"],
                    "memory_bytes": spec.resource_limits["memory_bytes"],
                    "process_limit": spec.resource_limits["process_limit"],
                },
                network_policy=spec.network_policy,
                required_validation_capabilities=(capability,),
                retry_policy={"max_attempts": 1},
                toolchain_digest=spec.stage_toolchain_digest,
            )
            command = tuple(
                spec.input_layout[argument[1:-1]]
                if argument.startswith("{") and argument.endswith("}")
                else argument
                for argument in spec.argv_template
            )
            expected_configuration = {
                "command": list(command),
                "validator_execution": {
                    "schema_version": SCHEMA_VERSION,
                    "artifact_digest": artifact.artifact_digest,
                    "capability": capability,
                    "workflow_spec_digest": workflow.digest,
                    "command_spec_digest": spec.digest,
                    "input_bindings": [
                        binding.to_dict() for binding in execution.input_bindings
                    ],
                    "resolved_executable_path": execution.resolved_executable_path,
                    "executable_digest": execution.executable_digest,
                    "executor_authority_digest": execution.executor_authority_digest,
                },
            }
            if (
                evidence.node_spec != expected_node
                or canonical_json_bytes(evidence.configuration)
                != canonical_json_bytes(expected_configuration)
                or evidence.environment != spec.environment
            ):
                raise ValidationExecutionError(
                    "validator node/configuration/environment facts were substituted"
                )
            expected_upstreams: list[str] = []
            bindings = {binding.role: binding for binding in execution.input_bindings}
            for role, required in spec.required_upstream_bindings.items():
                source = prior.get(required.stage)
                if source is None:
                    raise ValidationExecutionError("validator upstream stage is absent")
                expected_upstreams.append(source.digest)
                if required.channel is ValidatorUpstreamChannel.STDOUT:
                    expected_blob = source.stdout_digest
                elif required.channel is ValidatorUpstreamChannel.STDERR:
                    expected_blob = source.stderr_digest
                else:
                    expected_blob = source.result_blob_digest
                if bindings.get(role) is None or bindings[role].blob_digest != expected_blob:
                    raise ValidationExecutionError(
                        "validator upstream role does not bind the required source channel"
                    )
            if execution.upstream_execution_digests != tuple(
                dict.fromkeys(expected_upstreams)
            ):
                raise ValidationExecutionError(
                    "validator execution upstream receipt set is not exact"
                )
            required_parent_stages = {
                binding.stage
                for binding in spec.required_upstream_bindings.values()
            }
            expected_parent_attempts = tuple(
                prior[stage].attempt_id
                for stage in stage_names
                if stage in required_parent_stages
            )
            if evidence.attempt.parent_attempt_ids != expected_parent_attempts:
                raise ValidationExecutionError(
                    "validator durable attempt parents differ from receipt DAG"
                )
            derived = _decode_validator_result(
                spec.result_protocol,
                evidence.result,
                final_stage=index == len(ordered) - 1,
            )
            if index == len(ordered) - 1 and derived != validation_record.result:
                raise ValidationExecutionError(
                    "ValidationRecord.result is not derived from exact final result bytes"
                )
            prior[spec.stage] = execution
        return ordered


@dataclass(frozen=True, slots=True)
class CandidateImportResult:
    artifact: Artifact
    artifact_record_digest: str
    artifact_envelope_digest: str
    payload_digest: str
    quarantined_envelope_digest: str
    quarantined_payload_digest: str


@dataclass(frozen=True, slots=True)
class RuntimeLayout:
    root: Path
    content_store: Path
    ledger: Path
    runs: Path


@dataclass(frozen=True, slots=True)
class _CapturedExecution:
    result: ExecutionResult
    stdout_digest: str
    stderr_digest: str
    output_digests: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _CacheEntry:
    cache_key: str
    node_spec_digest: str
    configuration_digest: str
    environment_digest: str
    input_artifact_digests: tuple[str, ...]
    source_attempt_id: str
    source_terminal_event_digest: str
    output_blob_digests: tuple[str, ...]
    stdout_digest: str
    stderr_digest: str


def _default_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _timestamp_instant(value: str) -> datetime:
    """Parse one already schema-validated RFC 3339 UTC timestamp."""

    return datetime.fromisoformat(value.removesuffix("Z") + "+00:00")


def _timestamp_precedes(value: str, lower_bound: str) -> bool:
    return _timestamp_instant(value) < _timestamp_instant(lower_bound)


def _exact_json_object(payload: bytes) -> dict[str, Any]:
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise SchemaError("record is not a UTF-8 JSON object") from exc
    if not isinstance(decoded, dict):
        raise SchemaError("record must be a JSON object")
    if canonical_json_bytes(decoded) != payload:
        raise SchemaError("record is not canonical JSON")
    return decoded


def typed_record_kind(record_or_type: StrictModel | type[StrictModel]) -> str:
    """Return the durable kind for one exact supported record class.

    The registry is intentionally closed.  Accepting arbitrary subclasses
    would make the parser selected during a later reopen depend on ambient
    imports rather than the persisted kind.
    """

    record_type = record_or_type if isinstance(record_or_type, type) else type(record_or_type)
    try:
        return TYPED_RECORD_KINDS[record_type]
    except KeyError as exc:
        name = getattr(record_type, "__name__", repr(record_type))
        raise TypeError(f"unsupported durable typed record class {name}") from exc


class RuntimeWorkspace:
    """Own a versioned CAS, append-only ledger, and isolated run directories."""

    interface_version: ClassVar[str] = RUNTIME_INTERFACE_VERSION
    layout_version: ClassVar[int] = RUNTIME_LAYOUT_VERSION

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        timestamp_factory: Callable[[], str] | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        configured = Path(root)
        configured.mkdir(parents=True, exist_ok=True)
        resolved = configured.resolve(strict=True)
        # Keep the programmatic runtime and the CLI on one literal workspace
        # layout.  The CAS has its own internal protocol-version directory,
        # so the outer ``v1`` names the ProofGraph workspace contract.
        version_root = resolved / f"v{self.layout_version}"
        version_root.mkdir(parents=True, exist_ok=True)
        runs = version_root / "runs"
        runs.mkdir(parents=True, exist_ok=True)
        self.layout = RuntimeLayout(
            root=version_root,
            content_store=version_root / "store",
            ledger=version_root / "ledger.sqlite3",
            runs=runs,
        )
        self.storage = FilesystemStorage(self.layout.content_store)
        self.ledger = SQLiteLedger(self.layout.ledger)
        self._timestamp_factory = timestamp_factory or _default_timestamp
        self._monotonic = monotonic
        self._closed = False

    def __enter__(self) -> "RuntimeWorkspace":
        self._ensure_open()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self.ledger.close()
        self._closed = True

    def persist_typed_record(self, record: StrictModel) -> str:
        """Persist one supported strict record and return its durable identity.

        Persistence is idempotent only for an exact repeat.  The ledger rejects
        a record that attempts to reuse an identity with another kind, identity
        field, or byte envelope.  Artifact payload bytes must already be in the
        ordinary CAS; quarantined candidates still have to pass
        :meth:`import_candidate` before they can reach this boundary.
        """

        self._ensure_open()
        if not isinstance(record, StrictModel):
            raise TypeError("record must be a StrictModel")
        record_type = type(record)
        kind = typed_record_kind(record_type)
        identity_field = record_type.IDENTITY_FIELD
        if identity_field is not None and not isinstance(identity_field, str):
            raise RuntimeWorkspaceError(
                f"registered {record_type.__name__} has an invalid identity field"
            )
        if identity_field is not None:
            record.require_valid_digest()
        payload = canonical_json_bytes(record.to_dict())
        reparsed = record_type.from_dict(_exact_json_object(payload))
        if type(reparsed) is not record_type or reparsed != record:
            raise SchemaError(
                f"{record_type.__name__} does not survive strict canonical round-trip"
            )
        if identity_field is None:
            identity = sha256_digest(payload)
        else:
            identity = getattr(record, identity_field)
            if type(identity) is not str:
                raise SchemaError(
                    f"{record_type.__name__}.{identity_field} must be a digest string"
                )
        if record_type is Artifact:
            artifact = cast(Artifact, record)
            try:
                self.storage.get(artifact.payload_digest)
            except Exception as exc:
                raise RuntimeReferenceError(
                    "Artifact payload must exist in the ordinary CAS before "
                    "typed persistence"
                ) from exc
        if record_type is CampaignActivationRecord:
            self._validate_campaign_activation_record(
                cast(CampaignActivationRecord, record)
            )
        if record_type is CampaignTraceIndex:
            self._validate_campaign_trace_index(cast(CampaignTraceIndex, record))
        if record_type is ValidatorWorkflowSpec:
            self._validate_validator_workflow(
                cast(ValidatorWorkflowSpec, record)
            )
        if record_type is ValidatorExecutionRecord:
            self._validate_validator_execution_record(
                cast(ValidatorExecutionRecord, record)
            )
        if identity_field is None:
            persisted_identity = self._persist_digestless(kind, payload)
        else:
            persisted = self._persist_schema_record(
                kind,
                payload,
                identity_field=identity_field,
                expected_id=identity,
            )
            persisted_identity = persisted.content_id
        if persisted_identity != identity:
            raise RuntimeWorkspaceError("typed record identity mismatch")
        return identity

    def load_typed_record(
        self,
        digest: str,
        *,
        expected_type: type[_TypedRecordT] | None = None,
    ) -> StrictModel | _TypedRecordT:
        """Load and strictly reconstruct one supported record by its identity."""

        self._ensure_open()
        expected_kind = (
            None if expected_type is None else typed_record_kind(expected_type)
        )
        try:
            validated_digest = validate_digest(digest)
            indexed = self.ledger.get_record(validated_digest)
        except Exception as exc:
            raise RuntimeReferenceError(
                f"missing or invalid typed record {digest!r}"
            ) from exc
        if expected_kind is not None and indexed.kind != expected_kind:
            raise RuntimeReferenceError(
                f"record {validated_digest} is {indexed.kind}, expected {expected_kind}"
            )
        record_type = _TYPED_RECORD_TYPES.get(indexed.kind)
        if record_type is None:
            raise RuntimeReferenceError(
                f"record {validated_digest} has unsupported typed kind {indexed.kind!r}"
            )
        if expected_type is not None and record_type is not expected_type:
            raise RuntimeReferenceError(
                f"record {validated_digest} does not use the exact expected parser"
            )
        parsed = self._parse_typed_record(indexed, record_type)
        if type(parsed) is CampaignActivationRecord:
            self._validate_campaign_activation_record(
                cast(CampaignActivationRecord, parsed)
            )
        if type(parsed) is CampaignTraceIndex:
            self._validate_campaign_trace_index(cast(CampaignTraceIndex, parsed))
        if type(parsed) is ValidatorWorkflowSpec:
            self._validate_validator_workflow(
                cast(ValidatorWorkflowSpec, parsed)
            )
        if type(parsed) is ValidatorExecutionRecord:
            self._validate_validator_execution_record(
                cast(ValidatorExecutionRecord, parsed)
            )
        return cast(StrictModel | _TypedRecordT, parsed)

    def typed_records(
        self, record_type: type[_TypedRecordT]
    ) -> tuple[_TypedRecordT, ...]:
        """Strictly reconstruct every persisted record of one supported class."""

        self._ensure_open()
        kind = typed_record_kind(record_type)
        parsed_records = tuple(
            cast(_TypedRecordT, self._parse_typed_record(indexed, record_type))
            for indexed in self.ledger.records(kind=kind)
        )
        if record_type is CampaignActivationRecord:
            for parsed in parsed_records:
                self._validate_campaign_activation_record(
                    cast(CampaignActivationRecord, parsed)
                )
        if record_type is CampaignTraceIndex:
            for parsed in parsed_records:
                self._validate_campaign_trace_index(cast(CampaignTraceIndex, parsed))
        if record_type is ValidatorWorkflowSpec:
            for parsed in parsed_records:
                self._validate_validator_workflow(
                    cast(ValidatorWorkflowSpec, parsed)
                )
        if record_type is ValidatorExecutionRecord:
            for parsed in parsed_records:
                self._validate_validator_execution_record(
                    cast(ValidatorExecutionRecord, parsed)
                )
        return parsed_records

    def activate_campaign(
        self,
        *,
        campaign_spec_digest: str,
        problem_manifest_digest: str,
        semantic_approval_digest: str,
        policy_comparison_digest: str,
        activated_at: str | None = None,
    ) -> CampaignActivationRecord:
        """Persist the exact, non-weaker policy/approval chain for a campaign."""

        self._ensure_open()
        campaign = cast(
            CampaignSpec,
            self.load_typed_record(
                campaign_spec_digest,
                expected_type=CampaignSpec,
            ),
        )
        policy = cast(
            AcceptancePolicy,
            self.load_typed_record(
                campaign.acceptance_policy_digest,
                expected_type=AcceptancePolicy,
            ),
        )
        activation = CampaignActivationRecord(
            campaign_spec_digest=campaign.digest,
            problem_manifest_digest=problem_manifest_digest,
            semantic_approval_digest=semantic_approval_digest,
            acceptance_policy_digest=policy.digest,
            validator_registry_digest=policy.validator_registry_digest,
            policy_comparison_digest=policy_comparison_digest,
            activated_at=activated_at or self._timestamp(),
        ).with_digest()
        self.persist_typed_record(activation)
        return activation

    def run_validator_stage(
        self,
        *,
        attempt_id: str,
        campaign_activation_digest: str,
        artifact_digest: str,
        capability: str,
        command_spec_digest: str,
        input_bindings: tuple[ValidatorInputBinding, ...],
        upstream_stage_runs: tuple[ValidatorStageRun, ...] = (),
        executor: LocalExecutor,
        telemetry: TelemetryContext,
        scheduled_at: str | None = None,
    ) -> ValidatorStageRun:
        """Execute one pinned validator stage through the authoritative path.

        The exact built-in :class:`LocalExecutor` type is required.  Structural
        implementations of the public Executor protocol remain useful for
        ordinary attempts, but cannot mint validator execution authority.
        """

        self._ensure_open()
        if type(executor) is not LocalExecutor:
            raise ValidationExecutionError(
                "authoritative validator stages require exact LocalExecutor"
            )
        if not isinstance(input_bindings, tuple) or any(
            type(binding) is not ValidatorInputBinding
            for binding in input_bindings
        ):
            raise TypeError("input_bindings must be a tuple of ValidatorInputBinding")
        if tuple(binding.role for binding in input_bindings) != tuple(
            sorted(binding.role for binding in input_bindings)
        ):
            raise ValidationExecutionError(
                "validator input bindings must be ordered by role"
            )
        if not isinstance(upstream_stage_runs, tuple) or any(
            type(run) is not ValidatorStageRun for run in upstream_stage_runs
        ):
            raise TypeError(
                "upstream_stage_runs must be a tuple of ValidatorStageRun"
            )
        activation = cast(
            CampaignActivationRecord,
            self.load_typed_record(
                campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        campaign = cast(
            CampaignSpec,
            self.load_typed_record(
                activation.campaign_spec_digest, expected_type=CampaignSpec
            ),
        )
        policy = cast(
            AcceptancePolicy,
            self.load_typed_record(
                activation.acceptance_policy_digest,
                expected_type=AcceptancePolicy,
            ),
        )
        registry = cast(
            ValidatorRegistry,
            self.load_typed_record(
                activation.validator_registry_digest,
                expected_type=ValidatorRegistry,
            ),
        )
        entry = self._validator_entry(registry, capability)
        workflow = cast(
            ValidatorWorkflowSpec,
            self.load_typed_record(
                entry.implementation_digest,
                expected_type=ValidatorWorkflowSpec,
            ),
        )
        workflow_specs = self._validate_validator_workflow(workflow, entry=entry)
        spec = cast(
            ValidatorCommandSpec,
            self.load_typed_record(
                command_spec_digest,
                expected_type=ValidatorCommandSpec,
            ),
        )
        if spec.digest not in workflow.command_spec_digests:
            raise ValidationExecutionError(
                "command spec is not a stage of the validator workflow"
            )
        artifact = cast(
            Artifact,
            self.load_typed_record(artifact_digest, expected_type=Artifact),
        )
        self._validate_validator_input_bindings(spec, artifact, input_bindings)
        required_stages = {
            binding.stage for binding in spec.required_upstream_bindings.values()
        }
        expected_upstream_stages = tuple(
            candidate.stage
            for candidate in workflow_specs
            if candidate.stage in required_stages
        )
        actual_upstream_specs = tuple(
            cast(
                ValidatorCommandSpec,
                self.load_typed_record(
                    run.command_spec_digest,
                    expected_type=ValidatorCommandSpec,
                ),
            )
            for run in upstream_stage_runs
        )
        if tuple(candidate.stage for candidate in actual_upstream_specs) != (
            expected_upstream_stages
        ):
            raise ValidationExecutionError(
                "upstream stage runs do not exactly match command dependencies"
            )
        upstream_by_stage = {
            upstream_spec.stage: run
            for upstream_spec, run in zip(
                actual_upstream_specs, upstream_stage_runs, strict=True
            )
        }
        bound_inputs = {binding.role: binding for binding in input_bindings}
        for role, required in spec.required_upstream_bindings.items():
            source_run = upstream_by_stage[required.stage]
            if (
                source_run.artifact_digest != artifact.artifact_digest
                or source_run.capability != capability
                or source_run.workflow_spec_digest != workflow.digest
                or source_run.campaign_activation_digest != activation.digest
            ):
                raise ValidationExecutionError(
                    "upstream stage run belongs to another validation workflow"
                )
            source_spec = cast(
                ValidatorCommandSpec,
                self.load_typed_record(
                    source_run.command_spec_digest,
                    expected_type=ValidatorCommandSpec,
                ),
            )
            source_result_digest, _source_result = self._stage_result(
                source_run.attempt_run, source_spec
            )
            source_digest = (
                source_run.attempt_run.quarantined_stdout_digest
                if required.channel is ValidatorUpstreamChannel.STDOUT
                else source_run.attempt_run.quarantined_stderr_digest
                if required.channel is ValidatorUpstreamChannel.STDERR
                else source_result_digest
            )
            if bound_inputs[role].blob_digest != source_digest:
                raise ValidationExecutionError(
                    "upstream input binding substitutes the selected stage channel"
                )
        resolved_executable, executable_digest = (
            executor.resolved_executable_identity(spec.executable_alias)
        )
        if executable_digest != spec.executable_digest:
            raise ValidationExecutionError(
                "resolved executable bytes differ from ValidatorCommandSpec"
            )
        command = tuple(
            spec.input_layout[argument[1:-1]]
            if argument.startswith("{") and argument.endswith("}")
            else argument
            for argument in spec.argv_template
        )
        configuration = {
            "command": list(command),
            "validator_execution": {
                "schema_version": SCHEMA_VERSION,
                "artifact_digest": artifact.artifact_digest,
                "capability": capability,
                "workflow_spec_digest": workflow.digest,
                "command_spec_digest": spec.digest,
                "input_bindings": [
                    binding.to_dict() for binding in input_bindings
                ],
                "resolved_executable_path": resolved_executable.as_posix(),
                "executable_digest": executable_digest,
                "executor_authority_digest": LocalExecutor.authority_digest(),
            },
        }
        node_spec = NodeSpec(
            id=f"core.validator-stage:{capability}:{spec.stage}",
            version="1",
            implementation_digest=spec.stage_implementation_digest,
            domain_pack_and_version=artifact.domain_pack_and_version,
            input_types=(artifact.kind,),
            output_types=(),
            deterministic=False,
            resource_limits={
                "wall_seconds": spec.resource_limits["timeout_seconds"],
                "memory_bytes": spec.resource_limits["memory_bytes"],
                "process_limit": spec.resource_limits["process_limit"],
            },
            network_policy=spec.network_policy,
            required_validation_capabilities=(capability,),
            retry_policy={"max_attempts": 1},
            toolchain_digest=spec.stage_toolchain_digest,
        )
        if telemetry.validator_digest != entry.validator_digest:
            raise ValidationExecutionError(
                "validator telemetry does not bind the registry validator"
            )
        attempt = self.schedule_attempt(
            attempt_id=attempt_id,
            campaign_id=campaign.campaign_id,
            campaign_activation_digest=activation.digest,
            node_spec=node_spec,
            configuration=configuration,
            environment=spec.environment,  # type: ignore[arg-type]
            input_artifact_digests=(artifact.artifact_digest,),
            parent_attempt_ids=tuple(
                run.attempt_run.attempt.attempt_id for run in upstream_stage_runs
            ),
            scheduled_at=scheduled_at,
        )
        run = self.run_attempt(attempt.attempt_id, executor, telemetry)
        if run.cache_hit:
            raise ValidationExecutionError(
                "validator execution authority cannot be issued from cache"
            )
        result_digest, result_bytes = self._stage_result(run, spec)
        self._validate_stage_exit(run, spec)
        _decode_validator_result(
            spec.result_protocol,
            result_bytes,
            final_stage=(
                workflow.command_spec_digests[-1] == spec.digest
            ),
        )
        if sha256_digest(result_bytes) != result_digest:
            raise ValidationExecutionError("validator result digest is inconsistent")
        return ValidatorStageRun(
            artifact_digest=artifact.artifact_digest,
            capability=capability,
            campaign_activation_digest=activation.digest,
            acceptance_policy_digest=policy.digest,
            validator_registry_digest=registry.digest,
            validator_digest=entry.validator_digest,
            workflow_spec_digest=workflow.digest,
            command_spec_digest=spec.digest,
            input_bindings=input_bindings,
            resolved_executable_path=resolved_executable.as_posix(),
            executable_digest=executable_digest,
            executor_authority_digest=LocalExecutor.authority_digest(),
            attempt_run=run,
        )

    def execute_validation(
        self,
        *,
        stage_runs: tuple[ValidatorStageRun, ...],
        logical_scope: ScopeRef,
        timestamp: str | None = None,
    ) -> tuple[ValidationRecord, tuple[ValidatorExecutionRecord, ...]]:
        """Derive, persist, and receipt a validation from exact stage outputs.

        Callers supply no result, validator identity, trust claim, toolchain, or
        policy identity.  Those values are resolved from the activated
        campaign, registry workflow, and pinned final result protocol.
        """

        self._ensure_open()
        if type(logical_scope) is not ScopeRef:
            raise TypeError("logical_scope must be an exact ScopeRef")
        if not isinstance(stage_runs, tuple) or not stage_runs or any(
            type(run) is not ValidatorStageRun for run in stage_runs
        ):
            raise TypeError("stage_runs must be a nonempty ValidatorStageRun tuple")
        first = stage_runs[0]
        activation = cast(
            CampaignActivationRecord,
            self.load_typed_record(
                first.campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        artifact = cast(
            Artifact,
            self.load_typed_record(first.artifact_digest, expected_type=Artifact),
        )
        if artifact.logical_scope is None or artifact.logical_scope != logical_scope:
            raise ValidationExecutionError(
                "authoritative validation scope must equal the Artifact scope"
            )
        policy = cast(
            AcceptancePolicy,
            self.load_typed_record(
                first.acceptance_policy_digest, expected_type=AcceptancePolicy
            ),
        )
        registry = cast(
            ValidatorRegistry,
            self.load_typed_record(
                first.validator_registry_digest, expected_type=ValidatorRegistry
            ),
        )
        if (
            policy.validator_registry_digest != registry.digest
            or any(
                run.campaign_activation_digest
                != first.campaign_activation_digest
                for run in stage_runs
            )
        ):
            raise ValidationExecutionError(
                "validator stage runs mix activation or policy/registry bindings"
            )
        entry = self._validator_entry(registry, first.capability)
        workflow = cast(
            ValidatorWorkflowSpec,
            self.load_typed_record(
                entry.implementation_digest,
                expected_type=ValidatorWorkflowSpec,
            ),
        )
        self._validate_validator_workflow(workflow, entry=entry)
        if tuple(run.command_spec_digest for run in stage_runs) != (
            workflow.command_spec_digests
        ):
            raise ValidationExecutionError(
                "stage runs do not exactly follow the selected validator workflow"
            )
        final_spec = cast(
            ValidatorCommandSpec,
            self.load_typed_record(
                stage_runs[-1].command_spec_digest,
                expected_type=ValidatorCommandSpec,
            ),
        )
        self._validate_stage_exit(stage_runs[-1].attempt_run, final_spec)
        _result_digest, result_bytes = self._stage_result(
            stage_runs[-1].attempt_run, final_spec
        )
        derived = _decode_validator_result(
            final_spec.result_protocol, result_bytes, final_stage=True
        )
        if derived is None:
            raise ValidationExecutionError(
                "final validator stage did not derive a ValidationRecord result"
            )
        record = ValidationRecord(
            artifact_digest=artifact.artifact_digest,
            validator_digest=entry.validator_digest,
            logical_scope=logical_scope,
            result=derived,
            supported_trust_classification=(
                entry.supported_trust_classification
            ),
            toolchain_digest=entry.toolchain_digest,
            acceptance_policy_digest=policy.digest,
            timestamp=timestamp or self._timestamp(),
        ).with_digest()
        for run in stage_runs:
            attempt = self._load_attempt(run.attempt_run.attempt.attempt_id)
            if attempt.campaign_activation_digest != activation.digest:
                raise ValidationExecutionError(
                    "validator stage attempt belongs to another activation"
                )
            self._validate_attempt_timestamp(
                attempt,
                record.timestamp,
                preceding_events=self._model_events(attempt.attempt_id),
                description="ValidationRecord.timestamp",
            )
        self.persist_typed_record(record)
        receipts = self.issue_validation_execution_records(record, stage_runs)
        return record, receipts

    def issue_validation_execution_records(
        self,
        validation_record: ValidationRecord,
        stage_runs: tuple[ValidatorStageRun, ...],
    ) -> tuple[ValidatorExecutionRecord, ...]:
        """Issue the exact ordered receipt DAG after a ValidationRecord exists."""

        self._ensure_open()
        if type(validation_record) is not ValidationRecord:
            raise TypeError("validation_record must be an exact ValidationRecord")
        validation_record.require_valid_digest()
        persisted = cast(
            ValidationRecord,
            self.load_typed_record(
                validation_record.digest, expected_type=ValidationRecord
            ),
        )
        if persisted != validation_record:
            raise ValidationExecutionError(
                "ValidationRecord must already be durably persisted exactly"
            )
        if not isinstance(stage_runs, tuple) or any(
            type(run) is not ValidatorStageRun for run in stage_runs
        ):
            raise TypeError("stage_runs must be a tuple of ValidatorStageRun")
        if not stage_runs:
            raise ValidationExecutionError("validator workflow has no stage runs")

        first = stage_runs[0]
        selected_activation = cast(
            CampaignActivationRecord,
            self.load_typed_record(
                first.campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        artifact = cast(
            Artifact,
            self.load_typed_record(
                validation_record.artifact_digest, expected_type=Artifact
            ),
        )
        policy = cast(
            AcceptancePolicy,
            self.load_typed_record(
                validation_record.acceptance_policy_digest,
                expected_type=AcceptancePolicy,
            ),
        )
        registry = cast(
            ValidatorRegistry,
            self.load_typed_record(
                policy.validator_registry_digest, expected_type=ValidatorRegistry
            ),
        )
        if (
            selected_activation.acceptance_policy_digest != policy.digest
            or selected_activation.validator_registry_digest != registry.digest
        ):
            raise ValidationExecutionError(
                "validator stage runs do not belong to the selected policy activation"
            )
        entry = self._validator_entry(registry, first.capability)
        workflow = cast(
            ValidatorWorkflowSpec,
            self.load_typed_record(
                entry.implementation_digest,
                expected_type=ValidatorWorkflowSpec,
            ),
        )
        workflow_specs = self._validate_validator_workflow(workflow, entry=entry)
        if (
            validation_record.validator_digest != entry.validator_digest
            or validation_record.toolchain_digest != entry.toolchain_digest
        ):
            raise ValidationExecutionError(
                "ValidationRecord does not bind the selected validator entry"
            )
        if tuple(run.command_spec_digest for run in stage_runs) != (
            workflow.command_spec_digests
        ):
            raise ValidationExecutionError(
                "stage runs do not exactly follow workflow command order"
            )

        issued: list[ValidatorExecutionRecord] = []
        by_stage: dict[str, ValidatorExecutionRecord] = {}
        for index, run in enumerate(stage_runs):
            spec = cast(
                ValidatorCommandSpec,
                self.load_typed_record(
                    run.command_spec_digest,
                    expected_type=ValidatorCommandSpec,
                ),
            )
            expected_run_fields = {
                "artifact_digest": artifact.artifact_digest,
                "capability": entry.capability,
                "campaign_activation_digest": selected_activation.digest,
                "acceptance_policy_digest": policy.digest,
                "validator_registry_digest": registry.digest,
                "validator_digest": entry.validator_digest,
                "workflow_spec_digest": workflow.digest,
                "executable_digest": spec.executable_digest,
            }
            for name, expected in expected_run_fields.items():
                if getattr(run, name) != expected:
                    raise ValidationExecutionError(
                        f"ValidatorStageRun.{name} is inconsistent"
                    )
            self._validate_validator_input_bindings(
                spec, artifact, run.input_bindings
            )
            result_digest, result_bytes = self._stage_result(run.attempt_run, spec)
            self._validate_stage_exit(run.attempt_run, spec)
            derived = _decode_validator_result(
                spec.result_protocol,
                result_bytes,
                final_stage=index == len(stage_runs) - 1,
            )
            if index == len(stage_runs) - 1 and derived != validation_record.result:
                raise ValidationExecutionError(
                    "ValidationRecord.result is not the exact final stage result"
                )

            expected_upstreams: list[str] = []
            bindings = {binding.role: binding for binding in run.input_bindings}
            for role, required in spec.required_upstream_bindings.items():
                source = by_stage.get(required.stage)
                if source is None:
                    raise ValidationExecutionError(
                        "stage run is missing its required earlier execution"
                    )
                expected_upstreams.append(source.digest)
                source_digest = (
                    source.stdout_digest
                    if required.channel is ValidatorUpstreamChannel.STDOUT
                    else source.stderr_digest
                    if required.channel is ValidatorUpstreamChannel.STDERR
                    else source.result_blob_digest
                )
                if bindings[role].blob_digest != source_digest:
                    raise ValidationExecutionError(
                        "stage input substitutes a required upstream channel"
                    )
            required_parent_stages = {
                binding.stage
                for binding in spec.required_upstream_bindings.values()
            }
            expected_parent_attempts = tuple(
                by_stage[candidate.stage].attempt_id
                for candidate in workflow_specs
                if candidate.stage in required_parent_stages
            )
            if (
                run.attempt_run.attempt.parent_attempt_ids
                != expected_parent_attempts
            ):
                raise ValidationExecutionError(
                    "validator AttemptRecord parents differ from workflow dependencies"
                )

            indexed_attempt = self.ledger.get_attempt(
                run.attempt_run.attempt.attempt_id
            ).record
            terminal = run.attempt_run.terminal_event
            receipt = ValidatorExecutionRecord(
                validation_record_digest=validation_record.digest,
                stage=spec.stage,
                artifact_digest=artifact.artifact_digest,
                capability=entry.capability,
                acceptance_policy_digest=policy.digest,
                validator_registry_digest=registry.digest,
                validator_digest=entry.validator_digest,
                validator_implementation_digest=entry.implementation_digest,
                validator_toolchain_digest=entry.toolchain_digest,
                workflow_spec_digest=workflow.digest,
                command_spec_digest=spec.digest,
                stage_implementation_digest=spec.stage_implementation_digest,
                stage_toolchain_digest=spec.stage_toolchain_digest,
                executable_alias=spec.executable_alias,
                executable_digest=spec.executable_digest,
                resolved_executable_path=run.resolved_executable_path,
                attempt_id=run.attempt_run.attempt.attempt_id,
                attempt_record_digest=indexed_attempt.envelope_digest,
                terminal_event_digest=terminal.digest,
                input_bindings=run.input_bindings,
                upstream_execution_digests=tuple(
                    dict.fromkeys(expected_upstreams)
                ),
                result_blob_digest=result_digest,
                stdout_digest=run.attempt_run.quarantined_stdout_digest,
                stderr_digest=run.attempt_run.quarantined_stderr_digest,
                executor_authority_digest=run.executor_authority_digest,
                executor_interface_version=LocalExecutor.interface_version,
                isolation_backend=LocalExecutor.isolation_backend,
                timestamp=self._timestamp(),
            ).with_digest()
            self.persist_typed_record(receipt)
            issued.append(receipt)
            by_stage[spec.stage] = receipt

        snapshot = self.validation_execution_snapshot()
        snapshot.require_chain(
            validation_record,
            artifact,
            entry.capability,
            policy,
            registry,
            entry,
            selected_activation.problem_manifest_digest,
        )
        return tuple(issued)

    def validation_execution_snapshot(self) -> ValidationExecutionSnapshot:
        """Capture an immutable, fully revalidated execution-evidence view."""

        self._ensure_open()
        workflows = {
            record.digest: record
            for record in self.typed_records(ValidatorWorkflowSpec)
        }
        command_specs = {
            record.digest: record
            for record in self.typed_records(ValidatorCommandSpec)
        }
        executions = self.typed_records(ValidatorExecutionRecord)
        grouped: dict[str, list[ValidatorExecutionRecord]] = {}
        evidence: dict[str, _ValidatorExecutionEvidence] = {}
        for execution in executions:
            grouped.setdefault(execution.validation_record_digest, []).append(
                execution
            )
            evidence[execution.digest] = self._validator_execution_evidence(
                execution
            )
        frozen_groups = {
            digest: tuple(records) for digest, records in grouped.items()
        }
        return ValidationExecutionSnapshot(
            _factory_token=_VALIDATION_SNAPSHOT_FACTORY_TOKEN,
            workflows=workflows,
            command_specs=command_specs,
            executions_by_validation=frozen_groups,
            evidence=evidence,
        )

    def persist_node_spec(self, node_spec: NodeSpec) -> str:
        self._ensure_open()
        if not isinstance(node_spec, NodeSpec):
            raise TypeError("node_spec must be a NodeSpec")
        self._validate_executable_node(node_spec)
        payload = canonical_json_bytes(node_spec.to_dict())
        return self._persist_digestless(NODE_SPEC_RECORD_TYPE, payload)

    def persist_configuration(self, configuration: Mapping[str, Any]) -> str:
        self._ensure_open()
        normalized = self._validate_configuration(configuration)
        payload = canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "record_type": CONFIGURATION_RECORD_TYPE,
                "configuration": normalized,
            }
        )
        return self._persist_digestless(CONFIGURATION_RECORD_TYPE, payload)

    def persist_environment(self, environment: Mapping[str, str]) -> str:
        self._ensure_open()
        normalized = self._validate_environment(environment)
        payload = canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "record_type": ENVIRONMENT_RECORD_TYPE,
                "environment": normalized,
            }
        )
        return self._persist_digestless(ENVIRONMENT_RECORD_TYPE, payload)

    def schedule_attempt(
        self,
        *,
        attempt_id: str,
        campaign_id: str,
        campaign_activation_digest: str,
        node_spec: NodeSpec,
        configuration: Mapping[str, Any],
        environment: Mapping[str, str],
        input_artifact_digests: tuple[str, ...] = (),
        parent_attempt_ids: tuple[str, ...] = (),
        scheduled_at: str | None = None,
    ) -> AttemptRecord:
        """Validate references and append one immutable scheduled attempt."""

        self._ensure_open()
        if not isinstance(node_spec, NodeSpec):
            raise TypeError("node_spec must be a NodeSpec")
        if not isinstance(parent_attempt_ids, tuple) or not isinstance(
            input_artifact_digests, tuple
        ):
            raise SchemaError("parent and input references must be tuples")
        if len(parent_attempt_ids) != len(set(parent_attempt_ids)):
            raise SchemaError("parent attempt references must not contain duplicates")
        if len(input_artifact_digests) != len(set(input_artifact_digests)):
            raise SchemaError("input artifact references must not contain duplicates")
        if attempt_id in parent_attempt_ids:
            raise RuntimeReferenceError("an attempt cannot be its own parent")

        activation = cast(
            CampaignActivationRecord,
            self.load_typed_record(
                campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        campaign = cast(
            CampaignSpec,
            self.load_typed_record(
                activation.campaign_spec_digest,
                expected_type=CampaignSpec,
            ),
        )
        if campaign.campaign_id != campaign_id:
            raise RuntimeReferenceError(
                "scheduled campaign_id differs from persisted CampaignSpec"
            )

        for parent_id in parent_attempt_ids:
            try:
                self.ledger.get_attempt(parent_id)
            except (KeyError, ValueError) as exc:
                raise RuntimeReferenceError(
                    f"parent attempt does not exist: {parent_id!r}"
                ) from exc

        input_artifacts = tuple(
            self._load_artifact(digest) for digest in input_artifact_digests
        )
        for artifact in input_artifacts:
            if artifact.kind not in node_spec.input_types:
                raise RuntimeReferenceError(
                    f"input artifact kind {artifact.kind!r} is not accepted by node"
                )

        node_spec_digest = self.persist_node_spec(node_spec)
        configuration_digest = self.persist_configuration(configuration)
        environment_digest = self.persist_environment(environment)
        resolved_scheduled_at = scheduled_at or self._timestamp()
        attempt = AttemptRecord(
            attempt_id=attempt_id,
            campaign_id=campaign_id,
            campaign_spec_digest=campaign.digest,
            campaign_activation_digest=activation.digest,
            parent_attempt_ids=parent_attempt_ids,
            node_spec_digest=node_spec_digest,
            configuration_digest=configuration_digest,
            input_artifact_digests=input_artifact_digests,
            environment_digest=environment_digest,
            scheduled_at=resolved_scheduled_at,
        )
        self._validate_attempt_schedule(attempt, activation)
        payload = canonical_json_bytes(attempt.to_dict())
        envelope_digest = self.storage.put_bytes(payload)
        self.ledger.append_attempt(
            attempt.attempt_id,
            payload,
            expected_id=envelope_digest,
        )
        return attempt

    def begin_attempt(self, attempt_id: str) -> AttemptEvent:
        """Record the start of a fresh attempt without executing it yet."""

        self._ensure_open()
        state = self.derive_attempt_state(attempt_id)
        if state.status != "scheduled":
            raise AttemptStateError(
                f"attempt {attempt_id!r} is {state.status}, not freshly scheduled"
            )
        return self._append_event(attempt_id, "started")

    def run_attempt(
        self,
        attempt_id: str,
        executor: Executor,
        telemetry: TelemetryContext,
    ) -> AttemptRunResult:
        """Start and execute a fresh attempt, or use a valid deterministic cache."""

        self._require_telemetry(telemetry)
        self._require_executor(executor)
        attempt, node_spec, configuration, environment = self._load_run_context(
            attempt_id
        )
        state = self.derive_attempt_state(attempt_id)
        if state.status != "scheduled":
            raise AttemptStateError(
                f"attempt {attempt_id!r} is {state.status}; use resume when interrupted"
            )
        started = self._monotonic()
        cache_entry = self._lookup_cache(attempt, node_spec) if node_spec.deterministic else None
        start_event = self._append_event(attempt_id, "started")
        return self._execute_or_reuse(
            attempt=attempt,
            node_spec=node_spec,
            configuration=configuration,
            environment=environment,
            executor=executor,
            telemetry=telemetry,
            execution_sequence=start_event.sequence_number,
            cache_entry=cache_entry,
            started=started,
        )

    def resume_attempt(
        self,
        attempt_id: str,
        executor: Executor,
        telemetry: TelemetryContext,
    ) -> AttemptRunResult:
        """Recover an interrupted running attempt by appending new descendants."""

        self._require_telemetry(telemetry)
        self._require_executor(executor)
        attempt, node_spec, configuration, environment = self._load_run_context(
            attempt_id
        )
        state = self.derive_attempt_state(attempt_id)
        if state.status != "running":
            raise AttemptStateError(
                f"attempt {attempt_id!r} is {state.status}, not interrupted/running"
            )
        started = self._monotonic()
        cache_entry = self._lookup_cache(attempt, node_spec) if node_spec.deterministic else None
        recovery = self._append_event(
            attempt_id,
            "recovery_started",
            resource_usage={"previous_last_sequence": state.last_sequence},
        )
        return self._execute_or_reuse(
            attempt=attempt,
            node_spec=node_spec,
            configuration=configuration,
            environment=environment,
            executor=executor,
            telemetry=telemetry,
            execution_sequence=recovery.sequence_number,
            cache_entry=cache_entry,
            started=started,
        )

    def import_candidate(
        self,
        artifact_envelope: bytes | Artifact,
        payload: bytes,
    ) -> CandidateImportResult:
        """Explicitly validate and promote one quarantined candidate Artifact.

        Promotion records an Artifact and an audit event only.  It creates no
        validation, acceptance, evidence edge, or claim-closure record.
        """

        self._ensure_open()
        if not isinstance(payload, bytes):
            raise TypeError("candidate payload must be bytes")
        if isinstance(artifact_envelope, Artifact):
            envelope_bytes = canonical_json_bytes(artifact_envelope.to_dict())
        elif isinstance(artifact_envelope, bytes):
            envelope_bytes = artifact_envelope
        else:
            raise TypeError("artifact envelope must be bytes or Artifact")

        quarantined_payload = self.storage.quarantine_bytes(
            payload, reason="candidate payload awaiting explicit schema import"
        )
        quarantined_envelope = self.storage.quarantine_bytes(
            envelope_bytes, reason="candidate Artifact envelope awaiting validation"
        )
        try:
            decoded = _exact_json_object(envelope_bytes)
            artifact = Artifact.from_dict(decoded)
            assert isinstance(artifact, Artifact)
            if sha256_digest(payload) != artifact.payload_digest:
                raise SchemaError("Artifact.payload_digest does not match exact payload")
            if quarantined_payload != artifact.payload_digest:
                raise SchemaError("quarantined payload digest disagrees with Artifact")
            attempt = self._load_attempt(artifact.producer_attempt)
            node_spec = self._load_node_spec(attempt.node_spec_digest)
            if artifact.kind not in node_spec.output_types:
                raise SchemaError("Artifact kind is not declared by producer NodeSpec")
            self._verify_artifact_provenance(artifact, attempt)
            for parent_digest in artifact.parent_artifact_digests:
                self._load_artifact(parent_digest)
            producer_events = self._model_events(artifact.producer_attempt)
            produced_digests = {
                digest
                for event in producer_events
                for digest in (event.output_blob_digests or ())
            }
            if artifact.payload_digest not in produced_digests:
                raise SchemaError(
                    "Artifact payload was not quarantined by its producer attempt"
                )
            if self.storage.get_quarantined(artifact.payload_digest) != payload:
                raise SchemaError("quarantined producer payload bytes disagree")
        except Exception as exc:
            if isinstance(exc, CandidateImportError):
                raise
            raise CandidateImportError(
                str(exc),
                quarantined_envelope_digest=quarantined_envelope,
                quarantined_payload_digest=quarantined_payload,
            ) from exc

        payload_digest = self.storage.put_bytes(payload)
        if payload_digest != artifact.payload_digest:
            raise CandidateImportError(
                "normal-store promotion changed payload identity",
                quarantined_envelope_digest=quarantined_envelope,
                quarantined_payload_digest=quarantined_payload,
            )
        artifact_record = self._persist_schema_record(
            ARTIFACT_RECORD_TYPE,
            envelope_bytes,
            identity_field="artifact_digest",
            expected_id=artifact.artifact_digest,
        )
        if not self._artifact_already_linked(
            artifact.producer_attempt, artifact.artifact_digest
        ):
            self._append_event(
                artifact.producer_attempt,
                "candidate_imported",
                imported_artifact_digests=(artifact.artifact_digest,),
            )
        return CandidateImportResult(
            artifact=artifact,
            artifact_record_digest=artifact_record.content_id,
            artifact_envelope_digest=artifact_record.envelope_digest,
            payload_digest=payload_digest,
            quarantined_envelope_digest=quarantined_envelope,
            quarantined_payload_digest=quarantined_payload,
        )

    def derive_attempt_state(self, attempt_id: str) -> DerivedAttemptState:
        """Fold immutable ordered events into a small operational state."""

        self._ensure_open()
        self._load_attempt(attempt_id)
        initial = DerivedAttemptState(
            attempt_id=attempt_id,
            status="scheduled",
            last_sequence=None,
            terminal_event_digest=None,
            imported_artifact_digests=(),
            recovery_count=0,
            cache_hit=False,
        )

        def reduce_state(
            state: DerivedAttemptState, event: LedgerAttemptEvent
        ) -> DerivedAttemptState:
            model = AttemptEvent.from_dict(_exact_json_object(event.canonical_bytes))
            assert isinstance(model, AttemptEvent)
            status = state.status
            terminal = state.terminal_event_digest
            cache_hit = state.cache_hit
            recoveries = state.recovery_count
            imported = list(state.imported_artifact_digests)
            if model.event_type in {"started", "recovery_started"}:
                status = "running"
                if model.event_type == "recovery_started":
                    recoveries += 1
            elif model.event_type in _TERMINAL_EVENT_TYPES:
                status = "succeeded" if model.event_type == "cache_hit" else model.event_type
                terminal = model.digest
                cache_hit = model.event_type == "cache_hit"
            elif model.event_type == "candidate_imported":
                for digest in model.imported_artifact_digests or ():
                    if digest not in imported:
                        imported.append(digest)
            return DerivedAttemptState(
                attempt_id=state.attempt_id,
                status=status,
                last_sequence=model.sequence_number,
                terminal_event_digest=terminal,
                imported_artifact_digests=tuple(imported),
                recovery_count=recoveries,
                cache_hit=cache_hit,
            )

        return self.ledger.derive_attempt_state(attempt_id, initial, reduce_state)

    def rebuild_derived_indexes(self) -> None:
        self._ensure_open()
        self.ledger.rebuild_derived_indexes()

    rebuild_indexes = rebuild_derived_indexes

    def validate_integrity(self) -> None:
        """Validate ledger projections, mirrored envelopes, references, and cache."""

        self._ensure_open()
        self.ledger.validate_integrity()
        activation_records: list[CampaignActivationRecord] = []
        trace_indexes: list[CampaignTraceIndex] = []
        workflow_records: list[ValidatorWorkflowSpec] = []
        execution_records: list[ValidatorExecutionRecord] = []
        for record in self.ledger.records():
            mirrored = self.storage.get(record.envelope_digest)
            if mirrored != record.canonical_bytes:
                raise RuntimeReferenceError(
                    f"CAS envelope differs for record {record.content_id}"
                )
            record_type = _TYPED_RECORD_TYPES.get(record.kind)
            if record_type is not None:
                parsed = self._parse_typed_record(record, record_type)
                if type(parsed) is CampaignActivationRecord:
                    activation_records.append(cast(CampaignActivationRecord, parsed))
                if type(parsed) is CampaignTraceIndex:
                    trace_indexes.append(cast(CampaignTraceIndex, parsed))
                if type(parsed) is ValidatorWorkflowSpec:
                    workflow_records.append(cast(ValidatorWorkflowSpec, parsed))
                if type(parsed) is ValidatorExecutionRecord:
                    execution_records.append(
                        cast(ValidatorExecutionRecord, parsed)
                    )
            elif record.kind in _RUNTIME_MAPPING_PAYLOAD_FIELDS:
                self._load_mapping_record(record.content_id, record.kind)
        for activation in activation_records:
            self._validate_campaign_activation_record(activation)
        for workflow in workflow_records:
            self._validate_validator_workflow(workflow)
        referenced_telemetry: set[str] = set()
        for indexed in self.ledger.attempts():
            attempt = self._load_attempt(indexed.attempt_id)
            activation = cast(
                CampaignActivationRecord,
                self.load_typed_record(
                    attempt.campaign_activation_digest,
                    expected_type=CampaignActivationRecord,
                ),
            )
            if activation.campaign_spec_digest != attempt.campaign_spec_digest:
                raise RuntimeReferenceError(
                    "AttemptRecord campaign differs from its activation record"
                )
            self._validate_attempt_schedule(attempt, activation)
            campaign = cast(
                CampaignSpec,
                self.load_typed_record(
                    attempt.campaign_spec_digest,
                    expected_type=CampaignSpec,
                ),
            )
            if campaign.campaign_id != attempt.campaign_id:
                raise RuntimeReferenceError(
                    "AttemptRecord campaign_id differs from persisted CampaignSpec"
                )
            self._load_node_spec(attempt.node_spec_digest)
            self._load_mapping_record(
                attempt.configuration_digest, CONFIGURATION_RECORD_TYPE
            )
            self._load_mapping_record(attempt.environment_digest, ENVIRONMENT_RECORD_TYPE)
            for parent in attempt.parent_attempt_ids:
                self._load_attempt(parent)
            for artifact_digest in attempt.input_artifact_digests:
                self._load_artifact(artifact_digest)
            self._validate_attempt_events(attempt, referenced_telemetry)
        cache_entries = [
            self._parse_cache_record(record.canonical_bytes)
            for record in self.ledger.records(kind=CACHE_RECORD_TYPE)
        ]
        seen_keys: set[str] = set()
        for entry in cache_entries:
            if entry.cache_key in seen_keys:
                raise CacheIntegrityError(
                    f"multiple immutable cache entries for {entry.cache_key}"
                )
            seen_keys.add(entry.cache_key)
            self._validate_cache_entry(entry)
        for record in self.ledger.records(kind=ARTIFACT_RECORD_TYPE):
            artifact = Artifact.from_dict(_exact_json_object(record.canonical_bytes))
            assert isinstance(artifact, Artifact)
            self._load_artifact(artifact.artifact_digest)
        for trace_index in trace_indexes:
            self._validate_campaign_trace_index(trace_index)
        for execution in execution_records:
            self._validate_validator_execution_record(execution)

    def load_telemetry(self, record_digest: str) -> AttemptTelemetry:
        """Load and strictly parse one runtime telemetry envelope."""

        record = self.ledger.get_record(record_digest)
        if record.kind != TELEMETRY_RECORD_TYPE:
            raise RuntimeReferenceError("record is not AttemptTelemetry")
        envelope = _exact_json_object(record.canonical_bytes)
        if set(envelope) != {"schema_version", "record_type", "telemetry"}:
            raise RuntimeReferenceError("invalid AttemptTelemetry envelope fields")
        if (
            type(envelope["schema_version"]) is not int
            or envelope["schema_version"] != SCHEMA_VERSION
            or envelope["record_type"] != TELEMETRY_RECORD_TYPE
        ):
            raise RuntimeReferenceError("invalid AttemptTelemetry envelope version/type")
        telemetry = AttemptTelemetry.from_dict(envelope["telemetry"])
        assert isinstance(telemetry, AttemptTelemetry)
        return telemetry

    def _execute_or_reuse(
        self,
        *,
        attempt: AttemptRecord,
        node_spec: NodeSpec,
        configuration: Mapping[str, Any],
        environment: Mapping[str, str],
        executor: Executor,
        telemetry: TelemetryContext,
        execution_sequence: int,
        cache_entry: _CacheEntry | None,
        started: float,
    ) -> AttemptRunResult:
        if cache_entry is not None:
            stdout = self.storage.get_quarantined(cache_entry.stdout_digest)
            stderr = self.storage.get_quarantined(cache_entry.stderr_digest)
            elapsed = max(0.0, self._monotonic() - started)
            result = ExecutionResult(
                exit_code=0,
                exit_status="cache_hit",
                stdout=stdout,
                stderr=stderr,
                wall_time_seconds=elapsed,
                timed_out=False,
                peak_memory_bytes=telemetry.peak_memory_bytes,
                isolation_backend="proofgraph-cache/1",
                output_paths=(),
            )
            captured = _CapturedExecution(
                result=result,
                stdout_digest=cache_entry.stdout_digest,
                stderr_digest=cache_entry.stderr_digest,
                output_digests=cache_entry.output_blob_digests,
            )
            return self._finalize_attempt(
                attempt=attempt,
                node_spec=node_spec,
                telemetry_context=telemetry,
                captured=captured,
                cache_hit=True,
                cache_entry=None,
            )

        try:
            request = self._build_execution_request(
                attempt,
                node_spec,
                configuration,
                environment,
                execution_sequence,
            )
            raw_result = executor.execute(request)
            if not isinstance(raw_result, ExecutionResult):
                raise TypeError("executor returned a non-ExecutionResult")
            self._validate_execution_result(raw_result)
        except Exception as exc:
            elapsed = max(0.0, self._monotonic() - started)
            raw_result = ExecutionResult(
                exit_code=None,
                exit_status="executor_crashed",
                stdout=b"",
                stderr=f"{type(exc).__name__}: {exc}".encode("utf-8", "replace"),
                wall_time_seconds=elapsed,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend="executor-exception/1",
                output_paths=(),
            )
            output_root = None
        else:
            output_root = request.output_directory
        captured = self._capture_execution(raw_result, output_root)
        return self._finalize_attempt(
            attempt=attempt,
            node_spec=node_spec,
            telemetry_context=telemetry,
            captured=captured,
            cache_hit=False,
            cache_entry=True if node_spec.deterministic else None,
        )

    def _finalize_attempt(
        self,
        *,
        attempt: AttemptRecord,
        node_spec: NodeSpec,
        telemetry_context: TelemetryContext,
        captured: _CapturedExecution,
        cache_hit: bool,
        cache_entry: bool | None,
    ) -> AttemptRunResult:
        result = captured.result
        peak_memory = (
            telemetry_context.peak_memory_bytes
            if result.peak_memory_bytes is None
            else result.peak_memory_bytes
        )
        telemetry = AttemptTelemetry(
            timestamp=self._timestamp(),
            attempt_id=attempt.attempt_id,
            campaign_id=attempt.campaign_id,
            campaign_spec_digest=attempt.campaign_spec_digest,
            problem_version=telemetry_context.problem_version,
            claim_digest=telemetry_context.claim_digest,
            domain_pack_and_version=node_spec.domain_pack_and_version,
            problem_features=telemetry_context.problem_features,
            problem_feature_extractor_digest=(
                telemetry_context.problem_feature_extractor_digest
            ),
            claim_features=telemetry_context.claim_features,
            claim_feature_extractor_digest=(
                telemetry_context.claim_feature_extractor_digest
            ),
            representation_ids=telemetry_context.representation_ids,
            strategy_id=telemetry_context.strategy_id,
            scheduler_policy_digest=telemetry_context.scheduler_policy_digest,
            candidate_action_digests=telemetry_context.candidate_action_digests,
            selected_action_digest=telemetry_context.selected_action_digest,
            selection_probability=telemetry_context.selection_probability,
            budget_state_before=telemetry_context.budget_state_before,
            budget_state_after=telemetry_context.budget_state_after,
            node_spec_digest=attempt.node_spec_digest,
            tool_and_model_versions=telemetry_context.tool_and_model_versions,
            validator_digest=telemetry_context.validator_digest,
            random_seed=telemetry_context.random_seed,
            input_digests=attempt.input_artifact_digests,
            output_digests=captured.output_digests,
            outcome=result.exit_status,
            diagnostic_class=telemetry_context.diagnostic_class,
            diagnostic_classifier_digest=(
                telemetry_context.diagnostic_classifier_digest
            ),
            raw_diagnostic_digest=captured.stderr_digest,
            coverage_delta=telemetry_context.coverage_delta,
            reused_artifacts=telemetry_context.reused_artifacts,
            human_interventions=telemetry_context.human_interventions,
            token_cost=telemetry_context.token_cost,
            compute_cost=telemetry_context.compute_cost,
            wall_time=result.wall_time_seconds,
            peak_memory=peak_memory,
        )
        preceding_events = self._model_events(attempt.attempt_id)
        self._validate_attempt_timestamp(
            attempt,
            telemetry.timestamp,
            preceding_events=preceding_events,
            description="AttemptTelemetry.timestamp",
        )
        telemetry_record_digest = self._persist_telemetry(telemetry)
        event_type = "cache_hit" if cache_hit else result.exit_status
        terminal = self._append_event(
            attempt.attempt_id,
            event_type,
            exit_status=result.exit_status,
            output_blob_digests=captured.output_digests,
            diagnostic_blob_digests=(
                captured.stdout_digest,
                captured.stderr_digest,
            ),
            resource_usage={
                "cache_hit": cache_hit,
                "exit_code": result.exit_code,
                "isolation_backend": result.isolation_backend,
                "peak_memory_bytes": peak_memory,
                "telemetry_record_digest": telemetry_record_digest,
                "timed_out": result.timed_out,
                "wall_time_seconds": result.wall_time_seconds,
            },
            _not_before_timestamps=(telemetry.timestamp,),
        )
        if cache_entry and result.exit_status == "succeeded":
            self._append_cache_entry(
                attempt,
                terminal,
                captured,
            )
        return AttemptRunResult(
            attempt=attempt,
            execution=result,
            terminal_event=terminal,
            telemetry=telemetry,
            telemetry_record_digest=telemetry_record_digest,
            quarantined_stdout_digest=captured.stdout_digest,
            quarantined_stderr_digest=captured.stderr_digest,
            quarantined_output_digests=captured.output_digests,
            cache_hit=cache_hit,
        )

    def _capture_execution(
        self, result: ExecutionResult, output_root: Path | None
    ) -> _CapturedExecution:
        output_digests: list[str] = []
        stderr = result.stderr
        status = result.exit_status
        resolved_root = (
            None if output_root is None else output_root.resolve(strict=True)
        )
        for path in sorted(result.output_paths, key=lambda item: str(item)):
            try:
                metadata = path.lstat()
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                    raise IntegrityError("executor output is not a regular non-symlink file")
                if resolved_root is None:
                    raise IntegrityError("executor outputs have no declared output root")
                resolved = path.resolve(strict=True)
                resolved.relative_to(resolved_root)
                output_digests.append(
                    self.storage.quarantine_bytes(
                        resolved.read_bytes(),
                        reason="raw executor output awaiting explicit Artifact import",
                    )
                )
            except Exception as exc:
                status = "invalid_output"
                stderr += f"\ninvalid output {path}: {exc}".encode("utf-8", "replace")
        if status != result.exit_status or stderr != result.stderr:
            result = replace(result, exit_status=status, stderr=stderr)
        stdout_digest = self.storage.quarantine_bytes(
            result.stdout, reason="raw executor stdout"
        )
        stderr_digest = self.storage.quarantine_bytes(
            result.stderr, reason="raw executor stderr"
        )
        return _CapturedExecution(
            result=result,
            stdout_digest=stdout_digest,
            stderr_digest=stderr_digest,
            output_digests=tuple(output_digests),
        )

    def _build_execution_request(
        self,
        attempt: AttemptRecord,
        node_spec: NodeSpec,
        configuration: Mapping[str, Any],
        environment: Mapping[str, str],
        execution_sequence: int,
    ) -> ExecutionRequest:
        command_value = configuration["command"]
        command = tuple(command_value)
        execution_root = self.layout.runs / attempt.attempt_id / f"execution-{execution_sequence}"
        try:
            execution_root.mkdir(parents=True, exist_ok=False)
        except FileExistsError as exc:
            raise AttemptStateError(
                f"refusing to overwrite prior execution directory {execution_root}"
            ) from exc
        working = execution_root / "work"
        output = execution_root / "output"
        inputs = execution_root / "inputs"
        working.mkdir()
        output.mkdir()
        inputs.mkdir()
        input_paths: list[Path] = []
        validator_execution = configuration.get("validator_execution")
        if validator_execution is not None:
            if not isinstance(validator_execution, Mapping):
                raise SchemaError("validator_execution configuration must be an object")
            raw_bindings = validator_execution.get("input_bindings")
            if not isinstance(raw_bindings, (list, tuple)):
                raise SchemaError(
                    "validator_execution.input_bindings must be an array"
                )
            for raw_binding in raw_bindings:
                if not isinstance(raw_binding, Mapping):
                    raise SchemaError("validator input binding must be an object")
                binding = ValidatorInputBinding.from_dict(raw_binding)
                assert isinstance(binding, ValidatorInputBinding)
                payload = (
                    self.storage.get(binding.blob_digest)
                    if binding.storage_class is ValidatorStorageClass.ORDINARY
                    else self.storage.get_quarantined(binding.blob_digest)
                )
                destination = working / binding.relative_path
                destination.parent.mkdir(parents=True, exist_ok=True)
                with destination.open("xb") as stream:
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                input_paths.append(destination)
        for index, artifact_digest in enumerate(attempt.input_artifact_digests):
            artifact = self._load_artifact(artifact_digest)
            payload = self.storage.get(artifact.payload_digest)
            destination = inputs / f"{index:04d}-{artifact.payload_digest[7:]}.bin"
            with destination.open("xb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            input_paths.append(destination)

        limits = node_spec.resource_limits
        timeout = self._optional_number(limits, "wall_seconds")
        memory = self._optional_integer(limits, "memory_bytes")
        process_limit = self._optional_integer(limits, "process_limit")
        network_mode = node_spec.network_policy.get("mode")
        if network_mode in {"forbidden", "disabled"}:
            network_policy = "disabled"
        elif network_mode == "enabled":
            network_policy = "enabled"
        else:
            raise SchemaError("NodeSpec.network_policy.mode is not executable")
        return ExecutionRequest(
            attempt_id=attempt.attempt_id,
            node_spec_digest=attempt.node_spec_digest,
            command=command,
            input_paths=tuple(input_paths),
            output_directory=output,
            working_directory=working,
            environment=environment,
            timeout_seconds=timeout,
            memory_bytes=memory,
            process_limit=process_limit,
            network_policy=network_policy,
        )

    def _append_event(
        self,
        attempt_id: str,
        event_type: str,
        *,
        exit_status: str | None = None,
        output_blob_digests: tuple[str, ...] | None = None,
        diagnostic_blob_digests: tuple[str, ...] | None = None,
        imported_artifact_digests: tuple[str, ...] | None = None,
        resource_usage: Mapping[str, Any] | None = None,
        _not_before_timestamps: tuple[str, ...] = (),
    ) -> AttemptEvent:
        attempt = self._load_attempt(attempt_id)
        preceding_events = self._model_events(attempt_id)
        sequence = len(preceding_events)
        event = AttemptEvent(
            attempt_id=attempt_id,
            sequence_number=sequence,
            event_type=event_type,
            timestamp=self._timestamp(),
            exit_status=exit_status,
            output_blob_digests=output_blob_digests,
            diagnostic_blob_digests=diagnostic_blob_digests,
            imported_artifact_digests=imported_artifact_digests,
            resource_usage=resource_usage,
        ).with_digest()
        self._validate_attempt_timestamp(
            attempt,
            event.timestamp,
            preceding_events=preceding_events,
            description="AttemptEvent.timestamp",
        )
        if not isinstance(_not_before_timestamps, tuple) or any(
            not isinstance(value, str) for value in _not_before_timestamps
        ):
            raise TypeError("_not_before_timestamps must be a tuple of timestamps")
        if any(
            _timestamp_precedes(event.timestamp, lower_bound)
            for lower_bound in _not_before_timestamps
        ):
            raise RuntimeReferenceError(
                "terminal AttemptEvent.timestamp predates its AttemptTelemetry"
            )
        payload = canonical_json_bytes(event.to_dict())
        self.storage.put_bytes(payload)
        self.ledger.append_event(
            attempt_id,
            sequence,
            event_type,
            payload,
            expected_id=event.digest,
        )
        return event

    def _persist_digestless(self, record_type: str, payload: bytes) -> str:
        envelope_digest = self.storage.put_bytes(payload)
        record = self.ledger.append_record(
            record_type,
            payload,
            expected_id=envelope_digest,
        )
        if record.content_id != envelope_digest:
            raise RuntimeWorkspaceError("digestless record identity mismatch")
        return record.content_id

    def _persist_schema_record(
        self,
        record_type: str,
        payload: bytes,
        *,
        identity_field: str,
        expected_id: str,
    ):
        envelope_digest = self.storage.put_bytes(payload)
        record = self.ledger.append_record(
            record_type,
            payload,
            identity_field=identity_field,
            expected_id=expected_id,
        )
        if record.envelope_digest != envelope_digest:
            raise RuntimeWorkspaceError("schema record envelope digest mismatch")
        return record

    def _persist_telemetry(self, telemetry: AttemptTelemetry) -> str:
        envelope = canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "record_type": TELEMETRY_RECORD_TYPE,
                "telemetry": telemetry.to_dict(),
            }
        )
        return self._persist_digestless(TELEMETRY_RECORD_TYPE, envelope)

    def _load_attempt(self, attempt_id: str) -> AttemptRecord:
        try:
            indexed = self.ledger.get_attempt(attempt_id)
            self.storage.get(indexed.record.envelope_digest)
            attempt = AttemptRecord.from_dict(
                _exact_json_object(indexed.record.canonical_bytes)
            )
        except Exception as exc:
            if isinstance(exc, RuntimeWorkspaceError):
                raise
            raise RuntimeReferenceError(f"invalid or missing attempt {attempt_id!r}") from exc
        assert isinstance(attempt, AttemptRecord)
        return attempt

    def _load_node_spec(self, digest: str) -> NodeSpec:
        record = self._load_record(digest, NODE_SPEC_RECORD_TYPE)
        try:
            node = NodeSpec.from_dict(_exact_json_object(record.canonical_bytes))
        except Exception as exc:
            raise RuntimeReferenceError("invalid persisted NodeSpec") from exc
        assert isinstance(node, NodeSpec)
        return node

    def _load_mapping_record(self, digest: str, record_type: str) -> FrozenDict:
        record = self._load_record(digest, record_type)
        try:
            payload_field = _RUNTIME_MAPPING_PAYLOAD_FIELDS[record_type]
            decoded = _exact_json_object(record.canonical_bytes)
            if set(decoded) != {"schema_version", "record_type", payload_field}:
                raise SchemaError(f"invalid {record_type} envelope fields")
            if (
                type(decoded["schema_version"]) is not int
                or decoded["schema_version"] != SCHEMA_VERSION
                or decoded["record_type"] != record_type
            ):
                raise SchemaError(f"invalid {record_type} envelope version/type")
            raw_payload = decoded[payload_field]
            if record_type == CONFIGURATION_RECORD_TYPE:
                normalized = self._validate_configuration(raw_payload)
            else:
                normalized = self._validate_environment(raw_payload)
            frozen = freeze_json(normalized)
            assert isinstance(frozen, FrozenDict)
            return frozen
        except Exception as exc:
            if isinstance(exc, RuntimeReferenceError):
                raise
            raise RuntimeReferenceError(
                f"invalid persisted {record_type} envelope"
            ) from exc

    def _load_record(self, digest: str, record_type: str):
        try:
            record = self.ledger.get_record(digest)
            if record.kind != record_type:
                raise RuntimeReferenceError(
                    f"record {digest} is {record.kind}, expected {record_type}"
                )
            if self.storage.get(record.envelope_digest) != record.canonical_bytes:
                raise RuntimeReferenceError(f"CAS mirror differs for {digest}")
            return record
        except Exception as exc:
            if isinstance(exc, RuntimeWorkspaceError):
                raise
            raise RuntimeReferenceError(
                f"missing or invalid {record_type} record {digest}"
            ) from exc

    def _parse_typed_record(
        self,
        indexed: CanonicalRecord,
        record_type: type[_TypedRecordT],
    ) -> _TypedRecordT:
        """Reparse one known ledger kind with no ambient type discovery."""

        kind = typed_record_kind(record_type)
        identity_field = record_type.IDENTITY_FIELD
        try:
            if indexed.kind != kind:
                raise RuntimeReferenceError(
                    f"record {indexed.content_id} is {indexed.kind}, expected {kind}"
                )
            if indexed.identity_field != identity_field:
                raise RuntimeReferenceError(
                    f"{kind} ledger identity-field metadata is not exact"
                )
            mirrored = self.storage.get(indexed.envelope_digest)
            if mirrored != indexed.canonical_bytes:
                raise RuntimeReferenceError(
                    f"CAS mirror differs for typed record {indexed.content_id}"
                )
            decoded = _exact_json_object(indexed.canonical_bytes)
            parsed = record_type.from_dict(decoded)
            if type(parsed) is not record_type:
                raise RuntimeReferenceError(f"{kind} selected a non-exact parser")
            if canonical_json_bytes(parsed.to_dict()) != indexed.canonical_bytes:
                raise RuntimeReferenceError(f"{kind} strict round-trip changed bytes")
            if identity_field is None:
                if (
                    indexed.content_id != indexed.envelope_digest
                    or sha256_digest(indexed.canonical_bytes) != indexed.content_id
                ):
                    raise RuntimeReferenceError(
                        f"digestless {kind} envelope identity is inconsistent"
                    )
            else:
                parsed.require_valid_digest()
                if getattr(parsed, identity_field) != indexed.content_id:
                    raise RuntimeReferenceError(
                        f"{kind} embedded identity differs from ledger lookup ID"
                    )
            if record_type is Artifact:
                artifact = cast(Artifact, parsed)
                self.storage.get(artifact.payload_digest)
        except Exception as exc:
            if isinstance(exc, RuntimeReferenceError):
                raise
            raise RuntimeReferenceError(
                f"invalid persisted {kind} record {indexed.content_id}"
            ) from exc
        return cast(_TypedRecordT, parsed)

    def _validate_campaign_activation_record(
        self, activation: CampaignActivationRecord
    ) -> None:
        """Recompute and resolve every edge in one campaign activation chain."""

        try:
            campaign = cast(
                CampaignSpec,
                self.load_typed_record(
                    activation.campaign_spec_digest,
                    expected_type=CampaignSpec,
                ),
            )
            manifest = cast(
                ProblemManifest,
                self.load_typed_record(
                    activation.problem_manifest_digest,
                    expected_type=ProblemManifest,
                ),
            )
            approval = cast(
                SemanticLockApproval,
                self.load_typed_record(
                    activation.semantic_approval_digest,
                    expected_type=SemanticLockApproval,
                ),
            )
            baseline_policy = cast(
                AcceptancePolicy,
                self.load_typed_record(
                    manifest.acceptance_policy_digest,
                    expected_type=AcceptancePolicy,
                ),
            )
            campaign_policy = cast(
                AcceptancePolicy,
                self.load_typed_record(
                    activation.acceptance_policy_digest,
                    expected_type=AcceptancePolicy,
                ),
            )
            registry = cast(
                ValidatorRegistry,
                self.load_typed_record(
                    activation.validator_registry_digest,
                    expected_type=ValidatorRegistry,
                ),
            )
            comparison = cast(
                PolicyComparisonRecord,
                self.load_typed_record(
                    activation.policy_comparison_digest,
                    expected_type=PolicyComparisonRecord,
                ),
            )

            if (
                manifest.id != approval.problem_id
                or manifest.version != approval.problem_version
                or campaign.problem_version != manifest.version
            ):
                raise RuntimeReferenceError(
                    "campaign activation problem identity/version chain differs"
                )
            if (
                manifest.formal_target.get("specification_hash")
                != approval.semantic_fingerprint
                or campaign.knowledge_snapshot.get("semantic_fingerprint")
                != approval.semantic_fingerprint
            ):
                raise RuntimeReferenceError(
                    "campaign activation semantic fingerprint chain differs"
                )
            if (
                campaign.human_approval_policy.get("approval_digest")
                != approval.digest
            ):
                raise RuntimeReferenceError(
                    "campaign activation approval reference differs"
                )
            if (
                approval.acceptance_policy_digest != baseline_policy.digest
                or manifest.acceptance_policy_digest != baseline_policy.digest
                or campaign.acceptance_policy_digest != campaign_policy.digest
                or activation.acceptance_policy_digest != campaign_policy.digest
            ):
                raise RuntimeReferenceError(
                    "campaign activation acceptance-policy chain differs"
                )
            if (
                approval.validator_registry_digest != registry.digest
                or baseline_policy.validator_registry_digest != registry.digest
                or campaign_policy.validator_registry_digest != registry.digest
                or activation.validator_registry_digest != registry.digest
            ):
                raise RuntimeReferenceError(
                    "campaign activation validator-registry chain differs"
                )

            expected_comparison = compare_acceptance_policies(
                baseline_policy, campaign_policy
            )
            if comparison != expected_comparison:
                raise RuntimeReferenceError(
                    "campaign activation policy comparison was not exactly recomputed"
                )
            if comparison.comparison not in (
                PolicyComparison.EQUAL,
                PolicyComparison.STRONGER,
            ):
                raise RuntimeReferenceError(
                    "campaign activation policy is weaker or incompatible"
                )

            activated_at = datetime.fromisoformat(
                activation.activated_at.removesuffix("Z") + "+00:00"
            )
            approved_at = datetime.fromisoformat(
                approval.approved_at.removesuffix("Z") + "+00:00"
            )
            if activated_at < approved_at:
                raise RuntimeReferenceError(
                    "campaign activation predates semantic approval"
                )
        except Exception as exc:
            if isinstance(exc, RuntimeReferenceError):
                raise
            raise RuntimeReferenceError(
                f"invalid CampaignActivationRecord reference chain {activation.digest}"
            ) from exc

    def _validate_campaign_trace_index(self, trace: CampaignTraceIndex) -> None:
        """Resolve every explicit trace reference and its campaign approval chain."""

        try:
            campaign = cast(
                CampaignSpec,
                self.load_typed_record(
                    trace.campaign_spec_digest, expected_type=CampaignSpec
                ),
            )
            approval = cast(
                SemanticLockApproval,
                self.load_typed_record(
                    trace.semantic_approval_digest,
                    expected_type=SemanticLockApproval,
                ),
            )
            if campaign.problem_version != approval.problem_version:
                raise RuntimeReferenceError(
                    "CampaignTraceIndex campaign and approval problem versions differ"
                )
            declared_approval = campaign.human_approval_policy.get("approval_digest")
            if declared_approval != trace.semantic_approval_digest:
                raise RuntimeReferenceError(
                    "CampaignSpec human approval binding differs from trace index"
                )
            semantic_fingerprint = campaign.knowledge_snapshot.get(
                "semantic_fingerprint"
            )
            if semantic_fingerprint != approval.semantic_fingerprint:
                raise RuntimeReferenceError(
                    "CampaignSpec knowledge snapshot differs from semantic approval"
                )

            referenced_ids: set[str] = set()
            referenced_records: dict[str, StrictModel] = {}
            for reference in trace.record_refs:
                if reference.kind == "CampaignTraceIndex":
                    raise RuntimeReferenceError(
                        "CampaignTraceIndex record_refs cannot contain another "
                        "CampaignTraceIndex"
                    )
                if reference.record_id in referenced_ids:
                    raise RuntimeReferenceError(
                        "CampaignTraceIndex record IDs must not be repeated"
                    )
                referenced_ids.add(reference.record_id)
                indexed = self.ledger.get_record(reference.record_id)
                if (
                    indexed.kind != reference.kind
                    or indexed.envelope_digest != reference.envelope_digest
                ):
                    raise RuntimeReferenceError(
                        f"CampaignTraceIndex record reference {reference.label!r} drifted"
                    )
                referenced_type = _TYPED_RECORD_TYPES.get(reference.kind)
                if referenced_type is None:
                    raise RuntimeReferenceError(
                        "CampaignTraceIndex may reference only registered typed records"
                    )
                referenced_records[reference.record_id] = self._parse_typed_record(
                    indexed, referenced_type
                )

            activation_refs = tuple(
                reference
                for reference in trace.record_refs
                if reference.kind == "CampaignActivationRecord"
            )
            if len(activation_refs) != 1:
                raise RuntimeReferenceError(
                    "CampaignTraceIndex must name exactly one "
                    "CampaignActivationRecord"
                )
            activation = cast(
                CampaignActivationRecord,
                self.load_typed_record(
                    activation_refs[0].record_id,
                    expected_type=CampaignActivationRecord,
                ),
            )
            if (
                activation.campaign_spec_digest != trace.campaign_spec_digest
                or activation.semantic_approval_digest
                != trace.semantic_approval_digest
            ):
                raise RuntimeReferenceError(
                    "CampaignTraceIndex activation differs from campaign/approval roots"
                )
            if _timestamp_precedes(trace.created_at, activation.activated_at):
                raise RuntimeReferenceError(
                    "CampaignTraceIndex.created_at predates campaign activation"
                )
            for referenced in referenced_records.values():
                for timestamp_field in (
                    "approved_at",
                    "activated_at",
                    "timestamp",
                    "created_at",
                ):
                    referenced_timestamp = getattr(
                        referenced, timestamp_field, None
                    )
                    if isinstance(referenced_timestamp, str) and _timestamp_precedes(
                        trace.created_at, referenced_timestamp
                    ):
                        raise RuntimeReferenceError(
                            "CampaignTraceIndex.created_at predates a referenced "
                            f"{type(referenced).__name__}.{timestamp_field}"
                        )

            required_records = {
                (trace.campaign_spec_digest, "CampaignSpec"),
                (trace.semantic_approval_digest, "SemanticLockApproval"),
                (activation.digest, "CampaignActivationRecord"),
                (activation.problem_manifest_digest, "ProblemManifest"),
                (activation.acceptance_policy_digest, "AcceptancePolicy"),
                (approval.acceptance_policy_digest, "AcceptancePolicy"),
                (activation.validator_registry_digest, "ValidatorRegistry"),
                (activation.policy_comparison_digest, "PolicyComparisonRecord"),
            }
            for required_id, required_kind in required_records:
                matches = tuple(
                    reference
                    for reference in trace.record_refs
                    if reference.record_id == required_id
                    and reference.kind == required_kind
                )
                if len(matches) != 1:
                    raise RuntimeReferenceError(
                        "CampaignTraceIndex omits or duplicates an activation-chain "
                        "record"
                    )

            manifest_refs = tuple(
                reference
                for reference in trace.record_refs
                if reference.kind == "ProblemManifest"
            )
            if len(manifest_refs) != 1:
                raise RuntimeReferenceError(
                    "CampaignTraceIndex must name exactly one ProblemManifest"
                )
            manifest = cast(
                ProblemManifest,
                self.load_typed_record(
                    manifest_refs[0].record_id,
                    expected_type=ProblemManifest,
                ),
            )
            if (
                manifest_refs[0].record_id != activation.problem_manifest_digest
                or manifest.id != approval.problem_id
                or manifest.version != campaign.problem_version
                or manifest.acceptance_policy_digest
                != approval.acceptance_policy_digest
            ):
                raise RuntimeReferenceError(
                    "CampaignTraceIndex manifest differs from campaign/approval bindings"
                )

            for indexed_attempt in self.ledger.attempts():
                attempt = self._load_attempt(indexed_attempt.attempt_id)
                if (
                    attempt.campaign_spec_digest == trace.campaign_spec_digest
                    and attempt.campaign_activation_digest != activation.digest
                ):
                    raise RuntimeReferenceError(
                        "CampaignTraceIndex campaign attempts do not share its exact "
                        "activation"
                    )

            root_claim_digest = validate_digest(
                campaign.root_claim.get("claim_digest")  # type: ignore[arg-type]
            )
            root_matches = tuple(
                reference
                for reference in trace.record_refs
                if reference.record_id == root_claim_digest
                and reference.kind == "Claim"
            )
            if len(root_matches) != 1:
                raise RuntimeReferenceError(
                    "CampaignTraceIndex omits or duplicates CampaignSpec root claim"
                )
            root_claim = cast(
                Claim,
                self.load_typed_record(root_claim_digest, expected_type=Claim),
            )
            if root_claim.problem_version != campaign.problem_version:
                raise RuntimeReferenceError(
                    "CampaignTraceIndex root claim and campaign versions differ"
                )

            for reference in trace.blob_refs:
                self.storage.get(reference.digest)
        except Exception as exc:
            if isinstance(exc, RuntimeReferenceError):
                raise
            raise RuntimeReferenceError(
                f"invalid CampaignTraceIndex reference graph {trace.digest}"
            ) from exc

    def _load_artifact(self, artifact_digest: str) -> Artifact:
        record = self._load_record(artifact_digest, ARTIFACT_RECORD_TYPE)
        try:
            artifact = Artifact.from_dict(_exact_json_object(record.canonical_bytes))
            assert isinstance(artifact, Artifact)
            if artifact.artifact_digest != artifact_digest:
                raise RuntimeReferenceError("Artifact identity differs from lookup digest")
            self.storage.get(artifact.payload_digest)
        except Exception as exc:
            if isinstance(exc, RuntimeWorkspaceError):
                raise
            raise RuntimeReferenceError(
                f"invalid Artifact reference {artifact_digest}"
            ) from exc
        return artifact

    @staticmethod
    def _validator_entry(
        registry: ValidatorRegistry, capability: str
    ) -> ValidatorEntry:
        matches = tuple(
            entry
            for entry in registry.validator_entries
            if entry.capability == capability
        )
        if len(matches) != 1:
            raise ValidationExecutionError(
                "validator capability must resolve to exactly one registry entry"
            )
        return matches[0]

    def _validate_validator_workflow(
        self,
        workflow: ValidatorWorkflowSpec,
        *,
        entry: ValidatorEntry | None = None,
    ) -> tuple[ValidatorCommandSpec, ...]:
        workflow.require_valid_digest()
        if entry is not None and (
            workflow.digest != entry.implementation_digest
            or workflow.validator_digest != entry.validator_digest
            or workflow.toolchain_digest != entry.toolchain_digest
        ):
            raise ValidationExecutionError(
                "validator workflow does not exactly realize its registry entry"
            )
        specs = tuple(
            cast(
                ValidatorCommandSpec,
                self.load_typed_record(
                    digest, expected_type=ValidatorCommandSpec
                ),
            )
            for digest in workflow.command_spec_digests
        )
        stages = tuple(spec.stage for spec in specs)
        if len(stages) != len(set(stages)):
            raise ValidationExecutionError(
                "validator workflow stage names must be unique"
            )
        positions = {stage: index for index, stage in enumerate(stages)}
        for index, spec in enumerate(specs):
            for upstream in spec.required_upstream_bindings.values():
                if upstream.stage not in positions:
                    raise ValidationExecutionError(
                        "validator command requires a stage outside its workflow"
                    )
                if positions[upstream.stage] >= index:
                    raise ValidationExecutionError(
                        "validator workflow command order is not topological"
                    )
        dependencies = {
            spec.stage: {
                binding.stage
                for binding in spec.required_upstream_bindings.values()
            }
            for spec in specs
        }
        ancestors: set[str] = set()
        frontier = list(dependencies[specs[-1].stage])
        while frontier:
            stage = frontier.pop()
            if stage in ancestors:
                continue
            ancestors.add(stage)
            frontier.extend(dependencies[stage] - ancestors)
        if ancestors != set(stages[:-1]):
            raise ValidationExecutionError(
                "every non-final validator stage must feed the final artifact_binding stage"
            )
        if specs[-1].stage != "artifact_binding":
            raise ValidationExecutionError(
                "validator workflow final stage must be artifact_binding"
            )
        if specs[-1].result_protocol is ValidatorResultProtocol.OPAQUE_SUCCESS:
            raise ValidationExecutionError(
                "validator workflow final stage cannot use opaque-success/1"
            )
        if entry is not None and entry.supported_trust_classification in {
            TrustClassification.LEAN_NATIVE_VERIFIED,
            TrustClassification.LEAN_KERNEL_VERIFIED,
        }:
            lean_builds = tuple(spec for spec in specs if spec.stage == "lean_build")
            if (
                len(lean_builds) != 1
                or lean_builds[0].executable_alias != "lean"
                or "lean_build" not in ancestors
            ):
                raise ValidationExecutionError(
                    "Lean trust requires one pinned direct lean_build transitively consumed by artifact_binding"
                )
        return specs

    def _validate_validator_input_bindings(
        self,
        spec: ValidatorCommandSpec,
        artifact: Artifact,
        bindings: tuple[ValidatorInputBinding, ...],
    ) -> Mapping[tuple[ValidatorStorageClass, str], bytes]:
        roles = tuple(binding.role for binding in bindings)
        if roles != tuple(sorted(spec.input_layout)):
            raise ValidationExecutionError(
                "validator input bindings do not exactly match sorted input layout roles"
            )
        by_role = {binding.role: binding for binding in bindings}
        artifact_record = self._load_record(
            artifact.artifact_digest, ARTIFACT_RECORD_TYPE
        )
        resolved: dict[tuple[ValidatorStorageClass, str], bytes] = {}
        for role in roles:
            binding = by_role[role]
            if binding.relative_path != spec.input_layout[role]:
                raise ValidationExecutionError(
                    f"validator input path differs for role {role!r}"
                )
            if role in spec.fixed_input_digests:
                if (
                    binding.blob_digest != spec.fixed_input_digests[role]
                    or binding.storage_class is not ValidatorStorageClass.ORDINARY
                ):
                    raise ValidationExecutionError(
                        f"fixed validator input {role!r} was substituted"
                    )
            elif role in spec.required_upstream_bindings:
                if binding.storage_class is not ValidatorStorageClass.QUARANTINE:
                    raise ValidationExecutionError(
                        "upstream validator channels must come from quarantine"
                    )
            elif role not in spec.dynamic_input_roles:
                raise ValidationExecutionError(
                    f"validator input role {role!r} has no declared source"
                )
            if role == "artifact_envelope" and (
                binding.storage_class is not ValidatorStorageClass.ORDINARY
                or binding.blob_digest != artifact_record.envelope_digest
            ):
                raise ValidationExecutionError(
                    "artifact_envelope does not bind exact canonical Artifact bytes"
                )
            if role == "artifact_payload" and (
                binding.storage_class is not ValidatorStorageClass.ORDINARY
                or binding.blob_digest != artifact.payload_digest
            ):
                raise ValidationExecutionError(
                    "artifact_payload does not bind exact Artifact payload bytes"
                )
            try:
                payload = (
                    self.storage.get(binding.blob_digest)
                    if binding.storage_class is ValidatorStorageClass.ORDINARY
                    else self.storage.get_quarantined(binding.blob_digest)
                )
            except Exception as exc:
                raise ValidationExecutionError(
                    f"validator input {role!r} is missing or corrupt"
                ) from exc
            if sha256_digest(payload) != binding.blob_digest:
                raise ValidationExecutionError(
                    f"validator input {role!r} digest is inconsistent"
                )
            resolved[(binding.storage_class, binding.blob_digest)] = payload
        return MappingProxyType(resolved)

    def _stage_result(
        self,
        run: AttemptRunResult,
        spec: ValidatorCommandSpec,
    ) -> tuple[str, bytes]:
        if spec.result_channel is not ValidatorResultChannel.OUTPUT and (
            run.quarantined_output_digests
        ):
            raise ValidationExecutionError(
                "stdout/stderr result stages must not emit undeclared output blobs"
            )
        if spec.result_channel is ValidatorResultChannel.STDOUT:
            digest = run.quarantined_stdout_digest
        elif spec.result_channel is ValidatorResultChannel.STDERR:
            digest = run.quarantined_stderr_digest
        else:
            if len(run.quarantined_output_digests) != 1:
                raise ValidationExecutionError(
                    "result_channel=output requires exactly one output blob"
                )
            digest = run.quarantined_output_digests[0]
        try:
            payload = self.storage.get_quarantined(digest)
        except Exception as exc:
            raise ValidationExecutionError(
                "validator result blob is missing or corrupt"
            ) from exc
        return digest, payload

    @staticmethod
    def _validate_stage_exit(
        run: AttemptRunResult,
        spec: ValidatorCommandSpec,
    ) -> None:
        expected_status = "succeeded" if spec.expected_exit_code == 0 else "failed"
        if (
            run.cache_hit
            or run.execution.timed_out
            or run.execution.exit_code != spec.expected_exit_code
            or run.execution.exit_status != expected_status
            or run.execution.isolation_backend != LocalExecutor.isolation_backend
            or run.terminal_event.event_type != expected_status
            or run.terminal_event.exit_status != expected_status
        ):
            raise ValidationExecutionError(
                "validator stage terminal facts differ from its command spec"
            )

    def _validator_execution_evidence(
        self, execution: ValidatorExecutionRecord
    ) -> _ValidatorExecutionEvidence:
        execution.require_valid_digest()
        validation = cast(
            ValidationRecord,
            self.load_typed_record(
                execution.validation_record_digest,
                expected_type=ValidationRecord,
            ),
        )
        artifact = cast(
            Artifact,
            self.load_typed_record(
                execution.artifact_digest, expected_type=Artifact
            ),
        )
        policy = cast(
            AcceptancePolicy,
            self.load_typed_record(
                execution.acceptance_policy_digest,
                expected_type=AcceptancePolicy,
            ),
        )
        registry = cast(
            ValidatorRegistry,
            self.load_typed_record(
                execution.validator_registry_digest,
                expected_type=ValidatorRegistry,
            ),
        )
        if policy.validator_registry_digest != registry.digest:
            raise ValidationExecutionError(
                "validator execution policy/registry binding is inconsistent"
            )
        entry = self._validator_entry(registry, execution.capability)
        workflow = cast(
            ValidatorWorkflowSpec,
            self.load_typed_record(
                execution.workflow_spec_digest,
                expected_type=ValidatorWorkflowSpec,
            ),
        )
        specs = self._validate_validator_workflow(workflow, entry=entry)
        matches = tuple(spec for spec in specs if spec.stage == execution.stage)
        if len(matches) != 1:
            raise ValidationExecutionError(
                "validator execution stage does not uniquely resolve"
            )
        spec = matches[0]
        expected = {
            "artifact_digest": artifact.artifact_digest,
            "acceptance_policy_digest": policy.digest,
            "validator_registry_digest": registry.digest,
            "validator_digest": entry.validator_digest,
            "validator_implementation_digest": entry.implementation_digest,
            "validator_toolchain_digest": entry.toolchain_digest,
            "workflow_spec_digest": workflow.digest,
            "command_spec_digest": spec.digest,
            "stage_implementation_digest": spec.stage_implementation_digest,
            "stage_toolchain_digest": spec.stage_toolchain_digest,
            "executable_alias": spec.executable_alias,
            "executable_digest": spec.executable_digest,
        }
        for name, value in expected.items():
            if getattr(execution, name) != value:
                raise ValidationExecutionError(
                    f"ValidatorExecutionRecord.{name} is inconsistent"
                )
        if (
            validation.artifact_digest != artifact.artifact_digest
            or validation.acceptance_policy_digest != policy.digest
            or validation.validator_digest != entry.validator_digest
            or validation.toolchain_digest != entry.toolchain_digest
        ):
            raise ValidationExecutionError(
                "validator execution targets a differently bound ValidationRecord"
            )

        try:
            indexed_attempt = self.ledger.get_attempt(execution.attempt_id).record
            if (
                indexed_attempt.envelope_digest != execution.attempt_record_digest
                or self.storage.get(indexed_attempt.envelope_digest)
                != indexed_attempt.canonical_bytes
            ):
                raise ValidationExecutionError(
                    "validator attempt envelope binding is inconsistent"
                )
            attempt = AttemptRecord.from_dict(
                _exact_json_object(indexed_attempt.canonical_bytes)
            )
        except Exception as exc:
            if isinstance(exc, ValidationExecutionError):
                raise
            raise ValidationExecutionError(
                "validator execution has no exact AttemptRecord"
            ) from exc
        assert isinstance(attempt, AttemptRecord)
        if attempt.attempt_id != execution.attempt_id:
            raise ValidationExecutionError("validator attempt ID is inconsistent")
        required_parent_stages = {
            binding.stage
            for binding in spec.required_upstream_bindings.values()
        }
        expected_stage_order = tuple(
            candidate.stage
            for candidate in specs
            if candidate.stage in required_parent_stages
        )
        upstream_records = tuple(
            cast(
                ValidatorExecutionRecord,
                self.load_typed_record(
                    digest, expected_type=ValidatorExecutionRecord
                ),
            )
            for digest in execution.upstream_execution_digests
        )
        if (
            tuple(record.stage for record in upstream_records)
            != expected_stage_order
            or any(
                record.validation_record_digest
                != execution.validation_record_digest
                for record in upstream_records
            )
            or attempt.parent_attempt_ids
            != tuple(record.attempt_id for record in upstream_records)
        ):
            raise ValidationExecutionError(
                "validator receipt and AttemptRecord dependency DAG disagree"
            )
        activation = cast(
            CampaignActivationRecord,
            self.load_typed_record(
                attempt.campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        campaign = cast(
            CampaignSpec,
            self.load_typed_record(
                activation.campaign_spec_digest, expected_type=CampaignSpec
            ),
        )
        if (
            activation.acceptance_policy_digest != policy.digest
            or activation.validator_registry_digest != registry.digest
            or attempt.campaign_spec_digest != campaign.digest
            or attempt.campaign_id != campaign.campaign_id
            or attempt.input_artifact_digests != (artifact.artifact_digest,)
        ):
            raise ValidationExecutionError(
                "validator attempt does not belong to the exact activated campaign"
            )
        self._validate_attempt_schedule(attempt, activation)

        node_record = self._load_record(attempt.node_spec_digest, NODE_SPEC_RECORD_TYPE)
        configuration_record = self._load_record(
            attempt.configuration_digest, CONFIGURATION_RECORD_TYPE
        )
        environment_record = self._load_record(
            attempt.environment_digest, ENVIRONMENT_RECORD_TYPE
        )
        node, configuration, environment = (
            self._load_node_spec(attempt.node_spec_digest),
            self._load_mapping_record(
                attempt.configuration_digest, CONFIGURATION_RECORD_TYPE
            ),
            self._load_mapping_record(
                attempt.environment_digest, ENVIRONMENT_RECORD_TYPE
            ),
        )
        expected_node = NodeSpec(
            id=f"core.validator-stage:{entry.capability}:{spec.stage}",
            version="1",
            implementation_digest=spec.stage_implementation_digest,
            domain_pack_and_version=artifact.domain_pack_and_version,
            input_types=(artifact.kind,),
            output_types=(),
            deterministic=False,
            resource_limits={
                "wall_seconds": spec.resource_limits["timeout_seconds"],
                "memory_bytes": spec.resource_limits["memory_bytes"],
                "process_limit": spec.resource_limits["process_limit"],
            },
            network_policy=spec.network_policy,
            required_validation_capabilities=(entry.capability,),
            retry_policy={"max_attempts": 1},
            toolchain_digest=spec.stage_toolchain_digest,
        )
        if node != expected_node or environment != spec.environment:
            raise ValidationExecutionError(
                "validator NodeSpec or environment differs from command spec"
            )
        command = tuple(
            spec.input_layout[argument[1:-1]]
            if argument.startswith("{") and argument.endswith("}")
            else argument
            for argument in spec.argv_template
        )
        expected_configuration = {
            "command": list(command),
            "validator_execution": {
                "schema_version": SCHEMA_VERSION,
                "artifact_digest": artifact.artifact_digest,
                "capability": entry.capability,
                "workflow_spec_digest": workflow.digest,
                "command_spec_digest": spec.digest,
                "input_bindings": [
                    binding.to_dict() for binding in execution.input_bindings
                ],
                "resolved_executable_path": execution.resolved_executable_path,
                "executable_digest": execution.executable_digest,
                "executor_authority_digest": execution.executor_authority_digest,
            },
        }
        if canonical_json_bytes(configuration) != canonical_json_bytes(
            expected_configuration
        ):
            raise ValidationExecutionError(
                "validator RuntimeConfiguration is not exact"
            )
        if (
            execution.executor_authority_digest != LocalExecutor.authority_digest()
            or execution.executor_interface_version != LocalExecutor.interface_version
            or execution.isolation_backend != LocalExecutor.isolation_backend
        ):
            raise ValidationExecutionError(
                "validator receipt does not name the built-in executor authority"
            )
        try:
            executable_path = Path(
                execution.resolved_executable_path
            ).resolve(strict=True)
            executable_bytes = executable_path.read_bytes()
        except Exception as exc:
            raise ValidationExecutionError(
                "resolved validator executable is unavailable"
            ) from exc
        if (
            executable_path.as_posix() != execution.resolved_executable_path
            or sha256_digest(executable_bytes) != execution.executable_digest
        ):
            raise ValidationExecutionError(
                "resolved validator executable identity has changed"
            )

        input_bytes = self._validate_validator_input_bindings(
            spec, artifact, execution.input_bindings
        )
        indexed_events = self.ledger.events(attempt.attempt_id)
        modeled_events: list[AttemptEvent] = []
        event_bytes: dict[str, bytes] = {}
        for indexed_event in indexed_events:
            if (
                self.storage.get(indexed_event.record.envelope_digest)
                != indexed_event.record.canonical_bytes
            ):
                raise ValidationExecutionError(
                    "validator AttemptEvent CAS mirror is inconsistent"
                )
            modeled = AttemptEvent.from_dict(
                _exact_json_object(indexed_event.record.canonical_bytes)
            )
            assert isinstance(modeled, AttemptEvent)
            modeled_events.append(modeled)
            event_bytes[modeled.digest] = indexed_event.record.canonical_bytes
        terminals = tuple(
            event
            for event in modeled_events
            if event.event_type in _TERMINAL_EVENT_TYPES
        )
        expected_terminal_type = (
            "succeeded" if spec.expected_exit_code == 0 else "failed"
        )
        if (
            len(modeled_events) != 2
            or tuple(event.sequence_number for event in modeled_events) != (0, 1)
            or modeled_events[0].event_type != "started"
            or modeled_events[1].event_type != expected_terminal_type
        ):
            raise ValidationExecutionError(
                "validator execution must have the exact fresh started-to-terminal event stream"
            )
        for index, modeled_event in enumerate(modeled_events):
            self._validate_attempt_timestamp(
                attempt,
                modeled_event.timestamp,
                preceding_events=tuple(modeled_events[:index]),
                description="validator AttemptEvent.timestamp",
            )
        if len(terminals) != 1 or terminals[0].digest != execution.terminal_event_digest:
            raise ValidationExecutionError(
                "validator receipt does not bind the unique terminal event"
            )
        terminal = terminals[0]
        telemetry_digest = self._validate_terminal_event(terminal, attempt)
        telemetry = self.load_telemetry(telemetry_digest)
        self._validate_attempt_timestamp(
            attempt,
            telemetry.timestamp,
            preceding_events=tuple(modeled_events[:-1]),
            description="validator AttemptTelemetry.timestamp",
        )
        if _timestamp_precedes(terminal.timestamp, telemetry.timestamp):
            raise ValidationExecutionError(
                "validator terminal event predates its telemetry"
            )
        self._validate_attempt_timestamp(
            attempt,
            validation.timestamp,
            preceding_events=tuple(modeled_events),
            description="ValidationRecord.timestamp",
        )
        self._validate_attempt_timestamp(
            attempt,
            execution.timestamp,
            preceding_events=tuple(modeled_events),
            description="ValidatorExecutionRecord.timestamp",
        )
        if _timestamp_precedes(execution.timestamp, validation.timestamp) or any(
            _timestamp_precedes(execution.timestamp, upstream.timestamp)
            for upstream in upstream_records
        ):
            raise ValidationExecutionError(
                "validator execution receipt predates its validation or upstream receipt"
            )
        usage = terminal.resource_usage
        diagnostics = terminal.diagnostic_blob_digests
        assert usage is not None and diagnostics is not None
        expected_status = "succeeded" if spec.expected_exit_code == 0 else "failed"
        if (
            usage["cache_hit"] is not False
            or usage["timed_out"] is not False
            or usage["exit_code"] != spec.expected_exit_code
            or usage["isolation_backend"] != LocalExecutor.isolation_backend
            or terminal.event_type != expected_status
            or terminal.exit_status != expected_status
            or diagnostics != (execution.stdout_digest, execution.stderr_digest)
        ):
            raise ValidationExecutionError(
                "validator terminal facts do not match the command spec/receipt"
            )
        try:
            stdout = self.storage.get_quarantined(execution.stdout_digest)
            stderr = self.storage.get_quarantined(execution.stderr_digest)
        except Exception as exc:
            raise ValidationExecutionError(
                "validator stdout/stderr bytes are missing or corrupt"
            ) from exc
        outputs = terminal.output_blob_digests
        if spec.result_channel is not ValidatorResultChannel.OUTPUT and outputs != ():
            raise ValidationExecutionError(
                "stdout/stderr result stage has undeclared output blobs"
            )
        if spec.result_channel is ValidatorResultChannel.STDOUT:
            result_digest = execution.stdout_digest
            result = stdout
        elif spec.result_channel is ValidatorResultChannel.STDERR:
            result_digest = execution.stderr_digest
            result = stderr
        else:
            if outputs is None or len(outputs) != 1:
                raise ValidationExecutionError(
                    "output result channel is not uniquely framed"
                )
            result_digest = outputs[0]
            try:
                result = self.storage.get_quarantined(result_digest)
            except Exception as exc:
                raise ValidationExecutionError(
                    "validator output result bytes are missing or corrupt"
                ) from exc
        if result_digest != execution.result_blob_digest:
            raise ValidationExecutionError(
                "validator result channel differs from receipt"
            )
        return _ValidatorExecutionEvidence(
            attempt=attempt,
            attempt_record_digest=indexed_attempt.envelope_digest,
            terminal_event=terminal,
            node_spec=node,
            configuration=configuration,
            environment=cast(Mapping[str, str], environment),
            activation=activation,
            campaign=campaign,
            input_bytes=input_bytes,
            stdout=stdout,
            stderr=stderr,
            result=result,
            attempt_canonical_bytes=indexed_attempt.canonical_bytes,
            terminal_canonical_bytes=event_bytes[terminal.digest],
            node_canonical_bytes=node_record.canonical_bytes,
            configuration_canonical_bytes=configuration_record.canonical_bytes,
            environment_canonical_bytes=environment_record.canonical_bytes,
            executable_bytes=executable_bytes,
        )

    def _validate_validator_execution_record(
        self, execution: ValidatorExecutionRecord
    ) -> None:
        self._validator_execution_evidence(execution)

    @staticmethod
    def _validate_attempt_schedule(
        attempt: AttemptRecord,
        activation: CampaignActivationRecord,
    ) -> None:
        if attempt.campaign_activation_digest != activation.digest:
            raise RuntimeReferenceError(
                "AttemptRecord campaign activation binding is inconsistent"
            )
        if _timestamp_precedes(attempt.scheduled_at, activation.activated_at):
            raise RuntimeReferenceError(
                "AttemptRecord.scheduled_at predates campaign activation"
            )

    def _validate_attempt_timestamp(
        self,
        attempt: AttemptRecord,
        timestamp: str,
        *,
        preceding_events: tuple[AttemptEvent, ...],
        description: str,
    ) -> None:
        activation = cast(
            CampaignActivationRecord,
            self.load_typed_record(
                attempt.campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        self._validate_attempt_schedule(attempt, activation)
        lower_bounds = [activation.activated_at, attempt.scheduled_at]
        if preceding_events:
            lower_bounds.append(preceding_events[-1].timestamp)
        if any(_timestamp_precedes(timestamp, lower) for lower in lower_bounds):
            raise RuntimeReferenceError(
                f"{description} predates campaign activation, attempt scheduling, "
                "or the preceding AttemptEvent"
            )

    def _load_run_context(
        self, attempt_id: str
    ) -> tuple[AttemptRecord, NodeSpec, FrozenDict, FrozenDict]:
        attempt = self._load_attempt(attempt_id)
        activation = cast(
            CampaignActivationRecord,
            self.load_typed_record(
                attempt.campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        self._validate_attempt_schedule(attempt, activation)
        node = self._load_node_spec(attempt.node_spec_digest)
        configuration = self._load_mapping_record(
            attempt.configuration_digest, CONFIGURATION_RECORD_TYPE
        )
        environment = self._load_mapping_record(
            attempt.environment_digest, ENVIRONMENT_RECORD_TYPE
        )
        self._validate_executable_node(node)
        self._validate_configuration(configuration)
        self._validate_environment(environment)  # type: ignore[arg-type]
        for parent in attempt.parent_attempt_ids:
            self._load_attempt(parent)
        for artifact in attempt.input_artifact_digests:
            self._load_artifact(artifact)
        return attempt, node, configuration, environment

    def _model_events(self, attempt_id: str) -> tuple[AttemptEvent, ...]:
        events: list[AttemptEvent] = []
        for indexed in self.ledger.events(attempt_id):
            model = AttemptEvent.from_dict(_exact_json_object(indexed.canonical_bytes))
            assert isinstance(model, AttemptEvent)
            events.append(model)
        return tuple(events)

    def _validate_attempt_events(
        self,
        attempt: AttemptRecord,
        referenced_telemetry: set[str],
    ) -> None:
        """Revalidate all durable references carried by one event stream.

        Event records are immutable authority, while quarantine and telemetry
        stores are referenced content.  Integrity therefore has to traverse
        every event rather than relying on the deterministic-cache projection
        to happen to mention a subset of terminal blobs.
        """

        terminal_count = 0
        modeled_events = self._model_events(attempt.attempt_id)
        for index, event in enumerate(modeled_events):
            if event.attempt_id != attempt.attempt_id:
                raise RuntimeReferenceError(
                    "AttemptEvent attempt binding differs from its event stream"
                )
            preceding_events = modeled_events[:index]
            self._validate_attempt_timestamp(
                attempt,
                event.timestamp,
                preceding_events=preceding_events,
                description="AttemptEvent.timestamp",
            )
            for blob_digest in (
                *(event.output_blob_digests or ()),
                *(event.diagnostic_blob_digests or ()),
            ):
                try:
                    self.storage.get_quarantined(blob_digest)
                except Exception as exc:
                    raise RuntimeReferenceError(
                        "AttemptEvent references corrupt or missing quarantine "
                        f"blob {blob_digest}"
                    ) from exc

            for artifact_digest in event.imported_artifact_digests or ():
                artifact = self._load_artifact(artifact_digest)
                if artifact.producer_attempt != attempt.attempt_id:
                    raise RuntimeReferenceError(
                        "imported Artifact producer_attempt differs from its "
                        "AttemptEvent attempt"
                    )

            if event.event_type not in _TERMINAL_EVENT_TYPES:
                continue
            terminal_count += 1
            if terminal_count > 1:
                raise RuntimeReferenceError(
                    "attempt event stream contains more than one terminal event"
                )
            telemetry_digest = self._validate_terminal_event(event, attempt)
            telemetry = self.load_telemetry(telemetry_digest)
            self._validate_attempt_timestamp(
                attempt,
                telemetry.timestamp,
                preceding_events=preceding_events,
                description="AttemptTelemetry.timestamp",
            )
            if _timestamp_precedes(event.timestamp, telemetry.timestamp):
                raise RuntimeReferenceError(
                    "terminal AttemptEvent.timestamp predates its AttemptTelemetry"
                )
            if telemetry_digest in referenced_telemetry:
                raise RuntimeReferenceError(
                    "AttemptTelemetry record is referenced by multiple terminal events"
                )
            referenced_telemetry.add(telemetry_digest)

    def _validate_terminal_event(
        self,
        event: AttemptEvent,
        attempt: AttemptRecord,
    ) -> str:
        diagnostics = event.diagnostic_blob_digests
        if diagnostics is None or len(diagnostics) != 2:
            raise RuntimeReferenceError(
                "terminal AttemptEvent must name exactly stdout and stderr diagnostics"
            )
        if event.output_blob_digests is None:
            raise RuntimeReferenceError(
                "terminal AttemptEvent must include its output blob array"
            )
        if event.exit_status is None:
            raise RuntimeReferenceError(
                "terminal AttemptEvent must include an exit status"
            )
        expected_event_type = (
            "cache_hit" if event.exit_status == "cache_hit" else event.exit_status
        )
        if event.event_type != expected_event_type:
            raise RuntimeReferenceError(
                "terminal AttemptEvent type and exit status disagree"
            )

        usage = event.resource_usage
        if usage is None or set(usage) != _TERMINAL_RESOURCE_FIELDS:
            raise RuntimeReferenceError(
                "terminal AttemptEvent resource_usage fields are not exact"
            )
        cache_hit = usage["cache_hit"]
        timed_out = usage["timed_out"]
        if type(cache_hit) is not bool or cache_hit != (event.event_type == "cache_hit"):
            raise RuntimeReferenceError(
                "terminal AttemptEvent cache_hit fact disagrees with status"
            )
        if type(timed_out) is not bool or timed_out != (event.exit_status == "timed_out"):
            raise RuntimeReferenceError(
                "terminal AttemptEvent timed_out fact disagrees with status"
            )
        exit_code = usage["exit_code"]
        if exit_code is not None and (
            isinstance(exit_code, bool) or not isinstance(exit_code, int)
        ):
            raise RuntimeReferenceError(
                "terminal AttemptEvent exit_code must be an integer or null"
            )
        isolation_backend = usage["isolation_backend"]
        if (
            not isinstance(isolation_backend, str)
            or not isolation_backend
            or isolation_backend.strip() != isolation_backend
        ):
            raise RuntimeReferenceError(
                "terminal AttemptEvent isolation_backend must be a non-empty string"
            )
        peak_memory = usage["peak_memory_bytes"]
        if (
            isinstance(peak_memory, bool)
            or not isinstance(peak_memory, int)
            or peak_memory < 0
        ):
            raise RuntimeReferenceError(
                "terminal AttemptEvent peak_memory_bytes must be non-negative"
            )
        wall_time = usage["wall_time_seconds"]
        if (
            isinstance(wall_time, bool)
            or not isinstance(wall_time, (int, float))
            or not math.isfinite(float(wall_time))
            or wall_time < 0
        ):
            raise RuntimeReferenceError(
                "terminal AttemptEvent wall_time_seconds must be finite and non-negative"
            )

        try:
            telemetry_digest = validate_digest(usage["telemetry_record_digest"])
            telemetry = self.load_telemetry(telemetry_digest)
        except Exception as exc:
            if isinstance(exc, RuntimeReferenceError):
                raise
            raise RuntimeReferenceError(
                "terminal AttemptEvent has a missing or invalid telemetry record"
            ) from exc

        expected_bindings = {
            "attempt_id": attempt.attempt_id,
            "campaign_id": attempt.campaign_id,
            "campaign_spec_digest": attempt.campaign_spec_digest,
            "node_spec_digest": attempt.node_spec_digest,
            "input_digests": attempt.input_artifact_digests,
            "output_digests": event.output_blob_digests,
            "outcome": event.exit_status,
            "raw_diagnostic_digest": diagnostics[1],
            "wall_time": float(wall_time),
            "peak_memory": peak_memory,
        }
        for field_name, expected in expected_bindings.items():
            if getattr(telemetry, field_name) != expected:
                raise RuntimeReferenceError(
                    f"AttemptTelemetry.{field_name} disagrees with terminal event/attempt"
                )
        return telemetry_digest

    def _artifact_already_linked(self, attempt_id: str, artifact_digest: str) -> bool:
        return any(
            artifact_digest in (event.imported_artifact_digests or ())
            for event in self._model_events(attempt_id)
        )

    @staticmethod
    def _verify_artifact_provenance(
        artifact: Artifact, attempt: AttemptRecord
    ) -> None:
        required = {
            "producer_attempt": artifact.producer_attempt,
            "node_spec_digest": attempt.node_spec_digest,
            "quarantined_payload_digest": artifact.payload_digest,
        }
        for name, expected in required.items():
            if artifact.provenance.get(name) != expected:
                raise SchemaError(
                    f"Artifact.provenance.{name} does not match producer binding"
                )

    def _cache_key(self, attempt: AttemptRecord) -> str:
        return sha256_digest(
            canonical_json_bytes(
                {
                    "node_spec_digest": attempt.node_spec_digest,
                    "configuration_digest": attempt.configuration_digest,
                    "environment_digest": attempt.environment_digest,
                    "input_artifact_digests": list(
                        attempt.input_artifact_digests
                    ),
                }
            )
        )

    def _lookup_cache(
        self, attempt: AttemptRecord, node_spec: NodeSpec
    ) -> _CacheEntry | None:
        if not node_spec.deterministic:
            return None
        entries = [
            self._parse_cache_record(record.canonical_bytes)
            for record in self.ledger.records(kind=CACHE_RECORD_TYPE)
        ]
        key = self._cache_key(attempt)
        matches = [entry for entry in entries if entry.cache_key == key]
        if len(matches) > 1:
            raise CacheIntegrityError(f"ambiguous cache entries for {key}")
        if not matches:
            return None
        entry = matches[0]
        expected = (
            attempt.node_spec_digest,
            attempt.configuration_digest,
            attempt.environment_digest,
            attempt.input_artifact_digests,
        )
        actual = (
            entry.node_spec_digest,
            entry.configuration_digest,
            entry.environment_digest,
            entry.input_artifact_digests,
        )
        if actual != expected:
            raise CacheIntegrityError("cache key components disagree with scheduled attempt")
        self._validate_cache_entry(entry)
        return entry

    def _parse_cache_record(self, payload: bytes) -> _CacheEntry:
        try:
            value = _exact_json_object(payload)
            if (
                set(value) != _CACHE_FIELDS
                or type(value["schema_version"]) is not int
                or value["schema_version"] != SCHEMA_VERSION
            ):
                raise ValueError("cache record fields/version are not exact")
            entry = _CacheEntry(
                cache_key=validate_digest(value["cache_key"]),
                node_spec_digest=validate_digest(value["node_spec_digest"]),
                configuration_digest=validate_digest(value["configuration_digest"]),
                environment_digest=validate_digest(value["environment_digest"]),
                input_artifact_digests=tuple(
                    validate_digest(item) for item in value["input_artifact_digests"]
                ),
                source_attempt_id=value["source_attempt_id"],
                source_terminal_event_digest=validate_digest(
                    value["source_terminal_event_digest"]
                ),
                output_blob_digests=tuple(
                    validate_digest(item) for item in value["output_blob_digests"]
                ),
                stdout_digest=validate_digest(value["stdout_digest"]),
                stderr_digest=validate_digest(value["stderr_digest"]),
            )
            if not isinstance(entry.source_attempt_id, str):
                raise ValueError("cache source attempt ID is not a string")
            recomputed = sha256_digest(
                canonical_json_bytes(
                    {
                        "node_spec_digest": entry.node_spec_digest,
                        "configuration_digest": entry.configuration_digest,
                        "environment_digest": entry.environment_digest,
                        "input_artifact_digests": list(
                            entry.input_artifact_digests
                        ),
                    }
                )
            )
            if recomputed != entry.cache_key:
                raise ValueError("cache key does not match its components")
            return entry
        except Exception as exc:
            if isinstance(exc, CacheIntegrityError):
                raise
            raise CacheIntegrityError("malformed immutable cache entry") from exc

    def _validate_cache_entry(self, entry: _CacheEntry) -> None:
        source = self._load_attempt(entry.source_attempt_id)
        if (
            source.node_spec_digest != entry.node_spec_digest
            or source.configuration_digest != entry.configuration_digest
            or source.environment_digest != entry.environment_digest
            or source.input_artifact_digests != entry.input_artifact_digests
        ):
            raise CacheIntegrityError("cache source attempt bindings are stale")
        node = self._load_node_spec(source.node_spec_digest)
        if not node.deterministic:
            raise CacheIntegrityError("cache source NodeSpec is not deterministic")
        terminal = None
        for event in self._model_events(source.attempt_id):
            if event.digest == entry.source_terminal_event_digest:
                terminal = event
                break
        if terminal is None or terminal.event_type != "succeeded":
            raise CacheIntegrityError("cache terminal event is missing or not successful")
        if tuple(terminal.output_blob_digests or ()) != entry.output_blob_digests:
            raise CacheIntegrityError("cache outputs disagree with terminal event")
        if tuple(terminal.diagnostic_blob_digests or ()) != (
            entry.stdout_digest,
            entry.stderr_digest,
        ):
            raise CacheIntegrityError("cache diagnostics disagree with terminal event")
        for digest in (
            *entry.output_blob_digests,
            entry.stdout_digest,
            entry.stderr_digest,
        ):
            try:
                self.storage.get_quarantined(digest)
            except Exception as exc:
                raise CacheIntegrityError(
                    f"cache references corrupt or missing quarantine blob {digest}"
                ) from exc

    def _append_cache_entry(
        self,
        attempt: AttemptRecord,
        terminal: AttemptEvent,
        captured: _CapturedExecution,
    ) -> str:
        payload = canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "cache_key": self._cache_key(attempt),
                "node_spec_digest": attempt.node_spec_digest,
                "configuration_digest": attempt.configuration_digest,
                "environment_digest": attempt.environment_digest,
                "input_artifact_digests": list(attempt.input_artifact_digests),
                "source_attempt_id": attempt.attempt_id,
                "source_terminal_event_digest": terminal.digest,
                "output_blob_digests": list(captured.output_digests),
                "stdout_digest": captured.stdout_digest,
                "stderr_digest": captured.stderr_digest,
            }
        )
        return self._persist_digestless(CACHE_RECORD_TYPE, payload)

    def _validate_configuration(
        self, configuration: Mapping[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(configuration, Mapping):
            raise SchemaError("configuration must be a mapping")
        try:
            normalized = json.loads(canonical_json_bytes(configuration))
        except (TypeError, ValueError) as exc:
            raise SchemaError("configuration must contain JSON values") from exc
        command = normalized.get("command")
        if not isinstance(command, list) or not command or any(
            not isinstance(part, str) or "\x00" in part for part in command
        ):
            raise SchemaError("configuration.command must be a non-empty string array")
        return normalized

    def _validate_executable_node(self, node_spec: NodeSpec) -> None:
        self._optional_number(node_spec.resource_limits, "wall_seconds")
        self._optional_integer(node_spec.resource_limits, "memory_bytes")
        self._optional_integer(node_spec.resource_limits, "process_limit")
        if node_spec.network_policy.get("mode") not in {
            "disabled",
            "enabled",
            "forbidden",
        }:
            raise SchemaError("NodeSpec.network_policy.mode is not executable")

    @staticmethod
    def _validate_environment(environment: Mapping[str, str]) -> dict[str, str]:
        if not isinstance(environment, Mapping):
            raise SchemaError("environment must be a mapping")
        result: dict[str, str] = {}
        for key, value in environment.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise SchemaError("environment keys and values must be strings")
            if not key or "\x00" in key or "\x00" in value:
                raise SchemaError("environment contains an empty or NUL-bearing value")
            result[key] = value
        return result

    @staticmethod
    def _optional_number(mapping: Mapping[str, Any], name: str) -> float | None:
        if name not in mapping:
            return None
        value = mapping[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SchemaError(f"resource limit {name} must be numeric")
        result = float(value)
        if not math.isfinite(result) or result <= 0:
            raise SchemaError(f"resource limit {name} must be finite and positive")
        return result

    @staticmethod
    def _optional_integer(mapping: Mapping[str, Any], name: str) -> int | None:
        if name not in mapping:
            return None
        value = mapping[name]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise SchemaError(f"resource limit {name} must be a positive integer")
        return value

    @staticmethod
    def _validate_execution_result(result: ExecutionResult) -> None:
        if not isinstance(result.exit_status, str) or not result.exit_status:
            raise SchemaError("executor exit_status must be non-empty")
        if result.exit_status not in _EXECUTOR_EXIT_STATUSES:
            raise SchemaError(f"unsupported executor exit_status {result.exit_status!r}")
        if not isinstance(result.stdout, bytes) or not isinstance(result.stderr, bytes):
            raise SchemaError("executor stdout/stderr must be bytes")
        if (
            isinstance(result.wall_time_seconds, bool)
            or not isinstance(result.wall_time_seconds, (int, float))
            or not math.isfinite(float(result.wall_time_seconds))
            or result.wall_time_seconds < 0
        ):
            raise SchemaError("executor wall time must be finite and non-negative")
        if result.peak_memory_bytes is not None and (
            isinstance(result.peak_memory_bytes, bool)
            or not isinstance(result.peak_memory_bytes, int)
            or result.peak_memory_bytes < 0
        ):
            raise SchemaError("executor peak memory must be a non-negative integer")
        if result.exit_status == "timed_out" and not result.timed_out:
            raise SchemaError("timed_out exit status requires timed_out=True")
        if result.exit_status != "timed_out" and result.timed_out:
            raise SchemaError("timed_out=True requires timed_out exit status")

    @staticmethod
    def _require_telemetry(telemetry: object) -> None:
        if not isinstance(telemetry, TelemetryContext):
            raise IncompleteTelemetryError(
                "run/resume requires a complete TelemetryContext"
            )

    @staticmethod
    def _require_executor(executor: object) -> None:
        if not isinstance(executor, Executor):
            raise TypeError("executor must implement the versioned Executor protocol")

    def _timestamp(self) -> str:
        value = self._timestamp_factory()
        if not isinstance(value, str) or not value:
            raise RuntimeWorkspaceError("timestamp factory returned an invalid value")
        return value

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeWorkspaceError("runtime workspace is closed")


__all__ = [
    "AttemptRunResult",
    "AttemptStateError",
    "CACHE_RECORD_TYPE",
    "CacheIntegrityError",
    "CandidateImportError",
    "CandidateImportResult",
    "DerivedAttemptState",
    "IncompleteTelemetryError",
    "RUNTIME_INTERFACE_VERSION",
    "RUNTIME_LAYOUT_VERSION",
    "RuntimeLayout",
    "RuntimeReferenceError",
    "RuntimeWorkspace",
    "RuntimeWorkspaceError",
    "TelemetryContext",
    "TYPED_RECORD_KINDS",
    "ValidationExecutionError",
    "ValidationExecutionSnapshot",
    "ValidatorStageRun",
    "typed_record_kind",
]
