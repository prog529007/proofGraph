"""Journal-compatible execution adapter for the live Codex boundary.

The Codex subprocess boundary deliberately returns more forensic material than
the vendor-neutral :mod:`proofgraph.research` submission protocol can express.
This module closes that gap without granting the model output any authority:

* every retained byte channel is quarantined by digest before checking;
* one strict, canonical ``CodexRunObservation@1`` accompanies the submission;
* the checker is selected by the immutable identity on the action; and
* process failures remain ordinary, journalable research attempts.

The observation records the boundary's partial telemetry exactly.  Callers may
inject a peak-memory measurement for the same run.  Without one, the core
record remains an honest ``partially_measured_external_import``: measured
wall/tool/network counters are retained and peak memory remains null.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
from pathlib import PurePosixPath
import re
from typing import Any, Protocol, runtime_checkable

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    MAX_OUTPUT_BLOB_BYTES,
    MAX_OUTPUT_BLOBS,
    MAX_TOTAL_OUTPUT_BYTES,
    NO_AUTHORITY,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    RawWorkerOutputs,
    wrap_worker_outputs,
)
from proofgraph.storage import ContentAddressedStore

from .codex_worker import (
    CodexCliResearchWorker,
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from .models import CheckedResearchAttempt, ProposedResearchAction, bind_check_outcome
from .protocols import ResearchChecker


CODEX_RUN_OBSERVATION_TYPE = "CodexRunObservation@1"
CODEX_RUN_OBSERVATION_MEDIA_TYPE = (
    "application/vnd.proofgraph.codex-run-observation+json"
)
CODEX_RUN_OBSERVATION_ROLE = "codex_run_observation"

_OBSERVATION_SCHEMA_VERSION = 1
_MAX_OBSERVATION_BYTES = 8 * 1024 * 1024
_MAX_RETAINED_ARTIFACTS = 8192
_MAX_INVOCATION_ARGUMENTS = 1024
_MAX_INVOCATION_ARGUMENT_BYTES = 64 * 1024
_MAX_INVOCATION_BYTES = 1024 * 1024
_MAX_RETAINED_SIZE = 1 << 40
_PATH_PART = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z")
_ROLE = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")
_MEDIA_TYPE = re.compile(r"\A[^\x00\r\n]{1,255}\Z")
_SUBMISSION_MODES = frozenset(
    {
        "declared_outputs_and_observation",
        "observation_only_output_budget",
        "observation_only_resource_budget",
        "observation_only_worker_failure",
    }
)
_TELEMETRY_FIELDS = frozenset(
    {
        "authority",
        "cached_input_tokens",
        "diagnostic",
        "event_count",
        "exit_code",
        "input_tokens",
        "limit_exceeded",
        "network_requests",
        "output_bytes",
        "output_files",
        "output_tokens",
        "peak_memory_bytes",
        "profile",
        "reasoning_output_tokens",
        "status",
        "stderr_bytes",
        "stdout_bytes",
        "timed_out",
        "tool_calls",
        "wall_time_ms",
    }
)


class CodexExecutorError(ValueError):
    """The Codex executor configuration or an execution binding is invalid."""


class CodexObservationSchemaError(CodexExecutorError):
    """A Codex run observation is not strict canonical schema v1."""


def _schema_error(message: str) -> None:
    raise CodexObservationSchemaError(message)


def _exact_dict(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != fields:
        _schema_error(f"{label} has inexact fields")
    if any(type(key) is not str for key in value):
        _schema_error(f"{label} contains a non-string field")
    return value


def _canonical_digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise CodexObservationSchemaError(
            f"{label} must be a canonical digest"
        ) from exc


def _safe_relative_path(value: object, label: str) -> str:
    if type(value) is not str:
        _schema_error(f"{label} must be text")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise CodexObservationSchemaError(f"{label} must be ASCII") from exc
    pure = PurePosixPath(value)
    if (
        not value
        or len(encoded) > 512
        or pure.is_absolute()
        or len(pure.parts) > 16
        or pure.as_posix() != value
        or any(
            part in {"", ".", ".."} or _PATH_PART.fullmatch(part) is None
            for part in pure.parts
        )
    ):
        _schema_error(f"{label} is not a safe relative path")
    return value


def _decode_canonical_json(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= _MAX_OBSERVATION_BYTES:
        _schema_error("Codex observation is outside its byte cap")
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CodexObservationSchemaError(
            "Codex observation must be UTF-8"
        ) from exc

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def reject_number(value: str) -> Any:
        raise ValueError(f"forbidden JSON number {value!r}")

    def bounded_integer(value: str) -> int:
        if len(value) > 32:
            raise ValueError("integer token is too long")
        return int(value)

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=reject_number,
            parse_float=reject_number,
            parse_int=bounded_integer,
        )
    except (json.JSONDecodeError, UnicodeError, ValueError, RecursionError) as exc:
        raise CodexObservationSchemaError(
            "Codex observation is not strict JSON"
        ) from exc
    if type(decoded) is not dict:
        _schema_error("Codex observation top level must be an object")
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise CodexObservationSchemaError(
            "Codex observation is not encodable canonical JSON"
        ) from exc
    if canonical != payload:
        _schema_error("Codex observation bytes are not canonical JSON")
    return decoded


@dataclass(frozen=True, slots=True)
class CodexRetainedArtifactBinding:
    """Payload-free, digest-bound index entry for one retained byte channel."""

    path: str
    role: str
    media_type: str
    payload_digest: str
    size_bytes: int

    _FIELDS = frozenset(
        {"media_type", "path", "payload_digest", "role", "size_bytes"}
    )

    def __post_init__(self) -> None:
        _safe_relative_path(self.path, "retained artifact path")
        if type(self.role) is not str or _ROLE.fullmatch(self.role) is None:
            _schema_error("retained artifact role is invalid")
        if (
            type(self.media_type) is not str
            or _MEDIA_TYPE.fullmatch(self.media_type) is None
        ):
            _schema_error("retained artifact media type is invalid")
        _canonical_digest(self.payload_digest, "retained artifact digest")
        if (
            type(self.size_bytes) is not int
            or not 0 <= self.size_bytes <= _MAX_RETAINED_SIZE
        ):
            _schema_error("retained artifact size is invalid")

    @classmethod
    def capture(cls, artifact: CodexRetainedArtifact) -> "CodexRetainedArtifactBinding":
        if type(artifact) is not CodexRetainedArtifact:
            _schema_error("retained artifact has another type")
        artifact.__post_init__()
        return cls(
            artifact.path,
            artifact.role,
            artifact.media_type,
            artifact.payload_digest,
            artifact.size_bytes,
        )

    @classmethod
    def from_dict(cls, value: object) -> "CodexRetainedArtifactBinding":
        raw = _exact_dict(value, cls._FIELDS, "Codex retained artifact binding")
        return cls(
            raw["path"],
            raw["role"],
            raw["media_type"],
            raw["payload_digest"],
            raw["size_bytes"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "media_type": self.media_type,
            "path": self.path,
            "payload_digest": self.payload_digest,
            "role": self.role,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class CodexRunObservation:
    """Strict canonical forensic index for one exact Codex boundary result."""

    action_digest: str
    node_envelope_digest: str
    worker_identity_digest: str
    checker_identity_digest: str
    status: str
    submission_mode: str
    invocation_argv: tuple[str, ...]
    telemetry: CodexWorkerTelemetry
    retained_artifacts: tuple[CodexRetainedArtifactBinding, ...]
    declared_output_digests: tuple[str, ...]
    schema_version: int = _OBSERVATION_SCHEMA_VERSION
    record_type: str = CODEX_RUN_OBSERVATION_TYPE
    role: str = CODEX_RUN_OBSERVATION_ROLE
    authority_effect: str = NO_AUTHORITY
    authority: bool = False
    core_records_created: bool = False
    claim_status: None = None

    _FIELDS = frozenset(
        {
            "action_digest",
            "authority",
            "authority_effect",
            "checker_identity_digest",
            "claim_status",
            "core_records_created",
            "declared_output_digests",
            "invocation_argv",
            "node_envelope_digest",
            "record_type",
            "retained_artifacts",
            "role",
            "schema_version",
            "status",
            "submission_mode",
            "telemetry",
            "worker_identity_digest",
        }
    )

    def __post_init__(self) -> None:
        _canonical_digest(self.action_digest, "Codex observation action digest")
        _canonical_digest(
            self.node_envelope_digest,
            "Codex observation node envelope digest",
        )
        _canonical_digest(
            self.worker_identity_digest,
            "Codex observation worker identity digest",
        )
        _canonical_digest(
            self.checker_identity_digest,
            "Codex observation checker identity digest",
        )
        if type(self.telemetry) is not CodexWorkerTelemetry:
            _schema_error("Codex observation telemetry has another type")
        self.telemetry.__post_init__()
        if type(self.status) is not str or self.status != self.telemetry.status:
            _schema_error("Codex observation status differs from telemetry")
        if self.submission_mode not in _SUBMISSION_MODES:
            _schema_error("Codex observation submission mode is unsupported")

        if (
            type(self.invocation_argv) is not tuple
            or not self.invocation_argv
            or len(self.invocation_argv) > _MAX_INVOCATION_ARGUMENTS
        ):
            _schema_error("Codex observation invocation argv is invalid")
        invocation_bytes = 0
        for argument in self.invocation_argv:
            if type(argument) is not str or not argument or "\x00" in argument:
                _schema_error("Codex observation invocation argument is invalid")
            try:
                argument_size = len(argument.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise CodexObservationSchemaError(
                    "Codex observation invocation argument is not Unicode"
                ) from exc
            if argument_size > _MAX_INVOCATION_ARGUMENT_BYTES:
                _schema_error("Codex observation invocation argument exceeds its cap")
            invocation_bytes += argument_size
        if invocation_bytes > _MAX_INVOCATION_BYTES:
            _schema_error("Codex observation invocation exceeds its byte cap")

        if (
            type(self.retained_artifacts) is not tuple
            or len(self.retained_artifacts) > _MAX_RETAINED_ARTIFACTS
        ):
            _schema_error("Codex observation retained artifacts are invalid")
        for artifact in self.retained_artifacts:
            if type(artifact) is not CodexRetainedArtifactBinding:
                _schema_error("Codex observation retained artifact has another type")
            artifact.__post_init__()
        paths = tuple(artifact.path for artifact in self.retained_artifacts)
        if paths != tuple(sorted(set(paths))):
            _schema_error("Codex observation retained paths must be sorted and unique")

        if (
            type(self.declared_output_digests) is not tuple
            or len(self.declared_output_digests) > MAX_OUTPUT_BLOBS
        ):
            _schema_error("Codex observation declared output digests are invalid")
        for index, digest in enumerate(self.declared_output_digests):
            _canonical_digest(digest, f"declared output digest {index}")
        if self.status == "succeeded" and not self.declared_output_digests:
            _schema_error("successful Codex observation has no declared output")
        if self.status != "succeeded" and self.declared_output_digests:
            _schema_error("failed Codex observation has declared outputs")

        if (
            type(self.schema_version) is not int
            or self.schema_version != _OBSERVATION_SCHEMA_VERSION
            or self.record_type != CODEX_RUN_OBSERVATION_TYPE
            or self.role != CODEX_RUN_OBSERVATION_ROLE
            or self.authority_effect != NO_AUTHORITY
            or type(self.authority) is not bool
            or self.authority
            or type(self.core_records_created) is not bool
            or self.core_records_created
            or self.claim_status is not None
        ):
            _schema_error("Codex observation constants changed")

    @classmethod
    def capture(
        cls,
        action: ProposedResearchAction,
        result: CodexWorkerResult,
        *,
        submission_mode: str,
    ) -> "CodexRunObservation":
        if type(action) is not ProposedResearchAction:
            _schema_error("Codex observation action has another type")
        if type(result) is not CodexWorkerResult:
            _schema_error("Codex observation worker result has another type")
        action.__post_init__()
        result.__post_init__()
        return cls(
            action_digest=action.binding.action_digest,
            node_envelope_digest=action.envelope.payload_digest,
            worker_identity_digest=action.binding.worker_identity_digest,
            checker_identity_digest=action.binding.checker_identity_digest,
            status=result.telemetry.status,
            submission_mode=submission_mode,
            invocation_argv=result.invocation_argv,
            telemetry=result.telemetry,
            retained_artifacts=tuple(
                CodexRetainedArtifactBinding.capture(artifact)
                for artifact in result.retained_artifacts
            ),
            declared_output_digests=tuple(
                sha256_digest(payload) for _media_type, payload in result.outputs
            ),
        )

    @classmethod
    def from_dict(cls, value: object) -> "CodexRunObservation":
        raw = _exact_dict(value, cls._FIELDS, "Codex run observation")
        invocation = raw["invocation_argv"]
        artifacts = raw["retained_artifacts"]
        declared = raw["declared_output_digests"]
        telemetry = _exact_dict(raw["telemetry"], _TELEMETRY_FIELDS, "Codex telemetry")
        if type(invocation) is not list:
            _schema_error("Codex observation invocation argv must be an array")
        if type(artifacts) is not list:
            _schema_error("Codex observation retained artifacts must be an array")
        if type(declared) is not list:
            _schema_error("Codex observation declared outputs must be an array")
        try:
            captured_telemetry = CodexWorkerTelemetry(**telemetry)
        except (TypeError, ValueError) as exc:
            raise CodexObservationSchemaError("Codex telemetry is invalid") from exc
        return cls(
            action_digest=raw["action_digest"],
            node_envelope_digest=raw["node_envelope_digest"],
            worker_identity_digest=raw["worker_identity_digest"],
            checker_identity_digest=raw["checker_identity_digest"],
            status=raw["status"],
            submission_mode=raw["submission_mode"],
            invocation_argv=tuple(invocation),
            telemetry=captured_telemetry,
            retained_artifacts=tuple(
                CodexRetainedArtifactBinding.from_dict(item) for item in artifacts
            ),
            declared_output_digests=tuple(declared),
            schema_version=raw["schema_version"],
            record_type=raw["record_type"],
            role=raw["role"],
            authority_effect=raw["authority_effect"],
            authority=raw["authority"],
            core_records_created=raw["core_records_created"],
            claim_status=raw["claim_status"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CodexRunObservation":
        return cls.from_dict(_decode_canonical_json(payload))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "action_digest": self.action_digest,
            "authority": self.authority,
            "authority_effect": self.authority_effect,
            "checker_identity_digest": self.checker_identity_digest,
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "declared_output_digests": list(self.declared_output_digests),
            "invocation_argv": list(self.invocation_argv),
            "node_envelope_digest": self.node_envelope_digest,
            "record_type": self.record_type,
            "retained_artifacts": [item.to_dict() for item in self.retained_artifacts],
            "role": self.role,
            "schema_version": self.schema_version,
            "status": self.status,
            "submission_mode": self.submission_mode,
            "telemetry": self.telemetry.to_dict(),
            "worker_identity_digest": self.worker_identity_digest,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if not 0 < len(payload) <= _MAX_OBSERVATION_BYTES:
            _schema_error("Codex observation exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@runtime_checkable
class CodexWorkerBoundary(Protocol):
    """Injectable seam implemented by :class:`CodexCliResearchWorker`."""

    def run(
        self,
        envelope: ResearchNodeEnvelope,
        resolved_inputs: Mapping[str, bytes],
    ) -> CodexWorkerResult: ...


PeakMemoryResolver = Callable[[CodexWorkerResult], int | None]


class CodexCliResearchExecutor:
    """Adapt one digest-bound Codex boundary into ``ResearchAttemptExecutor``."""

    interface_version = "proofgraph.research.codex-executor/1"

    def __init__(
        self,
        worker: CodexCliResearchWorker | CodexWorkerBoundary,
        *,
        worker_identity_digest: str,
        store: ContentAddressedStore,
        checkers: Mapping[str, ResearchChecker],
        peak_memory_resolver: PeakMemoryResolver | None = None,
    ) -> None:
        if not isinstance(worker, CodexWorkerBoundary):
            raise CodexExecutorError("worker does not implement the Codex boundary")
        try:
            identity = validate_digest(worker_identity_digest)
        except (TypeError, ValueError) as exc:
            raise CodexExecutorError(
                "worker identity must be a canonical digest"
            ) from exc
        if not isinstance(store, ContentAddressedStore):
            raise CodexExecutorError("store does not implement ContentAddressedStore")
        if not isinstance(checkers, Mapping) or not checkers:
            raise CodexExecutorError("checkers must be a nonempty mapping")
        validated_checkers: dict[str, ResearchChecker] = {}
        for raw_checker_identity, checker in checkers.items():
            try:
                checker_identity = validate_digest(raw_checker_identity)
            except (TypeError, ValueError) as exc:
                raise CodexExecutorError(
                    "checker registry key must be a canonical digest"
                ) from exc
            if not isinstance(checker, ResearchChecker):
                raise CodexExecutorError(
                    "checker registry value does not implement ResearchChecker"
                )
            if checker.interface_version != "research.checker/1":
                raise CodexExecutorError("checker has another interface version")
            validated_checkers[checker_identity] = checker
        if peak_memory_resolver is not None and not callable(peak_memory_resolver):
            raise CodexExecutorError("peak_memory_resolver must be callable")

        self._worker = worker
        self._worker_identity_digest = identity
        self._store = store
        self._checkers = validated_checkers
        self._peak_memory_resolver = peak_memory_resolver

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        checker = self._validate_and_resolve(action, resolved_inputs)
        try:
            result = self._worker.run(action.envelope, resolved_inputs)
            if type(result) is not CodexWorkerResult:
                raise TypeError("Codex boundary returned another result type")
            result.__post_init__()
        except Exception as exc:
            return self._no_submission_attempt(
                action,
                diagnostic=f"worker-boundary-failed:{type(exc).__name__}",
            )

        peak_memory, peak_diagnostic = self._peak_memory(result)
        try:
            self._persist_retained_artifacts(result.retained_artifacts)
        except Exception as exc:
            diagnostic = f"retention-failed:{type(exc).__name__}"
            if peak_diagnostic:
                diagnostic = f"{diagnostic};{peak_diagnostic}"
            return self._result_attempt_without_submission(
                action,
                result,
                peak_memory=peak_memory,
                diagnostic=diagnostic,
            )

        resource_violation = self._resource_budget_violation(
            action.envelope,
            result,
            peak_memory,
        )
        if not result.succeeded:
            mode = "observation_only_worker_failure"
        elif resource_violation:
            mode = "observation_only_resource_budget"
        else:
            mode = "declared_outputs_and_observation"

        try:
            observation_output = self._observation_output(action, result, mode)
        except Exception as exc:
            diagnostic = f"observation-build-failed:{type(exc).__name__}"
            if peak_diagnostic:
                diagnostic = f"{diagnostic};{peak_diagnostic}"
            return self._result_attempt_without_submission(
                action,
                result,
                peak_memory=peak_memory,
                diagnostic=diagnostic,
            )
        raw_outputs: RawWorkerOutputs
        if mode == "declared_outputs_and_observation":
            raw_outputs = (*result.outputs, observation_output)
        else:
            raw_outputs = (observation_output,)

        if (
            mode == "declared_outputs_and_observation"
            and not self._outputs_fit(action.envelope, raw_outputs)
        ):
            mode = "observation_only_output_budget"
            try:
                observation_output = self._observation_output(action, result, mode)
            except Exception as exc:
                diagnostic = f"observation-build-failed:{type(exc).__name__}"
                if peak_diagnostic:
                    diagnostic = f"{diagnostic};{peak_diagnostic}"
                return self._result_attempt_without_submission(
                    action,
                    result,
                    peak_memory=peak_memory,
                    diagnostic=diagnostic,
                )
            raw_outputs = (observation_output,)

        if not self._outputs_fit(action.envelope, raw_outputs):
            diagnostic = "observation-exceeds-node-output-budget"
            if peak_diagnostic:
                diagnostic = f"{diagnostic};{peak_diagnostic}"
            return self._result_attempt_without_submission(
                action,
                result,
                peak_memory=peak_memory,
                diagnostic=diagnostic,
            )

        try:
            submission = wrap_worker_outputs(
                action.envelope,
                self._worker_identity_digest,
                raw_outputs,
            )
        except Exception as exc:
            diagnostic = f"submission-wrap-failed:{type(exc).__name__}"
            if peak_diagnostic:
                diagnostic = f"{diagnostic};{peak_diagnostic}"
            return self._result_attempt_without_submission(
                action,
                result,
                peak_memory=peak_memory,
                diagnostic=diagnostic,
            )

        diagnostics: list[str] = []
        if result.telemetry.status != "succeeded":
            diagnostics.append(f"worker-status:{result.telemetry.status}")
        if resource_violation:
            diagnostics.append(f"resource-budget:{resource_violation}")
        if mode == "observation_only_output_budget":
            diagnostics.append("declared-outputs-omitted:output-budget")
        if peak_diagnostic:
            diagnostics.append(peak_diagnostic)

        try:
            raw_check = checker.check(action.envelope, submission, resolved_inputs)
            check_result = bind_check_outcome(action, submission, raw_check)
        except Exception as exc:
            check_result = None
            diagnostics.append(f"checker-failed:{type(exc).__name__}")

        telemetry = self._core_telemetry(
            action,
            result,
            peak_memory=peak_memory,
            outcome="submitted",
            submission_digest=submission.payload_digest,
            diagnostic=";".join(diagnostics),
        )
        return CheckedResearchAttempt(action, submission, telemetry, check_result)

    def _validate_and_resolve(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> ResearchChecker:
        if type(action) is not ProposedResearchAction:
            raise CodexExecutorError("research action has wrong type")
        action.__post_init__()
        if action.binding.worker_identity_digest != self._worker_identity_digest:
            raise CodexExecutorError(
                "action worker identity differs from the configured Codex boundary"
            )
        if type(resolved_inputs) is not dict:
            raise CodexExecutorError("resolved inputs must be an exact dictionary")
        required = {action.envelope.target_digest, *action.envelope.context_digests}
        if set(resolved_inputs) != required:
            raise CodexExecutorError(
                "resolved inputs must exactly match the action envelope"
            )
        for digest, payload in resolved_inputs.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest:
                raise CodexExecutorError(
                    "resolved input bytes differ from their digest"
                )
        checker_identity = action.binding.checker_identity_digest
        try:
            checker = self._checkers[checker_identity]
        except KeyError as exc:
            raise CodexExecutorError(
                f"no checker is registered for {checker_identity}"
            ) from exc
        if checker.capability != action.binding.checker_capability:
            raise CodexExecutorError(
                "registered checker capability differs from the action"
            )
        return checker

    @staticmethod
    def _observation_output(
        action: ProposedResearchAction,
        result: CodexWorkerResult,
        mode: str,
    ) -> tuple[str, bytes]:
        observation = CodexRunObservation.capture(
            action,
            result,
            submission_mode=mode,
        )
        return CODEX_RUN_OBSERVATION_MEDIA_TYPE, observation.to_bytes()

    def _persist_retained_artifacts(
        self,
        artifacts: tuple[CodexRetainedArtifact, ...],
    ) -> None:
        for artifact in artifacts:
            binding = CodexRetainedArtifactBinding.capture(artifact)
            stored = self._store.put_quarantined(
                artifact.payload,
                expected_id=binding.payload_digest,
            )
            if stored != binding.payload_digest:
                raise CodexExecutorError("content store returned another digest")

    def _peak_memory(
        self,
        result: CodexWorkerResult,
    ) -> tuple[int | None, str]:
        if self._peak_memory_resolver is None:
            return None, "partial-telemetry:peak-memory-unmeasured"
        try:
            value = self._peak_memory_resolver(result)
        except Exception as exc:
            return None, f"peak-memory-measurement-failed:{type(exc).__name__}"
        if value is None:
            return None, "partial-telemetry:peak-memory-unmeasured"
        if type(value) is not int or value < 0:
            return None, "peak-memory-measurement-invalid"
        return value, ""

    @staticmethod
    def _resource_budget_violation(
        envelope: ResearchNodeEnvelope,
        result: CodexWorkerResult,
        peak_memory: int | None,
    ) -> str:
        budget = envelope.budget
        violations: list[str] = []
        if result.telemetry.wall_time_ms > budget.max_wall_time_ms:
            violations.append("wall_time_ms")
        if result.telemetry.tool_calls > budget.max_tool_calls:
            violations.append("tool_calls")
        if result.telemetry.network_requests > budget.max_network_requests:
            violations.append("network_requests")
        if peak_memory is not None and peak_memory > budget.max_peak_memory_bytes:
            violations.append("peak_memory_bytes")
        return ",".join(violations)

    @staticmethod
    def _outputs_fit(
        envelope: ResearchNodeEnvelope,
        outputs: RawWorkerOutputs,
    ) -> bool:
        budget = envelope.budget
        if (
            type(outputs) is not tuple
            or not outputs
            or len(outputs) > budget.max_output_blobs
            or len(outputs) > MAX_OUTPUT_BLOBS
        ):
            return False
        total = 0
        for item in outputs:
            if (
                type(item) is not tuple
                or len(item) != 2
                or type(item[0]) is not str
                or type(item[1]) is not bytes
            ):
                return False
            size = len(item[1])
            if size > budget.max_output_blob_bytes or size > MAX_OUTPUT_BLOB_BYTES:
                return False
            total += size
        return (
            total <= budget.max_total_output_bytes
            and total <= MAX_TOTAL_OUTPUT_BYTES
        )

    def _core_telemetry(
        self,
        action: ProposedResearchAction,
        result: CodexWorkerResult,
        *,
        peak_memory: int | None,
        outcome: str,
        submission_digest: str | None,
        diagnostic: str,
    ) -> ResearchNodeTelemetry:
        budget = action.envelope.budget
        bounded_known_counters = (
            result.telemetry.wall_time_ms <= budget.max_wall_time_ms
            and result.telemetry.tool_calls <= budget.max_tool_calls
            and result.telemetry.network_requests <= budget.max_network_requests
        )
        measured = (
            bounded_known_counters
            and peak_memory is not None
            and peak_memory <= budget.max_peak_memory_bytes
        )
        if measured:
            counters: tuple[int | None, int | None, int | None, int | None] = (
                result.telemetry.wall_time_ms,
                peak_memory,
                result.telemetry.tool_calls,
                result.telemetry.network_requests,
            )
            measurement_state = "measured"
        elif bounded_known_counters and peak_memory is None:
            counters = (
                result.telemetry.wall_time_ms,
                None,
                result.telemetry.tool_calls,
                result.telemetry.network_requests,
            )
            measurement_state = "partially_measured_external_import"
        else:
            counters = (None, None, None, None)
            measurement_state = "unmeasured_external_import"
        wall, peak, tools, network = counters
        return ResearchNodeTelemetry(
            action.envelope.payload_digest,
            self._worker_identity_digest,
            outcome,
            submission_digest,
            diagnostic,
            measurement_state,
            wall,
            peak,
            tools,
            network,
        )

    def _result_attempt_without_submission(
        self,
        action: ProposedResearchAction,
        result: CodexWorkerResult,
        *,
        peak_memory: int | None,
        diagnostic: str,
    ) -> CheckedResearchAttempt:
        telemetry = self._core_telemetry(
            action,
            result,
            peak_memory=peak_memory,
            outcome="failed",
            submission_digest=None,
            diagnostic=diagnostic,
        )
        return CheckedResearchAttempt(action, None, telemetry, None)

    def _no_submission_attempt(
        self,
        action: ProposedResearchAction,
        *,
        diagnostic: str,
    ) -> CheckedResearchAttempt:
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            self._worker_identity_digest,
            "failed",
            None,
            diagnostic,
            "unmeasured_external_import",
            None,
            None,
            None,
            None,
        )
        return CheckedResearchAttempt(action, None, telemetry, None)


__all__ = [
    "CODEX_RUN_OBSERVATION_MEDIA_TYPE",
    "CODEX_RUN_OBSERVATION_ROLE",
    "CODEX_RUN_OBSERVATION_TYPE",
    "CodexCliResearchExecutor",
    "CodexExecutorError",
    "CodexObservationSchemaError",
    "CodexRetainedArtifactBinding",
    "CodexRunObservation",
    "CodexWorkerBoundary",
    "PeakMemoryResolver",
]
