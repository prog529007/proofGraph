"""Deterministic, authority-inert Codex boundaries for system rehearsals.

These fixtures implement the same low-level boundary consumed by
``CodexCliResearchExecutor``.  They deliberately leave CAS retention,
``CodexRunObservation`` construction, submission wrapping, and role checking
to that real adapter.  No subprocess, model, search, or mathematical oracle is
used here.

Every successful byte is bound to one exact canonical role action.  The Lean
fixtures are merely transport markers: they contain no target theorem and make
no mathematical claim.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    RawWorkerOutputs,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.models import ProposedResearchAction

from .end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    CODEX_ROLE_SKEPTIC,
    CONSTRUCTOR_MEMO_ROLE,
    FALSIFIER_MEMO_ROLE,
    LEAN_CANDIDATE_MEDIA_TYPE,
    LEAN_CANDIDATE_ROLE,
    MARKDOWN_MEDIA_TYPE,
    SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE,
    SKEPTIC_MEMO_ROLE,
    SpiderCodexRoleChecker,
    SpiderCodexRoleTask,
    build_spider_codex_role_action,
    spider_codex_output_role_specs,
)


class SpiderEndToEndFakeError(ValueError):
    """A deterministic rehearsal scenario or exact action is malformed."""


SPIDER_FAKE_SCENARIO_VALID: Final[str] = "valid"
SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT: Final[str] = "malformed_output"
SPIDER_FAKE_SCENARIO_WORKER_FAILURE: Final[str] = "worker_failure"
SPIDER_FAKE_SCENARIOS: Final[tuple[str, ...]] = (
    SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT,
    SPIDER_FAKE_SCENARIO_VALID,
    SPIDER_FAKE_SCENARIO_WORKER_FAILURE,
)

SPIDER_FAKE_BOUNDARY_PROFILE: Final[str] = (
    "proofgraph.spiders.research.deterministic-codex-rehearsal/1"
)

_MEMO_ROLES: Final[dict[str, str]] = {
    CODEX_ROLE_CONSTRUCTOR: CONSTRUCTOR_MEMO_ROLE,
    CODEX_ROLE_FALSIFIER: FALSIFIER_MEMO_ROLE,
    CODEX_ROLE_SKEPTIC: SKEPTIC_MEMO_ROLE,
}
_SUCCESS_EVENT_MEDIA_TYPE: Final[str] = "application/x-ndjson"
_TELEMETRY_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.codex-telemetry+json"
)


def _fail(message: str) -> None:
    raise SpiderEndToEndFakeError(message)


def _scenario(value: object) -> str:
    if type(value) is not str or value not in SPIDER_FAKE_SCENARIOS:
        _fail("fake spider Codex scenario is unsupported")
    return value


@dataclass(frozen=True, slots=True)
class _SemanticOutput:
    path: str
    role: str
    media_type: str
    payload: bytes


def _canonical_action(
    action: object,
) -> tuple[ProposedResearchAction, SpiderCodexRoleTask]:
    if type(action) is not ProposedResearchAction:
        _fail("fake spider Codex action has the wrong type")
    action.__post_init__()
    if len(action.new_input_blobs) != 1:
        _fail("fake spider Codex action must carry exactly one role task")
    task_blob = action.new_input_blobs[0]
    if (
        task_blob.media_type != SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE
        or task_blob.payload_digest != action.envelope.target_digest
    ):
        _fail("fake spider Codex target is not the exact role task")
    try:
        task = SpiderCodexRoleTask.from_bytes(task_blob.payload)
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndFakeError(
            "fake spider Codex role task is malformed"
        ) from exc
    expected = build_spider_codex_role_action(
        adapter_id=task.adapter_id,
        role=task.role,
        model=task.model,
        frontier_digest=action.envelope.frontier_digest,
        snapshot_payload_digest=task.snapshot_payload_digest,
        subject_payload_digest=task.subject_payload_digest,
        context_payload_digests=task.context_payload_digests,
        source_path=task.source_path,
        audit_path=task.audit_path,
        repair_round=task.repair_round,
        max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
        max_tool_calls=action.envelope.budget.max_tool_calls,
    )
    if action != expected:
        _fail("fake spider Codex action differs from its canonical role request")
    return action, task


def _memo_payload(
    action: ProposedResearchAction,
    task: SpiderCodexRoleTask,
) -> bytes:
    title = {
        CODEX_ROLE_CONSTRUCTOR: "Constructor",
        CODEX_ROLE_FALSIFIER: "Falsifier",
        CODEX_ROLE_SKEPTIC: "Skeptic",
    }[task.role]
    return (
        f"# Synthetic {title} rehearsal\n\n"
        f"- role: `{task.role}`\n"
        f"- model binding: `{task.model}`\n"
        f"- action: `{action.binding.action_digest}`\n"
        f"- task: `{task.payload_digest}`\n\n"
        "This deterministic artifact tests transport and role wiring only. "
        "It makes no mathematical claim and carries no proof authority.\n"
    ).encode("utf-8")


def _lean_payload(
    action: ProposedResearchAction,
    task: SpiderCodexRoleTask,
) -> bytes:
    marker = (
        f"role={task.role};round={task.repair_round};"
        f"action={action.binding.action_digest};task={task.payload_digest}"
    )
    return (
        "/-\n"
        "Synthetic candidate source for a ProofGraph system rehearsal.\n"
        "This file is only a deterministic transport marker. It contains no\n"
        "target proposition and makes no mathematical or proof assertion.\n"
        f"Exact action: {action.binding.action_digest}\n"
        f"Exact task: {task.payload_digest}\n"
        "-/\n\n"
        "namespace ProofGraphSpiderSyntheticRehearsal\n\n"
        f'def candidateTransportMarker : String := "{marker}"\n\n'
        "end ProofGraphSpiderSyntheticRehearsal\n"
    ).encode("utf-8")


def _semantic_outputs(
    action: ProposedResearchAction,
    task: SpiderCodexRoleTask,
    scenario: str,
) -> tuple[_SemanticOutput, ...]:
    if task.role in _MEMO_ROLES:
        outputs = (
            _SemanticOutput(
                path=f"{task.role}.md",
                role=_MEMO_ROLES[task.role],
                media_type=MARKDOWN_MEDIA_TYPE,
                payload=_memo_payload(action, task),
            ),
        )
    else:
        assert task.role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
        assert task.source_path is not None
        outputs = (
            _SemanticOutput(
                path=task.source_path,
                role=LEAN_CANDIDATE_ROLE,
                media_type=LEAN_CANDIDATE_MEDIA_TYPE,
                payload=_lean_payload(action, task),
            ),
        )
    if scenario == SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT:
        first = outputs[0]
        outputs = (
            _SemanticOutput(
                first.path,
                first.role,
                first.media_type,
                b"\xffsynthetic-malformed-utf8\n",
            ),
            *outputs[1:],
        )
    return outputs


def _output_manifest(
    action: ProposedResearchAction,
    task: SpiderCodexRoleTask,
    scenario: str,
    outputs: tuple[_SemanticOutput, ...],
) -> bytes:
    return canonical_json_bytes(
        {
            "execution_metadata": {
                "action_digest": action.binding.action_digest,
                "authority_effect": "none",
                "boundary_profile": SPIDER_FAKE_BOUNDARY_PROFILE,
                "model": task.model,
                "node_envelope_digest": action.envelope.payload_digest,
                "role": task.role,
                "scenario": scenario,
                "task_payload_digest": task.payload_digest,
                "worker_identity_digest": action.binding.worker_identity_digest,
            },
            "outputs": [
                {
                    "media_type": item.media_type,
                    "path": item.path,
                    "role": item.role,
                    "sha256": sha256_digest(item.payload),
                    "size_bytes": len(item.payload),
                }
                for item in outputs
            ],
            "schema_version": 1,
            "status": "completed",
            "summary": "deterministic authority-inert system rehearsal",
        }
    )


def _request_manifest(
    action: ProposedResearchAction,
    task: SpiderCodexRoleTask,
    resolved_inputs: Mapping[str, bytes],
) -> bytes:
    return canonical_json_bytes(
        {
            "action_digest": action.binding.action_digest,
            "authority_effect": "none",
            "contexts": [
                {
                    "digest": digest,
                    "size_bytes": len(resolved_inputs[digest]),
                }
                for digest in action.envelope.context_digests
            ],
            "node_envelope_digest": action.envelope.payload_digest,
            "profile": SPIDER_FAKE_BOUNDARY_PROFILE,
            "schema_version": 1,
            "target": {
                "digest": task.payload_digest,
                "size_bytes": len(resolved_inputs[task.payload_digest]),
            },
            "worker_identity_digest": action.binding.worker_identity_digest,
        }
    )


def _output_schema(
    task: SpiderCodexRoleTask,
    outputs: tuple[_SemanticOutput, ...],
) -> bytes:
    return canonical_json_bytes(
        {
            "authority_effect": "none",
            "output_role_specs": [
                item.to_dict() for item in spider_codex_output_role_specs(task.role)
            ],
            "paths": [
                {
                    "media_type": item.media_type,
                    "path": item.path,
                    "role": item.role,
                }
                for item in outputs
            ],
            "profile": SPIDER_FAKE_BOUNDARY_PROFILE,
            "schema_version": 1,
        }
    )


def _event_bytes(
    action: ProposedResearchAction,
    task: SpiderCodexRoleTask,
    scenario: str,
    *,
    succeeded: bool,
) -> bytes:
    return canonical_json_bytes(
        {
            "action_digest": action.binding.action_digest,
            "authority_effect": "none",
            "role": task.role,
            "scenario": scenario,
            "status": "completed" if succeeded else "process_failed",
            "task_payload_digest": task.payload_digest,
            "type": "proofgraph.synthetic-codex-rehearsal-event",
        }
    ) + b"\n"


def _telemetry(
    outputs: tuple[_SemanticOutput, ...],
    events: bytes,
    stderr: bytes,
    *,
    succeeded: bool,
) -> CodexWorkerTelemetry:
    return CodexWorkerTelemetry(
        status="succeeded" if succeeded else "process_failed",
        diagnostic="" if succeeded else "synthetic-rehearsal-worker-failure",
        exit_code=0 if succeeded else 70,
        wall_time_ms=1,
        timed_out=False,
        limit_exceeded=None,
        stdout_bytes=len(events),
        stderr_bytes=len(stderr),
        event_count=1,
        tool_calls=0,
        network_requests=0,
        output_files=len(outputs) if succeeded else 0,
        output_bytes=sum(len(item.payload) for item in outputs) if succeeded else 0,
        input_tokens=None,
        cached_input_tokens=None,
        output_tokens=None,
        reasoning_output_tokens=None,
    )


def _capture_artifacts(
    action: ProposedResearchAction,
    task: SpiderCodexRoleTask,
    scenario: str,
    resolved_inputs: Mapping[str, bytes],
    outputs: tuple[_SemanticOutput, ...],
    events: bytes,
    stderr: bytes,
    telemetry: CodexWorkerTelemetry,
) -> tuple[CodexRetainedArtifact, ...]:
    seed: dict[str, tuple[str, str, bytes]] = {
        "raw/events.jsonl": (
            "codex_events",
            _SUCCESS_EVENT_MEDIA_TYPE,
            events,
        ),
        "raw/stderr.bin": (
            "codex_stderr",
            "application/octet-stream",
            stderr,
        ),
        "raw/telemetry.json": (
            "run_telemetry",
            _TELEMETRY_MEDIA_TYPE,
            telemetry.to_bytes(),
        ),
        "request/envelope.json": (
            "node_envelope",
            "application/json",
            action.envelope.to_bytes(),
        ),
        "request/output-schema.json": (
            "output_schema",
            "application/schema+json",
            _output_schema(task, outputs),
        ),
        "request/prompt.txt": (
            "worker_prompt",
            "text/plain; charset=utf-8",
            action.envelope.instruction.encode("utf-8"),
        ),
        "request/request.json": (
            "task_manifest",
            "application/json",
            _request_manifest(action, task, resolved_inputs),
        ),
    }
    if scenario != SPIDER_FAKE_SCENARIO_WORKER_FAILURE:
        seed["raw/last-message.json"] = (
            "output_manifest",
            "application/json",
            _output_manifest(action, task, scenario, outputs),
        )
        for item in outputs:
            seed[f"outputs/{item.path}"] = (
                item.role,
                item.media_type,
                item.payload,
            )
    return tuple(
        CodexRetainedArtifact.capture(path, role, media_type, payload)
        for path, (role, media_type, payload) in sorted(seed.items())
    )


class DeterministicSpiderCodexBoundary:
    """One exact action's deterministic low-level Codex rehearsal boundary."""

    __slots__ = ("action", "call_count", "scenario", "task")

    def __init__(
        self,
        action: ProposedResearchAction,
        *,
        scenario: str = SPIDER_FAKE_SCENARIO_VALID,
    ) -> None:
        selected_action, task = _canonical_action(action)
        self.action = selected_action
        self.task = task
        self.scenario = _scenario(scenario)
        self.call_count = 0

    def run(
        self,
        envelope: ResearchNodeEnvelope,
        resolved_inputs: Mapping[str, bytes],
    ) -> CodexWorkerResult:
        """Return deterministic exact bytes or a graceful failed worker result."""

        if (
            type(envelope) is not ResearchNodeEnvelope
            or envelope != self.action.envelope
        ):
            _fail("fake spider Codex boundary received another envelope")
        if not isinstance(resolved_inputs, Mapping):
            _fail("fake spider Codex inputs must be a mapping")
        required = {envelope.target_digest, *envelope.context_digests}
        if set(resolved_inputs) != required:
            _fail("fake spider Codex inputs differ from the exact envelope")
        for digest, payload in resolved_inputs.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest:
                _fail("fake spider Codex input bytes differ from their digest")
        if resolved_inputs[envelope.target_digest] != self.task.to_bytes():
            _fail("fake spider Codex target bytes differ from the bound role task")

        self.call_count += 1
        succeeded = self.scenario != SPIDER_FAKE_SCENARIO_WORKER_FAILURE
        outputs = (
            _semantic_outputs(self.action, self.task, self.scenario)
            if succeeded
            else ()
        )
        events = _event_bytes(
            self.action,
            self.task,
            self.scenario,
            succeeded=succeeded,
        )
        stderr = (
            b""
            if succeeded
            else b"synthetic rehearsal worker failure; no model was invoked\n"
        )
        telemetry = _telemetry(
            outputs,
            events,
            stderr,
            succeeded=succeeded,
        )
        artifacts = _capture_artifacts(
            self.action,
            self.task,
            self.scenario,
            resolved_inputs,
            outputs,
            events,
            stderr,
            telemetry,
        )
        raw_outputs: RawWorkerOutputs = tuple(
            (item.media_type, item.payload) for item in outputs
        )
        return CodexWorkerResult(
            outputs=raw_outputs,
            retained_artifacts=artifacts,
            telemetry=telemetry,
            invocation_argv=(
                "proofgraph-fake-codex",
                "exec",
                "--ephemeral",
                "--json",
                "--model",
                self.task.model,
                "--action-digest",
                self.action.binding.action_digest,
                "--task-digest",
                self.task.payload_digest,
            ),
        )


def build_fake_spider_codex_executor(
    *,
    action: ProposedResearchAction,
    store: ContentAddressedStore,
    scenario: str = SPIDER_FAKE_SCENARIO_VALID,
) -> CodexCliResearchExecutor:
    """Compose a deterministic boundary with the real executor and checker."""

    materialized = action
    if not action.new_input_blobs:
        task_payload = store.get(action.envelope.target_digest)
        materialized = ProposedResearchAction(
            action.binding,
            action.envelope,
            (
                ResearchOutputBlob.capture(
                    SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE,
                    task_payload,
                ),
            ),
        )
    boundary = DeterministicSpiderCodexBoundary(materialized, scenario=scenario)
    checker = SpiderCodexRoleChecker(boundary.task.role)
    return CodexCliResearchExecutor(
        boundary,
        worker_identity_digest=action.binding.worker_identity_digest,
        store=store,
        checkers={action.binding.checker_identity_digest: checker},
    )


__all__ = [
    "DeterministicSpiderCodexBoundary",
    "SPIDER_FAKE_BOUNDARY_PROFILE",
    "SPIDER_FAKE_SCENARIOS",
    "SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT",
    "SPIDER_FAKE_SCENARIO_VALID",
    "SPIDER_FAKE_SCENARIO_WORKER_FAILURE",
    "SpiderEndToEndFakeError",
    "build_fake_spider_codex_executor",
]
