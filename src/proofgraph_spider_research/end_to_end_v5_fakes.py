"""Deterministic authority-inert Codex boundary for FourTwos v5 rehearsals."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from proofgraph.canonical import sha256_digest
from proofgraph.research import ResearchNodeEnvelope, ResearchOutputBlob, RawWorkerOutputs
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.models import ProposedResearchAction

from .end_to_end_codex import (
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    LEAN_CANDIDATE_MEDIA_TYPE,
    LEAN_CANDIDATE_ROLE,
    MARKDOWN_MEDIA_TYPE,
)
from .end_to_end_v5_codex import (
    FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE,
    FourTwosV5CodexRoleChecker,
    FourTwosV5CodexRoleTask,
    build_four_twos_v5_codex_role_action,
)


class FourTwosV5FakeCodexError(ValueError):
    """A v5 deterministic scenario or exact action is malformed."""


FOUR_TWOS_V5_FAKE_SCENARIO_VALID: Final[str] = "valid"
FOUR_TWOS_V5_FAKE_SCENARIO_MALFORMED_OUTPUT: Final[str] = "malformed_output"
FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE: Final[str] = "worker_failure"
FOUR_TWOS_V5_FAKE_SCENARIOS: Final[tuple[str, ...]] = (
    FOUR_TWOS_V5_FAKE_SCENARIO_MALFORMED_OUTPUT,
    FOUR_TWOS_V5_FAKE_SCENARIO_VALID,
    FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE,
)
FOUR_TWOS_V5_FAKE_BOUNDARY_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-v5-deterministic-codex/1"
)

_MEMO_OUTPUT_ROLES: Final[dict[str, str]] = {
    "constructor": "constructor_memo",
    "falsifier": "falsifier_memo",
    "skeptic": "skeptic_memo",
}


def _fail(message: str) -> None:
    raise FourTwosV5FakeCodexError(message)


def _scenario(value: object) -> str:
    if type(value) is not str or value not in FOUR_TWOS_V5_FAKE_SCENARIOS:
        _fail("FourTwos v5 fake Codex scenario is unsupported")
    return value


def _canonical_action(
    action: object,
) -> tuple[ProposedResearchAction, FourTwosV5CodexRoleTask]:
    if type(action) is not ProposedResearchAction:
        _fail("FourTwos v5 fake action has the wrong type")
    action.__post_init__()
    if len(action.new_input_blobs) != 1:
        _fail("FourTwos v5 fake action must carry exactly one task")
    blob = action.new_input_blobs[0]
    if (
        blob.media_type != FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE
        or blob.payload_digest != action.envelope.target_digest
    ):
        _fail("FourTwos v5 fake target is not the exact role task")
    try:
        task = FourTwosV5CodexRoleTask.from_bytes(blob.payload)
        expected = build_four_twos_v5_codex_role_action(
            adapter_id=task.adapter_id,
            role=task.role,
            model=task.model,
            obligation_spec=task.obligation_spec,
            frontier_digest=action.envelope.frontier_digest,
            snapshot_payload_digest=task.snapshot_payload_digest,
            subject_payload_digest=task.subject_payload_digest,
            context_payload_digests=task.context_payload_digests,
            repair_round=task.repair_round,
            max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
            max_tool_calls=action.envelope.budget.max_tool_calls,
            max_network_requests=action.envelope.budget.max_network_requests,
        )
    except (TypeError, ValueError) as exc:
        raise FourTwosV5FakeCodexError(
            "FourTwos v5 fake role task is malformed"
        ) from exc
    if action != expected:
        _fail("FourTwos v5 fake action differs from its canonical request")
    return action, task


def _memo_payload(
    action: ProposedResearchAction,
    task: FourTwosV5CodexRoleTask,
) -> bytes:
    return (
        f"# Synthetic {task.role} rehearsal: {task.obligation_id}\n\n"
        f"- obligation: `{task.obligation_id}`\n"
        f"- obligation spec: `{task.obligation_spec_digest}`\n"
        f"- theorem: `{task.theorem_name}`\n"
        f"- action: `{action.binding.action_digest}`\n"
        f"- task: `{task.payload_digest}`\n\n"
        "This deterministic transport artifact has no mathematical authority.\n"
    ).encode("utf-8")


def _lean_payload(
    action: ProposedResearchAction,
    task: FourTwosV5CodexRoleTask,
) -> bytes:
    marker = (
        f"obligation={task.obligation_id};role={task.role};"
        f"round={task.repair_round};action={action.binding.action_digest};"
        f"task={task.payload_digest}"
    )
    return (
        "/- Synthetic FourTwos v5 candidate transport marker.\n"
        "It deliberately proves no target theorem and carries no authority. -/\n\n"
        "namespace ProofGraphSpiderV5SyntheticRehearsal\n\n"
        f'def candidateTransportMarker : String := "{marker}"\n\n'
        "end ProofGraphSpiderV5SyntheticRehearsal\n"
    ).encode("utf-8")


def _semantic_output(
    action: ProposedResearchAction,
    task: FourTwosV5CodexRoleTask,
    scenario: str,
) -> tuple[str, str, str, bytes]:
    if task.role in _MEMO_OUTPUT_ROLES:
        path = f"{task.obligation_id}-{task.role}.md"
        role = _MEMO_OUTPUT_ROLES[task.role]
        media_type = MARKDOWN_MEDIA_TYPE
        payload = _memo_payload(action, task)
    else:
        assert task.role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
        path = task.source_path
        role = LEAN_CANDIDATE_ROLE
        media_type = LEAN_CANDIDATE_MEDIA_TYPE
        payload = _lean_payload(action, task)
    if scenario == FOUR_TWOS_V5_FAKE_SCENARIO_MALFORMED_OUTPUT:
        payload = b"\xffsynthetic-malformed-utf8\n"
    return path, role, media_type, payload


def _telemetry(
    *,
    succeeded: bool,
    output_bytes: int,
) -> CodexWorkerTelemetry:
    return CodexWorkerTelemetry(
        status="succeeded" if succeeded else "process_failed",
        diagnostic="" if succeeded else "synthetic-v5-worker-failure",
        exit_code=0 if succeeded else 70,
        wall_time_ms=1,
        timed_out=False,
        limit_exceeded=None,
        stdout_bytes=0,
        stderr_bytes=0 if succeeded else 28,
        event_count=0,
        tool_calls=0,
        network_requests=0,
        output_files=1 if succeeded else 0,
        output_bytes=output_bytes if succeeded else 0,
        input_tokens=None,
        cached_input_tokens=None,
        output_tokens=None,
        reasoning_output_tokens=None,
    )


class DeterministicFourTwosV5CodexBoundary:
    """Low-level exact fake boundary compatible with the generic executor."""

    __slots__ = ("action", "call_count", "scenario", "task")

    def __init__(
        self,
        action: ProposedResearchAction,
        *,
        scenario: str = FOUR_TWOS_V5_FAKE_SCENARIO_VALID,
    ) -> None:
        selected, task = _canonical_action(action)
        self.action = selected
        self.task = task
        self.scenario = _scenario(scenario)
        self.call_count = 0

    def run(
        self,
        envelope: ResearchNodeEnvelope,
        resolved_inputs: Mapping[str, bytes],
    ) -> CodexWorkerResult:
        if type(envelope) is not ResearchNodeEnvelope or envelope != self.action.envelope:
            _fail("FourTwos v5 fake boundary received another envelope")
        if not isinstance(resolved_inputs, Mapping):
            _fail("FourTwos v5 fake inputs must be a mapping")
        required = {envelope.target_digest, *envelope.context_digests}
        if set(resolved_inputs) != required:
            _fail("FourTwos v5 fake inputs differ from the envelope")
        for digest, payload in resolved_inputs.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest:
                _fail("FourTwos v5 fake input bytes differ from their digest")
        if resolved_inputs[envelope.target_digest] != self.task.to_bytes():
            _fail("FourTwos v5 fake target bytes differ from the role task")

        self.call_count += 1
        succeeded = self.scenario != FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE
        retained: tuple[CodexRetainedArtifact, ...]
        outputs: RawWorkerOutputs
        output_bytes = 0
        if succeeded:
            path, role, media_type, payload = _semantic_output(
                self.action,
                self.task,
                self.scenario,
            )
            retained = (
                CodexRetainedArtifact.capture(
                    f"outputs/{path}", role, media_type, payload
                ),
            )
            outputs = ((media_type, payload),)
            output_bytes = len(payload)
        else:
            retained = ()
            outputs = ()
        return CodexWorkerResult(
            outputs=outputs,
            retained_artifacts=retained,
            telemetry=_telemetry(
                succeeded=succeeded,
                output_bytes=output_bytes,
            ),
            invocation_argv=(
                "proofgraph-fake-codex-v5",
                "exec",
                "--ephemeral",
                "--json",
                "--model",
                self.task.model,
                "--obligation",
                self.task.obligation_id,
                "--action-digest",
                self.action.binding.action_digest,
            ),
        )


def build_fake_four_twos_v5_codex_executor(
    *,
    action: ProposedResearchAction,
    store: ContentAddressedStore,
    scenario: str = FOUR_TWOS_V5_FAKE_SCENARIO_VALID,
) -> CodexCliResearchExecutor:
    """Compose the v5 fake boundary with the real executor and checker."""

    materialized = action
    if not action.new_input_blobs:
        task_payload = store.get(action.envelope.target_digest)
        materialized = ProposedResearchAction(
            action.binding,
            action.envelope,
            (
                ResearchOutputBlob.capture(
                    FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE,
                    task_payload,
                ),
            ),
        )
    boundary = DeterministicFourTwosV5CodexBoundary(
        materialized,
        scenario=scenario,
    )
    checker = FourTwosV5CodexRoleChecker(boundary.task.role)
    return CodexCliResearchExecutor(
        boundary,
        worker_identity_digest=action.binding.worker_identity_digest,
        store=store,
        checkers={action.binding.checker_identity_digest: checker},
    )


__all__ = [
    "DeterministicFourTwosV5CodexBoundary",
    "FOUR_TWOS_V5_FAKE_BOUNDARY_PROFILE",
    "FOUR_TWOS_V5_FAKE_SCENARIOS",
    "FOUR_TWOS_V5_FAKE_SCENARIO_MALFORMED_OUTPUT",
    "FOUR_TWOS_V5_FAKE_SCENARIO_VALID",
    "FOUR_TWOS_V5_FAKE_SCENARIO_WORKER_FAILURE",
    "FourTwosV5FakeCodexError",
    "build_fake_four_twos_v5_codex_executor",
]
