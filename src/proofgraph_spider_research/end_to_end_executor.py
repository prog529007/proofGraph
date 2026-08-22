"""Fail-closed execution dispatch for the heterogeneous spider campaign.

The campaign runner supplies only an already-selected action and its exact
resolved CAS bytes.  This module routes that action across three deliberately
different boundaries without using a permissive action-kind fallback:

* an explicit inventory of zero-tool worker/checker identities runs through
  the ordinary in-process executor;
* a canonical, action-specific Codex request selects an injected executor
  factory only after its complete action has been reconstructed; and
* the single deterministic Lean worker/checker identity selects one injected
  sandbox executor only after the complete Lean action is reconstructed.

Every backend remains authority-inert.  This layer creates no submissions or
checks itself and rejects a backend result for any action other than the one
it was given.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.research import ResearchOutputBlob
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.models import CheckedResearchAttempt, ProposedResearchAction

from .end_to_end_codex import (
    SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE,
    SpiderCodexRoleTask,
    build_spider_codex_role_action,
)
from .end_to_end_lean import (
    build_lean_check_action,
    deterministic_lean_worker_identity,
)
from .end_to_end_wire import LEAN_GOAL_MEDIA_TYPE, LeanGoal


class SpiderEndToEndExecutionError(ValueError):
    """An action or backend differs from its exact heterogeneous route."""


@runtime_checkable
class SpiderCodexExecutorFactory(Protocol):
    """Construct the executor bound to one exact dynamic Codex action."""

    def __call__(
        self,
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> ResearchAttemptExecutor: ...


def _fail(message: str) -> None:
    raise SpiderEndToEndExecutionError(message)


def _validated_routes(routes: object) -> dict[str, str]:
    if not isinstance(routes, Mapping) or not routes:
        _fail("static spider execution routes must be a nonempty mapping")
    validated: dict[str, str] = {}
    for worker_value, checker_value in routes.items():
        try:
            worker = validate_digest(worker_value)  # type: ignore[arg-type]
            checker = validate_digest(checker_value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise SpiderEndToEndExecutionError(
                "static spider route identities must be canonical digests"
            ) from exc
        validated[worker] = checker
    lean_worker = deterministic_lean_worker_identity()
    if lean_worker in validated:
        _fail("the deterministic Lean worker cannot be registered as static")
    return validated


def _exact_inputs(
    action: ProposedResearchAction,
    resolved_inputs: object,
) -> dict[str, bytes]:
    if type(resolved_inputs) is not dict:
        _fail("heterogeneous spider inputs must be an exact dictionary")
    required = {
        action.envelope.target_digest,
        *action.envelope.context_digests,
    }
    if set(resolved_inputs) != required:
        _fail("heterogeneous spider inputs differ from the action envelope")
    result = dict(resolved_inputs)
    for digest, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            _fail("heterogeneous spider input bytes differ from their digest")
    return result


def _optional_proposal_blob_matches(
    action: ProposedResearchAction,
    expected: ProposedResearchAction,
) -> bool:
    """Accept both a fresh proposal and its blob-free journal replay form."""

    return (
        not action.new_input_blobs
        or action.new_input_blobs == expected.new_input_blobs
    )


def _require_exact_codex_action(
    action: ProposedResearchAction,
    inputs: Mapping[str, bytes],
) -> SpiderCodexRoleTask:
    target = inputs[action.envelope.target_digest]
    try:
        task = SpiderCodexRoleTask.from_bytes(target)
        expected_blob = ResearchOutputBlob.capture(
            SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE,
            target,
        )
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
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndExecutionError(
            "unregistered worker is not an exact spider Codex action"
        ) from exc
    if (
        action.binding != expected.binding
        or action.envelope != expected.envelope
        or expected.new_input_blobs != (expected_blob,)
        or not _optional_proposal_blob_matches(action, expected)
    ):
        _fail("spider Codex action differs from its exact worker/checker binding")
    return task


def _require_exact_lean_action(
    action: ProposedResearchAction,
    inputs: Mapping[str, bytes],
) -> LeanGoal:
    target = inputs[action.envelope.target_digest]
    try:
        goal = LeanGoal.from_bytes(target)
        expected_blob = ResearchOutputBlob.capture(LEAN_GOAL_MEDIA_TYPE, target)
        expected = build_lean_check_action(
            adapter_id=action.binding.adapter_id,
            frontier_digest=action.envelope.frontier_digest,
            goal=goal,
            max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
            max_peak_memory_bytes=action.envelope.budget.max_peak_memory_bytes,
        )
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndExecutionError(
            "deterministic Lean route target is not an exact Lean action"
        ) from exc
    if (
        action.binding != expected.binding
        or action.envelope != expected.envelope
        or expected.new_input_blobs != (expected_blob,)
        or not _optional_proposal_blob_matches(action, expected)
    ):
        _fail("deterministic Lean action differs from its exact worker/checker binding")
    return goal


def _require_zero_tool_static_action(
    action: ProposedResearchAction,
    expected_checker_identity: str,
) -> None:
    envelope = action.envelope
    if action.binding.checker_identity_digest != expected_checker_identity:
        _fail("static spider worker is paired with another checker identity")
    if (
        envelope.network_policy.mode != "disabled"
        or envelope.budget.max_network_requests != 0
        or envelope.tool_policy.allowed_tool_ids
        or envelope.budget.max_tool_calls != 0
    ):
        _fail("static spider route must remain zero-tool and network-disabled")


def _checked_attempt_for(
    action: ProposedResearchAction,
    executor: ResearchAttemptExecutor,
    inputs: dict[str, bytes],
) -> CheckedResearchAttempt:
    attempt = executor.execute(action, inputs)
    if type(attempt) is not CheckedResearchAttempt:
        _fail("heterogeneous spider backend returned another attempt type")
    try:
        attempt.__post_init__()
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndExecutionError(
            "heterogeneous spider backend returned a malformed attempt"
        ) from exc
    if attempt.action != action:
        _fail("heterogeneous spider backend returned an attempt for another action")
    return attempt


class SpiderHeterogeneousAttemptExecutor:
    """Strictly compose static, dynamic Codex, and deterministic Lean routes."""

    __slots__ = (
        "_codex_executor_factory",
        "_in_process_executor",
        "_lean_executor",
        "_static_routes",
        "store",
    )

    def __init__(
        self,
        *,
        store: ContentAddressedStore,
        in_process_executor: InProcessResearchExecutor,
        static_routes: Mapping[str, str],
        codex_executor_factory: SpiderCodexExecutorFactory,
        lean_executor: ResearchAttemptExecutor,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("heterogeneous spider executor requires a content-addressed store")
        if type(in_process_executor) is not InProcessResearchExecutor:
            _fail("static spider routes require the exact in-process executor")
        routes = _validated_routes(static_routes)
        if not isinstance(codex_executor_factory, SpiderCodexExecutorFactory):
            _fail("spider Codex executor factory does not implement its protocol")
        if not isinstance(lean_executor, ResearchAttemptExecutor):
            _fail("deterministic Lean executor does not implement its protocol")
        self.store = store
        self._in_process_executor = in_process_executor
        self._static_routes = routes
        self._codex_executor_factory = codex_executor_factory
        self._lean_executor = lean_executor

    @property
    def static_worker_identity_digests(self) -> tuple[str, ...]:
        """Return the immutable, deterministic inventory of static routes."""

        return tuple(sorted(self._static_routes))

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        if type(action) is not ProposedResearchAction:
            _fail("heterogeneous spider action has the wrong type")
        action.__post_init__()
        inputs = _exact_inputs(action, resolved_inputs)
        worker_identity = action.binding.worker_identity_digest

        static_checker = self._static_routes.get(worker_identity)
        if static_checker is not None:
            _require_zero_tool_static_action(action, static_checker)
            executor: ResearchAttemptExecutor = self._in_process_executor
        elif worker_identity == deterministic_lean_worker_identity():
            _require_exact_lean_action(action, inputs)
            executor = self._lean_executor
        else:
            _require_exact_codex_action(action, inputs)
            executor = self._codex_executor_factory(action, self.store)
            if not isinstance(executor, ResearchAttemptExecutor):
                _fail("spider Codex factory returned another executor type")

        return _checked_attempt_for(action, executor, inputs)


__all__ = [
    "SpiderCodexExecutorFactory",
    "SpiderEndToEndExecutionError",
    "SpiderHeterogeneousAttemptExecutor",
]
