"""Fail-closed heterogeneous dispatch for the decomposed FourTwos v5 run."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.models import CheckedResearchAttempt, ProposedResearchAction

from .end_to_end_v5_codex import (
    FourTwosV5CodexRoleTask,
    build_four_twos_v5_codex_role_action,
)
from .end_to_end_v5_lean import (
    V5LeanGoal,
    deterministic_v5_lean_worker_identity,
    reconstruct_v5_lean_check_action_from_cas,
)


class FourTwosV5ExecutionError(ValueError):
    """A v5 action differs from its declared backend route."""


@runtime_checkable
class FourTwosV5CodexExecutorFactory(Protocol):
    def __call__(
        self,
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> ResearchAttemptExecutor: ...


def _fail(message: str) -> None:
    raise FourTwosV5ExecutionError(message)


def _exact_inputs(
    action: ProposedResearchAction,
    resolved_inputs: object,
) -> dict[str, bytes]:
    if type(resolved_inputs) is not dict:
        _fail("v5 heterogeneous inputs must be an exact dictionary")
    required = {action.envelope.target_digest, *action.envelope.context_digests}
    if set(resolved_inputs) != required:
        _fail("v5 heterogeneous inputs differ from the action envelope")
    result = dict(resolved_inputs)
    for digest, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            _fail("v5 heterogeneous input bytes differ from their digest")
    return result


def _routes(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping) or not value:
        _fail("v5 static routes must be a nonempty mapping")
    result: dict[str, str] = {}
    for worker, checker in value.items():
        try:
            worker_digest = validate_digest(worker)  # type: ignore[arg-type]
            checker_digest = validate_digest(checker)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise FourTwosV5ExecutionError(
                "v5 static routes must contain canonical digests"
            ) from exc
        result[worker_digest] = checker_digest
    if deterministic_v5_lean_worker_identity() in result:
        _fail("v5 Lean worker cannot be installed as a static route")
    return result


def _checked(
    action: ProposedResearchAction,
    executor: ResearchAttemptExecutor,
    inputs: dict[str, bytes],
) -> CheckedResearchAttempt:
    attempt = executor.execute(action, inputs)
    if type(attempt) is not CheckedResearchAttempt:
        _fail("v5 backend returned another attempt type")
    attempt.__post_init__()
    if attempt.action != action:
        _fail("v5 backend returned an attempt for another action")
    return attempt


class FourTwosV5HeterogeneousAttemptExecutor:
    """Route exact front-half/static, v5 Codex, and v5 Lean actions."""

    __slots__ = (
        "_codex_factory",
        "_in_process",
        "_lean",
        "_static_routes",
        "store",
    )

    def __init__(
        self,
        *,
        store: ContentAddressedStore,
        in_process_executor: InProcessResearchExecutor,
        static_routes: Mapping[str, str],
        codex_executor_factory: FourTwosV5CodexExecutorFactory,
        lean_executor: ResearchAttemptExecutor,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("v5 heterogeneous executor requires a CAS")
        if type(in_process_executor) is not InProcessResearchExecutor:
            _fail("v5 static routes require the exact in-process executor")
        if not isinstance(codex_executor_factory, FourTwosV5CodexExecutorFactory):
            _fail("v5 Codex factory does not implement its protocol")
        if not isinstance(lean_executor, ResearchAttemptExecutor):
            _fail("v5 Lean executor does not implement its protocol")
        self.store = store
        self._in_process = in_process_executor
        self._static_routes = _routes(static_routes)
        self._codex_factory = codex_executor_factory
        self._lean = lean_executor

    @property
    def static_worker_identity_digests(self) -> tuple[str, ...]:
        return tuple(sorted(self._static_routes))

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        if type(action) is not ProposedResearchAction:
            _fail("v5 heterogeneous action has the wrong type")
        action.__post_init__()
        inputs = _exact_inputs(action, resolved_inputs)
        worker = action.binding.worker_identity_digest
        checker = self._static_routes.get(worker)
        if checker is not None:
            if (
                action.binding.checker_identity_digest != checker
                or action.envelope.network_policy.mode != "disabled"
                or action.envelope.budget.max_network_requests != 0
                or action.envelope.budget.max_tool_calls != 0
                or action.envelope.tool_policy.allowed_tool_ids
            ):
                _fail("v5 static action differs from its zero-tool route")
            executor: ResearchAttemptExecutor = self._in_process
        elif worker == deterministic_v5_lean_worker_identity():
            try:
                goal = V5LeanGoal.from_bytes(
                    inputs[action.envelope.target_digest]
                )
                expected = reconstruct_v5_lean_check_action_from_cas(
                    store=self.store,
                    adapter_id=action.binding.adapter_id,
                    frontier_digest=action.envelope.frontier_digest,
                    goal_payload_digest=goal.payload_digest,
                    max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
                    max_peak_memory_bytes=(
                        action.envelope.budget.max_peak_memory_bytes
                    ),
                )
            except (TypeError, ValueError) as exc:
                raise FourTwosV5ExecutionError(
                    "v5 Lean action cannot be reconstructed from CAS"
                ) from exc
            if action.binding != expected.binding or action.envelope != expected.envelope:
                _fail("v5 Lean action differs from its canonical reconstruction")
            executor = self._lean
        else:
            try:
                task = FourTwosV5CodexRoleTask.from_bytes(
                    inputs[action.envelope.target_digest]
                )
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
                    max_network_requests=(
                        action.envelope.budget.max_network_requests
                    ),
                )
            except (TypeError, ValueError) as exc:
                raise FourTwosV5ExecutionError(
                    "unregistered worker is not a canonical v5 Codex action"
                ) from exc
            if action.binding != expected.binding or action.envelope != expected.envelope:
                _fail("v5 Codex action differs from its canonical binding")
            executor = self._codex_factory(action, self.store)
            if not isinstance(executor, ResearchAttemptExecutor):
                _fail("v5 Codex factory returned another executor type")
        return _checked(action, executor, inputs)


__all__ = [
    "FourTwosV5CodexExecutorFactory",
    "FourTwosV5ExecutionError",
    "FourTwosV5HeterogeneousAttemptExecutor",
]
