"""Compact heterogeneous dispatch for the exact-spider batch campaign."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.models import CheckedResearchAttempt, ProposedResearchAction
from proofgraph_spider_research.end_to_end_lean import LEAN_CHECK_ACTION_KIND

from .codex import (
    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
    EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND,
)
from .lean import DeterministicLeanAttemptExecutor


class ExactSpiderBatchExecutionError(ValueError):
    """An action differs from its installed exact-spider execution route."""


@runtime_checkable
class ExactSpiderBatchCodexExecutorFactory(Protocol):
    """Callable live boundary used for exploration and skeptic actions."""

    def __call__(
        self,
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> ResearchAttemptExecutor: ...


def _fail(message: str) -> None:
    raise ExactSpiderBatchExecutionError(message)


def _static_routes(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping) or not value:
        _fail("exact-spider static routes must be a nonempty mapping")
    result: dict[str, str] = {}
    for worker, checker in value.items():
        try:
            worker_digest = validate_digest(worker)  # type: ignore[arg-type]
            checker_digest = validate_digest(checker)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ExactSpiderBatchExecutionError(
                "exact-spider static routes must contain canonical digests"
            ) from exc
        if worker_digest in result:
            _fail("exact-spider static routes contain a duplicate worker")
        result[worker_digest] = checker_digest
    return result


def _exact_inputs(
    action: ProposedResearchAction,
    resolved_inputs: object,
) -> dict[str, bytes]:
    if type(resolved_inputs) is not dict:
        _fail("exact-spider heterogeneous inputs must be an exact dictionary")
    required = {action.envelope.target_digest, *action.envelope.context_digests}
    if set(resolved_inputs) != required:
        _fail("exact-spider heterogeneous inputs differ from the action envelope")
    result = dict(resolved_inputs)
    for digest, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            _fail("exact-spider heterogeneous input differs from its digest")
    return result


def _checked(
    action: ProposedResearchAction,
    executor: ResearchAttemptExecutor,
    inputs: dict[str, bytes],
) -> CheckedResearchAttempt:
    attempt = executor.execute(action, inputs)
    if type(attempt) is not CheckedResearchAttempt:
        _fail("exact-spider backend returned another attempt type")
    attempt.__post_init__()
    if attempt.action != action:
        _fail("exact-spider backend returned an attempt for another action")
    return attempt


class ExactSpiderBatchHeterogeneousAttemptExecutor:
    """Route static components, sealed Lean, and live Codex stages."""

    __slots__ = ("_codex_factory", "_in_process", "_lean", "_routes", "store")

    def __init__(
        self,
        *,
        store: ContentAddressedStore,
        in_process_executor: InProcessResearchExecutor,
        lean_executor: DeterministicLeanAttemptExecutor,
        static_routes: Mapping[str, str],
        codex_executor_factory: ExactSpiderBatchCodexExecutorFactory,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("exact-spider heterogeneous executor requires a CAS")
        if type(in_process_executor) is not InProcessResearchExecutor:
            _fail("exact-spider static routes require the in-process executor")
        if type(lean_executor) is not DeterministicLeanAttemptExecutor:
            _fail("exact-spider Lean route requires the sealed Lean executor")
        if lean_executor.store is not store:
            _fail("exact-spider Lean executor uses another CAS")
        if not isinstance(codex_executor_factory, ExactSpiderBatchCodexExecutorFactory):
            _fail("exact-spider Codex factory does not implement its protocol")
        self.store = store
        self._in_process = in_process_executor
        self._lean = lean_executor
        self._routes = _static_routes(static_routes)
        self._codex_factory = codex_executor_factory

    @property
    def static_worker_identity_digests(self) -> tuple[str, ...]:
        return tuple(sorted(self._routes))

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        if type(action) is not ProposedResearchAction:
            _fail("exact-spider heterogeneous action has the wrong type")
        action.__post_init__()
        inputs = _exact_inputs(action, resolved_inputs)

        checker = self._routes.get(action.binding.worker_identity_digest)
        if checker is not None:
            if (
                action.binding.checker_identity_digest != checker
                or action.envelope.network_policy.mode != "disabled"
                or action.envelope.budget.max_network_requests != 0
                or action.envelope.budget.max_tool_calls != 0
                or action.envelope.tool_policy.allowed_tool_ids
            ):
                _fail("exact-spider static action differs from its zero-tool route")
            executor: ResearchAttemptExecutor = self._in_process
        elif action.binding.action_kind == LEAN_CHECK_ACTION_KIND:
            if (
                action.envelope.network_policy.mode != "disabled"
                or action.envelope.budget.max_network_requests != 0
            ):
                _fail("exact-spider Lean action is not disabled-network")
            executor = self._lean
        elif action.binding.action_kind in {
            EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
            EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND,
        }:
            executor = self._codex_factory(action, self.store)
            if not isinstance(executor, ResearchAttemptExecutor):
                _fail("exact-spider Codex factory returned another executor type")
        else:
            _fail("exact-spider action has no installed execution route")
        return _checked(action, executor, inputs)


__all__ = [
    "ExactSpiderBatchCodexExecutorFactory",
    "ExactSpiderBatchExecutionError",
    "ExactSpiderBatchHeterogeneousAttemptExecutor",
]
