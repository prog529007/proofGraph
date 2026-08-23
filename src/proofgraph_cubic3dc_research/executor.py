"""Exact heterogeneous dispatch for the cubic 3DC research campaign.

The campaign has only three execution routes: ordinary zero-tool components,
the exact cubic Lean worker/checker pair, and the existing live Codex boundary.
This module joins those routes without introducing another runtime platform.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.models import CheckedResearchAttempt, ProposedResearchAction

from .components import EXPLORE_ACTION_KIND, SKEPTIC_ACTION_KIND
from .lean import Cubic3DCLeanGoal
from .lean_components import LEAN_ACTION_KINDS, build_cubic3dc_lean_action
from .problem import Cubic3DCProblemPackage


class Cubic3DCExecutionError(ValueError):
    """An action differs from the exact backend route selected for it."""


@runtime_checkable
class Cubic3DCCodexExecutorFactory(Protocol):
    """The callable surface implemented by the live cubic Codex factory."""

    def __call__(
        self,
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> ResearchAttemptExecutor: ...


def _fail(message: str) -> None:
    raise Cubic3DCExecutionError(message)


def _exact_inputs(
    action: ProposedResearchAction,
    resolved_inputs: object,
) -> dict[str, bytes]:
    if type(resolved_inputs) is not dict:
        _fail("cubic3dc heterogeneous inputs must be an exact dictionary")
    required = {action.envelope.target_digest, *action.envelope.context_digests}
    if set(resolved_inputs) != required:
        _fail("cubic3dc heterogeneous inputs differ from the action envelope")
    result = dict(resolved_inputs)
    for digest, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            _fail("cubic3dc heterogeneous input differs from its digest")
    return result


def _static_routes(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping) or not value:
        _fail("cubic3dc static routes must be a nonempty mapping")
    result: dict[str, str] = {}
    for worker, checker in value.items():
        try:
            worker_digest = validate_digest(worker)  # type: ignore[arg-type]
            checker_digest = validate_digest(checker)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise Cubic3DCExecutionError(
                "cubic3dc static routes must contain canonical digests"
            ) from exc
        result[worker_digest] = checker_digest
    return result


def _checked(
    action: ProposedResearchAction,
    executor: ResearchAttemptExecutor,
    inputs: dict[str, bytes],
) -> CheckedResearchAttempt:
    attempt = executor.execute(action, inputs)
    if type(attempt) is not CheckedResearchAttempt:
        _fail("cubic3dc backend returned another attempt type")
    attempt.__post_init__()
    if attempt.action != action:
        _fail("cubic3dc backend returned an attempt for another action")
    return attempt


class Cubic3DCHeterogeneousAttemptExecutor:
    """Route static, exact Lean, and live exploration/skeptic actions."""

    __slots__ = (
        "_codex_factory",
        "_in_process",
        "_routes",
        "problem_package",
        "store",
    )

    def __init__(
        self,
        *,
        store: ContentAddressedStore,
        in_process_executor: InProcessResearchExecutor,
        static_routes: Mapping[str, str],
        codex_executor_factory: Cubic3DCCodexExecutorFactory,
        problem_package: Cubic3DCProblemPackage,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic3dc heterogeneous executor requires a CAS")
        if type(in_process_executor) is not InProcessResearchExecutor:
            _fail("cubic3dc local routes require the exact in-process executor")
        if not isinstance(codex_executor_factory, Cubic3DCCodexExecutorFactory):
            _fail("cubic3dc Codex factory does not implement its protocol")
        package = problem_package
        if type(package) is not Cubic3DCProblemPackage:
            _fail("cubic3dc heterogeneous executor requires an exact problem package")
        package.__post_init__()
        self.store = store
        self.problem_package = package
        self._in_process = in_process_executor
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
            _fail("cubic3dc heterogeneous action has the wrong type")
        action.__post_init__()
        inputs = _exact_inputs(action, resolved_inputs)

        worker = action.binding.worker_identity_digest
        checker = self._routes.get(worker)
        if checker is not None:
            if (
                action.binding.checker_identity_digest != checker
                or action.envelope.network_policy.mode != "disabled"
                or action.envelope.budget.max_network_requests != 0
                or action.envelope.budget.max_tool_calls != 0
                or action.envelope.tool_policy.allowed_tool_ids
            ):
                _fail("cubic3dc local action differs from its zero-tool route")
            executor: ResearchAttemptExecutor = self._in_process
        elif action.binding.action_kind in LEAN_ACTION_KINDS:
            try:
                goal = Cubic3DCLeanGoal.from_bytes(
                    inputs[action.envelope.target_digest]
                )
                expected = build_cubic3dc_lean_action(
                    adapter_id=action.binding.adapter_id,
                    frontier_digest=action.envelope.frontier_digest,
                    goal=goal,
                    problem_package=self.problem_package,
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise Cubic3DCExecutionError(
                    "cubic3dc Lean action cannot be reconstructed"
                ) from exc
            if (
                action.binding != expected.binding
                or action.envelope != expected.envelope
            ):
                _fail("cubic3dc Lean action differs from its exact reconstruction")
            executor = self._in_process
        elif action.binding.action_kind in {
            EXPLORE_ACTION_KIND,
            SKEPTIC_ACTION_KIND,
        }:
            executor = self._codex_factory(action, self.store)
            if not isinstance(executor, ResearchAttemptExecutor):
                _fail("cubic3dc Codex factory returned another executor type")
        else:
            _fail("cubic3dc action has no installed execution route")
        return _checked(action, executor, inputs)


__all__ = [
    "Cubic3DCCodexExecutorFactory",
    "Cubic3DCExecutionError",
    "Cubic3DCHeterogeneousAttemptExecutor",
]
