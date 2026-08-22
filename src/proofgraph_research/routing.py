"""Fail-closed execution routing for heterogeneous research campaigns.

The campaign runner intentionally knows only the ``ResearchAttemptExecutor``
protocol.  A real research campaign, however, mixes cheap in-process workers,
isolated deterministic tools, and live model workers.  This module provides
the small missing composition seam without changing campaign state or giving
any backend authority over checker interpretation.
"""

from __future__ import annotations

from collections.abc import Mapping

from proofgraph.canonical import validate_digest

from .campaign import ResearchAttemptExecutor
from .models import CheckedResearchAttempt, ProposedResearchAction


class ResearchExecutionRoutingError(ValueError):
    """An action cannot be dispatched to its digest-bound executor."""


class ResearchAttemptExecutorRouter:
    """Dispatch actions by their immutable worker implementation identity.

    Routing is deliberately exact: every permitted worker identity must be
    registered, there is no default backend, and an executor cannot substitute
    an attempt for another action.  Multiple identities may intentionally map
    to the same executor instance.
    """

    def __init__(
        self,
        executors: Mapping[str, ResearchAttemptExecutor],
    ) -> None:
        if not isinstance(executors, Mapping) or not executors:
            raise ResearchExecutionRoutingError(
                "research executor routes must be a nonempty mapping"
            )
        routes: dict[str, ResearchAttemptExecutor] = {}
        for raw_identity, executor in executors.items():
            try:
                identity = validate_digest(raw_identity)
            except (TypeError, ValueError) as exc:
                raise ResearchExecutionRoutingError(
                    "research executor route key must be a canonical digest"
                ) from exc
            if not isinstance(executor, ResearchAttemptExecutor):
                raise ResearchExecutionRoutingError(
                    "research executor route value does not implement the protocol"
                )
            routes[identity] = executor
        self._executors = routes

    @property
    def worker_identity_digests(self) -> tuple[str, ...]:
        """Return the deterministic inventory of routable worker identities."""

        return tuple(sorted(self._executors))

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        if type(action) is not ProposedResearchAction:
            raise ResearchExecutionRoutingError("research action has wrong type")
        action.__post_init__()
        if type(resolved_inputs) is not dict:
            raise ResearchExecutionRoutingError(
                "routed research inputs must be an exact dictionary"
            )
        identity = action.binding.worker_identity_digest
        try:
            executor = self._executors[identity]
        except KeyError as exc:
            raise ResearchExecutionRoutingError(
                f"no research executor is registered for {identity}"
            ) from exc
        attempt = executor.execute(action, resolved_inputs)
        if type(attempt) is not CheckedResearchAttempt:
            raise ResearchExecutionRoutingError(
                "routed research executor returned another attempt type"
            )
        attempt.__post_init__()
        if attempt.action.binding.action_digest != action.binding.action_digest:
            raise ResearchExecutionRoutingError(
                "routed research executor returned an attempt for another action"
            )
        return attempt


__all__ = [
    "ResearchAttemptExecutorRouter",
    "ResearchExecutionRoutingError",
]
