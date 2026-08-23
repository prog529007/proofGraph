"""Runtime-only worker/checker registry for experimental research campaigns.

This module deliberately reuses :class:`proofgraph.research.ResearchWorker`
and the frozen research checker protocol.  It adds no wire-level worker API;
it only ensures that the implementations selected by an action are the ones
actually invoked.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import resource
import sys
import time

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNodeTelemetry,
    ResearchWorker,
    wrap_worker_outputs,
)

from .models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    bind_check_outcome,
)
from .protocols import ResearchChecker


class ResearchComponentError(ValueError):
    """A selected runtime component is absent or inconsistently registered."""


class ResearchComponentRegistry:
    """Resolve digest-bound research workers and checkers.

    The registry is intentionally runtime-only.  The identities remain in the
    action record; callable objects never enter canonical campaign state.
    """

    def __init__(
        self,
        *,
        workers: Mapping[str, ResearchWorker],
        checkers: Mapping[str, ResearchChecker],
    ) -> None:
        self._workers = self._validate_workers(workers)
        self._checkers = self._validate_checkers(checkers)

    @staticmethod
    def _validate_workers(
        workers: Mapping[str, ResearchWorker],
    ) -> dict[str, ResearchWorker]:
        if not isinstance(workers, Mapping):
            raise ResearchComponentError("workers must be a mapping")
        result: dict[str, ResearchWorker] = {}
        for identity, worker in workers.items():
            try:
                canonical = validate_digest(identity)
            except (TypeError, ValueError) as exc:
                raise ResearchComponentError(
                    "worker registry key must be a canonical digest"
                ) from exc
            if not isinstance(worker, ResearchWorker):
                raise ResearchComponentError(
                    "worker registry value must implement ResearchWorker"
                )
            result[canonical] = worker
        return result

    @staticmethod
    def _validate_checkers(
        checkers: Mapping[str, ResearchChecker],
    ) -> dict[str, ResearchChecker]:
        if not isinstance(checkers, Mapping):
            raise ResearchComponentError("checkers must be a mapping")
        result: dict[str, ResearchChecker] = {}
        for identity, checker in checkers.items():
            try:
                canonical = validate_digest(identity)
            except (TypeError, ValueError) as exc:
                raise ResearchComponentError(
                    "checker registry key must be a canonical digest"
                ) from exc
            if not isinstance(checker, ResearchChecker):
                raise ResearchComponentError(
                    "checker registry value must implement ResearchChecker"
                )
            if checker.interface_version != "research.checker/1":
                raise ResearchComponentError(
                    "checker registry value has another interface version"
                )
            result[canonical] = checker
        return result

    def worker_for(self, action: ProposedResearchAction) -> ResearchWorker:
        if type(action) is not ProposedResearchAction:
            raise ResearchComponentError("research action has wrong type")
        action.__post_init__()
        identity = action.binding.worker_identity_digest
        try:
            return self._workers[identity]
        except KeyError as exc:
            raise ResearchComponentError(
                f"no worker is registered for {identity}"
            ) from exc

    def checker_for(self, action: ProposedResearchAction) -> ResearchChecker:
        if type(action) is not ProposedResearchAction:
            raise ResearchComponentError("research action has wrong type")
        action.__post_init__()
        identity = action.binding.checker_identity_digest
        try:
            checker = self._checkers[identity]
        except KeyError as exc:
            raise ResearchComponentError(
                f"no checker is registered for {identity}"
            ) from exc
        if checker.capability != action.binding.checker_capability:
            raise ResearchComponentError(
                "registered checker capability differs from the selected action"
            )
        return checker


class InProcessResearchExecutor:
    """Execute one zero-tool, network-disabled research action in process.

    This is the small POC/test executor.  Withheld rediscovery workers use a
    separate sandboxed subprocess adapter so repository contents are not an
    ambient oracle.
    """

    def __init__(
        self,
        registry: ResearchComponentRegistry,
        *,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
        peak_memory_bytes: Callable[[], int] | None = None,
    ) -> None:
        if type(registry) is not ResearchComponentRegistry:
            raise ResearchComponentError("registry has wrong type")
        self._registry = registry
        self._monotonic_ns = monotonic_ns
        if peak_memory_bytes is None:
            self._peak_memory_bytes = _process_peak_memory_bytes
            self._measure_process_hwm_increase = True
        else:
            # Injected measurements retain the original single-sample,
            # absolute-value contract used by deterministic tests and callers.
            self._peak_memory_bytes = peak_memory_bytes
            self._measure_process_hwm_increase = False

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: Mapping[str, bytes],
    ) -> CheckedResearchAttempt:
        if type(action) is not ProposedResearchAction:
            raise ResearchComponentError("research action has wrong type")
        action.__post_init__()
        if not isinstance(resolved_inputs, Mapping):
            raise ResearchComponentError("resolved inputs must be a mapping")
        envelope = action.envelope
        required_inputs = {envelope.target_digest, *envelope.context_digests}
        if set(resolved_inputs) != required_inputs:
            raise ResearchComponentError(
                "resolved inputs must exactly match the action envelope"
            )
        for digest_value, payload in resolved_inputs.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                raise ResearchComponentError(
                    "resolved input bytes differ from their digest"
                )
        if (
            envelope.network_policy.mode != "disabled"
            or envelope.budget.max_network_requests != 0
            or envelope.tool_policy.allowed_tool_ids
            or envelope.budget.max_tool_calls != 0
        ):
            raise ResearchComponentError(
                "in-process research execution requires zero tools and disabled network"
            )
        worker = self._registry.worker_for(action)
        checker = self._registry.checker_for(action)
        peak_memory_started = (
            self._peak_memory_bytes()
            if self._measure_process_hwm_increase
            else None
        )
        started = self._monotonic_ns()
        try:
            raw_outputs = worker(envelope)
            submission = wrap_worker_outputs(
                envelope,
                action.binding.worker_identity_digest,
                raw_outputs,
            )
        except Exception as exc:
            telemetry = self._telemetry(
                action,
                started=started,
                outcome="failed",
                submission_digest=None,
                diagnostic=f"worker-failed:{type(exc).__name__}",
                peak_memory_started=peak_memory_started,
            )
            return CheckedResearchAttempt(action, None, telemetry, None)

        try:
            raw_check = checker.check(envelope, submission, resolved_inputs)
            check_result = bind_check_outcome(action, submission, raw_check)
            diagnostic = ""
        except Exception as exc:
            check_result = None
            diagnostic = f"checker-failed:{type(exc).__name__}"
        telemetry = self._telemetry(
            action,
            started=started,
            outcome="submitted",
            submission_digest=submission.payload_digest,
            diagnostic=diagnostic,
            peak_memory_started=peak_memory_started,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check_result)

    def _telemetry(
        self,
        action: ProposedResearchAction,
        *,
        started: int,
        outcome: str,
        submission_digest: str | None,
        diagnostic: str,
        peak_memory_started: int | None,
    ) -> ResearchNodeTelemetry:
        ended = self._monotonic_ns()
        elapsed_ns = max(0, ended - started)
        wall_time_ms = (elapsed_ns + 999_999) // 1_000_000
        peak_memory_ended = self._peak_memory_bytes()
        peak_memory = (
            peak_memory_ended
            if peak_memory_started is None
            else max(0, peak_memory_ended - peak_memory_started)
        )
        return ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            outcome,
            submission_digest,
            diagnostic,
            "measured",
            wall_time_ms,
            peak_memory,
            0,
            0,
        )


def _process_peak_memory_bytes() -> int:
    """Return the process high-water mark in bytes on Linux and Darwin.

    The in-process executor reports an action's increase in this value.  That
    prevents a high-water mark established by an earlier action from being
    charged repeatedly, but it is only a POC approximation: allocations that
    fit below the pre-existing process high-water mark are not observable.
    Process isolation is required for a true per-attempt peak measurement.
    """

    usage = resource.getrusage(resource.RUSAGE_SELF)
    peak = max(0, int(usage.ru_maxrss))
    # Linux reports KiB while Darwin reports bytes.  Keep this conversion at
    # the resource boundary so telemetry and persisted budgets use bytes on
    # both hosts.
    return peak if sys.platform == "darwin" else peak * 1024


__all__ = [
    "InProcessResearchExecutor",
    "ResearchComponentError",
    "ResearchComponentRegistry",
]
