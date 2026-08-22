from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchResourceBudget,
    ResearchToolPolicy,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    ResearchActionBinding,
)
from proofgraph_research.routing import (
    ResearchAttemptExecutorRouter,
    ResearchExecutionRoutingError,
)


BOUNDARY = sha256_digest(b"router-test-boundary")
WORKER_A = sha256_digest(b"router-test-worker-a")
WORKER_B = sha256_digest(b"router-test-worker-b")
CHECKER = sha256_digest(b"router-test-checker")
FRONTIER = sha256_digest(b"router-test-frontier")
TARGET = sha256_digest(b"router-test-target")


def _action(worker_identity: str, *, node_id: str = "router-test") -> ProposedResearchAction:
    envelope = ResearchNodeEnvelope(
        node_id=node_id,
        frontier_digest=FRONTIER,
        target_digest=TARGET,
        context_digests=(),
        instruction="Exercise the exact execution route.",
        budget=ResearchResourceBudget(1, 64, 64, 1_000, 1 << 20, 0, 0),
        tool_policy=ResearchToolPolicy(BOUNDARY),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id="router-test-adapter",
        action_kind="router-test-action",
        strategy_id="router-test-strategy",
        worker_identity_digest=worker_identity,
        checker_capability="router-test-check",
        checker_identity_digest=CHECKER,
    ).with_digest()
    return ProposedResearchAction(binding, envelope)


@dataclass
class _Executor:
    calls: list[str]
    substitute: ProposedResearchAction | None = None

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        self.calls.append(action.binding.worker_identity_digest)
        selected = action if self.substitute is None else self.substitute
        telemetry = ResearchNodeTelemetry(
            selected.envelope.payload_digest,
            selected.binding.worker_identity_digest,
            "failed",
            None,
            "test-only",
            "measured",
            1,
            0,
            0,
            0,
        )
        return CheckedResearchAttempt(selected, None, telemetry, None)


class ResearchAttemptExecutorRouterTests(unittest.TestCase):
    def test_routes_exact_worker_identity_and_exposes_sorted_inventory(self) -> None:
        first = _Executor([])
        second = _Executor([])
        router = ResearchAttemptExecutorRouter(
            {WORKER_B: second, WORKER_A: first}
        )
        action = _action(WORKER_B)
        attempt = router.execute(action, {TARGET: b"router-test-target"})
        self.assertEqual(attempt.action, action)
        self.assertEqual(first.calls, [])
        self.assertEqual(second.calls, [WORKER_B])
        self.assertEqual(
            router.worker_identity_digests,
            tuple(sorted((WORKER_A, WORKER_B))),
        )

    def test_has_no_fallback_for_an_unregistered_worker(self) -> None:
        router = ResearchAttemptExecutorRouter({WORKER_A: _Executor([])})
        with self.assertRaisesRegex(
            ResearchExecutionRoutingError, "no research executor is registered"
        ):
            router.execute(_action(WORKER_B), {TARGET: b"router-test-target"})

    def test_rejects_noncanonical_routes_and_nonexact_inputs(self) -> None:
        with self.assertRaises(ResearchExecutionRoutingError):
            ResearchAttemptExecutorRouter({"worker-a": _Executor([])})
        with self.assertRaises(ResearchExecutionRoutingError):
            ResearchAttemptExecutorRouter({})
        router = ResearchAttemptExecutorRouter({WORKER_A: _Executor([])})
        with self.assertRaisesRegex(
            ResearchExecutionRoutingError, "exact dictionary"
        ):
            router.execute(
                _action(WORKER_A),
                MappingProxyType({}),  # type: ignore[arg-type]
            )

    def test_rejects_an_executor_substituting_another_action(self) -> None:
        replacement = _action(WORKER_A, node_id="router-substitute")
        router = ResearchAttemptExecutorRouter(
            {WORKER_A: _Executor([], substitute=replacement)}
        )
        with self.assertRaisesRegex(
            ResearchExecutionRoutingError, "another action"
        ):
            router.execute(_action(WORKER_A), {TARGET: b"router-test-target"})


if __name__ == "__main__":
    unittest.main()
