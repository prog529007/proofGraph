from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)
from proofgraph_spider_research.end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    build_spider_codex_role_action,
)
from proofgraph_spider_research.end_to_end_executor import (
    SpiderCodexExecutorFactory,
    SpiderEndToEndExecutionError,
    SpiderHeterogeneousAttemptExecutor,
)
from proofgraph_spider_research.end_to_end_lean import (
    build_lean_check_action,
    deterministic_lean_checker_identity,
    deterministic_lean_worker_identity,
    resolved_lean_toolchain_digest,
)
from proofgraph_spider_research.end_to_end_wire import (
    LeanGoal,
    lean_command_digest,
)


ADAPTER_ID = "proofgraph.spiders.research.heterogeneous-executor-test.v1"
STATIC_CAPABILITY = "check-static-fixture"


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


STATIC_WORKER_ID = _digest("static worker")
STATIC_CHECKER_ID = _digest("static checker")
STATIC_TARGET = b"exact static target"
STATIC_OUTPUT = b"exact static output"


class _StaticChecker:
    interface_version = "research.checker/1"
    capability = STATIC_CAPABILITY

    def check(  # type: ignore[no-untyped-def]
        self,
        envelope,
        submission,
        resolved_inputs,
    ):
        if resolved_inputs[envelope.target_digest] != STATIC_TARGET:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("static-target-mismatch",),
            )
        output = submission.outputs[0]
        if output.payload != STATIC_OUTPUT:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("static-output-mismatch",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (output.payload_digest,),
            ("static-output-exact",),
        )


def _static_worker(envelope):  # type: ignore[no-untyped-def]
    return (("application/octet-stream", STATIC_OUTPUT),)


def _static_action(*, with_tool: bool = False) -> ProposedResearchAction:
    target_digest = sha256_digest(STATIC_TARGET)
    envelope = ResearchNodeEnvelope(
        node_id="heterogeneous-static-fixture",
        frontier_digest=_digest("static frontier"),
        target_digest=target_digest,
        context_digests=(),
        instruction="Run the exact deterministic fixture transform.",
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=1024,
            max_total_output_bytes=1024,
            max_wall_time_ms=1_000,
            max_peak_memory_bytes=1 << 20,
            max_tool_calls=1 if with_tool else 0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            _digest("static sandbox"),
            ("fixture.tool",) if with_tool else (),
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=ADAPTER_ID,
        action_kind="static-fixture",
        strategy_id="static-fixture-v1",
        worker_identity_digest=STATIC_WORKER_ID,
        checker_capability=STATIC_CAPABILITY,
        checker_identity_digest=STATIC_CHECKER_ID,
    ).with_digest()
    return ProposedResearchAction(binding, envelope)


def _codex_action():
    snapshot = b"exact Codex snapshot"
    subject = b"exact Codex subject"
    contexts = tuple(sorted((sha256_digest(snapshot), sha256_digest(subject))))
    proposal = build_spider_codex_role_action(
        adapter_id=ADAPTER_ID,
        role=CODEX_ROLE_CONSTRUCTOR,
        model="gpt-5.6-test",
        frontier_digest=_digest("Codex frontier"),
        snapshot_payload_digest=sha256_digest(snapshot),
        subject_payload_digest=sha256_digest(subject),
        context_payload_digests=contexts,
    )
    reopened = ProposedResearchAction(proposal.binding, proposal.envelope)
    resolved = {
        proposal.envelope.target_digest: proposal.new_input_blobs[0].payload,
        sha256_digest(snapshot): snapshot,
        sha256_digest(subject): subject,
    }
    return proposal, reopened, resolved


def _lean_action():
    base = b"synthetic base archive identity"
    source = b"synthetic source archive identity"
    command = (sys.executable, "--version")
    goal = LeanGoal(
        task_claim_digest=_digest("Lean task claim"),
        module_name="ProofGraphSpiderSynthetic.Candidate",
        audit_module_name="ProofGraphSpiderSynthetic.CandidateAudit",
        theorem_name="ProofGraphSpiderSynthetic.target",
        expected_rendered_type="Synthetic fixture type",
        source_path="ProofGraphSpiderSynthetic/Candidate.lean",
        audit_path="ProofGraphSpiderSynthetic/CandidateAudit.lean",
        base_project_payload_digest=sha256_digest(base),
        source_payload_digest=sha256_digest(source),
        toolchain_digest=resolved_lean_toolchain_digest(command),
        command=command,
        command_digest=lean_command_digest(command),
    )
    proposal = build_lean_check_action(
        adapter_id=ADAPTER_ID,
        frontier_digest=_digest("Lean frontier"),
        goal=goal,
        max_wall_time_ms=4_321,
        max_peak_memory_bytes=123_456_789,
    )
    reopened = ProposedResearchAction(proposal.binding, proposal.envelope)
    resolved = {
        goal.payload_digest: goal.to_bytes(),
        goal.base_project_payload_digest: base,
        goal.source_payload_digest: source,
    }
    return proposal, reopened, resolved


def _failed_attempt(action: ProposedResearchAction) -> CheckedResearchAttempt:
    telemetry = ResearchNodeTelemetry(
        action.envelope.payload_digest,
        action.binding.worker_identity_digest,
        "failed",
        None,
        "synthetic-recording-executor",
        "unmeasured_external_import",
        None,
        None,
        None,
        None,
    )
    return CheckedResearchAttempt(action, None, telemetry, None)


class _RecordingExecutor:
    def __init__(
        self,
        *,
        returned_action: ProposedResearchAction | None = None,
    ) -> None:
        self.returned_action = returned_action
        self.calls: list[tuple[ProposedResearchAction, dict[str, bytes]]] = []

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        self.calls.append((action, dict(resolved_inputs)))
        return _failed_attempt(self.returned_action or action)


class _WrongResultExecutor:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        return "not an attempt"


class SpiderHeterogeneousAttemptExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = FilesystemContentAddressedStore(
            Path(self.temporary.name) / "store"
        )
        registry = ResearchComponentRegistry(
            workers={STATIC_WORKER_ID: _static_worker},
            checkers={STATIC_CHECKER_ID: _StaticChecker()},
        )
        self.in_process = InProcessResearchExecutor(
            registry,
            peak_memory_bytes=lambda: 1,
        )
        self.lean_executor = _RecordingExecutor()
        self.codex_executor = _RecordingExecutor()
        self.factory_calls: list[
            tuple[ProposedResearchAction, FilesystemContentAddressedStore]
        ] = []

        def factory(action, store):  # type: ignore[no-untyped-def]
            self.factory_calls.append((action, store))
            return self.codex_executor

        self.factory = factory
        self.executor = SpiderHeterogeneousAttemptExecutor(
            store=self.store,
            in_process_executor=self.in_process,
            static_routes={STATIC_WORKER_ID: STATIC_CHECKER_ID},
            codex_executor_factory=self.factory,
            lean_executor=self.lean_executor,
        )

    def test_implements_protocol_and_routes_static_identity_in_process(self) -> None:
        self.assertIsInstance(self.executor, ResearchAttemptExecutor)
        self.assertEqual(
            self.executor.static_worker_identity_digests,
            (STATIC_WORKER_ID,),
        )
        action = _static_action()

        attempt = self.executor.execute(
            action,
            {action.envelope.target_digest: STATIC_TARGET},
        )

        self.assertEqual(attempt.action, action)
        self.assertIsNotNone(attempt.check_result)
        assert attempt.check_result is not None
        self.assertEqual(
            attempt.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertEqual(self.factory_calls, [])
        self.assertEqual(self.lean_executor.calls, [])

    def test_exact_codex_action_routes_through_action_specific_factory(self) -> None:
        proposal, reopened, resolved = _codex_action()

        first = self.executor.execute(reopened, resolved)
        second = self.executor.execute(proposal, resolved)

        self.assertEqual(first.action, reopened)
        self.assertEqual(second.action, proposal)
        self.assertEqual(
            self.factory_calls,
            [(reopened, self.store), (proposal, self.store)],
        )
        self.assertEqual(
            self.codex_executor.calls,
            [(reopened, resolved), (proposal, resolved)],
        )
        self.assertEqual(self.lean_executor.calls, [])

    def test_exact_lean_action_routes_only_to_injected_lean_executor(self) -> None:
        proposal, reopened, resolved = _lean_action()

        first = self.executor.execute(reopened, resolved)
        second = self.executor.execute(proposal, resolved)

        self.assertEqual(first.action, reopened)
        self.assertEqual(second.action, proposal)
        self.assertEqual(
            self.lean_executor.calls,
            [(reopened, resolved), (proposal, resolved)],
        )
        self.assertEqual(self.factory_calls, [])

    def test_static_route_requires_exact_checker_and_zero_tool_boundary(self) -> None:
        action = _static_action()
        wrong_binding = replace(
            action.binding,
            action_digest="",
            checker_identity_digest=_digest("substituted checker"),
        ).with_digest()
        wrong_checker = ProposedResearchAction(wrong_binding, action.envelope)
        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "another checker identity",
        ):
            self.executor.execute(
                wrong_checker,
                {wrong_checker.envelope.target_digest: STATIC_TARGET},
            )

        tool_action = _static_action(with_tool=True)
        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "zero-tool",
        ):
            self.executor.execute(
                tool_action,
                {tool_action.envelope.target_digest: STATIC_TARGET},
            )

    def test_action_kind_cannot_spoof_codex_route_or_checker(self) -> None:
        _proposal, action, resolved = _codex_action()
        for changes in (
            {"checker_identity_digest": _digest("wrong Codex checker")},
            {"action_kind": "static-fixture"},
        ):
            with self.subTest(changes=changes):
                binding = replace(
                    action.binding,
                    action_digest="",
                    **changes,
                ).with_digest()
                spoofed = ProposedResearchAction(binding, action.envelope)
                with self.assertRaisesRegex(
                    SpiderEndToEndExecutionError,
                    "exact worker/checker binding",
                ):
                    self.executor.execute(spoofed, resolved)
        self.assertEqual(self.factory_calls, [])

    def test_lean_identity_requires_complete_exact_action(self) -> None:
        _proposal, action, resolved = _lean_action()
        self.assertEqual(
            action.binding.worker_identity_digest,
            deterministic_lean_worker_identity(),
        )
        self.assertEqual(
            action.binding.checker_identity_digest,
            deterministic_lean_checker_identity(),
        )
        binding = replace(
            action.binding,
            action_digest="",
            checker_identity_digest=_digest("wrong Lean checker"),
        ).with_digest()
        spoofed = ProposedResearchAction(binding, action.envelope)

        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "exact worker/checker binding",
        ):
            self.executor.execute(spoofed, resolved)
        self.assertEqual(self.lean_executor.calls, [])

    def test_unknown_identity_and_inexact_inputs_fail_before_any_backend(self) -> None:
        action = _static_action()
        unknown_binding = replace(
            action.binding,
            action_digest="",
            worker_identity_digest=_digest("unknown worker"),
        ).with_digest()
        unknown = ProposedResearchAction(unknown_binding, action.envelope)
        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "not an exact spider Codex action",
        ):
            self.executor.execute(
                unknown,
                {unknown.envelope.target_digest: STATIC_TARGET},
            )

        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "differ from their digest",
        ):
            self.executor.execute(
                action,
                {action.envelope.target_digest: b"tampered"},
            )
        self.assertEqual(self.factory_calls, [])
        self.assertEqual(self.lean_executor.calls, [])

    def test_backend_must_return_attempt_for_the_identical_action(self) -> None:
        _proposal, action, resolved = _codex_action()
        other = _static_action()
        wrong = _RecordingExecutor(returned_action=other)

        def factory(_action, _store):  # type: ignore[no-untyped-def]
            return wrong

        executor = SpiderHeterogeneousAttemptExecutor(
            store=self.store,
            in_process_executor=self.in_process,
            static_routes={STATIC_WORKER_ID: STATIC_CHECKER_ID},
            codex_executor_factory=factory,
            lean_executor=self.lean_executor,
        )
        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "another action",
        ):
            executor.execute(action, resolved)

    def test_codex_factory_result_must_implement_attempt_executor(self) -> None:
        _proposal, action, resolved = _codex_action()

        def bad_factory(_action, _store):  # type: ignore[no-untyped-def]
            return object()

        self.assertIsInstance(self.factory, SpiderCodexExecutorFactory)
        executor = SpiderHeterogeneousAttemptExecutor(
            store=self.store,
            in_process_executor=self.in_process,
            static_routes={STATIC_WORKER_ID: STATIC_CHECKER_ID},
            codex_executor_factory=bad_factory,
            lean_executor=self.lean_executor,
        )
        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "another executor type",
        ):
            executor.execute(action, resolved)

    def test_backend_result_type_is_checked(self) -> None:
        _proposal, action, resolved = _lean_action()
        executor = SpiderHeterogeneousAttemptExecutor(
            store=self.store,
            in_process_executor=self.in_process,
            static_routes={STATIC_WORKER_ID: STATIC_CHECKER_ID},
            codex_executor_factory=self.factory,
            lean_executor=_WrongResultExecutor(),
        )
        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "another attempt type",
        ):
            executor.execute(action, resolved)

    def test_constructor_rejects_lean_identity_in_static_inventory(self) -> None:
        with self.assertRaisesRegex(
            SpiderEndToEndExecutionError,
            "cannot be registered as static",
        ):
            SpiderHeterogeneousAttemptExecutor(
                store=self.store,
                in_process_executor=self.in_process,
                static_routes={
                    deterministic_lean_worker_identity(): (
                        deterministic_lean_checker_identity()
                    )
                },
                codex_executor_factory=self.factory,
                lean_executor=self.lean_executor,
            )


class SpiderHeterogeneousExecutorSourceTests(unittest.TestCase):
    def test_dispatch_has_no_action_kind_fallback(self) -> None:
        path = (
            Path(__file__).resolve().parents[1]
            / "src/proofgraph_spider_research/end_to_end_executor.py"
        )
        source = path.read_text(encoding="utf-8")
        self.assertNotIn("action_kind ==", source)
        self.assertNotIn("subprocess", source)
        self.assertNotIn("CampaignRunner", source)
        self.assertNotIn("ClaimStatus", source)
        self.assertIn("_require_exact_codex_action", source)
        self.assertIn("_require_exact_lean_action", source)


if __name__ == "__main__":
    unittest.main()
