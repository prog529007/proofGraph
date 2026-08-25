from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentError,
    ResearchComponentRegistry,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
    CheckedResearchAttempt,
    bind_check_outcome,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def proposed_action() -> ProposedResearchAction:
    envelope = ResearchNodeEnvelope(
        node_id="component-test-1",
        frontier_digest=digest("frontier"),
        target_digest=digest("target"),
        context_digests=(),
        instruction="Return the deterministic fixture candidate.",
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=1024,
            max_total_output_bytes=1024,
            max_wall_time_ms=1000,
            max_peak_memory_bytes=1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=digest("sandbox"),
            allowed_tool_ids=(),
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id="fixture",
        action_kind="search",
        strategy_id="fixture-worker",
        worker_identity_digest=digest("worker"),
        checker_capability="fixture-check",
        checker_identity_digest=digest("checker"),
    ).with_digest()
    return ProposedResearchAction(binding, envelope)


class AcceptingChecker:
    interface_version = "research.checker/1"
    capability = "fixture-check"
    checker_identity_digest = digest("checker")

    def check(self, envelope, submission, resolved_inputs):  # type: ignore[no-untyped-def]
        assert resolved_inputs[envelope.target_digest] == b"target"
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("fixture-check-passed",),
        )


class ResearchComponentTests(unittest.TestCase):
    def registry(self, worker) -> ResearchComponentRegistry:  # type: ignore[no-untyped-def]
        return ResearchComponentRegistry(
            workers={digest("worker"): worker},
            checkers={digest("checker"): AcceptingChecker()},
        )

    def executor(self, worker) -> InProcessResearchExecutor:  # type: ignore[no-untyped-def]
        ticks = iter((0, 2_000_000))
        return InProcessResearchExecutor(
            self.registry(worker),
            monotonic_ns=lambda: next(ticks),
            peak_memory_bytes=lambda: 4096,
        )

    def test_success_invokes_bound_worker_and_checker(self) -> None:
        action = proposed_action()

        def worker(_envelope):  # type: ignore[no-untyped-def]
            return (("application/octet-stream", b"candidate"),)

        attempt = self.executor(worker).execute(
            action, {action.envelope.target_digest: b"target"}
        )
        self.assertIsNotNone(attempt.submission)
        self.assertIsNotNone(attempt.check_result)
        assert attempt.check_result is not None
        self.assertIs(attempt.check_result.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assertEqual(attempt.telemetry.outcome, "submitted")
        self.assertEqual(attempt.telemetry.wall_time_ms, 2)

    def test_default_memory_measurement_excludes_preexisting_process_hwm(self) -> None:
        action = proposed_action()
        preexisting_hwm = 1 << 30
        ticks = iter((0, 1_000_000))
        with patch(
            "proofgraph_research.components.process_peak_memory_bytes",
            side_effect=(preexisting_hwm, preexisting_hwm + 4096),
        ) as process_hwm:
            executor = InProcessResearchExecutor(
                self.registry(
                    lambda _envelope: (("application/octet-stream", b"candidate"),)
                ),
                monotonic_ns=lambda: next(ticks),
            )
            attempt = executor.execute(
                action, {action.envelope.target_digest: b"target"}
            )

        self.assertEqual(attempt.telemetry.peak_memory_bytes, 4096)
        self.assertEqual(process_hwm.call_count, 2)

    def test_injected_memory_measurement_retains_absolute_single_sample_semantics(
        self,
    ) -> None:
        action = proposed_action()
        ticks = iter((0, 1_000_000))
        sample_count = 0

        def peak_memory_bytes() -> int:
            nonlocal sample_count
            sample_count += 1
            return 4096

        executor = InProcessResearchExecutor(
            self.registry(
                lambda _envelope: (("application/octet-stream", b"candidate"),)
            ),
            monotonic_ns=lambda: next(ticks),
            peak_memory_bytes=peak_memory_bytes,
        )
        attempt = executor.execute(
            action, {action.envelope.target_digest: b"target"}
        )

        self.assertEqual(attempt.telemetry.peak_memory_bytes, 4096)
        self.assertEqual(sample_count, 1)

    def test_worker_and_checker_failures_remain_non_authoritative_attempts(self) -> None:
        action = proposed_action()

        def failed_worker(_envelope):  # type: ignore[no-untyped-def]
            raise RuntimeError("untrusted detail")

        failed = self.executor(failed_worker).execute(
            action, {action.envelope.target_digest: b"target"}
        )
        self.assertIsNone(failed.submission)
        self.assertIsNone(failed.check_result)
        self.assertEqual(failed.telemetry.outcome, "failed")
        self.assertEqual(failed.telemetry.diagnostic, "worker-failed:RuntimeError")

        class BrokenChecker(AcceptingChecker):
            def check(self, envelope, submission, resolved_inputs):  # type: ignore[no-untyped-def]
                raise LookupError("untrusted detail")

        ticks = iter((0, 1_000_000))
        registry = ResearchComponentRegistry(
            workers={
                digest("worker"): lambda _envelope: (
                    ("application/octet-stream", b"candidate"),
                )
            },
            checkers={digest("checker"): BrokenChecker()},
        )
        unchecked = InProcessResearchExecutor(
            registry,
            monotonic_ns=lambda: next(ticks),
            peak_memory_bytes=lambda: 4096,
        ).execute(action, {action.envelope.target_digest: b"target"})
        self.assertIsNotNone(unchecked.submission)
        self.assertIsNone(unchecked.check_result)
        self.assertEqual(unchecked.telemetry.outcome, "submitted")
        self.assertEqual(unchecked.telemetry.diagnostic, "checker-failed:LookupError")

    def test_registry_and_in_process_policy_fail_closed(self) -> None:
        action = proposed_action()
        class WrongChecker(AcceptingChecker):
            capability = "another-check"

        registry = ResearchComponentRegistry(
            workers={digest("worker"): lambda _envelope: (("text/plain", b"x"),)},
            checkers={digest("checker"): WrongChecker()},
        )
        with self.assertRaisesRegex(ResearchComponentError, "capability"):
            registry.checker_for(action)

        networked = replace(
            action.envelope,
            network_policy=ResearchNetworkPolicy("allowlist", ("example.com",)),
            budget=replace(action.envelope.budget, max_network_requests=1),
        )
        networked_binding = replace(
            action.binding,
            action_digest="",
            node_envelope_digest=networked.payload_digest,
        ).with_digest()
        with self.assertRaisesRegex(ResearchComponentError, "disabled network"):
            self.executor(lambda _envelope: (("text/plain", b"x"),)).execute(
                ProposedResearchAction(networked_binding, networked),
                {networked.target_digest: b"target"},
            )

    def test_trusted_checker_replay_requires_an_exact_result(self) -> None:
        action = proposed_action()
        registry = self.registry(
            lambda _envelope: (("application/octet-stream", b"candidate"),)
        )
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"candidate"),),
        )
        expected = bind_check_outcome(
            action,
            submission,
            AcceptingChecker().check(
                action.envelope,
                submission,
                {action.envelope.target_digest: b"target"},
            ),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            1,
            1,
            0,
            0,
        )
        attempt = CheckedResearchAttempt(action, submission, telemetry, expected)
        self.assertEqual(
            registry.require_trusted_check(
                attempt,
                {action.envelope.target_digest: b"target"},
            ),
            expected,
        )

        forged = replace(
            expected,
            check_digest="",
            reason_codes=("forged-worker-side-result",),
        ).with_digest()
        with self.assertRaisesRegex(
            ResearchComponentError,
            "differs from trusted checker replay",
        ):
            registry.require_trusted_check(
                CheckedResearchAttempt(action, submission, telemetry, forged),
                {action.envelope.target_digest: b"target"},
            )

        class MislabelledChecker(AcceptingChecker):
            checker_identity_digest = digest("another-checker")

        with self.assertRaisesRegex(
            ResearchComponentError,
            "implementation identity differs",
        ):
            ResearchComponentRegistry(
                workers={},
                checkers={digest("checker"): MislabelledChecker()},
            ).require_trusted_check(
                attempt,
                {action.envelope.target_digest: b"target"},
            )

    def test_trusted_checker_replay_fails_before_accepting_missing_or_broken_check(
        self,
    ) -> None:
        action = proposed_action()
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (("application/octet-stream", b"candidate"),),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "checker-failed:LookupError",
            "measured",
            1,
            1,
            0,
            0,
        )
        unchecked = CheckedResearchAttempt(action, submission, telemetry, None)
        with self.assertRaisesRegex(
            ResearchComponentError,
            "differs from trusted checker replay",
        ):
            self.registry(lambda _envelope: ()).require_trusted_check(
                unchecked,
                {action.envelope.target_digest: b"target"},
            )

        class BrokenChecker(AcceptingChecker):
            def check(self, envelope, submission, resolved_inputs):  # type: ignore[no-untyped-def]
                raise RuntimeError("trusted checker unavailable")

        registry = ResearchComponentRegistry(
            workers={},
            checkers={digest("checker"): BrokenChecker()},
        )
        with self.assertRaisesRegex(
            ResearchComponentError,
            "trusted checker failed: RuntimeError",
        ):
            registry.require_trusted_check(
                unchecked,
                {action.envelope.target_digest: b"target"},
            )

    def test_research_loop_does_not_enter_production_authority_runtime(self) -> None:
        root = Path(__file__).resolve().parents[1]
        paths = tuple(
            root / "src" / "proofgraph_research" / name
            for name in ("campaign.py", "components.py", "journal.py")
        )
        forbidden_module_prefixes = (
            "proofgraph.campaign",
            "proofgraph.closure",
            "proofgraph.manifest",
            "proofgraph.onboarding",
            "proofgraph.result_identity",
            "proofgraph.runtime",
        )
        forbidden_exact_symbols = {
            "CampaignRunner",
            "ClosureRecord",
            "ClosureRepository",
            "ClosureValidator",
            "DependencyClosure",
            "RuntimeWorkspace",
            "StructuralClosureResult",
            "TYPED_RECORD_KINDS",
            "load_typed_record",
            "persist_typed_record",
            "structural_closure",
            "typed_record_kind",
            "typed_records",
        }

        def forbidden_symbol(name: str) -> bool:
            lowered = name.lower()
            return name in forbidden_exact_symbols or any(
                marker in lowered
                for marker in (
                    "approval",
                    "activation",
                    "package_lock",
                    "packagelock",
                    "result_identity",
                    "resultidentity",
                    "typed_record",
                    "typedrecord",
                )
            )

        violations: list[str] = []
        for path in paths:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith(forbidden_module_prefixes):
                            violations.append(f"{path.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    if module.startswith(forbidden_module_prefixes):
                        violations.append(f"{path.name}: from {module} import ...")
                    for alias in node.names:
                        if forbidden_symbol(alias.name):
                            violations.append(
                                f"{path.name}: imported authority symbol {alias.name}"
                            )
                elif isinstance(node, ast.Name) and forbidden_symbol(node.id):
                    violations.append(f"{path.name}: used authority symbol {node.id}")
                elif isinstance(node, ast.Attribute) and forbidden_symbol(node.attr):
                    violations.append(f"{path.name}: used authority attribute {node.attr}")

        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
