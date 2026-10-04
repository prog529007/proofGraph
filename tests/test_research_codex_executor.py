from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchResourceBudget,
    ResearchToolPolicy,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CODEX_RUN_OBSERVATION_ROLE,
    CODEX_RUN_OBSERVATION_TYPE,
    CodexCliResearchExecutor,
    CodexExecutorError,
    CodexObservationSchemaError,
    CodexRunObservation,
)
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


WORKER_ID = digest("live-codex-worker-v1")
CHECKER_ID = digest("codex-output-checker-v1")


def action(
    *,
    worker_identity: str = WORKER_ID,
    checker_identity: str = CHECKER_ID,
    checker_capability: str = "codex-fixture-check",
    max_output_blobs: int = 4,
    max_output_blob_bytes: int = 64 * 1024,
    max_total_output_bytes: int = 128 * 1024,
    max_wall_time_ms: int = 1000,
    max_tool_calls: int = 4,
) -> ProposedResearchAction:
    envelope = ResearchNodeEnvelope(
        node_id="codex-executor-fixture",
        frontier_digest=digest("frontier"),
        target_digest=digest("target"),
        context_digests=(),
        instruction="Produce the fixture proof memo.",
        budget=ResearchResourceBudget(
            max_output_blobs=max_output_blobs,
            max_output_blob_bytes=max_output_blob_bytes,
            max_total_output_bytes=max_total_output_bytes,
            max_wall_time_ms=max_wall_time_ms,
            max_peak_memory_bytes=1024 * 1024,
            max_tool_calls=max_tool_calls,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=digest("sandbox"),
            allowed_tool_ids=(CODEX_COMMAND_TOOL,),
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id="fixture",
        action_kind="research",
        strategy_id="live-codex",
        worker_identity_digest=worker_identity,
        checker_capability=checker_capability,
        checker_identity_digest=checker_identity,
    ).with_digest()
    return ProposedResearchAction(binding, envelope)


def telemetry(
    status: str = "succeeded",
    *,
    wall_time_ms: int = 17,
    tool_calls: int = 1,
) -> CodexWorkerTelemetry:
    succeeded = status == "succeeded"
    return CodexWorkerTelemetry(
        status=status,
        diagnostic="" if succeeded else "fake process failed",
        exit_code=0 if succeeded else 7,
        wall_time_ms=wall_time_ms,
        timed_out=False,
        limit_exceeded=None,
        stdout_bytes=41,
        stderr_bytes=3,
        event_count=4,
        tool_calls=tool_calls,
        network_requests=0,
        output_files=1 if succeeded else 0,
        output_bytes=5 if succeeded else 0,
        input_tokens=19,
        cached_input_tokens=2,
        output_tokens=7,
        reasoning_output_tokens=3,
    )


def worker_result(
    status: str = "succeeded",
    *,
    wall_time_ms: int = 17,
    tool_calls: int = 1,
) -> CodexWorkerResult:
    measured = telemetry(
        status,
        wall_time_ms=wall_time_ms,
        tool_calls=tool_calls,
    )
    event = CodexRetainedArtifact.capture(
        "raw/events.jsonl",
        "codex_events",
        "application/x-ndjson",
        b'{"type":"turn.completed"}\n',
    )
    telemetry_artifact = CodexRetainedArtifact.capture(
        "raw/telemetry.json",
        "run_telemetry",
        "application/vnd.proofgraph.codex-telemetry+json",
        measured.to_bytes(),
    )
    if status == "succeeded":
        proof = CodexRetainedArtifact.capture(
            "outputs/proof.txt",
            "proof_memo",
            "text/plain",
            b"proof",
        )
        artifacts = (proof, event, telemetry_artifact)
        outputs = (("text/plain", b"proof"),)
    else:
        artifacts = (event, telemetry_artifact)
        outputs = ()
    return CodexWorkerResult(
        outputs=outputs,
        retained_artifacts=artifacts,
        telemetry=measured,
        invocation_argv=(
            "/usr/bin/codex",
            "exec",
            "--ephemeral",
            "--sandbox",
            "workspace-write",
            "-",
        ),
    )


class FakeBoundary:
    def __init__(self, result: CodexWorkerResult) -> None:
        self.result = result
        self.calls: list[tuple[ResearchNodeEnvelope, dict[str, bytes]]] = []

    def run(self, envelope, resolved_inputs):  # type: ignore[no-untyped-def]
        self.calls.append((envelope, dict(resolved_inputs)))
        return self.result


class ObservationAwareChecker:
    interface_version = "research.checker/1"
    capability = "codex-fixture-check"

    def __init__(self) -> None:
        self.observations: list[CodexRunObservation] = []
        self.calls = 0

    def check(self, envelope, submission, resolved_inputs):  # type: ignore[no-untyped-def]
        self.calls += 1
        self.asserted_target = resolved_inputs[envelope.target_digest]
        observation_blobs = [
            item
            for item in submission.outputs
            if item.media_type == CODEX_RUN_OBSERVATION_MEDIA_TYPE
        ]
        if len(observation_blobs) != 1:
            raise AssertionError("submission has another observation count")
        observation = CodexRunObservation.from_bytes(observation_blobs[0].payload)
        self.observations.append(observation)
        if observation.submission_mode == "declared_outputs_and_observation":
            proof = next(item for item in submission.outputs if item.media_type == "text/plain")
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (proof.payload_digest,),
                ("fixture-proof-accepted",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INCONCLUSIVE,
            (observation_blobs[0].payload_digest,),
            ("codex-run-inconclusive",),
        )


class RaisingBoundary:
    def run(self, envelope, resolved_inputs):  # type: ignore[no-untyped-def]
        raise OSError("untrusted launch detail")


class FailingStore(FilesystemContentAddressedStore):
    def put_quarantined(self, data, *, expected_id=None):  # type: ignore[no-untyped-def]
        raise OSError("fake durable store failure")


class CodexExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def executor(
        self,
        boundary,
        checker: ObservationAwareChecker | None = None,
        *,
        store=None,
        peak_memory_resolver=lambda _result: 4096,
    ) -> tuple[
        CodexCliResearchExecutor,
        ObservationAwareChecker,
        FilesystemContentAddressedStore,
    ]:  # type: ignore[no-untyped-def]
        selected_checker = checker or ObservationAwareChecker()
        selected_store = store or FilesystemContentAddressedStore(self.root / "cas")
        executor = CodexCliResearchExecutor(
            boundary,
            worker_identity_digest=WORKER_ID,
            store=selected_store,
            checkers={CHECKER_ID: selected_checker},
            peak_memory_resolver=peak_memory_resolver,
        )
        return executor, selected_checker, selected_store

    def test_success_persists_full_capture_and_checks_outputs_plus_observation(self) -> None:
        selected_action = action()
        result = worker_result()
        boundary = FakeBoundary(result)
        executor, checker, store = self.executor(boundary)
        self.assertIsInstance(executor, ResearchAttemptExecutor)

        attempt = executor.execute(
            selected_action,
            {selected_action.envelope.target_digest: b"target"},
        )

        self.assertEqual(len(boundary.calls), 1)
        self.assertIsNotNone(attempt.submission)
        self.assertIsNotNone(attempt.check_result)
        assert attempt.submission is not None
        assert attempt.check_result is not None
        self.assertEqual(len(attempt.submission.outputs), 2)
        self.assertEqual(attempt.submission.outputs[0].payload, b"proof")
        self.assertEqual(
            attempt.submission.outputs[1].media_type,
            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
        )
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertEqual(checker.asserted_target, b"target")

        observation = checker.observations[0]
        self.assertEqual(observation.record_type, CODEX_RUN_OBSERVATION_TYPE)
        self.assertEqual(observation.role, CODEX_RUN_OBSERVATION_ROLE)
        self.assertEqual(observation.status, "succeeded")
        self.assertEqual(
            observation.submission_mode,
            "declared_outputs_and_observation",
        )
        self.assertEqual(observation.action_digest, selected_action.binding.action_digest)
        self.assertEqual(observation.worker_identity_digest, WORKER_ID)
        self.assertEqual(observation.checker_identity_digest, CHECKER_ID)
        self.assertEqual(observation.telemetry.to_dict(), result.telemetry.to_dict())
        self.assertEqual(observation.invocation_argv, result.invocation_argv)
        self.assertEqual(
            [item.path for item in observation.retained_artifacts],
            [item.path for item in result.retained_artifacts],
        )
        self.assertEqual(
            observation.declared_output_digests,
            (sha256_digest(b"proof"),),
        )
        for retained, binding in zip(
            result.retained_artifacts,
            observation.retained_artifacts,
            strict=True,
        ):
            self.assertEqual(binding.role, retained.role)
            self.assertEqual(binding.media_type, retained.media_type)
            self.assertEqual(binding.payload_digest, retained.payload_digest)
            self.assertEqual(binding.size_bytes, retained.size_bytes)
            self.assertEqual(
                store.get_quarantined(binding.payload_digest),
                retained.payload,
            )

        self.assertEqual(attempt.telemetry.measurement_state, "measured")
        self.assertEqual(attempt.telemetry.wall_time_ms, 17)
        self.assertEqual(attempt.telemetry.peak_memory_bytes, 4096)
        self.assertEqual(attempt.telemetry.tool_calls, 1)
        self.assertEqual(attempt.telemetry.network_requests, 0)

    def test_failed_worker_is_observation_only_and_checker_can_be_inconclusive(self) -> None:
        selected_action = action()
        result = worker_result("process_failed")
        executor, checker, store = self.executor(FakeBoundary(result))

        attempt = executor.execute(
            selected_action,
            {selected_action.envelope.target_digest: b"target"},
        )

        self.assertIsNotNone(attempt.submission)
        self.assertIsNotNone(attempt.check_result)
        assert attempt.submission is not None
        assert attempt.check_result is not None
        self.assertEqual(len(attempt.submission.outputs), 1)
        self.assertEqual(
            attempt.submission.outputs[0].media_type,
            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
        )
        self.assertIs(
            attempt.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )
        observation = checker.observations[0]
        self.assertEqual(observation.status, "process_failed")
        self.assertEqual(
            observation.submission_mode,
            "observation_only_worker_failure",
        )
        self.assertEqual(observation.declared_output_digests, ())
        self.assertEqual(attempt.telemetry.outcome, "submitted")
        self.assertIn("worker-status:process_failed", attempt.telemetry.diagnostic)
        for retained in result.retained_artifacts:
            self.assertTrue(store.contains_quarantined(retained.payload_digest))

    def test_observation_is_included_in_output_and_resource_budget_enforcement(self) -> None:
        count_limited = action(max_output_blobs=1)
        executor, checker, _store = self.executor(FakeBoundary(worker_result()))
        count_attempt = executor.execute(
            count_limited,
            {count_limited.envelope.target_digest: b"target"},
        )
        self.assertIsNotNone(count_attempt.submission)
        assert count_attempt.submission is not None
        self.assertEqual(len(count_attempt.submission.outputs), 1)
        self.assertEqual(
            checker.observations[-1].submission_mode,
            "observation_only_output_budget",
        )
        self.assertIs(
            count_attempt.check_result.verdict,  # type: ignore[union-attr]
            ResearchCheckVerdict.INCONCLUSIVE,
        )

    def test_worker_contract_reserves_observation_at_the_64_output_boundary(self) -> None:
        from proofgraph_research.codex_worker import (
            CODEX_MANIFEST_SCHEMA_VERSION, CodexCliResearchWorker, CodexOutputRoleSpec, _ProcessCapture,
        )
        from tests.test_research_codex_worker import CodexWorkerTests
        fixture = CodexWorkerTests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)

        class ManyOutputs(CodexCliResearchWorker):
            def _execute_process(inner, argv, *, scratch, prompt, timeout_ms, progress):
                schema = json.loads((scratch / "control/output-schema.json").read_bytes())
                count = schema["properties"]["outputs"]["maxItems"]
                self.assertEqual(count, 63)
                self.assertIn(b"Maximum declared output files: 63", prompt)
                self.assertIn(b"Maximum declared output bytes: 65536", prompt)
                payloads = [f"finding {index}".encode() for index in range(count)]
                payloads[0] = b"a" * (65536 - sum(map(len, payloads[1:])))
                entries = []
                for index, payload in enumerate(payloads):
                    name = f"finding-{index:03d}.txt"
                    (scratch / "outputs" / name).write_bytes(payload)
                    entries.append({"path": name, "role": "proof_memo", "media_type": "text/plain",
                                    "sha256": sha256_digest(payload), "size_bytes": len(payload)})
                request = json.loads((scratch / "control/request.json").read_bytes())
                (scratch / "raw/last-message.json").write_bytes(canonical_json_bytes({
                    "execution_metadata_digest": request["execution_metadata_digest"],
                    "outputs": entries, "schema_version": CODEX_MANIFEST_SCHEMA_VERSION,
                    "status": "completed", "summary": "findings",
                }))
                return _ProcessCapture(0, b'{"type":"turn.started"}\n{"type":"turn.completed"}\n',
                                       b"", 1, False, (), "")

        selected = action(max_output_blobs=64)
        worker = ManyOutputs(fixture.config(max_output_entries=64, max_output_file_bytes=64 * 1024,
            max_total_output_bytes=128 * 1024,
            output_role_specs=(CodexOutputRoleSpec("proof_memo", min_count=1, max_count=64,
                                                  media_types=("text/plain",)),)), environment={})
        executor, checker, _store = self.executor(worker)
        attempt = executor.execute(selected, {selected.envelope.target_digest: b"target"})
        self.assertIsNotNone(attempt.submission, attempt.telemetry.diagnostic)
        self.assertEqual(len(attempt.submission.outputs), 64)
        self.assertEqual(checker.observations[-1].submission_mode, "declared_outputs_and_observation")
        self.assertEqual(len(checker.observations[-1].declared_output_digests), 63)
        self.assertEqual(checker.observations[-1].telemetry.output_bytes, 65536)
        self.assertLessEqual(sum(output.size_bytes for output in attempt.submission.outputs), 128 * 1024)

    def test_observation_resource_budgets_still_preserve_measurements(self) -> None:
        wall_limited = action(max_wall_time_ms=10)
        second_executor, second_checker, _store = self.executor(
            FakeBoundary(worker_result(wall_time_ms=11)),
            store=FilesystemContentAddressedStore(self.root / "second-cas"),
        )
        wall_attempt = second_executor.execute(
            wall_limited,
            {wall_limited.envelope.target_digest: b"target"},
        )
        self.assertEqual(
            second_checker.observations[0].submission_mode,
            "observation_only_resource_budget",
        )
        self.assertEqual(second_checker.observations[0].telemetry.wall_time_ms, 11)
        self.assertEqual(
            wall_attempt.telemetry.measurement_state,
            "measured_budget_exceeded",
        )
        self.assertEqual(wall_attempt.telemetry.wall_time_ms, 11)
        self.assertEqual(wall_attempt.telemetry.peak_memory_bytes, 4096)
        self.assertEqual(wall_attempt.telemetry.tool_calls, 1)
        self.assertEqual(wall_attempt.telemetry.network_requests, 0)
        self.assertIn("resource-budget:wall_time_ms", wall_attempt.telemetry.diagnostic)

        partial_over_executor, _partial_over_checker, _partial_over_store = self.executor(
            FakeBoundary(worker_result(wall_time_ms=11)),
            store=FilesystemContentAddressedStore(self.root / "partial-over-cas"),
            peak_memory_resolver=None,
        )
        partial_over_attempt = partial_over_executor.execute(
            wall_limited,
            {wall_limited.envelope.target_digest: b"target"},
        )
        self.assertEqual(
            partial_over_attempt.telemetry.measurement_state,
            "partially_measured_budget_exceeded",
        )
        self.assertEqual(partial_over_attempt.telemetry.wall_time_ms, 11)
        self.assertIsNone(partial_over_attempt.telemetry.peak_memory_bytes)
        self.assertEqual(partial_over_attempt.telemetry.tool_calls, 1)
        self.assertEqual(partial_over_attempt.telemetry.network_requests, 0)

        tool_limited = action(max_tool_calls=4)
        tool_executor, tool_checker, _tool_store = self.executor(
            FakeBoundary(
                worker_result(
                    "tool_policy_violated",
                    tool_calls=5,
                )
            ),
            store=FilesystemContentAddressedStore(self.root / "tool-over-cas"),
        )
        tool_attempt = tool_executor.execute(
            tool_limited,
            {tool_limited.envelope.target_digest: b"target"},
        )
        self.assertEqual(
            tool_checker.observations[0].submission_mode,
            "observation_only_worker_failure",
        )
        self.assertEqual(tool_checker.observations[0].telemetry.tool_calls, 5)
        self.assertEqual(
            tool_attempt.telemetry.measurement_state,
            "measured_budget_exceeded",
        )
        self.assertEqual(tool_attempt.telemetry.tool_calls, 5)
        self.assertIs(
            tool_attempt.check_result.verdict,  # type: ignore[union-attr]
            ResearchCheckVerdict.INCONCLUSIVE,
        )
        self.assertIn(
            "worker-status:tool_policy_violated",
            tool_attempt.telemetry.diagnostic,
        )
        self.assertIn("resource-budget:tool_calls", tool_attempt.telemetry.diagnostic)

        partial_executor, _partial_checker, _partial_store = self.executor(
            FakeBoundary(worker_result(wall_time_ms=9)),
            store=FilesystemContentAddressedStore(self.root / "partial-cas"),
            peak_memory_resolver=None,
        )
        partial_attempt = partial_executor.execute(
            wall_limited,
            {wall_limited.envelope.target_digest: b"target"},
        )
        self.assertEqual(
            partial_attempt.telemetry.measurement_state,
            "partially_measured_external_import",
        )
        self.assertEqual(partial_attempt.telemetry.wall_time_ms, 9)
        self.assertIsNone(partial_attempt.telemetry.peak_memory_bytes)
        self.assertEqual(partial_attempt.telemetry.tool_calls, 1)
        self.assertEqual(partial_attempt.telemetry.network_requests, 0)
        self.assertIn(
            "partial-telemetry:peak-memory-unmeasured",
            partial_attempt.telemetry.diagnostic,
        )

    def test_tiny_envelope_and_boundary_or_retention_failure_are_checked_attempts(self) -> None:
        tiny = action(
            max_output_blobs=1,
            max_output_blob_bytes=10,
            max_total_output_bytes=10,
        )
        result = worker_result()
        executor, checker, store = self.executor(FakeBoundary(result))
        too_small = executor.execute(
            tiny,
            {tiny.envelope.target_digest: b"target"},
        )
        self.assertIsNone(too_small.submission)
        self.assertIsNone(too_small.check_result)
        self.assertEqual(too_small.telemetry.outcome, "failed")
        self.assertEqual(checker.calls, 0)
        self.assertIn("observation-exceeds", too_small.telemetry.diagnostic)
        for retained in result.retained_artifacts:
            self.assertTrue(store.contains_quarantined(retained.payload_digest))

        launch_executor, launch_checker, _store = self.executor(
            RaisingBoundary(),
            store=FilesystemContentAddressedStore(self.root / "launch-cas"),
        )
        launch_failure = launch_executor.execute(
            action(),
            {digest("target"): b"target"},
        )
        self.assertIsNone(launch_failure.submission)
        self.assertEqual(launch_checker.calls, 0)
        self.assertEqual(
            launch_failure.telemetry.diagnostic,
            "worker-boundary-failed:OSError",
        )

        retention_executor, retention_checker, _store = self.executor(
            FakeBoundary(result),
            store=FailingStore(self.root / "failing-cas"),
        )
        retention_failure = retention_executor.execute(
            action(),
            {digest("target"): b"target"},
        )
        self.assertIsNone(retention_failure.submission)
        self.assertEqual(retention_checker.calls, 0)
        self.assertIn("retention-failed:OSError", retention_failure.telemetry.diagnostic)

        base = worker_result()
        oversized_invocation = CodexWorkerResult(
            outputs=base.outputs,
            retained_artifacts=base.retained_artifacts,
            telemetry=base.telemetry,
            invocation_argv=("x" * (64 * 1024 + 1),),
        )
        malformed_executor, malformed_checker, _store = self.executor(
            FakeBoundary(oversized_invocation),
            store=FilesystemContentAddressedStore(self.root / "malformed-cas"),
        )
        malformed = malformed_executor.execute(
            action(),
            {digest("target"): b"target"},
        )
        self.assertIsNone(malformed.submission)
        self.assertEqual(malformed_checker.calls, 0)
        self.assertIn(
            "observation-build-failed:CodexObservationSchemaError",
            malformed.telemetry.diagnostic,
        )

    def test_exact_action_worker_checker_and_input_bindings_are_required(self) -> None:
        boundary = FakeBoundary(worker_result())
        executor, _checker, _store = self.executor(boundary)
        wrong_worker = action(worker_identity=digest("another-worker"))
        with self.assertRaisesRegex(CodexExecutorError, "worker identity"):
            executor.execute(
                wrong_worker,
                {wrong_worker.envelope.target_digest: b"target"},
            )
        self.assertEqual(boundary.calls, [])

        wrong_checker = action(checker_identity=digest("another-checker"))
        with self.assertRaisesRegex(CodexExecutorError, "no checker"):
            executor.execute(
                wrong_checker,
                {wrong_checker.envelope.target_digest: b"target"},
            )
        wrong_capability = action(checker_capability="another-capability")
        with self.assertRaisesRegex(CodexExecutorError, "capability"):
            executor.execute(
                wrong_capability,
                {wrong_capability.envelope.target_digest: b"target"},
            )
        with self.assertRaisesRegex(CodexExecutorError, "exactly match"):
            executor.execute(action(), {})
        with self.assertRaisesRegex(CodexExecutorError, "differ from their digest"):
            executor.execute(action(), {digest("target"): b"tampered"})

    def test_observation_parser_rejects_noncanonical_and_inexact_documents(self) -> None:
        selected_action = action()
        observation = CodexRunObservation.capture(
            selected_action,
            worker_result(),
            submission_mode="declared_outputs_and_observation",
        )
        payload = observation.to_bytes()
        self.assertEqual(CodexRunObservation.from_bytes(payload), observation)
        self.assertEqual(canonical_json_bytes(observation.to_dict()), payload)

        with self.assertRaisesRegex(CodexObservationSchemaError, "canonical"):
            CodexRunObservation.from_bytes(payload + b"\n")

        extra = observation.to_dict()
        extra["unexpected"] = False
        with self.assertRaisesRegex(CodexObservationSchemaError, "inexact"):
            CodexRunObservation.from_bytes(canonical_json_bytes(extra))

        mismatched = observation.to_dict()
        mismatched["status"] = "process_failed"
        with self.assertRaisesRegex(CodexObservationSchemaError, "differs"):
            CodexRunObservation.from_bytes(canonical_json_bytes(mismatched))

        unsorted = observation.to_dict()
        unsorted["retained_artifacts"] = list(
            reversed(unsorted["retained_artifacts"])
        )
        with self.assertRaisesRegex(CodexObservationSchemaError, "sorted"):
            CodexRunObservation.from_bytes(canonical_json_bytes(unsorted))


if __name__ == "__main__":
    unittest.main()
