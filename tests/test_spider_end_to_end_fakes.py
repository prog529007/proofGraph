from __future__ import annotations

import ast
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CodexRunObservation,
    CodexWorkerBoundary,
)
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_spider_research.end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    CODEX_ROLE_SKEPTIC,
    CONSTRUCTOR_MEMO_ROLE,
    FALSIFIER_MEMO_ROLE,
    LEAN_CANDIDATE_MEDIA_TYPE,
    LEAN_CANDIDATE_ROLE,
    MARKDOWN_MEDIA_TYPE,
    SPIDER_CODEX_ROLES,
    SKEPTIC_MEMO_ROLE,
    SpiderCodexRoleTask,
    build_spider_codex_role_action,
)
from proofgraph_spider_research.end_to_end_fakes import (
    DeterministicSpiderCodexBoundary,
    SPIDER_FAKE_BOUNDARY_PROFILE,
    SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT,
    SPIDER_FAKE_SCENARIO_VALID,
    SPIDER_FAKE_SCENARIO_WORKER_FAILURE,
    SpiderEndToEndFakeError,
    build_fake_spider_codex_executor,
)


ROOT = Path(__file__).resolve().parents[1]
ADAPTER_ID = "proofgraph.spiders.research.end-to-end-fake-test.v1"
MODEL = "gpt-5.6-fake-rehearsal"
SOURCE_PATH = "ProofGraphSpiderUniversal/FourTwosFamily.lean"
AUDIT_PATH = "ProofGraphSpiderUniversal/FourTwosFamilyAudit.lean"


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _action(role: str, *, variant: str = "base"):
    snapshot = f"exact snapshot bytes:{variant}".encode("ascii")
    subject = f"exact subject bytes:{variant}".encode("ascii")
    extra = f"exact auxiliary context:{variant}".encode("ascii")
    payloads = (snapshot, subject, extra)
    context_digests = tuple(sorted(sha256_digest(item) for item in payloads))
    action = build_spider_codex_role_action(
        adapter_id=ADAPTER_ID,
        role=role,
        model=MODEL,
        frontier_digest=_digest(f"frontier:{variant}"),
        snapshot_payload_digest=sha256_digest(snapshot),
        subject_payload_digest=sha256_digest(subject),
        context_payload_digests=context_digests,
        source_path=(
            SOURCE_PATH
            if role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
            else None
        ),
        audit_path=(
            AUDIT_PATH
            if role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
            else None
        ),
        repair_round=2 if role == CODEX_ROLE_REPAIR else 0,
    )
    resolved = {
        action.new_input_blobs[0].payload_digest: action.new_input_blobs[0].payload,
        **{sha256_digest(item): item for item in payloads},
    }
    return action, resolved


def _task(action) -> SpiderCodexRoleTask:  # type: ignore[no-untyped-def]
    return SpiderCodexRoleTask.from_bytes(action.new_input_blobs[0].payload)


def _output_artifacts(result):  # type: ignore[no-untyped-def]
    return tuple(
        item
        for item in result.retained_artifacts
        if item.path.startswith("outputs/")
    )


class DeterministicSpiderCodexBoundaryTests(unittest.TestCase):
    def test_every_role_returns_deterministic_live_shaped_capture(self) -> None:
        expected_memos = {
            CODEX_ROLE_CONSTRUCTOR: (
                "outputs/constructor.md",
                CONSTRUCTOR_MEMO_ROLE,
            ),
            CODEX_ROLE_FALSIFIER: (
                "outputs/falsifier.md",
                FALSIFIER_MEMO_ROLE,
            ),
            CODEX_ROLE_SKEPTIC: (
                "outputs/skeptic.md",
                SKEPTIC_MEMO_ROLE,
            ),
        }
        fixed_retained = {
            "raw/events.jsonl",
            "raw/last-message.json",
            "raw/stderr.bin",
            "raw/telemetry.json",
            "request/envelope.json",
            "request/output-schema.json",
            "request/prompt.txt",
            "request/request.json",
        }
        for role in SPIDER_CODEX_ROLES:
            with self.subTest(role=role):
                action, resolved = _action(role)
                boundary = DeterministicSpiderCodexBoundary(action)
                self.assertIsInstance(boundary, CodexWorkerBoundary)

                first = boundary.run(action.envelope, resolved)
                second = boundary.run(action.envelope, resolved)

                self.assertEqual(first, second)
                self.assertEqual(boundary.call_count, 2)
                self.assertEqual(boundary.action, action)
                self.assertEqual(boundary.task, _task(action))
                self.assertEqual(boundary.scenario, SPIDER_FAKE_SCENARIO_VALID)
                self.assertTrue(first.succeeded)
                self.assertEqual(first.telemetry.network_requests, 0)
                self.assertEqual(first.telemetry.tool_calls, 0)
                self.assertEqual(first.invocation_argv.count("--model"), 1)
                model_index = first.invocation_argv.index("--model")
                self.assertEqual(first.invocation_argv[model_index + 1], MODEL)

                paths = tuple(item.path for item in first.retained_artifacts)
                self.assertEqual(paths, tuple(sorted(set(paths))))
                self.assertTrue(fixed_retained.issubset(paths))
                output_artifacts = _output_artifacts(first)
                self.assertEqual(
                    first.outputs,
                    tuple(
                        (item.media_type, item.payload)
                        for item in output_artifacts
                    ),
                )
                if role in expected_memos:
                    self.assertEqual(len(output_artifacts), 1)
                    expected_path, expected_role = expected_memos[role]
                    self.assertEqual(output_artifacts[0].path, expected_path)
                    self.assertEqual(output_artifacts[0].role, expected_role)
                    self.assertEqual(
                        output_artifacts[0].media_type,
                        MARKDOWN_MEDIA_TYPE,
                    )
                else:
                    self.assertEqual(
                        {
                            (item.path, item.role, item.media_type)
                            for item in output_artifacts
                        },
                        {
                            (
                                f"outputs/{SOURCE_PATH}",
                                LEAN_CANDIDATE_ROLE,
                                LEAN_CANDIDATE_MEDIA_TYPE,
                            ),
                        },
                    )

                retained = {item.path: item for item in first.retained_artifacts}
                manifest = json.loads(
                    retained["raw/last-message.json"].payload.decode("utf-8")
                )
                self.assertEqual(
                    retained["raw/last-message.json"].payload,
                    canonical_json_bytes(manifest),
                )
                self.assertEqual(
                    manifest["execution_metadata"]["action_digest"],
                    action.binding.action_digest,
                )
                self.assertEqual(
                    manifest["execution_metadata"]["task_payload_digest"],
                    _task(action).payload_digest,
                )
                self.assertEqual(
                    manifest["execution_metadata"]["boundary_profile"],
                    SPIDER_FAKE_BOUNDARY_PROFILE,
                )
                declarations = manifest["outputs"]
                self.assertEqual(
                    [item["path"] for item in declarations],
                    [item.path.removeprefix("outputs/") for item in output_artifacts],
                )
                for declaration, artifact in zip(
                    declarations,
                    output_artifacts,
                    strict=True,
                ):
                    self.assertEqual(declaration["role"], artifact.role)
                    self.assertEqual(declaration["media_type"], artifact.media_type)
                    self.assertEqual(declaration["sha256"], artifact.payload_digest)
                    self.assertEqual(declaration["size_bytes"], artifact.size_bytes)

    def test_outputs_are_bound_to_action_role_and_repair_round(self) -> None:
        formalizer, formal_inputs = _action(CODEX_ROLE_FORMALIZER)
        repair, repair_inputs = _action(CODEX_ROLE_REPAIR)
        formal_outputs = _output_artifacts(
            DeterministicSpiderCodexBoundary(formalizer).run(
                formalizer.envelope,
                formal_inputs,
            )
        )
        repair_outputs = _output_artifacts(
            DeterministicSpiderCodexBoundary(repair).run(
                repair.envelope,
                repair_inputs,
            )
        )

        self.assertNotEqual(
            tuple(item.payload_digest for item in formal_outputs),
            tuple(item.payload_digest for item in repair_outputs),
        )
        for artifact in (*formal_outputs, *repair_outputs):
            text = artifact.payload.decode("utf-8")
            self.assertIn("Synthetic", text)
            self.assertNotIn("theorem ", text)
            self.assertNotIn("axiom ", text)
            self.assertNotIn("by\n", text)

    def test_boundary_fails_closed_on_envelope_or_input_splicing(self) -> None:
        action, resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        other, other_resolved = _action(CODEX_ROLE_CONSTRUCTOR, variant="other")
        boundary = DeterministicSpiderCodexBoundary(action)

        with self.assertRaisesRegex(SpiderEndToEndFakeError, "another envelope"):
            boundary.run(other.envelope, other_resolved)
        missing = dict(resolved)
        missing.pop(action.envelope.context_digests[0])
        with self.assertRaisesRegex(SpiderEndToEndFakeError, "exact envelope"):
            boundary.run(action.envelope, missing)
        tampered = dict(resolved)
        tampered[action.envelope.context_digests[0]] = b"different bytes"
        with self.assertRaisesRegex(SpiderEndToEndFakeError, "differ"):
            boundary.run(action.envelope, tampered)

    def test_unknown_scenario_is_rejected_before_execution(self) -> None:
        action, _resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        with self.assertRaisesRegex(SpiderEndToEndFakeError, "unsupported"):
            DeterministicSpiderCodexBoundary(action, scenario="live")


class FakeSpiderCodexExecutorTests(unittest.TestCase):
    def test_real_executor_checker_observation_and_cas_path_accept_every_role(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = FilesystemContentAddressedStore(Path(directory) / "cas")
            for role in SPIDER_CODEX_ROLES:
                with self.subTest(role=role):
                    action, resolved = _action(role)
                    executor = build_fake_spider_codex_executor(
                        action=action,
                        store=store,
                    )

                    attempt = executor.execute(action, resolved)

                    self.assertIsNotNone(attempt.submission)
                    self.assertIsNotNone(attempt.check_result)
                    assert attempt.submission is not None
                    assert attempt.check_result is not None
                    self.assertEqual(
                        attempt.check_result.verdict,
                        ResearchCheckVerdict.VALID_CANDIDATE,
                    )
                    self.assertEqual(
                        attempt.submission.outputs[-1].media_type,
                        CODEX_RUN_OBSERVATION_MEDIA_TYPE,
                    )
                    observation = CodexRunObservation.from_bytes(
                        attempt.submission.outputs[-1].payload
                    )
                    self.assertEqual(observation.status, "succeeded")
                    self.assertEqual(
                        observation.submission_mode,
                        "declared_outputs_and_observation",
                    )
                    self.assertEqual(
                        observation.action_digest,
                        action.binding.action_digest,
                    )
                    for artifact in observation.retained_artifacts:
                        self.assertEqual(
                            store.get_quarantined(artifact.payload_digest),
                            next(
                                item.payload
                                for item in DeterministicSpiderCodexBoundary(
                                    action
                                ).run(action.envelope, resolved).retained_artifacts
                                if item.path == artifact.path
                            ),
                        )

    def test_malformed_semantic_output_is_retained_and_invalid(self) -> None:
        action, resolved = _action(CODEX_ROLE_FORMALIZER)
        with tempfile.TemporaryDirectory() as directory:
            store = FilesystemContentAddressedStore(Path(directory) / "cas")
            executor = build_fake_spider_codex_executor(
                action=action,
                store=store,
                scenario=SPIDER_FAKE_SCENARIO_MALFORMED_OUTPUT,
            )

            attempt = executor.execute(action, resolved)

            self.assertIsNotNone(attempt.submission)
            self.assertIsNotNone(attempt.check_result)
            assert attempt.submission is not None
            assert attempt.check_result is not None
            self.assertEqual(
                attempt.check_result.verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            self.assertIn(
                "codex-role-output-utf8",
                attempt.check_result.reason_codes,
            )
            observation = CodexRunObservation.from_bytes(
                attempt.submission.outputs[-1].payload
            )
            malformed = observation.retained_artifacts[0]
            output_bindings = tuple(
                item
                for item in observation.retained_artifacts
                if item.path.startswith("outputs/")
            )
            self.assertTrue(output_bindings)
            malformed = output_bindings[0]
            self.assertTrue(
                store.get_quarantined(malformed.payload_digest).startswith(b"\xff")
            )

    def test_graceful_worker_failure_yields_observation_only_inconclusive(self) -> None:
        action, resolved = _action(CODEX_ROLE_REPAIR)
        with tempfile.TemporaryDirectory() as directory:
            store = FilesystemContentAddressedStore(Path(directory) / "cas")
            executor = build_fake_spider_codex_executor(
                action=action,
                store=store,
                scenario=SPIDER_FAKE_SCENARIO_WORKER_FAILURE,
            )

            attempt = executor.execute(action, resolved)

            self.assertIsNotNone(attempt.submission)
            self.assertIsNotNone(attempt.check_result)
            assert attempt.submission is not None
            assert attempt.check_result is not None
            self.assertEqual(len(attempt.submission.outputs), 1)
            self.assertEqual(
                attempt.submission.outputs[0].media_type,
                CODEX_RUN_OBSERVATION_MEDIA_TYPE,
            )
            self.assertEqual(
                attempt.check_result.verdict,
                ResearchCheckVerdict.INCONCLUSIVE,
            )
            observation = CodexRunObservation.from_bytes(
                attempt.submission.outputs[0].payload
            )
            self.assertEqual(observation.status, "process_failed")
            self.assertEqual(
                observation.submission_mode,
                "observation_only_worker_failure",
            )
            self.assertEqual(observation.declared_output_digests, ())
            self.assertFalse(
                any(
                    item.path.startswith("outputs/")
                    for item in observation.retained_artifacts
                )
            )
            for artifact in observation.retained_artifacts:
                store.get_quarantined(artifact.payload_digest)

    def test_executor_converts_boundary_splicing_to_failed_attempt(self) -> None:
        action, _resolved = _action(CODEX_ROLE_CONSTRUCTOR)
        other, other_resolved = _action(CODEX_ROLE_CONSTRUCTOR, variant="other")
        with tempfile.TemporaryDirectory() as directory:
            store = FilesystemContentAddressedStore(Path(directory) / "cas")
            executor = build_fake_spider_codex_executor(
                action=action,
                store=store,
            )
            with self.assertRaisesRegex(ValueError, "worker identity differs"):
                executor.execute(other, other_resolved)


class FakeSpiderCodexSourceTests(unittest.TestCase):
    def test_fake_module_has_no_live_or_authority_creating_dependencies(self) -> None:
        path = ROOT / "src/proofgraph_spider_research/end_to_end_fakes.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
        }
        forbidden = {
            "CampaignRunner",
            "ClaimStatus",
            "CodexCliResearchWorker",
            "subprocess",
            "urllib",
            "webbrowser",
        }
        self.assertTrue(imported.isdisjoint(forbidden))
        source = path.read_text(encoding="utf-8")
        self.assertNotIn("subprocess.", source)
        self.assertNotIn("urlopen", source)
        self.assertNotIn("web.run", source)


if __name__ == "__main__":
    unittest.main()
