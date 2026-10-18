from __future__ import annotations

from dataclasses import replace
import json
import unittest
from unittest import mock

from tests import test_research_codex_worker as worker_fixtures
from proofgraph_research.codex_worker import CodexCliResearchWorker


RECONNECT = {
    "type": "error",
    "message": "Reconnecting... 2/5 (stream disconnected before completion: "
               "websocket closed by server before response.completed)",
}
SERVICE_UNAVAILABLE = {"type": "error", "message":
    "Reconnecting... 2/5 (unexpected status 503 Service Unavailable: An error occurred while processing your request. "
    "You can retry your request, or contact us through our help center at help.openai.com if the error persists.)"}
START = {"type": "turn.started"}
COMPLETE = {"type": "turn.completed", "usage": {"input_tokens": 7, "output_tokens": 3}}


def stream(*events):
    return b"\n".join(json.dumps(event).encode() for event in events) + b"\n"


class CodexReconnectTests(unittest.TestCase):
    def setUp(self):
        self.fixture = worker_fixtures.CodexWorkerTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.worker = CodexCliResearchWorker(self.fixture.config(), environment={})

    def test_completed_turn_accepts_actual_nonterminal_transport_notice(self):
        # Minimized from the 358-event September 25 adaptive attempt: the CLI
        # recovered its websocket and finished successfully after this notice.
        payload = stream({"type": "thread.started", "thread_id": "example"}, START,
                         RECONNECT, COMPLETE)
        facts = self.worker._parse_events(payload)
        self.assertEqual(facts.count, 4)
        self.assertEqual(facts.input_tokens, 7)
        self.assertEqual(facts.output_tokens, 3)
        fold = self.worker._fold_events(payload)
        self.assertTrue(fold.failed)  # The original event remains observable.
        self.assertTrue(fold.transport_reconnects_recovered)

    def test_recovered_worker_still_checks_the_final_manifest_and_outputs(self):
        execute = self.worker._execute_process

        def inject_reconnect(*args, **kwargs):
            result = execute(*args, **kwargs)
            events = [json.loads(line) for line in result.stdout.splitlines()]
            start = next(index for index, event in enumerate(events) if event["type"] == "turn.started")
            events.insert(start + 1, RECONNECT)
            return replace(result, stdout=stream(*events))

        with mock.patch.object(self.worker, "_execute_process", side_effect=inject_reconnect):
            result = self.worker.run(self.fixture.envelope("success"), self.fixture.inputs)
        self.assertTrue(result.succeeded, result.telemetry)
        self.assertEqual(len(result.outputs), 1)
        self.assertIn("target_digest", json.loads(result.outputs[0][1]))
        retained = {artifact.path: artifact.payload for artifact in result.retained_artifacts}
        self.assertIn(b"Reconnecting...", retained["raw/events.jsonl"])

    def test_high_demand_reconnect_requires_a_clean_completed_turn(self):
        # The October Tuza run lost three completed nodes to this exact notice.
        for apostrophe in ("'", "’"):
            notice = {"type": "error", "message":
                      f"Reconnecting... 2/5 (We{apostrophe}re currently experiencing high demand, "
                      "which may cause temporary errors.)"}
            with self.subTest(apostrophe=apostrophe):
                self.assertEqual(self.worker._parse_events(stream(START, notice, COMPLETE)).output_tokens, 3)
                for events in ((START, notice), (notice, COMPLETE),
                               (START, notice, {"type": "turn.failed", "error": {"message": "exhausted"}}, COMPLETE)):
                    with self.assertRaises(ValueError):
                        self.worker._parse_events(stream(*events))

    def test_auth_capacity_and_filesystem_errors_are_not_reconnect_notices(self):
        errors = (
            "Your access token could not be refreshed",
            "Selected model is at capacity. Please try a different model.",
            "Reconnecting... 2/5 (Read-only file system (os error 30))",
            "Reconnecting... 6/5 (stream disconnected before completion: socket closed)",
        )
        for message in errors:
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, "reports failure"):
                self.worker._parse_events(stream(START, {"type": "error", "message": message}, COMPLETE))

    def test_503_reconnect_is_recovered_only_by_a_completed_turn(self):
        from proofgraph_research.codex_worker import CODEX_MODEL_CAPACITY_ERROR_MESSAGE, _ProcessCapture
        self.assertEqual(self.worker._parse_events(stream(START, SERVICE_UNAVAILABLE, COMPLETE)).output_tokens, 3)
        failed = stream(START, SERVICE_UNAVAILABLE,
            {"type": "error", "message": CODEX_MODEL_CAPACITY_ERROR_MESSAGE},
            {"type": "turn.failed", "error": {"message": CODEX_MODEL_CAPACITY_ERROR_MESSAGE}})
        with self.assertRaises(ValueError):
            self.worker._parse_events(failed)
        self.assertTrue(self.worker._is_transient_model_capacity_failure(
            _ProcessCapture(1, failed, b"", 1, False, (), "")))
        self.assertFalse(self.worker._is_transient_model_capacity_failure(
            _ProcessCapture(1, stream(START, SERVICE_UNAVAILABLE), b"", 1, False, (), "")))

    def test_terminal_failures_and_unbalanced_turns_still_fail(self):
        failed = {"type": "turn.failed", "error": {"message": "connection exhausted"}}
        examples = (
            stream(START, RECONNECT),
            stream(START, RECONNECT, failed),
            stream(START, RECONNECT, failed, COMPLETE),
            stream(START, COMPLETE, RECONNECT),
            stream(RECONNECT, COMPLETE),
            stream(START, START, RECONNECT, COMPLETE),
            stream(START, RECONNECT, COMPLETE, START),
            stream(START, RECONNECT, COMPLETE, COMPLETE),
            stream(START, {**RECONNECT, "fatal": True}, COMPLETE),
        )
        for payload in examples:
            with self.subTest(payload=payload), self.assertRaisesRegex(ValueError, "reports failure"):
                self.worker._parse_events(payload)


if __name__ == "__main__":
    unittest.main()
