from __future__ import annotations

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.adaptive_local import AdaptiveLocalRuntime
from proofgraph_research.codex_worker import CodexCliResearchWorker, _ProcessCapture
from proofgraph_research.usage_limits import (
    ClaudeUsageLineScanner,
    UsageMonitor,
    claude_usage_observation,
    codex_usage_observation,
)
from tests import test_research_claude_worker as claude_fixture


# The shapes below are copied from live client output (2026-10-03).
CLAUDE_RATE_LIMIT_EVENT = {
    "type": "rate_limit_event",
    "rate_limit_info": {
        "status": "allowed", "resetsAt": 1791011400, "rateLimitType": "five_hour",
        "overageStatus": "rejected", "isUsingOverage": False,
        "unifiedWindows": {"five_hour": {"utilization": 0.39, "resetsAt": 1791011400},
                           "seven_day": {"utilization": 0.61, "resetsAt": 1791284400}},
    },
}
CODEX_RATE_LIMITS = {
    "ordinaryUsageAllowed": True,
    "rateLimits": {"limitId": "codex", "rateLimitReachedType": None,
                   "primary": {"usedPercent": 12, "windowDurationMins": 300, "resetsAt": 1791023330},
                   "secondary": {"usedPercent": 97, "windowDurationMins": 10080, "resetsAt": 1791610130}},
}


class UsageObservationTests(unittest.TestCase):
    def test_the_most_used_window_binds_for_both_clients(self) -> None:
        claude = claude_usage_observation(CLAUDE_RATE_LIMIT_EVENT, "claude:a")
        self.assertAlmostEqual(claude.remaining_fraction, 0.39)
        self.assertEqual(claude.resets_at_unix_s, 1791284400)
        self.assertFalse(claude.exhausted)
        codex = codex_usage_observation(CODEX_RATE_LIMITS, "codex:a")
        self.assertAlmostEqual(codex.remaining_fraction, 0.03)
        self.assertEqual(codex.resets_at_unix_s, 1791610130)
        blocked = codex_usage_observation({**CODEX_RATE_LIMITS, "ordinaryUsageAllowed": False}, "codex:a")
        self.assertTrue(blocked.exhausted)
        self.assertEqual(blocked.remaining_fraction, 0.0)
        rejected = json.loads(json.dumps(CLAUDE_RATE_LIMIT_EVENT))
        rejected["rate_limit_info"]["status"] = "rejected"
        self.assertTrue(claude_usage_observation(rejected, "claude:a").exhausted)
        self.assertIsNone(claude_usage_observation({"type": "assistant"}, "claude:a"))

    def test_low_requires_every_observed_account_below_the_threshold(self) -> None:
        monitor = UsageMonitor()
        self.assertFalse(monitor.low())
        monitor.observe(codex_usage_observation(CODEX_RATE_LIMITS, "codex:slot-00"))
        self.assertTrue(monitor.low())
        healthy = {**CODEX_RATE_LIMITS, "rateLimits": {**CODEX_RATE_LIMITS["rateLimits"],
                                                         "secondary": {"usedPercent": 40}}}
        monitor.observe(codex_usage_observation(healthy, "codex:slot-01"))
        self.assertFalse(monitor.low())
        snapshot = monitor.snapshot()
        self.assertEqual(snapshot["threshold_remaining_fraction"], 0.05)
        self.assertEqual([item["account"] for item in snapshot["accounts"]], ["codex:slot-00", "codex:slot-01"])

    def test_unobserved_configured_pool_slot_prevents_premature_wrapup(self) -> None:
        monitor = UsageMonitor()
        monitor.require_accounts(("codex:slot-00", "codex:slot-01"))
        monitor.observe(codex_usage_observation(CODEX_RATE_LIMITS, "codex:slot-00"))
        self.assertFalse(monitor.low())
        monitor.observe(codex_usage_observation(CODEX_RATE_LIMITS, "codex:slot-01"))
        self.assertTrue(monitor.low())
        self.assertEqual(monitor.snapshot()["expected_accounts"], ["codex:slot-00", "codex:slot-01"])

    def test_early_handoff_is_monotonic_idempotent_and_wakes_retry_waits(self) -> None:
        from unittest.mock import patch
        monitor = UsageMonitor()
        self.assertIsNone(monitor.research_handoff_remaining_ms())
        with patch("proofgraph_research.usage_limits.time.monotonic_ns", return_value=1_000_000):
            monitor.request_research_handoff(1000)
            monitor.request_research_handoff(10000)
            self.assertEqual(monitor.research_handoff_remaining_ms(), 1000)
        self.assertTrue(monitor.wait_for_research_handoff(0))
        with patch("proofgraph_research.usage_limits.time.monotonic_ns", return_value=1_001_000_000):
            self.assertEqual(monitor.research_handoff_remaining_ms(), 0)

    def test_live_scanner_reads_split_stream_json_lines(self) -> None:
        monitor = UsageMonitor()
        scanner = ClaudeUsageLineScanner(monitor, "claude:a")
        line = json.dumps(CLAUDE_RATE_LIMIT_EVENT).encode() + b"\n"
        scanner.feed(b'{"type":"assistant"}\n' + line[:17])
        self.assertFalse(monitor.snapshot()["accounts"])
        scanner.feed(line[17:])
        self.assertAlmostEqual(monitor.snapshot()["accounts"][0]["remaining_fraction"], 0.39)


class ClaudeRateLimitClassifierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = claude_fixture.ClaudeWorkerTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.monitor = UsageMonitor()
        self.worker = CodexCliResearchWorker(self.fixture.config(), environment={}, usage_monitor=self.monitor)

    def stream(self, *events: dict) -> _ProcessCapture:
        return _ProcessCapture(1, b"\n".join(canonical_json_bytes(item) for item in events) + b"\n",
                               b"", 1, False, (), "")

    def result(self, status: int | None) -> dict:
        return {"type": "result", "subtype": "success", "is_error": True, "api_error_status": status,
                "session_id": "s", "num_turns": 1, "duration_ms": 1, "total_cost_usd": 0, "usage": {}}

    def test_throttling_exhaustion_and_other_errors_are_distinguished(self) -> None:
        init = {"type": "system", "subtype": "init", "session_id": "s", "tools": []}
        self.assertEqual(self.worker._rate_limit_failure(self.stream(init, self.result(429))), ("rate_limited", None))
        self.assertIsNone(self.worker._rate_limit_failure(self.stream(init, self.result(500))))
        rejected = json.loads(json.dumps(CLAUDE_RATE_LIMIT_EVENT))
        rejected["rate_limit_info"]["status"] = "rejected"
        self.assertEqual(self.worker._rate_limit_failure(self.stream(init, rejected, self.result(429))),
                         ("exhausted", 1791284400))
        self.assertTrue(self.monitor.low())


class UsageWrapUpTests(unittest.TestCase):
    def runtime(self, *, campaign, low: bool):
        monitor = UsageMonitor()
        if low:
            monitor.observe(codex_usage_observation(CODEX_RATE_LIMITS, "codex:a"))
        return SimpleNamespace(usage_monitor=monitor, _usage_wrapup=False,
                               _resource_wrapup=False, _resource_pressure_path=None,
                               deadline_campaign=campaign)

    def test_low_usage_starts_the_deadline_wrap_up_once(self) -> None:
        campaign = MagicMock(started=False)
        runtime = self.runtime(campaign=campaign, low=True)
        self.assertEqual(AdaptiveLocalRuntime._start_usage_wrapup(runtime), "wrap_up")
        campaign.tick.assert_called_once_with(early=True)
        self.assertIsNone(AdaptiveLocalRuntime._start_usage_wrapup(runtime))
        campaign.tick.assert_called_once_with(early=True)

    def test_without_a_synthesis_plan_the_run_stops_and_healthy_usage_is_ignored(self) -> None:
        self.assertEqual(AdaptiveLocalRuntime._start_usage_wrapup(self.runtime(campaign=None, low=True)), "stop")
        campaign = MagicMock(started=False)
        self.assertIsNone(AdaptiveLocalRuntime._start_usage_wrapup(self.runtime(campaign=campaign, low=False)))
        campaign.tick.assert_not_called()

    def test_storage_pressure_requests_handoff_even_with_healthy_usage(self) -> None:
        campaign = MagicMock(started=False)
        campaign.state = {}
        runtime = self.runtime(campaign=campaign, low=False)
        with tempfile.TemporaryDirectory() as temporary:
            runtime._resource_pressure_path = Path(temporary) / "pressure.json"
            self.assertIsNone(AdaptiveLocalRuntime._start_usage_wrapup(runtime))
            runtime._resource_pressure_path.write_text('{"reason":"storage_pressure"}')
            self.assertEqual(AdaptiveLocalRuntime._start_usage_wrapup(runtime), "wrap_up")
            self.assertTrue(runtime._resource_wrapup)
            self.assertFalse(runtime._usage_wrapup)
            self.assertEqual(campaign.state["early_reason"], "resource_pressure")
            self.assertIsNotNone(runtime.usage_monitor.research_handoff_remaining_ms())
            self.assertIsNone(AdaptiveLocalRuntime._start_usage_wrapup(runtime))
            campaign.tick.assert_called_once_with(early=True)

    def test_storage_pressure_without_usage_monitor_or_synthesis_stops(self) -> None:
        runtime = self.runtime(campaign=None, low=False)
        runtime.usage_monitor = None
        with tempfile.TemporaryDirectory() as temporary:
            runtime._resource_pressure_path = Path(temporary) / "pressure.json"
            runtime._resource_pressure_path.write_text('{"reason":"storage_pressure"}')
            self.assertEqual(AdaptiveLocalRuntime._start_usage_wrapup(runtime), "stop")
            self.assertTrue(runtime._resource_wrapup)


if __name__ == "__main__":
    unittest.main()
