from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.adaptive_local import AdaptiveLocalRuntime
from proofgraph_research.codex_worker import CodexCliResearchWorker, _ProcessCapture
from proofgraph_research.usage_limits import (
    ClaudeUsageLineScanner,
    UsageMonitor,
    UsageObservation,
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
    def codex_with_credits(self, credits, **overrides):
        return {**CODEX_RATE_LIMITS, **overrides, "rateLimits": {
            **CODEX_RATE_LIMITS["rateLimits"], "secondary": {"usedPercent": 100},
            "credits": credits}}

    def test_confirmed_credits_bridge_exhausted_included_window_only_with_opt_in(self):
        observation = codex_usage_observation(self.codex_with_credits({
            "hasCredits": True, "unlimited": False, "balance": "123.4560000"}), "codex:a")
        self.assertEqual(observation.remaining_fraction, 0.0)
        self.assertTrue(observation.credits_available)
        self.assertEqual(observation.credits_balance, "123.4560000")
        ordinary = UsageMonitor()
        ordinary.observe(observation)
        self.assertTrue(ordinary.low())
        permitted = UsageMonitor(allow_codex_credits=True)
        permitted.observe(observation)
        self.assertFalse(permitted.low())
        snapshot = permitted.snapshot()
        self.assertTrue(snapshot["allow_codex_credits"])
        self.assertEqual(snapshot["accounts"][0]["remaining_fraction"], 0.0)
        self.assertEqual(snapshot["quota_groups"]["codex:a"]["reason"], "codex_credits_available")
        json.dumps(snapshot)

    def test_unknown_invalid_zero_or_unconfirmed_credits_do_not_bypass_reserve(self):
        values = [None, {}, {"hasCredits": True}, {"hasCredits": True, "balance": "0"},
                  {"hasCredits": True, "balance": "-1"}, {"hasCredits": True, "balance": "NaN"},
                  {"hasCredits": True, "balance": "Infinity"}, {"hasCredits": True, "balance": "invalid"},
                  {"hasCredits": True, "balance": True}, {"hasCredits": True, "balance": 57000},
                  {"hasCredits": False, "balance": "57000"}, {"balance": "57000"},
                  {"hasCredits": False, "unlimited": True}]
        for credits in values:
            with self.subTest(credits=credits):
                observation = codex_usage_observation(self.codex_with_credits(credits), "codex:a")
                self.assertFalse(observation.credits_available)
                monitor = UsageMonitor(allow_codex_credits=True)
                monitor.observe(observation)
                self.assertTrue(monitor.low())

    def test_paid_usage_survives_actual_included_exhaustion_response(self):
        result = self.codex_with_credits(
            {"hasCredits": True, "unlimited": False, "balance": "456.75"},
            ordinaryUsageAllowed=False)
        result["rateLimits"].update(rateLimitReachedType="rate_limit_reached",
                                    spendControlReached=False)
        observation = codex_usage_observation(result, "codex:a")
        self.assertEqual(observation.remaining_fraction, 0.0)
        self.assertFalse(observation.exhausted)
        ordinary = UsageMonitor()
        ordinary.observe(observation)
        self.assertTrue(ordinary.low())
        permitted = UsageMonitor(allow_codex_credits=True)
        permitted.observe(observation)
        self.assertFalse(permitted.low())
        self.assertEqual(permitted.snapshot()["quota_groups"]["codex:a"]["reason"],
                         "codex_credits_available")
        for change in ({"spendControlReached": True},
                       {"rateLimitReachedType": "credits"},
                       {"rateLimitReachedType": "unknown_denial"},
                       {"credits": {"hasCredits": False, "balance": "0"}}):
            rejected = {**result, "rateLimits": {**result["rateLimits"], **change}}
            permitted.observe(codex_usage_observation(rejected, "codex:a"))
            self.assertTrue(permitted.low())

    def test_confirmed_unlimited_credit_access_needs_no_numeric_balance(self):
        observation = codex_usage_observation(self.codex_with_credits({
            "hasCredits": True, "unlimited": True, "balance": None}), "codex:a")
        self.assertTrue(observation.credits_available)
        self.assertTrue(observation.credits_unlimited)
        monitor = UsageMonitor(allow_codex_credits=True)
        monitor.observe(observation)
        self.assertFalse(monitor.low())

    def test_provider_and_spend_control_denials_override_credit_permission(self):
        credits = {"hasCredits": True, "balance": "57000"}
        denied = self.codex_with_credits(credits, ordinaryUsageAllowed=False)
        limited = self.codex_with_credits(credits)
        limited["rateLimits"]["rateLimitReachedType"] = "credits"
        spend_limited = self.codex_with_credits(credits)
        spend_limited["rateLimits"]["spendControlReached"] = True
        for result in (denied, limited, spend_limited):
            monitor = UsageMonitor(allow_codex_credits=True)
            monitor.observe(codex_usage_observation(result, "codex:a"))
            self.assertTrue(monitor.low())
            self.assertEqual(monitor.snapshot()["quota_groups"]["codex:a"]["reason"], "provider_exhausted")

    def test_credit_confirmation_survives_long_node_until_new_zero_balance(self):
        observation = codex_usage_observation(self.codex_with_credits({
            "hasCredits": True, "balance": "57000"}), "codex:a")
        monitor = UsageMonitor(allow_codex_credits=True)
        monitor.observe(observation)
        self.assertFalse(monitor.low())
        with patch("proofgraph_research.usage_limits.time.time_ns", return_value=(
                observation.observed_at_unix_ms + 600001) * 1000000):
            self.assertFalse(monitor.low())
        monitor.observe(replace(observation, observed_at_unix_ms=observation.observed_at_unix_ms + 1,
                                credits_available=False, credits_balance="0"))
        self.assertTrue(monitor.low())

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

    def test_shared_quota_slots_do_not_require_eight_duplicate_observations(self):
        monitor = UsageMonitor()
        names = tuple(f"slot-{n}" for n in range(8))
        monitor.require_accounts(names)
        monitor.register_account_groups({name: "hashed-account-a" for name in names})
        monitor.observe(codex_usage_observation(CODEX_RATE_LIMITS, names[0]))
        self.assertTrue(monitor.low())
        monitor.require_accounts(("different-account",))
        self.assertFalse(monitor.low())

    def test_projection_cap_never_reduces_an_explicit_threshold(self):
        from dataclasses import replace
        monitor = UsageMonitor(threshold=.6)
        monitor.observe(replace(codex_usage_observation(CODEX_RATE_LIMITS, "account"), remaining_fraction=.5))
        self.assertTrue(monitor.low())

    def test_burn_estimate_reserves_synthesis_before_five_percent(self):
        monitor = UsageMonitor(reserve_horizon_ms=3_600_000)
        observation = codex_usage_observation(CODEX_RATE_LIMITS, "account")
        monitor.observe(replace(observation, remaining_fraction=.28, observed_at_unix_ms=1_000_000, resets_at_unix_s=None))
        monitor.observe(replace(observation, remaining_fraction=.08, observed_at_unix_ms=4_600_000, resets_at_unix_s=None))
        with patch("proofgraph_research.usage_limits.time.time_ns", return_value=4_600_000_000_000):
            self.assertTrue(monitor.low())
        # A refreshed/reset quota must clear the old burn estimate.
        monitor.observe(replace(observation, remaining_fraction=.9, observed_at_unix_ms=4_700_000, resets_at_unix_s=None))
        self.assertFalse(monitor.low())

    def test_shared_account_burn_accumulates_frequent_slot_observations(self):
        monitor = UsageMonitor(reserve_horizon_ms=3_600_000)
        names = tuple(f"slot-{n}" for n in range(8))
        monitor.register_account_groups({name: "one-account" for name in names})
        template = codex_usage_observation(CODEX_RATE_LIMITS, names[0])
        # Forty minutes of shared-account observations, not eight independent
        # budgets or eight times the account's actual consumption.
        for index in range(241):
            monitor.observe(replace(template, account=names[index % 8], remaining_fraction=.8 - index * .0001,
                observed_at_unix_ms=1_000_000 + index * 10_000, resets_at_unix_s=None))
        self.assertAlmostEqual(monitor.snapshot()["estimated_fraction_per_hour"]["one-account"], .036)


class UsageForecastTests(unittest.TestCase):
    def setUp(self) -> None:
        self.started_ms = 1_792_136_446_269
        self.now_ms = self.started_ms
        clock = patch("proofgraph_research.usage_limits.time.time_ns", side_effect=lambda: self.now_ms * 1_000_000)
        clock.start()
        self.addCleanup(clock.stop)
        self.monitor = UsageMonitor(reserve_horizon_ms=5_400_000)

    def observe(self, minutes: float, remaining: float, *, account: str = "account",
                reset: int | None = None, exhausted: bool = False) -> None:
        observed = self.started_ms + round(minutes * 60_000)
        self.now_ms = max(self.now_ms, observed)
        self.monitor.observe(UsageObservation(account, remaining, exhausted, reset,
            (("primary", 1 - remaining, reset),), observed))

    def decision(self, group: str = "account") -> dict:
        return self.monitor.snapshot()["quota_groups"][group]

    def test_quantized_tick_cannot_repeat_the_33_percent_shutdown(self) -> None:
        # The continuation's saved estimate was 0.1900123859925686/hour,
        # which with a 90-minute horizon and additive 5% margin stopped at
        # 33% remaining. A 1-point tick over ~189 seconds reproduces it.
        self.observe(0, .34)
        self.observe(189_461 / 60_000, .33)
        legacy_reserve = .05 + (.01 / 189_461) * 5_400_000
        self.assertGreater(legacy_reserve, .33)
        self.assertFalse(self.monitor.low())
        self.assertFalse(self.decision()["projection_active"])
        self.assertEqual(self.decision()["effective_reserve_fraction"], .05)

    def test_saved_continuation_start_and_final_readings_leave_research_open(self) -> None:
        # Retained Oct 16 launch/status endpoints, not a fabricated full trace.
        names = tuple(f"slot-{i}" for i in range(8))
        self.monitor.require_accounts(names)
        self.monitor.register_account_groups({name: "shared" for name in names})
        reset = 1_792_649_625
        self.observe(0, .57, account=names[0], reset=reset)
        final_reads = [1_792_177_098_361, 1_792_174_877_409, 1_792_174_777_696,
                       1_792_175_101_962, 1_792_175_034_764, 1_792_175_049_015,
                       1_792_174_991_415, 1_792_176_099_839]
        for name, observed in sorted(zip(names, final_reads), key=lambda item: item[1]):
            self.observe((observed - self.started_ms) / 60_000, .33, account=name, reset=reset)
        self.now_ms = 1_792_177_376_001
        self.assertFalse(self.monitor.low())
        self.assertEqual(self.decision("shared")["effective_reserve_fraction"], .05)
        self.assertEqual(self.decision("shared")["reason"], "usage_available")

    def test_a_spike_after_sustained_slow_usage_does_not_latch(self) -> None:
        self.observe(0, .36)
        self.observe(60, .34)
        self.observe(63, .33)
        self.assertAlmostEqual(self.monitor.snapshot()["estimated_fraction_per_hour"]["account"], .03 / 1.05)
        self.assertEqual(self.decision()["effective_reserve_fraction"], .05)
        self.assertFalse(self.monitor.low())
        self.observe(123, .33)
        self.assertEqual(self.monitor.snapshot()["estimated_fraction_per_hour"]["account"], 0)

    def test_slow_model_consumption_keeps_the_five_percent_floor(self) -> None:
        self.observe(0, .10)
        self.observe(60, .08)
        self.assertEqual(self.decision()["effective_reserve_fraction"], .05)
        self.assertFalse(self.monitor.low())

    def test_previous_high_consumption_ages_out_after_a_slow_hour(self) -> None:
        self.observe(0, .60)
        self.observe(60, .40)
        self.assertEqual(self.decision()["effective_reserve_fraction"], .10)
        self.observe(120, .38)
        self.assertAlmostEqual(self.monitor.snapshot()["estimated_fraction_per_hour"]["account"], .02)
        self.assertEqual(self.decision()["effective_reserve_fraction"], .05)

    def test_sustained_forecast_is_a_floor_not_an_added_margin(self) -> None:
        self.observe(0, .14)
        self.observe(60, .08)
        self.assertAlmostEqual(self.decision()["effective_reserve_fraction"], .09)
        self.assertEqual(self.decision()["reason"], "below_projected_reserve")
        self.assertTrue(self.monitor.low())

    def test_high_burn_cannot_stop_research_above_ten_percent(self) -> None:
        self.observe(0, .90)
        self.observe(60, .33)
        self.assertEqual(self.decision()["effective_reserve_fraction"], .10)
        self.assertFalse(self.monitor.low())
        self.observe(61, .09)
        self.assertTrue(self.monitor.low())

    def test_stale_reading_never_increases_the_reserve(self) -> None:
        self.observe(0, .14)
        self.observe(60, .08)
        self.now_ms += 11 * 60_000
        self.assertFalse(self.decision()["projection_active"])
        self.assertEqual(self.decision()["effective_reserve_fraction"], .05)
        self.assertFalse(self.monitor.low())
        self.now_ms += 4 * 3_600_000
        self.assertFalse(self.monitor.low())

    def test_reset_clears_the_rate_even_if_the_remaining_fraction_is_unchanged(self) -> None:
        reset = self.started_ms // 1000 + 10_000
        self.observe(0, .14, reset=reset)
        self.observe(60, .08, reset=reset)
        self.assertTrue(self.monitor.low())
        self.observe(61, .08, reset=reset + 10_000)
        self.assertFalse(self.monitor.low())
        self.assertFalse(self.decision()["projection_active"])

    def test_exhaustion_and_base_reserve_still_trigger_handoff(self) -> None:
        self.observe(0, .04)
        self.assertTrue(self.monitor.low())
        self.assertEqual(self.decision()["reason"], "below_base_reserve")
        self.observe(1, .33, exhausted=True)
        self.assertTrue(self.monitor.low())
        self.assertEqual(self.decision()["reason"], "provider_exhausted")

    def test_expired_window_needs_a_new_read_before_stopping(self) -> None:
        reset = self.started_ms // 1000 + 60
        self.observe(0, 0, reset=reset, exhausted=True)
        self.assertTrue(self.monitor.low())
        self.now_ms = reset * 1000
        self.assertFalse(self.monitor.low())
        self.assertEqual(self.decision()["reason"], "awaiting_post_reset_observation")
        self.observe(2, .04, reset=reset + 10_000)
        self.assertTrue(self.monitor.low())

    def test_old_slot_observations_do_not_rewrite_the_group_estimate(self) -> None:
        self.monitor.register_account_groups({"a": "shared", "b": "shared"})
        self.observe(0, .36, account="a")
        self.observe(60, .34, account="a")
        before = self.decision("shared")
        self.observe(30, .01, account="b")
        self.assertEqual(self.decision("shared"), before)
        self.assertFalse(self.monitor.low())

    def test_duplicate_group_reads_are_not_additional_consumption(self) -> None:
        names = tuple(f"slot-{i}" for i in range(8))
        self.monitor.require_accounts(names)
        self.monitor.register_account_groups({name: "shared" for name in names})
        for minute, remaining in [(0, .35), (60, .33)]:
            for name in names:
                self.observe(minute, remaining, account=name)
        self.assertAlmostEqual(self.monitor.snapshot()["estimated_fraction_per_hour"]["shared"], .02)
        self.assertFalse(self.monitor.low())

    def test_no_synthesis_horizon_uses_only_the_base_reserve(self) -> None:
        self.monitor = UsageMonitor()
        self.observe(0, .50)
        self.observe(60, .08)
        self.assertFalse(self.monitor.low())
        self.assertEqual(self.decision()["effective_reserve_fraction"], .05)

    def test_forecast_and_snapshot_agree_with_runtime_handoff(self) -> None:
        campaign = MagicMock(started=False)
        campaign.state = {}
        runtime = SimpleNamespace(usage_monitor=self.monitor, _usage_wrapup=False,
            _resource_wrapup=False, _resource_pressure_path=None, deadline_campaign=campaign)
        self.observe(0, .36)
        self.observe(60, .34)
        self.observe(63, .33)
        self.assertIsNone(AdaptiveLocalRuntime._start_usage_wrapup(runtime))
        campaign.tick.assert_not_called()
        self.assertIsNone(self.monitor.research_handoff_remaining_ms())
        self.observe(123, .04)
        self.assertEqual(AdaptiveLocalRuntime._start_usage_wrapup(runtime), "wrap_up")
        self.assertTrue(self.monitor.low())
        self.assertTrue(self.decision()["low"])
        campaign.tick.assert_called_once_with(early=True)
        self.assertEqual(campaign.state["early_reason"], "usage_limit")
        self.assertIsNotNone(self.monitor.research_handoff_remaining_ms())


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
