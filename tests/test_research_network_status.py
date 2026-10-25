from contextlib import contextmanager
from pathlib import Path
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from proofgraph_research.adaptive import AdaptiveExpansionDisposition, AdaptiveNodeTerminalDisposition
from proofgraph_research.network_cli import parser, status_command
from proofgraph_research.network_status import (
    NetworkStatusRecorder, campaign_observation, read_status_snapshot, write_status_snapshot,
)


def node(name, parents=()):
    return NS(node_digest=name, parent_node_digests=parents)


def terminal(name, disposition="progress"):
    return NS(node_digest=name, disposition=AdaptiveNodeTerminalDisposition(disposition))


class NetworkStatusTests(unittest.TestCase):
    def observe(self, *, nodes=None, terminals=(), pending=0, leased=0, completed=0,
                dead_letter=0, decisions=(), proposals=(), deferred=(), paused=(),
                now=100, deadline=1000, ready=True):
        nodes = [node("root")] if nodes is None else nodes
        adaptive = NS(materialized_nodes=nodes, node_terminals=terminals, pending_proposals=proposals,
            decisions=decisions, activations=[NS(node_digest=item.node_digest,
            node_campaign_digest="campaign-" + item.node_digest) for item in nodes])
        broker = NS(pending=pending, leased=leased, completed=completed,
            acknowledged=len(terminals), dead_letter=dead_letter)
        control = NS(campaigns=[NS(campaign_digest="campaign-" + name, state="paused") for name in paused])
        steering = NS(pending_proposal=None, node_views=[NS(node_digest=name, deferred=True) for name in deferred])
        return campaign_observation(adaptive, broker, control, steering,
            now_ms=now, deadline_ms=deadline, ready=ready)

    def test_no_worker_pending_work_is_waiting_not_settled(self):
        value = self.observe(pending=1)
        self.assertEqual((value["status"], value["reason"]), ("waiting", "awaiting_eligible_worker_claim"))
        self.assertFalse(value["quiescent"])
        self.assertEqual(value["unfinished_nodes"], 1)

    def test_paused_or_deferred_frontier_is_not_settled(self):
        self.assertEqual(self.observe(pending=1, paused=("root",))["status"], "paused")
        self.assertEqual(self.observe(deferred=("root",))["status"], "paused")
        self.assertEqual(self.observe(pending=1, paused=("root",), leased=1)["status"], "running")

    def test_timeout_failure_frontier_is_blocked_even_after_campaign_deadline(self):
        value = self.observe(terminals=(terminal("root", "failed"),), now=2000)
        self.assertEqual(value["status"], "blocked")
        self.assertEqual(value["terminal_dispositions"], {"failed": 1})
        self.assertTrue(value["quiescent"])
        self.assertFalse(value["closure_created"])

    def test_recovered_parent_failure_does_not_taint_successful_frontier(self):
        nodes = [node("root"), node("retry", ("root",))]
        terminals = (terminal("root", "failed"), terminal("retry"))
        self.assertEqual(self.observe(nodes=nodes, terminals=terminals)["status"], "settled")

    def test_partial_failure_does_not_stop_other_active_branch(self):
        nodes = [node("root"), node("failed", ("root",)), node("working", ("root",))]
        terminals = (terminal("root"), terminal("failed", "failed"))
        value = self.observe(nodes=nodes, terminals=terminals, leased=1)
        self.assertEqual(value["status"], "running")
        value = self.observe(nodes=nodes, terminals=(*terminals, terminal("working")))
        self.assertEqual(value["status"], "blocked")

    def test_retained_dead_letter_does_not_hide_healthy_or_recovered_work(self):
        nodes = [node("root"), node("failed", ("root",)), node("working", ("root",))]
        terminals = (terminal("root"), terminal("failed", "failed"))
        self.assertEqual(self.observe(nodes=nodes, terminals=terminals,
            dead_letter=1, leased=1)["status"], "running")
        self.assertEqual(self.observe(nodes=nodes, terminals=terminals,
            dead_letter=1, pending=1)["status"], "waiting")
        recovered = [node("root"), node("retry", ("root",))]
        self.assertEqual(self.observe(nodes=recovered, dead_letter=1,
            terminals=(terminal("root", "failed"), terminal("retry")))["status"], "settled")

    def test_complete_research_frontier_never_claims_theorem_closure(self):
        value = self.observe(terminals=(terminal("root"),))
        self.assertEqual(value["status"], "settled")
        self.assertEqual(value["reason"], "research_frontier_complete")
        self.assertFalse(value["closure_created"])

    def test_deadline_exhaustion_retains_drain_information(self):
        value = self.observe(leased=1, now=1000)
        self.assertEqual(value["status"], "budget_exhausted")
        self.assertEqual(value["reason"], "run_wall_time_exhausted")
        self.assertTrue(value["drain_pending"])
        self.assertEqual(value["unfinished_nodes"], 1)

    def test_expansion_budget_exhaustion_is_distinct_from_normal_settlement(self):
        decision = NS(disposition=AdaptiveExpansionDisposition.BUDGET_EXHAUSTED, reason_codes=("max_nodes",))
        value = self.observe(terminals=(terminal("root"),), decisions=(decision,))
        self.assertEqual(value["status"], "budget_exhausted")
        self.assertEqual(value["budget_exhaustion_reasons"], ["max_nodes"])
        self.assertEqual(self.observe(leased=1, decisions=(decision,))["status"], "running")

    def test_snapshot_offline_is_private_timestamped_and_never_contacts_api(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            value = {**self.observe(terminals=(terminal("root"),)),
                "profile": "proofgraph.research.network-runtime-status/1"}
            write_status_snapshot(root, value)
            self.assertEqual((root / "status.json").stat().st_mode & 0o777, 0o600)
            args = parser().parse_args(["status", "--owner-root", str(root), "--offline"])
            with patch("proofgraph_research.network_cli.operator_client", side_effect=AssertionError("offline contacted API")):
                result = status_command(args)
            self.assertEqual(result["observed_at_unix_ms"], 100)
            self.assertEqual(result["status"], "settled")
            self.assertEqual(result["observation_source"], "retained")
            self.assertTrue(result["stale"])
            self.assertEqual(list(root.iterdir()), [root / "status.json"])

    def test_outage_retains_original_observation_time_and_shutdown_status(self):
        value = {**self.observe(leased=1), "profile": "proofgraph.research.network-runtime-status/1"}
        class Runtime:
            lease = object()
            @contextmanager
            def session(self):
                yield NS(status=lambda: value)
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime()
            recorder = NetworkStatusRecorder(Path(directory), runtime)
            self.assertFalse(recorder.record("active")["stale"])
            runtime.lease = None
            failed = recorder.record("shared_state_unavailable")
            self.assertTrue(failed["stale"])
            self.assertEqual(failed["observed_at_unix_ms"], 100)
            recorder.record("stopped")
            self.assertEqual(read_status_snapshot(Path(directory))["runtime_status"], "stopped")

    def test_failed_read_transaction_does_not_publish_its_uncommitted_observation(self):
        from proofgraph_research.network_store import NetworkStoreError
        value = {**self.observe(leased=1), "profile": "proofgraph.research.network-runtime-status/1"}
        class Runtime:
            lease = object()
            fail_commit = False
            @contextmanager
            def session(self):
                yield NS(status=lambda: {**value, "observed_at_unix_ms": 200 if self.fail_commit else 100})
                if self.fail_commit:
                    raise NetworkStoreError("injected commit failure")
        with tempfile.TemporaryDirectory() as directory:
            runtime = Runtime()
            recorder = NetworkStatusRecorder(Path(directory), runtime)
            recorder.record("active")
            runtime.fail_commit = True
            failed = recorder.record("shared_state_unavailable")
            self.assertTrue(failed["stale"])
            self.assertEqual(failed["observed_at_unix_ms"], 100)


if __name__ == "__main__":
    unittest.main()
