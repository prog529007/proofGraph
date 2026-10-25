from __future__ import annotations

from dataclasses import replace
import json
from types import SimpleNamespace
import unittest
from unittest.mock import PropertyMock, patch

from proofgraph_research.adaptive_local import open_adaptive_local_runtime
from proofgraph_research.adaptive_packet import AdaptiveResearchPacket
from proofgraph_research.codex_worker import CodexRetainedArtifact
from proofgraph_research.deadline_synthesis import DeadlineSynthesisPlan
from tests import test_research_adaptive_local as local_tests


class DeadlineCampaignTests(unittest.TestCase):
    def setUp(self):
        local_tests.AdaptiveLocalLauncherTests.setUp(self)

    def config(self, **changes):
        base = local_tests.AdaptiveLocalLauncherTests.config(self, resume=False)
        return replace(base, **{"synthesis_reserve_ms": 30_000, **changes})

    def test_checked_accumulators_and_editorial_report_use_existing_workers(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        with open_adaptive_local_runtime(self.config(), builder) as runtime:
            boundary = builder.boundaries[-1]
            original = boundary.run

            def run(envelope, inputs):
                raw = original(envelope, inputs)
                packet = AdaptiveResearchPacket.from_bytes(raw.outputs[0][1])
                node = runtime.adaptive_journal.load_node(packet.node_digest)
                if not node.display_label.startswith("Deadline "):
                    return raw
                self.assertTrue(any(value.startswith(b"# Mathematical consolidation dossier")
                                    for value in inputs.values()))
                package_indexes = [json.loads(value) for value in inputs.values()
                    if value.startswith(b"{") and b'"profile":"proofgraph.proof-package/1"' in value
                    and b'"claim_states"' in value]
                self.assertEqual(len(package_indexes), 1)
                self.assertGreater(package_indexes[0]["coverage"]["indexed_sources"], 0)
                self.assertIn(package_indexes[0]["archive_digest"], inputs)
                self.assertEqual(package_indexes[0]["source_exploration_digest"], runtime.manifest.exploration_digest)
                report = f"# Detailed {node.display_label}\nConditional, not unconditional.\n".encode()
                outputs = (*raw.outputs, ("text/markdown", report),
                           ("application/octet-stream", b"\x00binary evidence"))
                return replace(raw, outputs=outputs, retained_artifacts=(
                    CodexRetainedArtifact.capture("outputs/report.md", "report", "text/markdown", report),
                ), telemetry=replace(raw.telemetry, output_files=len(outputs),
                                     output_bytes=sum(len(data) for _, data in outputs)))

            boundary.run = run
            with patch.object(runtime, "close"):
                result = runtime.run(install_signal_handlers=False)
            self.assertEqual(result.status, "finalized")
            campaign = runtime.deadline_campaign
            self.assertTrue(campaign.done)
            self.assertEqual(len(campaign.state["accumulators"]), 2)
            self.assertEqual(len(campaign.state["synthesis"]), 1)
            self.assertEqual(result.materialized_nodes, 2)
            self.assertEqual(len(boundary.executed), 5)
            for entry in campaign.state["accumulators"] + campaign.state["synthesis"]:
                state = runtime.adaptive_journal.resume(entry["exploration_digest"])
                self.assertEqual(len(state.materialized_nodes), 1)
                self.assertEqual(len(state.node_terminals), 1)
                self.assertEqual(state.spec.budget.max_nodes, 1)
                self.assertEqual(state.spec.budget.max_depth, 0)
            self.assertEqual(len(campaign._fleets), 3)
            self.assertEqual(len({id(fleet) for fleet in campaign._fleets.values()}), 3)
            findings = json.loads((self.run_root / "synthesis/findings.json").read_bytes())
            final = findings["synthesis_result"]
            self.assertEqual(findings["status"], "editorial_report_available")
            self.assertFalse(findings["mathematical_correctness_certified"])
            self.assertEqual(final["late_source_packets"], [])
            self.assertIn("input_snapshot_digest", final)
            self.assertEqual({item["media_type"] for item in final["outputs"]},
                             {"text/markdown", "application/octet-stream"})
            report = next(item for item in final["outputs"] if item["media_type"] == "text/markdown")
            self.assertEqual(report["path"], "outputs/report.md")
            binary = next(item for item in final["outputs"] if item["media_type"] == "application/octet-stream")
            self.assertTrue(binary["text_omitted"])
            self.assertIsNone(binary["text"])
            self.assertIn("# Detailed Deadline synthesis", (self.run_root / "synthesis/report.md").read_text())
            self.assertEqual(findings["proof_package"]["status"], "exact_evidence_exported")
            self.assertTrue((self.run_root / "synthesis/proof-package/evidence.zip").is_file())

    def test_exhausted_research_child_still_reaches_deadline_synthesis(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        with open_adaptive_local_runtime(self.config(), builder) as runtime:
            runtime.fleet.max_deliveries = 1
            original_claim = runtime.broker.claim
            original_clock = runtime.broker._clock_ns
            clock_offset = [0]
            exhausted = []
            runtime.broker._clock_ns = lambda: original_clock() + clock_offset[0]

            def lose_one_child(*args, **kwargs):
                lease = original_claim(*args, **kwargs)
                if (lease is not None and not exhausted
                        and lease.work.campaign_digest != runtime.root_campaign_digest):
                    exhausted.append(lease.work.work_digest)
                    # Model a real worker disappearance after receiving a
                    # grant; keep the campaign/write-up clock unchanged.
                    clock_offset[0] += runtime.broker._lease_duration_ns + 1
                return lease

            with patch.object(runtime.broker, "claim", side_effect=lose_one_child), patch.object(runtime, "close"):
                result = runtime.run(install_signal_handlers=False)
            self.assertEqual(len(exhausted), 1)
            self.assertEqual(result.status, "finalized")
            self.assertTrue(runtime.deadline_campaign.done)
            # Only the successful root has a checked research packet to
            # accumulate; the failed child remains explicitly in the dossier.
            self.assertEqual(len(runtime.deadline_campaign.state["accumulators"]), 1)
            self.assertEqual(len(runtime.deadline_campaign.state["synthesis"]), 1)
            source = runtime.adaptive_journal.resume(runtime.manifest.exploration_digest)
            self.assertEqual(len(source.node_terminals), 2)
            self.assertEqual(sum(t.disposition == "failed" for t in source.node_terminals), 1)
            self.assertEqual(runtime.broker.state(exhausted[0]).status, "dead_letter")
            status = json.loads((self.run_root / "status.json").read_bytes())
            self.assertIn("adaptive_node_failures:1:", status["diagnostic"])
            self.assertIn("broker_dead_letters:1", status["diagnostic"])
            self.assertTrue((self.run_root / "synthesis/findings.json").is_file())

    def test_single_stream_stops_continuations_and_uses_one_worker_for_wrapup(self):
        config = self.config(research_mode="single-stream", worker_count=1,
                             max_concurrent_nodes=1, max_nodes=None, max_depth=None)
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        with open_adaptive_local_runtime(config, builder) as runtime:
            campaign = runtime.deadline_campaign
            now = [campaign.plan.created_at_unix_ms]
            campaign.clock_ms = lambda: now[0]
            boundary = builder.boundaries[-1]
            original = boundary.run

            def run(envelope, inputs):
                raw = original(envelope, inputs)
                packet = AdaptiveResearchPacket.from_bytes(raw.outputs[0][1])
                if packet.exploration_digest == runtime.manifest.exploration_digest:
                    now[0] = campaign.plan.handoff_cutoff_unix_ms
                return raw

            boundary.run = run
            with patch.object(runtime, "close"):
                result = runtime.run(install_signal_handlers=False)
            self.assertEqual(result.status, "finalized")
            self.assertEqual(len(campaign.state["accumulators"]), 1)
            self.assertEqual(len(campaign.state["synthesis"]), 1)
            self.assertEqual(result.materialized_nodes, 1)
            self.assertEqual(len(boundary.executed), 3)
            self.assertEqual(campaign.claim_priorities(), ())

    def test_resume_preserves_frozen_inputs_and_repairs_each_auxiliary_fleet(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        config = self.config()
        with open_adaptive_local_runtime(config, builder) as runtime:
            campaign = runtime.deadline_campaign
            campaign.clock_ms = lambda: campaign.plan.handoff_cutoff_unix_ms
            campaign.tick()
            self.assertEqual(campaign.state["phase"], "accumulation")
            snapshot_digest = campaign.state["snapshot_digest"]
            entries = list(campaign.state["accumulators"])
            self.assertTrue(entries)
            self.assertEqual(campaign.claim_priorities(), tuple(sorted(
                (activation.node_campaign_digest, 1000)
                for entry in entries for activation in runtime.adaptive_journal.resume(
                    entry["exploration_digest"]).activations)))
        resumed_builder = local_tests._FakeComponentBuilder(self.toolchain)
        with open_adaptive_local_runtime(replace(config, resume=True), resumed_builder) as runtime:
            campaign = runtime.deadline_campaign
            campaign.clock_ms = lambda: campaign.plan.handoff_cutoff_unix_ms
            self.assertEqual(campaign.state["snapshot_digest"], snapshot_digest)
            self.assertEqual(campaign.state["accumulators"], entries)
            for entry in entries:
                self.assertTrue(campaign._fleet(entry["exploration_digest"])._repair_replay_pending)
            with patch.object(runtime, "close"):
                result = runtime.run(install_signal_handlers=False)
            self.assertEqual(result.status, "finalized")
            self.assertEqual(campaign.state["accumulators"], entries)
            original_nodes = {node.node_digest for node in runtime.adaptive_journal.resume(
                runtime.manifest.exploration_digest).materialized_nodes}
            self.assertTrue(original_nodes.isdisjoint(resumed_builder.boundaries[-1].executed))

    def test_closed_admission_does_not_activate_accumulators(self):
        with open_adaptive_local_runtime(self.config(), local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            campaign.clock_ms = lambda: campaign.plan.handoff_cutoff_unix_ms
            campaign.admission_open = lambda: False
            campaign.tick()
            self.assertEqual(campaign.state["phase"], "research")
            self.assertEqual(campaign.state["accumulators"], [])
            self.assertEqual(campaign.claim_priorities(), ())

    def test_late_admission_guard_keeps_existing_research_and_handoff_open(self):
        with open_adaptive_local_runtime(self.config(), local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            campaign.plan = DeadlineSynthesisPlan.create(0, 1_800_000, 900_000)
            campaign.node_budget = replace(campaign.node_budget, max_wall_time_ms=600_000)
            now = [810_000]  # Ninety seconds still available for actual research.
            campaign.clock_ms = lambda: now[0]
            self.assertTrue(campaign.new_research_admission_open())
            now[0] += 1
            self.assertFalse(campaign.new_research_admission_open())
            self.assertTrue(campaign.research_open())
            self.assertIsNone(campaign.claim_priorities())
            self.assertEqual(campaign.state["phase"], "research")
            # No new root activation, no fabricated failure, no removed frontier.
            before = runtime.adaptive_journal.resume(runtime.manifest.exploration_digest)
            runtime.fleet.tick(runtime.manifest.exploration_digest,
                               admission_open=campaign.new_research_admission_open)
            after = runtime.adaptive_journal.resume(runtime.manifest.exploration_digest)
            self.assertEqual(after.activations, before.activations)
            self.assertEqual(after.node_terminals, before.node_terminals)
            self.assertEqual(after.materialized_nodes, before.materialized_nodes)
            now[0] = campaign.plan.research_cutoff_unix_ms
            self.assertFalse(campaign.research_open())
            self.assertEqual(campaign.claim_priorities(), ())

    def test_late_admission_guard_is_bounded_on_long_campaigns(self):
        with open_adaptive_local_runtime(self.config(), local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            campaign.plan = DeadlineSynthesisPlan.create(0, 86_400_000, 3_600_000)
            campaign.node_budget = replace(campaign.node_budget, max_wall_time_ms=5_400_000)
            campaign.clock_ms = lambda: campaign.plan.research_cutoff_unix_ms - 300_000
            self.assertTrue(campaign.new_research_admission_open())
            campaign.clock_ms = lambda: campaign.plan.research_cutoff_unix_ms - 299_999
            self.assertFalse(campaign.new_research_admission_open())
            self.assertTrue(campaign.research_open())

    def test_crash_after_initialize_reuses_pinned_question_and_exploration(self):
        config = self.config()
        initialized = []
        with open_adaptive_local_runtime(config, local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            campaign.clock_ms = lambda: campaign.plan.handoff_cutoff_unix_ms
            initialize = campaign._initialize

            def crash_after_initialize(question, role):
                initialized.append(initialize(question, role))
                raise RuntimeError("simulated crash before saving child identity")

            with patch.object(campaign, "_initialize", side_effect=crash_after_initialize):
                with self.assertRaisesRegex(RuntimeError, "simulated crash"):
                    campaign.tick()
            snapshot_digest = campaign.state["snapshot_digest"]
            self.assertEqual(campaign.state["accumulators"], [])
        with open_adaptive_local_runtime(replace(config, resume=True), local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            campaign.clock_ms = lambda: campaign.plan.handoff_cutoff_unix_ms + 1
            campaign.tick()
            self.assertEqual(campaign.state["snapshot_digest"], snapshot_digest)
            self.assertEqual(campaign.state["accumulators"], initialized)

    def test_handoff_waits_for_late_leases_only_within_reserved_drain_bound(self):
        with open_adaptive_local_runtime(self.config(), local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            plan = campaign.plan
            now = [plan.handoff_cutoff_unix_ms]
            campaign.clock_ms = lambda: now[0]
            with patch.object(type(runtime.broker), "counts", new_callable=PropertyMock,
                              return_value=SimpleNamespace(leased=1)):
                campaign.tick()
                self.assertEqual(campaign.state["phase"], "handoff")
                self.assertNotIn("snapshot_digest", campaign.state)
                self.assertEqual(campaign.claim_priorities(), ())
                now[0] += min(30_000, (plan.accumulation_cutoff_unix_ms - now[0]) // 4)
                self.assertFalse(campaign._draining(plan.handoff_cutoff_unix_ms,
                                                   plan.accumulation_cutoff_unix_ms))
            campaign.tick()
            self.assertIn("snapshot_digest", campaign.state)

    def test_missed_windows_export_honest_fallback_without_extra_work(self):
        with open_adaptive_local_runtime(self.config(), local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            campaign.clock_ms = lambda: campaign.plan.deadline_unix_ms
            campaign.tick()
            self.assertTrue(campaign.done)
            self.assertEqual(campaign.state["accumulators"], [])
            self.assertEqual(campaign.state["synthesis"], [])
            findings = json.loads((self.run_root / "synthesis/findings.json").read_bytes())
            self.assertEqual(findings["status"], "partial_evidence_inventory")
            self.assertGreater(findings["coverage"]["unfinished_nodes"], 0)
            self.assertFalse(findings["mathematical_correctness_certified"])
            self.assertEqual(findings["synthesis_result"]["packet"], None)

    def test_early_usage_handoff_does_not_wait_until_the_original_deadline(self):
        with open_adaptive_local_runtime(self.config(), local_tests._FakeComponentBuilder(self.toolchain)) as runtime:
            campaign = runtime.deadline_campaign
            now = [campaign.plan.created_at_unix_ms]
            campaign.clock_ms = lambda: now[0]
            campaign.early_handoff_remaining_ms = lambda: 1000
            with patch.object(type(runtime.broker), "counts", new_callable=PropertyMock,
                              return_value=SimpleNamespace(leased=1)):
                campaign.tick(early=True)
                self.assertEqual(campaign.state["phase"], "handoff")
                self.assertEqual(campaign.state["early_handoff_cutoff_unix_ms"], now[0] + 1000)
                now[0] += 1000
                campaign.tick()
                self.assertEqual(campaign.state["phase"], "accumulation")
                self.assertIn("snapshot_digest", campaign.state)
                self.assertLess(now[0], campaign.plan.handoff_cutoff_unix_ms)

    def test_early_usage_handoff_resume_retains_its_short_cutoff(self):
        config = self.config()
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        with open_adaptive_local_runtime(config, builder) as runtime:
            campaign = runtime.deadline_campaign
            created = campaign.plan.created_at_unix_ms
            campaign.clock_ms = lambda: created
            campaign.early_handoff_remaining_ms = lambda: 1000
            campaign.state["early_reason"] = "usage_limit"
            with patch.object(type(runtime.broker), "counts", new_callable=PropertyMock,
                              return_value=SimpleNamespace(leased=1)):
                campaign.tick(early=True)
            cutoff = campaign.state["early_handoff_cutoff_unix_ms"]
        with open_adaptive_local_runtime(replace(config, resume=True), builder) as runtime:
            campaign = runtime.deadline_campaign
            self.assertEqual(campaign.state["early_handoff_cutoff_unix_ms"], cutoff)
            self.assertTrue(runtime._usage_wrapup)
            campaign.clock_ms = lambda: cutoff
            with patch.object(type(runtime.broker), "counts", new_callable=PropertyMock,
                              return_value=SimpleNamespace(leased=1)):
                campaign.tick()
            self.assertEqual(campaign.state["phase"], "accumulation")

    def test_failed_synthesis_exports_inventory_without_promoting_terminal_metadata(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain, worker_failure=True)
        with open_adaptive_local_runtime(self.config(), builder) as runtime:
            result = runtime.run(install_signal_handlers=False)
            self.assertEqual(result.status, "finalized")
            self.assertTrue(runtime.deadline_campaign.done)
            findings = json.loads((self.run_root / "synthesis/findings.json").read_bytes())
            self.assertEqual(findings["status"], "partial_evidence_inventory")
            self.assertIsNone(findings["synthesis_result"]["packet"])
            self.assertEqual(findings["synthesis_result"]["disposition"], "failed")
            status = json.loads((self.run_root / "status.json").read_bytes())
            self.assertFalse(status["deadline_synthesis"]["editorial_complete"])
            self.assertTrue(status["deadline_synthesis"]["evidence_inventory_exported"])
            self.assertIn("synthesis_incomplete", status["diagnostic"])
            self.assertIsNone(findings["accumulator_results"][0]["packet"])
            self.assertFalse(findings["mathematical_correctness_certified"])

    def test_storage_pressure_uses_existing_handoff_and_does_not_reset_deadline(self):
        pressure = self.root / "resource-pressure.json"
        pressure.write_text('{}')
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        with patch.dict("os.environ", {"PROOFGRAPH_RESOURCE_PRESSURE_FILE": str(pressure)}):
            with open_adaptive_local_runtime(self.config(), builder) as runtime:
                original_deadline = runtime.deadline_campaign.plan.deadline_unix_ms
                self.assertEqual(runtime._start_usage_wrapup(), "wrap_up")
                self.assertTrue(runtime._resource_wrapup)
                self.assertFalse(runtime._usage_wrapup)
                self.assertEqual(runtime.deadline_campaign.state["early_reason"], "resource_pressure")
                self.assertFalse(runtime.deadline_campaign.research_open())
                self.assertIsNotNone(runtime.usage_monitor.research_handoff_remaining_ms())
                self.assertEqual(runtime.deadline_campaign.plan.deadline_unix_ms, original_deadline)
                self.assertIsNone(runtime._start_usage_wrapup())


if __name__ == "__main__":
    unittest.main()
