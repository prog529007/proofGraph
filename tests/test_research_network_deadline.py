"""Deadline consolidation through real PostgreSQL transactions and mTLS workers."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph_research.deadline_synthesis import DeadlineSynthesisPlan
from tests import test_research_network_http as http_tests
from tests import test_research_network_profiles as profile_tests
from tests import test_research_network_runtime as runtime_tests
from tests.network_runtime_fixture import CheckedPacketFixture


class NetworkProofExportTests(unittest.TestCase):
    def test_portable_package_is_retained_in_bounded_objects_without_postgres(self):
        from proofgraph.canonical import sha256_digest
        from proofgraph.storage import FilesystemContentAddressedStore
        from proofgraph_research.network_runtime import NetworkComposition
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "proof-package").mkdir()
            payload = b"bounded exact evidence\n" * 800_000
            (root / "proof-package/evidence.zip").write_bytes(payload)
            (root / "proof-package/manifest.json").write_bytes(b"{}")
            state = SimpleNamespace(metadata={}, objects=FilesystemContentAddressedStore(root / "cas"))
            composition = SimpleNamespace(deadline_campaign=SimpleNamespace(directory=root), state=state,
                                          _synthesis_terminal_fingerprint=lambda: "fixture")
            NetworkComposition._retain_synthesis_exports(composition)
            report = state.metadata["deadline_synthesis_reports"]["proof-package/evidence.zip"]
            self.assertEqual(report["payload_digest"], sha256_digest(payload))
            self.assertTrue(all(c["size_bytes"] <= 8 * 1024**2 for c in report["chunks"]))
            self.assertEqual(b"".join(state.objects.get(c["payload_digest"]) for c in report["chunks"]), payload)
            self.assertIn("proof-package/manifest.json", state.metadata["deadline_synthesis_reports"])


@unittest.skipUnless(runtime_tests.DEPENDENCIES and runtime_tests.DSN_FILE,
                     "real PostgreSQL and network optional dependencies required")
class NetworkDeadlineTests(unittest.TestCase):
    open_store = runtime_tests.NetworkRuntimeTests.open_store
    runtime = runtime_tests.NetworkRuntimeTests.runtime
    cleanup_database = runtime_tests.NetworkRuntimeTests.cleanup_database
    server = http_tests.NetworkHTTPTests.server
    client = http_tests.NetworkHTTPTests.client
    invitation = http_tests.NetworkHTTPTests.invitation
    enroll = http_tests.NetworkHTTPTests.enroll
    worker_client = http_tests.NetworkHTTPTests.worker_client
    activate = http_tests.NetworkHTTPTests.activate
    enrolled_worker = profile_tests.NetworkProfileTests.enrolled_worker

    def setUp(self):
        runtime_tests.NetworkRuntimeTests.setUp(self)
        self.cleanup_database()  # Replace only this test's empty namespace.
        self.config = replace(self.config, deadline_unix_ms=self.config.created_at_unix_ms + 600_000)
        self.store = self.open_store()
        self.store.initialize()

    @staticmethod
    def advance(composition, timestamp):
        # Only this transaction's operational clock moves; PostgreSQL still
        # fences its real, unexpired lease. No sleep or wall-clock modification.
        composition.now_ms = lambda: timestamp
        composition.deadline_campaign.clock_ms = composition.now_ms

    def test_early_complete_research_accumulates_and_synthesizes_on_same_network_worker(self):
        first = self.runtime()
        first.step()
        _, admin = self.server(first, operator=True)
        _, endpoint = self.server(first, operator=False)
        boundary = CheckedPacketFixture(additional_outputs=(("text/markdown", b"## Tested synthesis\n\nThe conditional result requires its hypotheses."),))
        worker, _ = self.enrolled_worker(admin, endpoint, self.config.execution, "deadline", boundary=boundary)
        self.assertEqual(worker.run_once().status, "completed")
        first.step()
        with first.session() as composition:
            status = composition.status()
            self.assertEqual(status["deadline_synthesis"]["phase"], "accumulation")
            original = composition.manifest.exploration_digest
            original_state = composition.adaptive.resume(original)
            self.assertEqual(len(original_state.materialized_nodes), 1)
            self.assertEqual(len(original_state.node_terminals), 1)
            self.assertTrue(all(item.state == "paused" for item in composition.control.snapshot().campaigns
                                if item.campaign_digest == original_state.activations[0].node_campaign_digest))
            shard = status["deadline_synthesis"]["accumulators"][0]
            question = json.loads(composition.state.objects.get(shard["question_digest"]))
            self.assertEqual(question["source_exploration_digest"], original)
            self.assertEqual(question["role"], "accumulator")
            self.assertEqual(question["coverage"]["included_source_nodes"], 1)
        self.assertEqual(worker.run_once().status, "completed")
        first.step()
        with first.session() as composition:
            self.assertEqual(composition.status()["deadline_synthesis"]["phase"], "synthesis")
        self.assertEqual(worker.run_once().status, "completed")
        first.step()
        with first.session() as composition:
            status = composition.status()
            self.assertEqual(status["deadline_synthesis"]["phase"], "complete")
            reports = status["deadline_synthesis"]["reports"]
            self.assertEqual(set(reports), {"report.md", "findings.json", "source-snapshot.json",
                "proof-package/manifest.json", "proof-package/evidence.zip",
                "proof-package/inspect_evidence.py", "proof-package/README.md"})
            report = composition.state.objects.get(reports["report.md"]["payload_digest"]).decode()
            self.assertIn("Tested synthesis", report)
            self.assertIn("Source-indexed findings", report)
            findings = json.loads(composition.state.objects.get(reports["findings.json"]["payload_digest"]))
            self.assertFalse(findings["mathematical_correctness_certified"])
            self.assertEqual(len(composition.adaptive.resume(original).materialized_nodes), 1)
            plan = composition.manifest.deadline_plan
        self.assertEqual(boundary.executions, 3)
        first.close()
        second = self.runtime()
        second.step()
        with second.session() as composition:
            self.assertEqual(composition.manifest.deadline_plan, plan)
            self.assertEqual(composition.status()["deadline_synthesis"]["reports"], reports)
            self.assertEqual(composition.status()["deadline_synthesis"]["phase"], "complete")

    def test_claim_boundary_closes_research_before_next_coordinator_tick(self):
        runtime = self.runtime()
        runtime.step()
        with runtime.session() as composition:
            plan = DeadlineSynthesisPlan.from_dict(composition.manifest.deadline_plan)
            root_campaign = composition.adaptive.resume(composition.manifest.exploration_digest).activations[0].node_campaign_digest
            self.assertTrue(composition.worker_claim_admission_open())
            self.advance(composition, plan.research_cutoff_unix_ms - 1)
            self.assertFalse(composition.research_admission_open())
            self.assertTrue(composition.deadline_campaign.research_open())
            self.assertTrue(composition.worker_claim_admission_open())
            self.advance(composition, plan.research_cutoff_unix_ms)
            # No tick has observed this boundary. The claim path itself must
            # close research and persist its pause without starving handoff.
            self.assertTrue(composition.worker_claim_admission_open())
            self.assertFalse(composition.research_admission_open())
            self.assertEqual(composition.deadline_campaign.state["phase"], "research")
            paused = {item.campaign_digest for item in composition.control.snapshot().campaigns if item.state == "paused"}
            self.assertIn(root_campaign, paused)
            composition.tick()
            self.assertEqual(composition.deadline_campaign.state["phase"], "handoff")
            self.assertEqual(composition.status()["reason"], "deadline_handoff")
        with runtime.session() as composition:
            self.advance(composition, plan.handoff_cutoff_unix_ms)
            composition.tick()
            self.assertEqual(composition.deadline_campaign.state["phase"], "accumulation")
            self.assertTrue(composition.worker_claim_admission_open())
            self.assertFalse(composition.research_admission_open())
            allowed = composition._enforce_synthesis_claims()
            self.assertNotIn(root_campaign, allowed)
            self.assertEqual(len(allowed), 1)
            self.assertEqual(len(composition.adaptive.resume(composition.manifest.exploration_digest).materialized_nodes), 1)
        with runtime.session() as composition:
            self.advance(composition, plan.deadline_unix_ms)
            self.assertFalse(composition.worker_claim_admission_open())
            composition.tick()
            status = composition.status()
            self.assertEqual(status["deadline_synthesis"]["phase"], "complete")
            findings = json.loads(composition.state.objects.get(
                status["deadline_synthesis"]["reports"]["findings.json"]["payload_digest"]))
            self.assertEqual(findings["status"], "partial_evidence_inventory")
            self.assertEqual(findings["coverage"]["unfinished_nodes"], 1)
            reports = status["deadline_synthesis"]["reports"]
            composition.state.metadata["deadline_synthesis_exported_terminals"] = "stale-before-recovery-import"
        with runtime.session() as composition:
            self.advance(composition, plan.deadline_unix_ms + 1)
            with patch.object(composition.deadline_campaign, "finalize", wraps=composition.deadline_campaign.finalize) as finalize:
                composition.tick()
                self.assertEqual(finalize.call_count, 1)
            self.assertEqual(composition.state.metadata["deadline_synthesis_exported_terminals"],
                             composition._synthesis_terminal_fingerprint())
            self.assertNotEqual(composition.status()["deadline_synthesis"]["reports"]["findings.json"], reports["findings.json"])
        with runtime.session() as composition:
            self.advance(composition, plan.deadline_unix_ms + 2)
            with patch.object(composition.deadline_campaign, "finalize", wraps=composition.deadline_campaign.finalize) as finalize:
                composition.tick()
                self.assertEqual(finalize.call_count, 0)

    def test_large_report_is_reconstructible_from_bounded_cas_chunks(self):
        runtime = self.runtime()
        runtime.step()
        payload = b"Research evidence\n" * (1024 * 1024)
        with runtime.session() as composition:
            directory = composition.deadline_campaign.directory
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "report.md").write_bytes(payload)
            composition._retain_synthesis_exports()
            report = composition.state.metadata["deadline_synthesis_reports"]["report.md"]
            self.assertGreater(len(report["chunks"]), 1)
            self.assertTrue(all(chunk["size_bytes"] <= 8 * 1024 * 1024 for chunk in report["chunks"]))
            restored = b"".join(composition.state.objects.get(chunk["payload_digest"]) for chunk in report["chunks"])
            self.assertEqual(restored, payload)
        with runtime.session() as composition:
            self.assertEqual(composition.status()["deadline_synthesis"]["reports"]["report.md"], report)


if __name__ == "__main__":
    unittest.main()
