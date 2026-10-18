from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import ResearchOutputBlob
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive import AdaptiveNodeKind, AdaptiveNodeTerminalDisposition
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, AdaptiveBlocker, AdaptivePacketStatus,
    AdaptiveProgressClaim, AdaptiveResearchPacket,
)
from proofgraph_research.deadline_synthesis import (
    DeadlineSynthesisPlan, accumulator_questions, build_snapshot, export_findings,
    synthesis_question, consolidation_reading_brief,
)


def digest(value: str) -> str:
    return sha256_digest(value.encode())


class DeadlinePlanTests(unittest.TestCase):
    def test_daily_window_preserves_original_deadline_and_all_phases(self):
        plan = DeadlineSynthesisPlan.create(1_000, 86_401_000)
        self.assertTrue(plan.enabled)
        self.assertEqual(plan.research_cutoff_unix_ms, plan.deadline_unix_ms - 3_600_000)
        self.assertEqual(plan.handoff_cutoff_unix_ms, plan.research_cutoff_unix_ms + 600_000)
        self.assertEqual(plan.synthesis_cutoff_unix_ms, plan.deadline_unix_ms - 120_000)
        for phase, start in (
            ("research", plan.created_at_unix_ms), ("handoff", plan.research_cutoff_unix_ms),
            ("accumulation", plan.handoff_cutoff_unix_ms),
            ("synthesis", plan.accumulation_cutoff_unix_ms),
            ("export", plan.synthesis_cutoff_unix_ms), ("closed", plan.deadline_unix_ms),
        ):
            self.assertEqual(plan.phase(start), phase)
        self.assertEqual(DeadlineSynthesisPlan.from_dict(plan.to_dict()), plan)

    def test_short_runs_default_to_legacy_and_explicit_reserve_overrides(self):
        plan = DeadlineSynthesisPlan.create(0, 599_999)
        self.assertFalse(plan.enabled)
        self.assertEqual(plan.phase(599_998), "research")
        self.assertEqual(plan.phase(599_999), "closed")
        self.assertTrue(DeadlineSynthesisPlan.create(0, 60_000, 6_000).enabled)
        self.assertFalse(DeadlineSynthesisPlan.create(0, 86_400_000, 0).enabled)
        self.assertEqual(DeadlineSynthesisPlan.create(0, 600_000).research_cutoff_unix_ms, 540_000)

    def test_invalid_windows_and_noncanonical_plan_are_rejected(self):
        for args in ((0, 0), (1, 0), (-1, 100), (False, 100), (0, 100, 100), (0, 100, 5)):
            with self.assertRaises(ValueError):
                DeadlineSynthesisPlan.create(*args)
        with self.assertRaises(ValueError):
            DeadlineSynthesisPlan.from_dict({"profile": "wrong"})
        with self.assertRaises(ValueError):
            DeadlineSynthesisPlan(0, 50, 50, 80, 90, 100)


class DeadlineEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-synthesis-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = FilesystemContentAddressedStore(self.root / "store")
        self.exploration = digest("exploration")
        self.problem = self.store.put(b"Find a bounded recoloring lemma, preserving vertex colors.")
        packet = AdaptiveResearchPacket(
            exploration_digest=self.exploration, node_digest=digest("node"),
            child_campaign_digest=digest("campaign"), node_envelope_digest=digest("envelope"),
            target_input_digest=self.problem, context_input_digests=(),
            status=AdaptivePacketStatus.PROGRESS,
            summary="A conditional eleven-change bound; no unconditional existence theorem.",
            progress_claims=(AdaptiveProgressClaim("bound", "Eleven changes suffice with separated supports.", "A constructive path rotation argument."),),
            blockers=(AdaptiveBlocker("existence", "The needed supports may not exist."),),
            citations=(), workspace_checkpoint_output_digest=None, successor_intents=(),
        )
        self.packet_blob = ResearchOutputBlob.capture(ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, packet.to_bytes())
        self.artifact = ResearchOutputBlob.capture("text/plain", b"Proof details: " + b"x" * 200)
        for output in (self.packet_blob, self.artifact):
            self.store.put(output.payload)
        terminal = SimpleNamespace(node_digest=digest("node"), terminal_digest=digest("terminal"),
            campaign_digest=digest("campaign"), checked_packet_digest=self.packet_blob.payload_digest,
            check_result_digests=(digest("check"),), output_digests=(self.packet_blob.payload_digest, self.artifact.payload_digest),
            disposition=AdaptiveNodeTerminalDisposition.PROGRESS)
        node = SimpleNamespace(node_digest=digest("node"), display_label="Conditional repair",
            kind=AdaptiveNodeKind.ROOT, objective="Find a repair lemma", parent_node_digests=(), dependency_node_digests=())
        queued = SimpleNamespace(node_digest=digest("queued"), display_label="Pending generalization",
            kind=AdaptiveNodeKind.GENERALIZE, objective="Remove separation hypothesis", parent_node_digests=(node.node_digest,), dependency_node_digests=())
        active = SimpleNamespace(node_digest=digest("active"), display_label="Pending critic",
            kind=AdaptiveNodeKind.VERIFY, objective="Check bound", parent_node_digests=(node.node_digest,), dependency_node_digests=())
        self.state = SimpleNamespace(spec=SimpleNamespace(root_question_digest=self.problem),
            materialized_nodes=(node, queued, active), node_terminals=(terminal,),
            activations=(SimpleNamespace(node_digest=active.node_digest, node_campaign_digest=digest("active-campaign")),))
        self.adaptive = SimpleNamespace(resume=lambda _: self.state)
        step = SimpleNamespace(action_digest=digest("action"), submission_digest=digest("submission"),
            telemetry_digest=digest("telemetry"), check_result_digest=digest("check"))
        self.research = SimpleNamespace(resume=lambda _: SimpleNamespace(step_terminals=(step,)),
            load_checked_attempt=lambda **_: SimpleNamespace(submission=SimpleNamespace(outputs=(self.packet_blob, self.artifact))))

    def snapshot(self):
        return build_snapshot(exploration_digest=self.exploration, adaptive_journal=self.adaptive,
            research_journal=self.research, store=self.store, observed_at_unix_ms=1000,
            artifact_excerpt_bytes=64)

    @staticmethod
    def reseal(snapshot):
        snapshot["snapshot_digest"] = sha256_digest(canonical_json_bytes(
            {key: value for key, value in snapshot.items() if key != "snapshot_digest"}))
        return snapshot

    def test_snapshot_is_digest_bound_with_honest_evidence_levels(self):
        snapshot = self.snapshot()
        material = json.loads(self.store.get(snapshot["snapshot_digest"]))
        self.assertEqual(material["nodes"], snapshot["nodes"])
        self.assertEqual(snapshot["coverage"]["total_nodes"], 3)
        self.assertEqual(snapshot["coverage"]["unfinished_nodes"], 2)
        self.assertEqual(snapshot["nodes"][1]["status"], "not_executed")
        self.assertEqual(snapshot["nodes"][2]["status"], "unfinished_active")
        evidence = snapshot["nodes"][0]["artifacts"][1]
        self.assertEqual(evidence["evidence_status"], "unverified_auxiliary_artifact")
        self.assertTrue(evidence["excerpt_truncated"])
        self.assertEqual(len(evidence["text"].encode()), 64)
        self.assertFalse(snapshot["coverage"]["mathematical_correctness_certified"])
        self.assertEqual(snapshot["coverage"]["truncated_or_binary_artifacts"], 1)
        self.assertEqual(snapshot, self.snapshot())

    def test_consolidation_brief_preserves_claims_proofs_and_missing_coverage(self):
        source = json.loads(accumulator_questions(self.snapshot(), max_shards=1, cutoff_unix_ms=2000)[0])
        source["sources"][0]["artifacts"].append({"path": "proof.md", "media_type": "text/markdown",
            "payload_digest": digest("proof"), "text": "Exact argument: separated supports permit eleven changes.",
            "excerpt_truncated": True})
        payload = canonical_json_bytes(source)
        brief = consolidation_reading_brief(payload).decode()
        self.assertIn("Eleven changes suffice with separated supports.", brief)
        self.assertIn("The needed supports may not exist.", brief)
        self.assertIn("Exact argument: separated supports permit eleven changes.", brief)
        self.assertIn("source excerpt truncated: True", brief)
        self.assertEqual(canonical_json_bytes(source), payload)
        final = synthesis_question(self.snapshot(), [{"packet": None, "disposition": "failed", "outputs": []}],
                                   cutoff_unix_ms=3000)
        self.assertIn("Reported outcome: failed", consolidation_reading_brief(final).decode())
        self.assertIn("No accepted packet supplied", consolidation_reading_brief(final).decode())

    def test_consolidation_brief_is_bounded_and_not_used_for_ordinary_questions(self):
        source = json.loads(accumulator_questions(self.snapshot(), max_shards=1, cutoff_unix_ms=2000)[0])
        source["sources"] *= 100
        brief = consolidation_reading_brief(canonical_json_bytes(source), maximum_bytes=4096)
        self.assertLessEqual(len(brief), 4096)
        self.assertIn(b"omitted/truncated", brief)
        self.assertIsNone(consolidation_reading_brief(b"An ordinary research problem."))
        self.assertIsNone(consolidation_reading_brief(b"{}"))

    def test_packet_target_and_digest_tampering_fail_closed(self):
        with self.assertRaises(ValueError):
            build_snapshot(exploration_digest=self.exploration, adaptive_journal=self.adaptive,
                research_journal=self.research, store=self.store, observed_at_unix_ms=1000, problem_text="wrong")
        snapshot = self.snapshot()
        snapshot["nodes"][0]["packet"]["summary"] = "tampered"
        with self.assertRaises(ValueError):
            accumulator_questions(snapshot, max_shards=1, cutoff_unix_ms=2000)
        with self.assertRaises(ValueError):
            export_findings(self.root / "bad-report", snapshot)

    def test_many_sources_are_portable_bounded_and_exactly_covered(self):
        snapshot = self.snapshot()
        template = snapshot["nodes"][0]
        snapshot["nodes"] = [dict(deepcopy(template), node_digest=digest(f"node-{index}"), creation_rank=index)
                             for index in range(300)]
        snapshot["coverage"].update(total_nodes=300, checked_packets=300, unfinished_nodes=0)
        self.reseal(snapshot)
        questions = accumulator_questions(snapshot, max_shards=4, cutoff_unix_ms=2000, max_question_bytes=256 * 1024)
        self.assertEqual(len(questions), 4)
        collected = []
        for payload in questions:
            self.assertLessEqual(len(payload), 256 * 1024)
            question = json.loads(payload)
            self.assertEqual(question["execution_cutoff_unix_ms"], 2000)
            self.assertEqual(question["role"], "accumulator")
            self.assertEqual(question["coverage"]["omitted_source_nodes"], 0)
            self.assertIn("Eleven", question["sources"][0]["packet"]["progress_claims"][0]["statement"])
            collected.extend(row["node_digest"] for row in question["sources"])
        self.assertEqual(len(collected), len(set(collected)))
        self.assertEqual(set(collected), {row["node_digest"] for row in snapshot["nodes"]})
        self.assertEqual(questions, accumulator_questions(snapshot, max_shards=4, cutoff_unix_ms=2000, max_question_bytes=256 * 1024))

    def test_oversized_sources_and_accumulators_are_explicit_not_silently_lost(self):
        snapshot = self.snapshot()
        snapshot["nodes"][0]["packet"]["summary"] = "large proof " * 10000
        self.reseal(snapshot)
        payload, = accumulator_questions(snapshot, max_shards=1, cutoff_unix_ms=2000, max_question_bytes=4096)
        question = json.loads(payload)
        self.assertLessEqual(len(payload), 4096)
        self.assertEqual(question["coverage"]["omitted_source_nodes"], 1)
        self.assertEqual(question["coverage"]["omitted_source_digests"], [digest("node")])
        payload = synthesis_question(snapshot, [{"packet": {"summary": "huge" * 10000}}],
                                     cutoff_unix_ms=3000, max_question_bytes=4096)
        self.assertLessEqual(len(payload), 4096)
        self.assertEqual(json.loads(payload)["coverage"]["accumulator_results_omitted"], 1)

    def test_no_packets_still_produces_honest_accumulator_and_fallback(self):
        snapshot = self.snapshot()
        snapshot["nodes"] = snapshot["nodes"][1:]
        snapshot["coverage"].update(total_nodes=2, checked_packets=0)
        self.reseal(snapshot)
        questions = accumulator_questions(snapshot, max_shards=4, cutoff_unix_ms=2000)
        self.assertEqual(len(questions), 1)
        self.assertEqual(json.loads(questions[0])["sources"], [])
        result = export_findings(self.root / "empty", snapshot)
        self.assertEqual(result["status"], "partial_evidence_inventory")
        report = Path(result["report_path"]).read_text()
        self.assertIn("did not finish", report)
        self.assertIn("Checked research packets: 0", report)

    def test_editorial_outputs_preserve_source_inventory_and_authority_boundary(self):
        snapshot = self.snapshot()
        final = {"packet": {"summary": "Conditional result only."},
                 "outputs": [{"media_type": "text/markdown", "text": "## Caveats\n\nExistence remains open."}]}
        result = export_findings(self.root / "report", snapshot, synthesis_result=final)
        self.assertEqual(result["status"], "editorial_report_available")
        report = Path(result["report_path"]).read_text()
        self.assertIn("Existence remains open.", report)
        self.assertIn("Source-indexed findings", report)
        self.assertIn("Conditional repair", report)
        findings = json.loads(Path(result["findings_path"]).read_bytes())
        self.assertEqual(findings["authority_effect"], "none")
        self.assertFalse(findings["mathematical_correctness_certified"])
        self.assertEqual(findings["snapshot"], snapshot)
        before = Path(result["findings_path"]).read_bytes()
        export_findings(self.root / "report", snapshot, synthesis_result=final)
        self.assertEqual(Path(result["findings_path"]).read_bytes(), before)

    def test_schema_checked_placeholder_is_not_completed_editorial_synthesis(self):
        for status in ("draft", "in_progress", "synthesis_in_progress", "accumulation_in_progress", "partial", "completed", "no_progress"):
            with self.subTest(status=status):
                final = {"packet": {"summary": "Source coverage noted."},
                         "outputs": [{"path": "outputs/findings.json", "media_type": "application/json",
                                      "text": json.dumps({"status": status, "findings": []})}]}
                result = export_findings(self.root / status, self.snapshot(), synthesis_result=final)
                unfinished = status in ("draft", "in_progress", "synthesis_in_progress", "accumulation_in_progress")
                self.assertEqual(result["status"], "partial_evidence_inventory" if unfinished else "editorial_report_available")
                if unfinished:
                    findings = json.loads(Path(result["findings_path"]).read_bytes())
                    self.assertEqual(findings["synthesis_result"]["editorial_incomplete_reason"], "model_reported_draft")
                    self.assertIn("did not finish", Path(result["report_path"]).read_text())

    def test_snapshot_capacity_omits_excerpts_before_packets_and_chunks_large_inventory(self):
        from proofgraph_research.deadline_synthesis import _bound_snapshot
        material = {key: value for key, value in self.snapshot().items() if key != "snapshot_digest"}
        material["nodes"][0]["artifacts"][1]["text"] = "large artifact " * 10000
        _bound_snapshot(material, self.store, 8192)
        self.assertLessEqual(len(canonical_json_bytes(material)), 8192)
        self.assertEqual(material["coverage"]["snapshot_artifact_excerpts_omitted"], 1)
        self.assertIsNotNone(material["nodes"][0]["packet"])
        material["nodes"][0]["packet"]["summary"] = "large packet " * 10000
        _bound_snapshot(material, self.store, 8192)
        self.assertLessEqual(len(canonical_json_bytes(material)), 8192)
        self.assertTrue(material["nodes"][0]["packet_content_omitted"])
        self.assertEqual(material["nodes"][0]["checked_packet_digest"], self.packet_blob.payload_digest)

        material = {key: value for key, value in self.snapshot().items() if key != "snapshot_digest"}
        template = material["nodes"][1]
        material["nodes"] = [dict(deepcopy(template), node_digest=digest(f"inventory-{index}"), creation_rank=index,
                                  objective="Large objective " * 30) for index in range(60)]
        material["coverage"].update(total_nodes=60, checked_packets=0, unfinished_nodes=60)
        _bound_snapshot(material, self.store, 8192)
        self.assertLessEqual(len(canonical_json_bytes(material)), 8192)
        self.assertGreater(material["coverage"]["inline_node_inventory_omitted"], 0)
        collected = [node["node_digest"] for chunk in material["node_inventory_chunks"]
                     for node in json.loads(self.store.get(chunk["payload_digest"]))["nodes"]]
        self.assertEqual(set(collected), {digest(f"inventory-{index}") for index in range(60)})
        self.assertEqual(len(collected), 60)

    def test_long_proof_lost_from_preview_reaches_accumulator_editor_and_export_exactly(self):
        from io import BytesIO
        import zipfile
        from proofgraph_research.proof_package import reporting_inputs
        proof = b"All hypotheses and the complete twenty-page argument.\n" * 600
        self.artifact = ResearchOutputBlob.capture("text/markdown", proof)
        self.store.put(proof)
        snapshot = build_snapshot(exploration_digest=self.exploration, adaptive_journal=self.adaptive,
            research_journal=self.research, store=self.store, observed_at_unix_ms=1000,
            artifact_excerpt_bytes=len(proof), max_snapshot_bytes=8192)
        self.assertIsNone(snapshot["nodes"][0]["artifacts"][1]["text"])
        for payload in (*accumulator_questions(snapshot, max_shards=1, cutoff_unix_ms=2000, store=self.store),
                        synthesis_question(snapshot, [], cutoff_unix_ms=3000, store=self.store)):
            question = json.loads(payload)
            inputs = {role: data for role, _, data in reporting_inputs(question, self.store)}
            index = json.loads(inputs["proof_package_index"])
            self.assertEqual(index["coverage"]["indexed_sources"], 1)
            with zipfile.ZipFile(BytesIO(inputs["proof_package_archive"])) as archive:
                self.assertEqual(archive.read(self.artifact.payload_digest[7:]), proof)
            self.assertFalse(index["mathematical_correctness_certified"])
        result = export_findings(self.root / "complete-evidence", snapshot, store=self.store)
        with zipfile.ZipFile(Path(result["proof_package"]["path"]) / "evidence.zip") as archive:
            self.assertEqual(archive.read(self.artifact.payload_digest[7:]), proof)
        self.assertEqual(result["proof_package"]["coverage"]["missing_blobs"], [])
        # The legacy source didn't declare dependencies; exporting bytes must not
        # invent a complete proof contract, even with no transport omissions.
        self.assertEqual(result["proof_package"]["coverage"]["declared_support_complete"], 0)


if __name__ == "__main__":
    unittest.main()
