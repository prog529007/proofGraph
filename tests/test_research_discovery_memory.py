"""Convergence behavior through real journals/checkers; no model calls."""
from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive import AdaptiveNodeKind, AdaptivePrerequisiteTerminal
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, AdaptiveBlocker, AdaptivePacketStatus,
    AdaptiveProgressClaim, AdaptiveResearchPacket, AdaptiveSuccessorIntentKind,
)
from proofgraph_research.adaptive_runtime import AdaptiveExpansionPolicy
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import CodexRetainedArtifact, CodexWorkerResult, CodexWorkerTelemetry
from proofgraph_research.discovery_memory import (
    CONVERGENCE_PROFILE, NOTEBOOK_PROFILE, campaign_records, memory_bundle, task_signals, validate_notebook,
)
from tests import test_research_adaptive_node_campaign as fixtures


class DiscoveryMemoryTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.AdaptiveNodeCampaignTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.factory.discovery_memory = True

    def state(self):
        return self.f.adaptive_journal.resume(self.f.spec.exploration_digest)

    def intent(self, name, kind=AdaptiveSuccessorIntentKind.DEEPEN, dependencies=()):
        base = self.f._intent(name, AdaptiveSuccessorIntentKind.DEEPEN)
        return replace(base, kind=kind, existing_dependency_node_digests=tuple(sorted(dependencies)))

    def activate(self, limit=1):
        return self.f.coordinator.activate_ready(self.f.spec.exploration_digest, self.f.factory, max_new_activations=limit)

    def material(self, node):
        terminals = {t.node_digest: t for t in self.state().node_terminals}
        prerequisites = tuple(AdaptivePrerequisiteTerminal(node_digest=key, campaign_digest=terminals[key].campaign_digest,
            campaign_terminal_digest=terminals[key].campaign_terminal_digest)
            for key in sorted({*node.parent_node_digests, *node.dependency_node_digests}))
        return self.f.factory.materialize_with_context(node, prerequisites)

    def complete(self, node, intents=(), status=AdaptivePacketStatus.PROGRESS, notebook=None, proof=b"A checked-by-hand derivation.\n", retained=()):
        f = self.f
        material = self.material(node)
        packet = AdaptiveResearchPacket(exploration_digest=node.exploration_digest, node_digest=node.node_digest,
            child_campaign_digest=material.slot.campaign_digest, node_envelope_digest=material.action.envelope.payload_digest,
            target_input_digest=material.action.envelope.target_digest, context_input_digests=material.action.envelope.context_digests,
            status=status, summary="A precise partial result, not a root proof.",
            progress_claims=(AdaptiveProgressClaim("lemma", "Every path has a linear-forest edge partition.", "Explicit construction."),),
            blockers=() if status is AdaptivePacketStatus.PROGRESS else (AdaptiveBlocker("gap", "The general case remains open."),),
            citations=(), workspace_checkpoint_output_digest=None, successor_intents=intents)
        outputs = [(ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, packet.to_bytes()), ("text/markdown", proof)]
        if notebook is not None:
            outputs.append(("application/json", canonical_json_bytes(notebook)))
        class Boundary:
            def run(self, envelope, resolved_inputs):
                return CodexWorkerResult(outputs=tuple(outputs), retained_artifacts=retained, invocation_argv=("fixture",),
                    telemetry=CodexWorkerTelemetry(status="succeeded", diagnostic="", exit_code=0, wall_time_ms=100,
                        timed_out=False, limit_exceeded=None, stdout_bytes=10, stderr_bytes=0, event_count=2,
                        tool_calls=1, network_requests=0, output_files=len(outputs), output_bytes=sum(len(p) for _, p in outputs)))
        executor = CodexCliResearchExecutor(Boundary(), worker_identity_digest=f.worker_identity, store=f.store,
            checkers={f.checker_identity: f.factory.checker}, peak_memory_resolver=lambda _: 1024)
        result = ResearchCampaignRunner(f.research_journal, executor).run(material.slot.spec, material.slot.initial_graph, material.slot.adapter)
        outcome = f.projector.project(node, result)
        terminal = f.coordinator.record_campaign_result(node.exploration_digest, node.node_digest, result,
            disposition=outcome.disposition, checked_packet_digest=outcome.checked_packet_digest)
        children = []
        for successor in outcome.successors:
            child = f.projector._prospective_node(state=self.state(), source=node, projected=successor, prior_local_nodes={})
            f.coordinator.append_successor(child, proposer_terminal_digest=terminal.terminal_digest, rationale=successor.rationale)
            children.append(child)
        f.coordinator.resolve_pending(node.exploration_digest)
        return children, packet, outcome

    def fork(self):
        self.activate()
        children, _, _ = self.complete(self.f.root_node, (self.intent("a"), self.intent("b")))
        self.activate(2)
        return children

    def test_cross_branch_exact_retrieval_and_dependency_pass_checker(self):
        a, b = self.fork()
        (c,), _, _ = self.complete(a, (self.intent("c"),))
        self.complete(b, proof=b"Distinct sibling proof artifact.\n")
        self.activate()
        material = self.material(c)
        self.assertIn(b.node_digest, material.execution_binding.allowed_dependency_node_digests)
        bundle = memory_bundle(self.state(), c, self.f.research_journal)
        index = json.loads(bundle.index)
        row = next(r for r in index["nodes"] if r["node_digest"] == b.node_digest)
        digest = row["artifacts"][0]["digest"]
        with zipfile.ZipFile(BytesIO(bundle.archive)) as archive:
            self.assertEqual(archive.read(digest[7:]), b"Distinct sibling proof artifact.\n")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, payload in (("tool.py", bundle.helper), ("index.json", bundle.index), ("archive.zip", bundle.archive)):
                (root / name).write_bytes(payload)
            command = [sys.executable, str(root / "tool.py"), str(root / "index.json"), str(root / "archive.zip")]
            retrieved = subprocess.run([*command, "get", digest], capture_output=True, check=True)
            self.assertEqual(retrieved.stdout, b"Distinct sibling proof artifact.\n")
            bad = subprocess.run([*command, "get", sha256_digest(b"another campaign")], capture_output=True)
            self.assertNotEqual(bad.returncode, 0)
        (joined,), _, outcome = self.complete(c, (self.intent("join", AdaptiveSuccessorIntentKind.JOIN, (a.node_digest, b.node_digest)),))
        self.assertEqual(outcome.disposition.value, "progress")
        self.activate()
        joined_material = self.material(joined)
        self.assertTrue(any(ctx.payload_digest == digest and ctx.semantic_role == "prerequisite_auxiliary_output"
                            for ctx in joined_material.context_manifest.contexts))

    def test_activation_snapshot_remains_identical_when_other_branch_finishes(self):
        a, b = self.fork()
        (c,), _, _ = self.complete(a, (self.intent("c"),))
        self.activate()
        original = self.material(c)
        self.complete(b)
        rebuilt = self.material(c)
        self.assertEqual(original.action, rebuilt.action)
        self.assertEqual(original.slot.campaign_digest, rebuilt.slot.campaign_digest)
        self.assertNotIn(b.node_digest, rebuilt.execution_binding.allowed_dependency_node_digests)
        self.assertNotIn(c.node_digest, rebuilt.execution_binding.allowed_dependency_node_digests)

    def test_trimmed_proof_records_remain_addressable_for_exact_dependency_handoff(self):
        a, b = self.fork()
        (c,), _, _ = self.complete(a, (self.intent("c"),))
        certificate = b"Older sibling's indispensable certificate."
        self.complete(b, proof=certificate, retained=(CodexRetainedArtifact.capture(
            "outputs/theorem.md", "research_report", "text/markdown", certificate),))
        with patch("proofgraph_research.discovery_memory.MAX_INDEX_BYTES", 4096):
            self.activate()
            material = self.material(c)
            bundle = memory_bundle(self.state(), c, self.f.research_journal)
        index = json.loads(bundle.index)
        self.assertNotIn(b.node_digest, {row["node_digest"] for row in index["nodes"]})
        self.assertIn(b.node_digest, {row["node_digest"] for row in index["source_catalog"]})
        self.assertIn(b.node_digest, material.execution_binding.allowed_dependency_node_digests)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, payload in (("tool.py", bundle.helper), ("index.json", bundle.index), ("archive.zip", bundle.archive)):
                (root / name).write_bytes(payload)
            command = [sys.executable, str(root / "tool.py"), str(root / "index.json"), str(root / "archive.zip")]
            search = subprocess.run([*command, "search", b.node_digest], capture_output=True, check=True)
            self.assertIn(b.node_digest.encode(), search.stdout)
            unavailable = subprocess.run([*command, "materialize", b.node_digest, str(root / "source")], capture_output=True)
            self.assertIn(b"existing_dependency_node_digests", unavailable.stderr)
        (joined,), _, outcome = self.complete(c, (self.intent("recover", dependencies=(b.node_digest,)),))
        self.assertEqual(outcome.disposition.value, "progress")
        self.activate()
        recovered = self.material(joined)
        self.assertTrue(any(ctx.payload_digest == sha256_digest(b"Older sibling's indispensable certificate.")
                            and ctx.semantic_role == "prerequisite_auxiliary_output"
                            for ctx in recovered.context_manifest.contexts))
        by_role = {ctx.semantic_role: ctx for ctx in recovered.context_manifest.contexts}
        index_digest = by_role["prerequisite_evidence_index"].payload_digest
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "control").mkdir()
            (root / "inputs").mkdir()
            context_records = []
            for digest in recovered.action.envelope.context_digests:
                payload = self.f.store.get(digest)
                path = "inputs/" + digest[7:] + ".bin"
                (root / path).write_bytes(payload)
                context_records.append({"digest": digest, "path": path, "size_bytes": len(payload)})
            (root / "control/request.json").write_bytes(canonical_json_bytes({"contexts": context_records}))
            tool = root / "memory.py"
            tool.write_bytes(bundle.helper)
            command = [sys.executable, str(tool), "inputs", "inputs/" + index_digest[7:] + ".bin", b.node_digest]
            subprocess.run([*command, str(root / "source")], cwd=root, capture_output=True, check=True)
            self.assertEqual((root / "source/outputs/theorem.md").read_bytes(), certificate)
            (root / ("inputs/" + sha256_digest(certificate)[7:] + ".bin")).write_bytes(b"changed")
            corrupted = subprocess.run([*command, str(root / "corrupt")], cwd=root, capture_output=True)
            self.assertNotEqual(corrupted.returncode, 0)
            self.assertIn(b"identity changed", corrupted.stderr)
            self.assertFalse((root / "corrupt").exists())

    def test_coordination_overview_exposes_running_objectives_and_reported_blockers(self):
        a, b = self.fork()
        (c,), _, _ = self.complete(a, (self.intent("c"),), status=AdaptivePacketStatus.BLOCKED)
        bundle = memory_bundle(self.state(), c, self.f.research_journal)
        overview = json.loads(bundle.index)["coordination_overview"]
        self.assertEqual(overview["active_nodes"], 1)
        self.assertEqual(overview["active_work"][0]["node_digest"], b.node_digest)
        self.assertEqual(overview["completed_sources"], 2)
        self.assertEqual(overview["recent_blockers"][0]["source_node"], a.node_digest)
        self.assertEqual(overview["recent_blockers"][0]["blockers"][0]["code"], "gap")
        self.assertEqual(overview["authority_effect"], "none")

    def test_smaller_network_archive_bound_keeps_exact_missing_blob_references(self):
        a, b = self.fork()
        (c,), _, _ = self.complete(a, (self.intent("c"),), proof=b"x" * 2048)
        self.complete(b)
        bundle = memory_bundle(self.state(), c, self.f.research_journal, max_archive_bytes=1024)
        self.assertLessEqual(len(bundle.archive), 1024)
        row = next(row for row in json.loads(bundle.index)["nodes"] if row["node_digest"] == a.node_digest)
        artifact = next(item for item in row["artifacts"] if item["digest"] == sha256_digest(b"x" * 2048))
        self.assertFalse(artifact["bundled"])
        self.assertEqual(artifact["size_bytes"], 2048)
        self.assertIn(a.node_digest, bundle.nodes)

    def test_worker_gets_direct_paths_without_scanning_or_rehashing_inputs(self):
        from proofgraph_research.discovery_prompt import discovery_runtime_guide, compact_handoff_prompt
        self.activate()
        material = self.material(self.f.root_node)
        envelope = material.action.envelope
        inputs = {digest: self.f.store.get(digest) for digest in (envelope.target_digest, *envelope.context_digests)}
        request = {"contexts": [{"digest": digest, "path": f"inputs/contexts/{index}.bin"}
                                for index, digest in enumerate(envelope.context_digests)]}
        guide = discovery_runtime_guide(inputs, request, self.f.root_node.node_digest)
        self.assertIn("READY-TO-USE DISCOVERY PATHS", guide)
        self.assertIn("--complete-manifest", guide)
        self.assertIn(" search <keywords>", guide)
        self.assertEqual(discovery_runtime_guide(inputs, request, sha256_digest(b"another node")), "")
        original = b"output boundary\n<research_instruction>long research brief</research_instruction>"
        compact = compact_handoff_prompt(original, guide)
        self.assertTrue(compact.startswith(b"output boundary"))
        self.assertNotIn(b"long research brief", compact)
        self.assertIn(b"control/envelope.json", compact)
        self.assertEqual(compact_handoff_prompt(original, ""), original)

    def test_inconclusive_followup_keeps_its_honest_disposition(self):
        self.activate()
        children, _, outcome = self.complete(self.f.root_node, (self.intent("resolve_gap"),), AdaptivePacketStatus.INCONCLUSIVE)
        self.assertEqual(outcome.disposition.value, "blocked")
        self.assertEqual(len(children), 1)
        self.assertEqual(len(self.activate()), 1)

    def test_changed_proof_changes_version_and_annotations_do_not_certify(self):
        a, b = self.fork()
        self.complete(a, proof=b"version one")
        self.complete(b, proof=b"version two")
        rows = {r["node_digest"]: r for r in campaign_records(self.state(), self.f.research_journal)}
        first, second = rows[a.node_digest]["claims"][0], rows[b.node_digest]["claims"][0]
        self.assertEqual(first["claim_key"], second["claim_key"])
        self.assertNotEqual(first["version"], second["version"])
        self.assertEqual(first["evidence_status"], "worker_reported_not_certified")
        self.assertIsNone(first["assumptions"])

    def test_bad_notebook_does_not_destroy_packet(self):
        self.activate()
        self.complete(self.f.root_node, notebook={"profile": NOTEBOOK_PROFILE, "claims": "wrong"})
        row = campaign_records(self.state(), self.f.research_journal)[0]
        self.assertTrue(row["annotation_errors"])
        self.assertTrue(row["claims"])
        self.assertEqual(row["status"], "progress")

    def test_archive_bound_exposes_omitted_artifacts_without_substitution(self):
        a, b = self.fork()
        (c,), _, _ = self.complete(a, (self.intent("c"),))
        self.complete(b)
        bundle = memory_bundle(self.state(), c, self.f.research_journal, max_archive_bytes=32)
        index = json.loads(bundle.index)
        self.assertLessEqual(len(bundle.archive), 32)
        self.assertEqual(index["coverage"]["bundled_blobs"], 0)
        self.assertTrue(all(not art["bundled"] for row in index["nodes"] for art in row["artifacts"]))

    def test_review_reuse_is_version_and_method_specific(self):
        self.activate()
        (a, b), _, _ = self.complete(self.f.root_node, (self.intent("a"), self.intent("b")))
        self.activate()
        self.complete(a, proof=b"first exact proof")
        self.activate()
        target = next(row for row in campaign_records(self.state(), self.f.research_journal)
                      if row["node_digest"] == a.node_digest)["claims"][0]["version"]
        intents = (self.intent("again", AdaptiveSuccessorIntentKind.VERIFY), self.intent("formal", AdaptiveSuccessorIntentKind.FORMALIZATION))
        notebook = {"profile": NOTEBOOK_PROFILE, "claims": [],
            "reviews": [{"target": target, "method": "mathematical", "verdict": "supported", "evidence_digests": [sha256_digest(b"review")]}],
            "tasks": [{"local_id": name, "role": "validation", "importance": "root", "targets": [target],
                       "closes_gaps": ["key lemma"], "review_method": method}
                      for name, method in (("again", "mathematical"), ("formal", "formal"))]}
        children, _, _ = self.complete(b, intents, notebook=notebook, proof=b"review")
        signals = task_signals(self.state(), self.f.research_journal)
        self.assertTrue(signals[children[0].node_digest]["already_reviewed"])
        self.assertFalse(signals[children[1].node_digest]["already_reviewed"])

    def test_index_bound_includes_per_artifact_transfer_annotations(self):
        a, b = self.fork()
        (c,), _, _ = self.complete(a, (self.intent("c"),))
        row = campaign_records(self.state(), self.f.research_journal)[0]
        row["artifacts"] = [
            {"digest": self.f.store.put(f"artifact {index}".encode()),
             "size_bytes": len(f"artifact {index}"), "media_type": "text/plain", "path": None}
            for index in range(500)
        ]
        bound = len(canonical_json_bytes([row])) + 4100
        with patch("proofgraph_research.discovery_memory.campaign_records", return_value=[row]), \
             patch("proofgraph_research.discovery_memory.MAX_INDEX_BYTES", bound):
            bundle = memory_bundle(self.state(), c, self.f.research_journal)
        self.assertLessEqual(len(bundle.index), bound)
        self.assertEqual(json.loads(bundle.index)["coverage"]["omitted_sources"], 1)

    def test_convergence_soft_lanes_and_gap_scoring_are_work_conserving(self):
        self.activate()
        children, _, _ = self.complete(self.f.root_node, (self.intent("r"), self.intent("v", AdaptiveSuccessorIntentKind.VERIFY)))
        state = self.state()
        policy = AdaptiveExpansionPolicy(scheduling_profile=CONVERGENCE_PROFILE)
        research, verify = children
        verify = replace(verify, priority=900).with_digest()
        state = replace(state, materialized_nodes=(*state.materialized_nodes, verify))
        signal = {research.node_digest: {"closes_gaps": ["root bottleneck"], "importance": "root"}}
        self.assertEqual(policy.select_ready_node(state, (research, verify), discovery_signals=signal), research)
        self.assertEqual(policy.select_ready_node(state, (verify,)), verify)
        self.assertEqual(policy.select_ready_node(state, (research, verify),
            discovery_signals={verify.node_digest: {"already_reviewed": True}}), research)

    def test_periodic_integration_is_a_real_dependency_node(self):
        self.f.projector.convergence = True
        self.activate()
        children, _, _ = self.complete(self.f.root_node, tuple(self.intent(f"lane{n}") for n in range(8)))
        integrations = []
        for child in children[:7]:
            self.activate()
            added, _, _ = self.complete(child)
            integrations.extend(added)
        self.assertEqual(len(integrations), 1)
        self.assertEqual(integrations[0].kind, AdaptiveNodeKind.SYNTHESIZE)
        self.assertEqual(len(integrations[0].dependency_node_digests), 3)
        self.activate()
        material = self.material(integrations[0])
        self.assertIn("campaign_memory", {item.semantic_role for item in material.context_manifest.contexts})

    def test_eight_worker_review_ceiling_is_soft_and_operator_can_override(self):
        self.activate()
        kinds = (AdaptiveSuccessorIntentKind.VERIFY,) * 3 + (
            AdaptiveSuccessorIntentKind.SYNTHESIZE, AdaptiveSuccessorIntentKind.ALTERNATIVE,
            AdaptiveSuccessorIntentKind.DEEPEN)
        children, _, _ = self.complete(self.f.root_node, tuple(
            self.intent(f"lane{index}", kind) for index, kind in enumerate(kinds)))
        v1, v2, v3, integration, alternative, research = children
        original = self.state()
        state = replace(original, spec=replace(original.spec,
            budget=replace(original.spec.budget, max_concurrent_nodes=8)),
            active_node_digests=tuple(n.node_digest for n in (v1, v2, integration, alternative)))
        policy = AdaptiveExpansionPolicy(scheduling_profile=CONVERGENCE_PROFILE)
        self.assertEqual(policy.select_ready_node(state, (v3, research)), research)
        # With no discovery work ready, the third review still gets an idle slot.
        self.assertEqual(policy.select_ready_node(state, (v3,)), v3)
        self.assertEqual(policy.select_ready_node(state, (v3, research),
            priority_overrides={v3.node_digest: 1000}), v3)

    def test_review_cannot_target_a_future_or_unseen_version(self):
        self.activate()
        notebook = {"profile": NOTEBOOK_PROFILE, "claims": [], "tasks": [],
            "reviews": [{"target": sha256_digest(b"unseen"), "method": "mathematical", "verdict": "supported",
                         "evidence_digests": [sha256_digest(b"review")]}]}
        self.complete(self.f.root_node, notebook=notebook, proof=b"review")
        row = campaign_records(self.state(), self.f.research_journal)[0]
        self.assertFalse(row["reviews"])
        self.assertIn("snapshot", row["annotation_errors"][0])

    def test_dispute_is_not_reused_and_taints_dependent_claim_in_next_snapshot(self):
        proof = b"original proof"
        def note(dependencies=()):
            return {"profile": NOTEBOOK_PROFILE, "tasks": [], "reviews": [], "claims": [{
                "claim_id": "lemma", "assumptions": ["finite path"], "evidence_digests": [sha256_digest(proof)],
                "importance": "root", "status": "written-proof", "open_gaps": [], "supersedes": [],
                "depends_on": list(dependencies), "reproduction": []}]}
        self.activate()
        (a, b), _, _ = self.complete(self.f.root_node, (self.intent("a"), self.intent("b")), notebook=note(), proof=proof)
        root_version = campaign_records(self.state(), self.f.research_journal)[0]["claims"][0]["version"]
        self.activate(2)
        self.complete(a, notebook=note([root_version]), proof=proof)
        review_proof = b"The original proof misses an assumption."
        review = {"profile": NOTEBOOK_PROFILE, "claims": [],
            "reviews": [{"target": root_version, "method": "mathematical", "verdict": "refuted",
                         "evidence_digests": [sha256_digest(review_proof)]}],
            "tasks": [{"local_id": "repair", "role": "integration", "importance": "root", "targets": [root_version],
                       "closes_gaps": ["repair assumption"], "review_method": "mathematical"}]}
        (repair,), _, _ = self.complete(b, (self.intent("repair", AdaptiveSuccessorIntentKind.REPAIR),),
                                       notebook=review, proof=review_proof)
        signal = task_signals(self.state(), self.f.research_journal)[repair.node_digest]
        self.assertFalse(signal["already_reviewed"])
        self.assertTrue(signal["needs_reconciliation"])
        self.assertEqual(signal["dependent_claims"], 1)
        index = json.loads(memory_bundle(self.state(), repair, self.f.research_journal).index)
        child_version = next(r for r in index["nodes"] if r["node_digest"] == a.node_digest)["claims"][0]["version"]
        self.assertNotEqual(root_version, child_version)  # same text/proof, different dependencies
        self.assertTrue(index["claim_states"][child_version]["needs_reconciliation"])
        self.assertIn("incomplete_dependency", index["claim_states"][child_version]["issues"])

    def test_unseen_dependency_does_not_gain_a_complete_contract(self):
        self.activate()
        proof = b"a supposed proof"
        notebook = {"profile": NOTEBOOK_PROFILE, "claims": [{"claim_id": "lemma", "assumptions": [],
            "evidence_digests": [sha256_digest(proof)], "importance": "root", "status": "written-proof",
            "open_gaps": [], "supersedes": [], "depends_on": [sha256_digest(b"unknown")]}], "tasks": [], "reviews": []}
        self.complete(self.f.root_node, notebook=notebook, proof=proof)
        row = campaign_records(self.state(), self.f.research_journal)[0]
        self.assertIn("dependency", row["annotation_errors"][0])
        self.assertNotIn("depends_on", row["claims"][0])

    def test_budget_hints_are_opt_in_clamped_and_leave_handoff_room(self):
        intent = self.intent("focused")
        self.assertEqual(self.f.projector._intent_budget(intent), self.f.projector_budget)
        self.f.projector.convergence = True
        budget = self.f.projector._intent_budget(intent)
        self.assertLessEqual(budget.max_wall_time_ms, self.f.projector_budget.max_wall_time_ms)
        self.assertEqual(budget.max_tool_calls, self.f.projector_budget.max_tool_calls)
        self.assertEqual(budget.max_search_events, 8)
        self.assertEqual(budget.max_output_bytes, self.f.projector_budget.max_output_bytes)
        # The real envelope must still have room after the worker reserves one
        # maximum-size output blob for its execution observation.
        from proofgraph_research.adaptive_node_campaign import _node_resource_budget
        envelope = _node_resource_budget(budget, max_peak_memory_bytes=64 * 1024**2)
        self.assertGreater(envelope.max_total_output_bytes - envelope.max_output_blob_bytes, 0)
        self.f.projector.successor_budget = replace(self.f.projector_budget, max_wall_time_ms=5_400_000)
        self.assertEqual(self.f.projector._intent_budget(intent).max_wall_time_ms, 600_000)
        self.assertEqual(
            self.f.projector._intent_budget(replace(intent, budget_hint=None)),
            self.f.projector.successor_budget,
        )


if __name__ == "__main__":
    unittest.main()
