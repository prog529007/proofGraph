from __future__ import annotations

import base64
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_runtime import AdaptiveExpansionPolicy
from proofgraph_research.codex_worker import CodexRetainedArtifact
from proofgraph_research.deadline_synthesis import build_snapshot
from proofgraph_research.discovery_memory import campaign_records, memory_bundle, task_signals, CONVERGENCE_PROFILE, NOTEBOOK_PROFILE
from proofgraph_research.discovery_plan import proof_plan, obligation_id
from proofgraph_research.discovery_updates import build_update, delivered_index, DiscoveryInbox, UPDATE_PROFILE, UPDATE_PROVIDER
from proofgraph_research.proof_package import load_records
from tests import test_research_discovery_memory as fixtures
from tests import test_research_adaptive_codex_worker as worker_fixtures


class DiscoveryCollaborationTests(unittest.TestCase):
    def setUp(self):
        self.m = fixtures.DiscoveryMemoryTests()
        self.m.setUp()
        self.addCleanup(self.m.doCleanups)
        self.f = self.m.f

    def note(self, proof, *, gaps=(), focus=False, dependencies=(), tasks=(), reviews=()):
        return {"profile": NOTEBOOK_PROFILE, "claims": [{"claim_id": "lemma", "assumptions": ["finite path"],
            "evidence_digests": [sha256_digest(proof)], "importance": "root", "status": "written-proof",
            "open_gaps": list(gaps), "depends_on": list(dependencies), "supersedes": [], "reproduction": []}],
            "tasks": list(tasks), "reviews": list(reviews), **({"focus_claims": ["lemma"]} if focus else {})}

    def records(self):
        return campaign_records(self.m.state(), self.f.research_journal)

    def update(self, node, after=0):
        return build_update(self.f.adaptive_journal, self.f.research_journal,
            self.m.material(node).action.envelope, after)

    def test_early_branching_preserves_full_allowance_and_single_stream_is_untouched(self):
        self.m.activate()
        action = self.m.material(self.f.root_node).action
        self.assertIn("PARALLEL STARTUP", action.envelope.instruction)
        self.assertIn("NOT a hard cutoff", action.envelope.instruction)
        self.assertEqual(action.envelope.budget.max_wall_time_ms, self.f.root_node.requested_budget.max_wall_time_ms)
        self.f.factory.research_mode = "single-stream"
        # Instruction selection is exercised without attempting to change a
        # previously activated campaign in place.
        from proofgraph_research.discovery_prompt import EARLY_BRANCHING_INSTRUCTION
        self.assertNotIn(EARLY_BRANCHING_INSTRUCTION, self.m.material(self.f.root_node).action.envelope.instruction)

    def test_root_selects_exact_goal_and_immediate_children_can_address_it(self):
        self.m.activate()
        tasks = [{"local_id": "close", "role": "research", "importance": "root", "targets": ["local:lemma"],
            "closes_gaps": ["Prove the extension lemma under H."], "review_method": "none"}]
        children, _, _ = self.m.complete(self.f.root_node, (self.m.intent("close"), self.m.intent("other")),
            proof=b"conditional proof", notebook=self.note(b"conditional proof", focus=True,
                gaps=["Prove the extension lemma under H."], tasks=tasks))
        rows = self.records()
        plan = proof_plan(rows)
        version = rows[0]["claims"][0]["version"]
        self.assertEqual(plan["goals"][0]["version"], version)
        self.assertEqual(plan["obligations"][0]["id"], obligation_id(version, "Prove the extension lemma under H."))
        signals = task_signals(self.m.state(), self.f.research_journal)
        self.assertTrue(signals[children[0].node_digest]["plan_last_gap"])
        self.m.activate()
        index = json.loads(memory_bundle(self.m.state(), children[0], self.f.research_journal).index)
        self.assertEqual(index["proof_plan"], plan)
        self.assertFalse(plan["mathematical_correctness_certified"])

    def test_unrelated_worker_cannot_replace_focus_and_dispute_stays_visible(self):
        self.m.activate()
        (a, b), _, _ = self.m.complete(self.f.root_node, (self.m.intent("a"), self.m.intent("b")),
            proof=b"root", notebook=self.note(b"root", focus=True, gaps=["missing extension"]))
        root_version = self.records()[0]["claims"][0]["version"]
        self.m.activate(2)
        self.m.complete(a, proof=b"unrelated", notebook=self.note(b"unrelated", focus=True, gaps=["different gap"]))
        review = {"target": root_version, "method": "mathematical", "verdict": "refuted",
            "evidence_digests": [sha256_digest(b"counterexample")]}
        self.m.complete(b, proof=b"counterexample", notebook=self.note(b"counterexample", reviews=[review]))
        plan = proof_plan(self.records())
        self.assertEqual(plan["goals"][0]["version"], root_version)
        self.assertTrue(any(g["needs_reconciliation"] for g in plan["obligations"]))
        self.assertIn("reported_refuted", plan["goals"][0]["issues"])

    def test_scheduler_prefers_unowned_gap_without_suppressing_alternatives(self):
        self.m.activate()
        children, _, _ = self.m.complete(self.f.root_node, tuple(self.m.intent(x) for x in ("a", "b", "c")))
        a, b, c = children
        state = replace(self.m.state(), active_node_digests=(a.node_digest,))
        signals = {n.node_digest: {"plan_obligations": ["gap-one" if n != c else "gap-two"],
            "plan_last_gap": True} for n in children}
        policy = AdaptiveExpansionPolicy(scheduling_profile=CONVERGENCE_PROFILE)
        self.assertEqual(policy.select_ready_node(state, (b, c), discovery_signals=signals), c)
        self.assertEqual(policy.select_ready_node(state, (b,), discovery_signals=signals), b)
        self.assertEqual(policy.select_ready_node(state, (b, c), discovery_signals=signals,
            priority_overrides={b.node_digest: 1000}), b)

    def test_running_sibling_receives_exact_new_proof_without_mutating_activation(self):
        a, b = self.m.fork()
        original = self.m.material(b)
        self.m.complete(a, proof=b"new exact sibling proof", notebook=self.note(b"new exact sibling proof"))
        response = self.update(b)
        index = delivered_index(self.f.store, response["index_digest"], b.exploration_digest, b.node_digest)
        self.assertEqual(index["notifications"][0]["source_node"], a.node_digest)
        self.assertEqual(original.action, self.m.material(b).action)
        self.assertNotIn(a.node_digest, original.execution_binding.allowed_dependency_node_digests)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inbox = DiscoveryInbox(root, lambda _: response, b.exploration_digest, b.node_digest)
            inbox.poll_once()
            helper = root / "memory.py"
            helper.write_bytes(memory_bundle(self.m.state(), b, self.f.research_journal).helper)
            command = [sys.executable, str(helper), "inbox"]
            output = subprocess.run(command, cwd=root, capture_output=True, check=True)
            self.assertIn(response["index_digest"].encode(), output.stdout)
            repeated = subprocess.run(command, cwd=root, capture_output=True, check=True)
            self.assertNotIn(response["index_digest"].encode(), repeated.stdout)
            self.assertIn(b"No unread", repeated.stdout)
            all_updates = subprocess.run([*command, "all"], cwd=root, capture_output=True, check=True)
            self.assertIn(response["index_digest"].encode(), all_updates.stdout)
            retrieved = subprocess.run([*command, "get", sha256_digest(b"new exact sibling proof")],
                cwd=root, capture_output=True, check=True)
            self.assertEqual(retrieved.stdout, b"new exact sibling proof")
            receipt = json.loads(inbox.close())
            self.assertTrue(receipt["delivery_is_not_read_receipt"])
            self.assertEqual(len(receipt["deliveries"]), 1)
        self.assertNotIn("index_digest", self.update(b, response["cursor"]))

    def test_delivered_dependency_survives_submission_and_final_dossier(self):
        a, b = self.m.fork()
        self.m.complete(a, proof=b"new premise", notebook=self.note(b"new premise"))
        response = self.update(b)
        payload = base64.b64decode(response["index_base64"])
        index = json.loads(payload)
        target = next(c["version"] for row in index["nodes"] if row["node_digest"] == a.node_digest for c in row["claims"])
        retained = (CodexRetainedArtifact.capture("runner/discovery/snapshot.json", "discovery_update_index",
            "application/json", payload),)
        self.m.complete(b, proof=b"proof using new premise", notebook=self.note(b"proof using new premise",
            dependencies=[target]), retained=retained)
        row = next(row for row in self.records() if row["node_digest"] == b.node_digest)
        self.assertEqual(row["annotation_errors"], [])
        self.assertEqual(row["claims"][0]["depends_on"], [target])
        snapshot = build_snapshot(exploration_digest=b.exploration_digest, adaptive_journal=self.f.adaptive_journal,
            research_journal=self.f.research_journal, store=self.f.store, observed_at_unix_ms=1000)
        final = next(r for r in load_records(snapshot, self.f.store) if r["node_digest"] == b.node_digest)
        self.assertEqual(final["claims"][0]["depends_on"], [target])

    def test_live_delivered_source_can_become_a_successor_dependency(self):
        a, b = self.m.fork()
        before = self.m.material(b)
        self.m.complete(a, proof=b"Fresh cross-branch exact certificate.",
                        notebook=self.note(b"Fresh cross-branch exact certificate."))
        response = self.update(b)
        payload = base64.b64decode(response["index_base64"])
        self.assertNotIn(a.node_digest, before.execution_binding.allowed_dependency_node_digests)
        retained = (CodexRetainedArtifact.capture("runner/discovery/snapshot.json", "discovery_update_index",
                                                "application/json", payload),)
        (successor,), _, outcome = self.m.complete(b, (self.m.intent("integrate", dependencies=(a.node_digest,)),),
                                                  retained=retained)
        self.assertEqual(outcome.disposition.value, "progress")
        self.assertEqual(before.action, self.m.material(b).action)
        self.m.activate()
        material = self.m.material(successor)
        self.assertIn(a.node_digest, material.execution_binding.allowed_dependency_node_digests)
        self.assertTrue(any(ctx.payload_digest == sha256_digest(b"Fresh cross-branch exact certificate.")
                            and ctx.semantic_role == "prerequisite_auxiliary_output"
                            for ctx in material.context_manifest.contexts))

    def test_unseen_live_source_is_rejected_as_a_successor_dependency(self):
        a, b = self.m.fork()
        self.m.complete(a, proof=b"Fresh but undelivered certificate.")
        children, _, outcome = self.m.complete(b, (self.m.intent("unseen", dependencies=(a.node_digest,)),))
        self.assertEqual(outcome.disposition.value, "failed")
        self.assertEqual(children, [])

    def test_cross_node_delivery_cannot_authorize_a_successor_dependency(self):
        a, b = self.m.fork()
        self.m.complete(a, proof=b"Different source's certificate.")
        response = self.update(b)
        wrong = json.loads(base64.b64decode(response["index_base64"]))
        wrong["node_digest"] = a.node_digest
        payload = canonical_json_bytes(wrong)
        self.f.store.put(payload)
        retained = (CodexRetainedArtifact.capture("runner/discovery/snapshot.json", "discovery_update_index",
                                                "application/json", payload),)
        children, _, outcome = self.m.complete(b, (self.m.intent("wrong_scope", dependencies=(a.node_digest,)),),
                                               retained=retained)
        self.assertEqual(outcome.disposition.value, "failed")
        self.assertEqual(children, [])

    def test_inbox_materializes_new_source_outputs_and_shows_global_overview(self):
        a, b = self.m.fork()
        self.m.complete(a, proof=b"Exact materialized proof.", notebook=self.note(b"Exact materialized proof."))
        response = self.update(b)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inbox = DiscoveryInbox(root, lambda _: response, b.exploration_digest, b.node_digest)
            inbox.poll_once()
            from proofgraph_research.adaptive_packet_emitter import _delivered_dependencies, PacketEmitterError
            binding = self.m.material(b).execution_binding.to_dict()
            self.assertIn(a.node_digest, _delivered_dependencies(root, binding))
            helper = root / "memory.py"
            helper.write_bytes(memory_bundle(self.m.state(), b, self.f.research_journal).helper)
            command = [sys.executable, str(helper), "inbox"]
            overview = subprocess.run([*command, "overview"], cwd=root, capture_output=True, check=True)
            self.assertEqual(json.loads(overview.stdout)["completed_sources"], 2)
            destination = root / "source"
            subprocess.run([*command, "materialize", a.node_digest, str(destination)],
                           cwd=root, capture_output=True, check=True)
            self.assertTrue(any(path.read_bytes() == b"Exact materialized proof."
                                for path in destination.rglob("*") if path.is_file()))
            inbox.close()
            index_path = root / "campaign-updates" / (response["index_digest"][7:] + ".json")
            index_path.write_bytes(index_path.read_bytes() + b" ")
            with self.assertRaises(PacketEmitterError):
                _delivered_dependencies(root, binding)

    def test_unseen_or_cross_node_updates_cannot_smuggle_dependencies(self):
        a, b = self.m.fork()
        self.m.complete(a, proof=b"sibling", notebook=self.note(b"sibling"))
        response = self.update(b)
        with self.assertRaises(ValueError):
            delivered_index(self.f.store, response["index_digest"], a.exploration_digest, a.node_digest)
        target = next(r for r in self.records() if r["node_digest"] == a.node_digest)["claims"][0]["version"]
        self.m.complete(b, proof=b"unsupported", notebook=self.note(b"unsupported", dependencies=[target]))
        row = next(r for r in self.records() if r["node_digest"] == b.node_digest)
        self.assertTrue(row["annotation_errors"])
        self.assertNotIn("depends_on", row["claims"][0])

    def test_coordinator_rejects_memory_scope_different_from_leased_binding(self):
        a, b = self.m.fork()
        envelope = self.m.material(b).action.envelope
        bundle = memory_bundle(self.m.state(), b, self.f.research_journal)
        value = json.loads(bundle.index)
        value["node_digest"] = a.node_digest
        wrong = self.f.store.put(canonical_json_bytes(value))
        changed = replace(envelope, context_digests=tuple(sorted(
            wrong if d == sha256_digest(bundle.index) else d for d in envelope.context_digests)))
        with self.assertRaisesRegex(ValueError, "leased action"):
            build_update(self.f.adaptive_journal, self.f.research_journal, changed, 0)

    def test_inbox_corruption_capacity_and_late_poll_do_not_touch_inputs(self):
        a, b = self.m.fork()
        self.m.complete(a, proof=b"new proof", notebook=self.note(b"new proof"))
        response = self.update(b)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inbox = DiscoveryInbox(root, lambda _: {**response, "archive_base64": "YmFk"}, b.exploration_digest, b.node_digest)
            with self.assertRaises(ValueError):
                inbox.poll_once()
            self.assertEqual(inbox.deliveries, [])
            inbox.provider = lambda _: response
            with patch("proofgraph_research.discovery_updates.MAX_SESSION_BYTES", 1):
                inbox.poll_once()
            self.assertTrue(inbox.limited)
            receipt = json.loads(inbox.close())
            inbox.poll_once()  # A late network response after close cannot write.
            self.assertEqual(json.loads(inbox.close()), receipt)
            self.assertEqual(inbox.deliveries, [])

    def test_worker_receives_inbox_and_retains_bytes_without_changing_packet_inputs(self):
        wf = worker_fixtures.AdaptiveCodexWorkerBoundaryTests()
        wf.setUp()
        self.addCleanup(wf.doCleanups)
        published = threading.Event()
        def provider(after):
            published.set()
            return {"profile": UPDATE_PROFILE, "cursor": after, "available": True}
        boundary = worker_fixtures._FakeAdaptiveCodexBoundary(wf.base_worker,
            workspace_writer=lambda _: self.assertTrue(published.wait(2)))
        boundary.emitted_outputs = ((worker_fixtures.ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, wf.packet().to_bytes()),)
        token = UPDATE_PROVIDER.set(provider)
        try:
            with patch("proofgraph_research.discovery_prompt.discovery_runtime_guide", return_value="CAMPAIGN FINDINGS INBOX"):
                result = boundary.run(wf.envelope, wf.inputs)
        finally:
            UPDATE_PROVIDER.reset(token)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        receipts = [a for a in result.retained_artifacts if a.role == "discovery_update_receipt"]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(json.loads(receipts[0].payload)["node_digest"], wf.node_digest)
        self.assertFalse(boundary.observed_scratch.exists())
        self.assertIsNone(UPDATE_PROVIDER.get())

    def test_channel_failure_does_not_fail_the_worker_or_start_extra_research(self):
        wf = worker_fixtures.AdaptiveCodexWorkerBoundaryTests()
        wf.setUp()
        self.addCleanup(wf.doCleanups)
        attempted = threading.Event()
        def unavailable(_):
            attempted.set()
            raise OSError("synthetic transport outage")
        boundary = worker_fixtures._FakeAdaptiveCodexBoundary(wf.base_worker,
            workspace_writer=lambda _: self.assertTrue(attempted.wait(2)))
        boundary.emitted_outputs = ((worker_fixtures.ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, wf.packet().to_bytes()),)
        token = UPDATE_PROVIDER.set(unavailable)
        try:
            with patch("proofgraph_research.discovery_prompt.discovery_runtime_guide", return_value="CAMPAIGN FINDINGS INBOX"):
                result = boundary.run(wf.envelope, wf.inputs)
        finally:
            UPDATE_PROVIDER.reset(token)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(boundary.launch_count, 1)
        receipt = next(a for a in result.retained_artifacts if a.role == "discovery_update_receipt")
        self.assertIn("OSError", json.loads(receipt.payload)["errors"])

    def test_delivered_inbox_artifacts_preserve_worker_result_ordering(self):
        # Empty inboxes do not expose this boundary: real deliveries add digest
        # filenames which sort BEFORE receipt.json, irrespective of arrival order.
        for exit_code in (0, 1):
            with self.subTest(exit_code=exit_code):
                wf = worker_fixtures.AdaptiveCodexWorkerBoundaryTests()
                wf.setUp()
                self.addCleanup(wf.doCleanups)
                archive = b"exact retained update archive"
                index = canonical_json_bytes({"profile": UPDATE_PROFILE, "cursor": 1,
                    "node_digest": wf.node_digest,
                    "exploration_digest": wf.binding.exploration_digest,
                    "archive_digest": sha256_digest(archive)})
                response = {"profile": UPDATE_PROFILE, "cursor": 1, "available": True,
                    "index_digest": sha256_digest(index),
                    "index_base64": base64.b64encode(index).decode(),
                    "archive_base64": base64.b64encode(archive).decode()}
                boundary = worker_fixtures._FakeAdaptiveCodexBoundary(wf.base_worker,
                    exit_code=exit_code,
                    workspace_writer=lambda _: boundary._adaptive_local.discovery_inbox.poll_once())
                boundary.emitted_outputs = ((worker_fixtures.ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                                             wf.packet().to_bytes()),)
                token = UPDATE_PROVIDER.set(lambda _: response)
                try:
                    with patch("proofgraph_research.discovery_prompt.discovery_runtime_guide",
                               return_value="CAMPAIGN FINDINGS INBOX"):
                        result = boundary.run(wf.envelope, wf.inputs)
                finally:
                    UPDATE_PROVIDER.reset(token)
                result.__post_init__()
                self.assertEqual(result.succeeded, exit_code == 0)
                paths = [a.path for a in result.retained_artifacts]
                self.assertEqual(paths, sorted(set(paths)))
                retained = {a.role: a.payload for a in result.retained_artifacts}
                self.assertEqual(retained["discovery_update_index"], index)
                self.assertEqual(retained["discovery_update_archive"], archive)
                receipt = json.loads(retained["discovery_update_receipt"])
                self.assertEqual(len(receipt["deliveries"]), 1)
                self.assertFalse(boundary.observed_scratch.exists())

    def test_inbox_counterevidence_precedes_new_supporting_results(self):
        self.m.activate()
        (a, b), _, _ = self.m.complete(self.f.root_node, (self.m.intent("a"), self.m.intent("b")),
            proof=b"root", notebook=self.note(b"root", focus=True, gaps=["extension"]))
        target = self.records()[0]["claims"][0]["version"]
        self.m.activate(2)
        review = {"target": target, "method": "mathematical", "verdict": "refuted",
            "evidence_digests": [sha256_digest(b"refutation")]}
        self.m.complete(a, proof=b"refutation", notebook=self.note(b"refutation", reviews=[review]))
        response = self.update(b)
        index = json.loads(base64.b64decode(response["index_base64"]))
        self.assertIn("counterevidence", index["notifications"][0]["reasons"])
        self.assertIn("reported_refuted", index["claim_states"][target]["issues"])
        self.assertFalse(index["claim_states"][target]["reusable_review_methods"])

    def test_refutation_of_a_live_learned_premise_is_also_prioritized(self):
        a, b = self.m.fork()
        (critic,), _, _ = self.m.complete(a, (self.m.intent("critic"),),
            proof=b"new lemma", notebook=self.note(b"new lemma"))
        first = self.update(b)
        target = next(r for r in self.records() if r["node_digest"] == a.node_digest)["claims"][0]["version"]
        self.m.activate()
        review = {"target": target, "method": "mathematical", "verdict": "refuted",
            "evidence_digests": [sha256_digest(b"counterexample")]}
        self.m.complete(critic, proof=b"counterexample", notebook=self.note(b"counterexample", reviews=[review]))
        second = self.update(b, first["cursor"])
        index = json.loads(base64.b64decode(second["index_base64"]))
        self.assertIn("counterevidence", index["notifications"][0]["reasons"])

    def test_prompt_exposes_inbox_only_when_bound_and_not_during_consolidation(self):
        from proofgraph_research.discovery_prompt import discovery_runtime_guide
        self.m.activate()
        material = self.m.material(self.f.root_node)
        envelope = material.action.envelope
        inputs = {d: self.f.store.get(d) for d in (envelope.target_digest, *envelope.context_digests)}
        request = {"contexts": [{"digest": d, "path": f"inputs/contexts/{i}.bin"}
            for i, d in enumerate(envelope.context_digests)]}
        guide = discovery_runtime_guide(inputs, request, self.f.root_node.node_digest)
        self.assertNotIn("CAMPAIGN FINDINGS INBOX", guide)
        token = UPDATE_PROVIDER.set(lambda _: None)
        try:
            guide = discovery_runtime_guide(inputs, request, self.f.root_node.node_digest)
            self.assertIn("CAMPAIGN FINDINGS INBOX", guide)
            self.assertIn("runner checks that delivery", guide)
            # Existing consolidation compaction preserves its no-new-research
            # guide; it never discovers a live inbox without memory contexts.
            self.assertEqual(discovery_runtime_guide({}, request, self.f.root_node.node_digest), "")
        finally:
            UPDATE_PROVIDER.reset(token)


if __name__ == "__main__":
    unittest.main()
