"""Proof packaging regressions: exact evidence and honest dependency closure."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.proof_package import (
    PACKAGE_PROFILE, bundle_records, claim_ledger, dependency_closure, export_package,
    load_records, persist_records, reporting_bundle, reporting_inputs,
)


def digest(value):
    return sha256_digest(value.encode())


class ProofPackageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = FilesystemContentAddressedStore(self.root / "cas")

    def record(self, name, dependencies=(), *, proof=None, importance="supporting"):
        proof = (name + " complete argument.").encode() if proof is None else proof
        artifact = self.store.put(proof)
        return {"node_digest": digest("node-" + name), "packet_digest": self.store.put(name.encode()),
            "terminal_digest": digest("terminal-" + name), "status": "progress", "kind": "deepen",
            "summary": name, "objective": name, "reviews": [], "tasks": [], "intents": [],
            "claims": [{"claim_id": name, "version": digest("version-" + name), "statement": name,
                "assumptions": ["finite simple graph"], "status": "written-proof", "importance": importance,
                "depends_on": list(dependencies), "evidence_digests": [artifact], "open_gaps": [], "supersedes": [],
                "reproduction": []}],
            "artifacts": [{"digest": artifact, "size_bytes": len(proof), "media_type": "text/markdown",
                           "path": "outputs/proof.md"}]}

    def version(self, row):
        return row["claims"][0]["version"]

    def snapshot(self, records):
        return {"snapshot_digest": digest("snapshot"), "source_exploration_digest": digest("exploration"),
                "proof_record_chunks": persist_records(records, self.store)}

    def bundle(self, records, **kwargs):
        return bundle_records(records, self.store, metadata={"profile": PACKAGE_PROFILE},
                              max_archive_bytes=kwargs.pop("max_archive_bytes", 64 * 1024), **kwargs)

    def review(self, target, verdict, name):
        row = self.record(name)
        row["reviews"] = [{"target": self.version(target), "method": "mathematical", "verdict": verdict,
                           "evidence_digests": [row["artifacts"][0]["digest"]]}]
        return row

    def test_long_chain_is_iterative_and_not_mathematical_certification(self):
        records = []
        for i in range(1200):
            records.append(self.record(f"lemma{i}", [self.version(records[-1])] if records else []))
        ledger = claim_ledger(records)
        self.assertEqual(ledger["counts"], {"declared_support_complete": 1200})
        self.assertEqual(len(dependency_closure(ledger, [self.version(records[-1])])), 1200)
        self.assertFalse(ledger["mathematical_correctness_certified"])
        self.assertEqual(ledger["authority_effect"], "none")

    def test_conflicting_reviews_block_descendants_not_majority_or_recency(self):
        a = self.record("lemma")
        b = self.record("theorem", [self.version(a)], importance="root")
        support = self.review(a, "supported", "support")
        refute = self.review(a, "refuted", "refute")
        for order in ([a, b, refute, support], [a, b, support, refute]):
            states = claim_ledger(order)["claims"]
            self.assertIn("disputed", states[self.version(a)]["issues"])
            self.assertTrue(states[self.version(b)]["needs_reconciliation"])
            self.assertEqual(states[self.version(b)]["incomplete_dependencies"], [self.version(a)])
            self.assertEqual(states[self.version(a)]["reusable_review_methods"], [])

    def test_superseding_a_premise_does_not_repair_existing_clients(self):
        old = self.record("old")
        client = self.record("client", [self.version(old)])
        repaired = self.record("repaired")
        repaired["claims"][0]["supersedes"] = [self.version(old)]
        new_client = self.record("new_client", [self.version(repaired)])
        states = claim_ledger([old, client, repaired, new_client])["claims"]
        self.assertTrue(states[self.version(client)]["needs_reconciliation"])
        self.assertEqual(states[self.version(new_client)]["closure_status"], "declared_support_complete")

    def test_conflicting_legacy_declarations_cannot_win_by_first_occurrence(self):
        first = self.record("legacy")
        changed = deepcopy(first)
        changed["node_digest"] = digest("later-report")
        changed["claims"][0]["status"] = "refuted"
        for records in ([first, changed], [changed, first]):
            state = claim_ledger(records)["claims"][self.version(first)]
            self.assertTrue(state["needs_reconciliation"])
            self.assertIn("conflicting_declarations", state["issues"])
            self.assertEqual(state["closure_status"], "incomplete")

    def test_unknown_contract_open_gap_and_cycle_are_not_complete(self):
        unknown = self.record("unknown")
        del unknown["claims"][0]["depends_on"]
        gap = self.record("gap")
        gap["claims"][0]["open_gaps"] = ["prove compatibility"]
        missing = self.record("missing", [digest("unseen")])
        a, b = self.record("a"), self.record("b")
        a["claims"][0]["depends_on"] = [self.version(b)]
        b["claims"][0]["depends_on"] = [self.version(a)]
        downstream = self.record("downstream", [self.version(b)])
        states = claim_ledger([unknown, gap, missing, a, b, downstream])["claims"]
        self.assertTrue(all(s["closure_status"] == "incomplete" for s in states.values()))
        self.assertIn("unspecified_contract", states[self.version(unknown)]["issues"])
        self.assertIn("cyclic_support_or_dependent", states[self.version(downstream)]["issues"])

    def test_unchanged_supported_review_reuse_remains_method_exact(self):
        a = self.record("a")
        support = self.review(a, "supported", "review")
        state = claim_ledger([a, support])["claims"][self.version(a)]
        self.assertEqual(state["reusable_review_methods"], ["mathematical"])

    def test_exact_proof_and_counterevidence_precede_large_logs(self):
        a = self.record("proof", proof=b"Long complete proof\n" * 1500, importance="root")
        critic = self.review(a, "refuted", "counterexample")
        large = self.store.put(b"log" * 100_000)
        a["artifacts"].insert(0, {"digest": large, "size_bytes": 300_000, "media_type": "text/plain", "path": "outputs/log.txt"})
        result = self.bundle([a, critic])
        index = json.loads(result.index)
        with zipfile.ZipFile(BytesIO(result.archive)) as archive:
            for row in (a, critic):
                self.assertEqual(archive.read(row["claims"][0]["evidence_digests"][0][7:]),
                                 self.store.get(row["claims"][0]["evidence_digests"][0]))
            self.assertNotIn(large[7:], archive.namelist())
        self.assertGreater(index["coverage"]["omitted_blobs"], 0)
        self.assertLessEqual(len(result.archive), 64 * 1024)
        self.assertEqual(result, self.bundle([a, critic]))

    def test_missing_ancestor_bytes_are_distinct_from_declared_closure(self):
        a = self.record("ancestor", proof=b"a" * 50_000)
        b = self.record("conclusion", [self.version(a)], importance="root")
        index = json.loads(self.bundle([a, b], max_archive_bytes=4096).index)
        state = index["claim_states"][self.version(b)]
        self.assertEqual(state["closure_status"], "declared_support_complete")
        self.assertFalse(state["support_transport_complete"])
        self.assertEqual(state["unbundled_support_count"], 1)

    def test_legacy_proof_is_not_crowded_out_by_declared_bulk_data(self):
        proof = self.record("legacy", proof=b"P" * 1200)
        proof["claims"][0]["assumptions"] = None
        proof["claims"][0].pop("depends_on")
        computation = self.record("calculation", proof=b"D" * 3000)
        computation["artifacts"][0].update(path="outputs/data.json", media_type="application/json")
        bundle = self.bundle([proof, computation], max_archive_bytes=4096)
        with zipfile.ZipFile(BytesIO(bundle.archive)) as archive:
            self.assertIn(proof["artifacts"][0]["digest"][7:], archive.namelist())
            self.assertNotIn(computation["artifacts"][0]["digest"][7:], archive.namelist())

    def test_finite_claim_without_reproduction_does_not_look_complete(self):
        row = self.record("finite")
        row["claims"][0]["status"] = "finite-check"
        self.assertIn("missing_reproduction", claim_ledger([row])["claims"][self.version(row)]["issues"])
        row["claims"][0]["reproduction"] = ["python3 outputs/check.py; Python 3.14"]
        self.assertEqual(claim_ledger([row])["claims"][self.version(row)]["closure_status"], "declared_support_complete")

    def test_trimming_a_critic_cannot_hide_its_refutation(self):
        a = self.record("a", importance="root")
        critic = self.review(a, "refuted", "critic")
        index = json.loads(self.bundle([a, critic], max_nodes=1).index)
        self.assertEqual(index["coverage"]["omitted_sources"], 1)
        state = index["claim_states"][self.version(a)]
        self.assertTrue(state["needs_reconciliation"])
        self.assertFalse(state["support_transport_complete"])

    def test_large_record_inventory_is_chunked_and_order_bound(self):
        records = [self.record("a"), self.record("b")]
        chunks = persist_records(records, self.store, chunk_bytes=128)
        self.assertGreater(len(chunks), 1)
        snapshot = {"proof_record_chunks": chunks}
        self.assertEqual(load_records(snapshot, self.store), records)
        with self.assertRaisesRegex(ValueError, "chunk"):
            load_records({"proof_record_chunks": list(reversed(chunks))}, self.store)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            load_records({"proof_record_chunks": chunks[:-1]}, self.store)

    def test_reporting_context_binds_source_snapshot_and_exact_artifacts(self):
        records = [self.record("a")]
        snapshot = self.snapshot(records)
        descriptor = reporting_bundle(snapshot, self.store)
        question = {"source_snapshot_digest": snapshot["snapshot_digest"],
                    "source_exploration_digest": snapshot["source_exploration_digest"], "proof_package": descriptor}
        contexts = reporting_inputs(question, self.store)
        self.assertEqual({r for r, _, _ in contexts}, {"proof_package_index", "proof_package_archive", "proof_package_tool"})
        index = json.loads(contexts[0][2])
        self.assertEqual(index["nodes"][0]["node_digest"], records[0]["node_digest"])
        self.assertEqual(sha256_digest(contexts[1][2]), descriptor["archive_digest"])
        with self.assertRaisesRegex(ValueError, "snapshot"):
            reporting_inputs({**question, "source_snapshot_digest": digest("another")}, self.store)
        with self.assertRaisesRegex(ValueError, "snapshot"):
            reporting_inputs({**question, "source_exploration_digest": digest("another campaign")}, self.store)

    def test_portable_dossier_retrieves_without_original_cas_and_restores_paths(self):
        records = [self.record("a")]
        result = export_package(self.root / "package", self.snapshot(records), self.store)
        package = Path(result["path"])
        command = [sys.executable, str(package / "inspect_evidence.py"), str(package / "manifest.json"), str(package / "evidence.zip")]
        fetched = subprocess.run([*command, "get", records[0]["artifacts"][0]["digest"]], capture_output=True, check=True)
        self.assertEqual(fetched.stdout, b"a complete argument.")
        claims = subprocess.run([*command, "claim", self.version(records[0])], capture_output=True, check=True)
        self.assertIn(b"declared_support_complete", claims.stdout)
        destination = self.root / "restored"
        subprocess.run([*command, "materialize", records[0]["node_digest"], str(destination)], capture_output=True, check=True)
        self.assertEqual((destination / "outputs/proof.md").read_bytes(), fetched.stdout)
        duplicate = subprocess.run([*command, "materialize", records[0]["node_digest"], str(destination)], capture_output=True)
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertEqual(result["status"], "exact_evidence_exported")
        self.assertFalse(result["coverage"]["mathematical_correctness_certified"])

    def test_materialization_rejects_traversal_without_creating_destination(self):
        row = self.record("a")
        row["artifacts"][0]["path"] = "outputs/../../escape"
        result = export_package(self.root / "package", self.snapshot([row]), self.store)
        package = Path(result["path"])
        destination = self.root / "restored"
        response = subprocess.run([sys.executable, str(package / "inspect_evidence.py"), str(package / "manifest.json"),
            str(package / "evidence.zip"), "materialize", row["node_digest"], str(destination)], capture_output=True)
        self.assertNotEqual(response.returncode, 0)
        self.assertFalse(destination.exists())
        self.assertIn(b"unsafe", response.stderr)

    def test_unavailable_evidence_is_explicit_not_a_complete_export(self):
        row = self.record("a")
        row["artifacts"][0]["digest"] = digest("absent")
        row["claims"][0]["evidence_digests"] = [digest("absent")]
        result = export_package(self.root / "partial", self.snapshot([row]), self.store)
        self.assertEqual(result["status"], "partial_evidence_export")
        manifest = json.loads(Path(result["manifest_path"]).read_bytes())
        self.assertFalse(manifest["claim_states"][self.version(row)]["support_transport_complete"])
        self.assertEqual(result["coverage"]["missing_blobs"], [digest("absent")])


if __name__ == "__main__":
    unittest.main()
