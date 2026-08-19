from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import Claim, ClaimStatus, EvidenceEdge
from proofgraph.research import ResearchSubmission
from proofgraph.storage import FilesystemStorage
from tools.run_spider_universal_research_round2 import (
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    ROUND2_CAMPAIGN_ID,
    ROUND2_SNAPSHOT_PROFILE,
    output_spec,
    start_universal_spider_research_round2,
)


ROOT = Path(__file__).resolve().parents[1]


class UniversalSpiderResearchRound2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round2-"
        )
        root = Path(self.temporary.name)
        self.workspace = root / "workspace"
        self.safe = root / "safe.md"
        self.literature = root / "literature.md"
        self.residual = root / "residual.md"
        self.safe_bytes = b"# Safe-zone round two\n\nA partial formal lemma, not closure.\n"
        self.literature_bytes = b"# Literature round two\n\nPrimary-source boundary audit.\n"
        self.residual_bytes = b"# Residual round two\n\nA bounded S(2,2,2,p,q) search.\n"
        self.safe.write_bytes(self.safe_bytes)
        self.literature.write_bytes(self.literature_bytes)
        self.residual.write_bytes(self.residual_bytes)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _run(self):
        return self._run_at(self.workspace)

    def _run_at(self, workspace: Path, *, parent_workspace: Path = PARENT_WORKSPACE):
        return start_universal_spider_research_round2(
            workspace,
            safe_zone_outputs=(
                output_spec(self.safe, "text/markdown; charset=utf-8"),
            ),
            literature_outputs=(
                output_spec(self.literature, "text/markdown; charset=utf-8"),
            ),
            residual_outputs=(
                output_spec(self.residual, "text/markdown; charset=utf-8"),
            ),
            parent_workspace=parent_workspace,
        )

    def test_round_two_is_an_exact_cumulative_unresolved_successor(self) -> None:
        result = self._run()
        self.assertEqual(result.snapshot["campaign_id"], ROUND2_CAMPAIGN_ID)
        self.assertEqual(result.snapshot["snapshot_profile"], ROUND2_SNAPSHOT_PROFILE)
        self.assertEqual(result.snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(result.snapshot["parent_ledger_record_count"], 35)
        self.assertEqual(result.snapshot["node_count"], 3)
        self.assertEqual(result.snapshot["root_observational_status"], "unresolved")
        self.assertFalse(result.snapshot["authority"])
        self.assertFalse(result.snapshot["closure_record_created"])
        self.assertFalse(result.snapshot["worker_resource_measurements_complete"])
        self.assertEqual(result.snapshot["successor_frontier_route_count"], 7)
        self.assertFalse(result.snapshot["successor_routing_authority"])

        snapshot_bytes = (self.workspace / "campaign.snapshot.json").read_bytes()
        self.assertEqual(snapshot_bytes, canonical_json_bytes(result.snapshot))
        self.assertEqual(sha256_digest(snapshot_bytes), result.snapshot_digest)
        routing_bytes = (self.workspace / "frontier.routing.json").read_bytes()
        self.assertEqual(routing_bytes, result.frontier_routing_plan.to_bytes())
        self.assertEqual(
            sha256_digest(routing_bytes), result.frontier_routing_plan_digest
        )
        self.assertEqual(
            result.frontier_routing_plan.parent_round2_snapshot_digest,
            result.snapshot_digest,
        )
        self.assertEqual(result.frontier_routing_plan.route_count, 7)
        self.assertFalse(result.frontier_routing_plan.authority)
        self.assertEqual(result.frontier_routing_plan.proofgraph_records(), ())
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as parent_ledger:
            parent_pairs = {
                (item.kind, item.content_id) for item in parent_ledger.records()
            }
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            current_pairs = {(item.kind, item.content_id) for item in ledger.records()}
            self.assertTrue(parent_pairs < current_pairs)
            self.assertEqual(len(ledger.records()), 63)
            self.assertEqual(len(ledger.records(kind="Artifact")), 11)
            self.assertEqual(len(ledger.records(kind="Claim")), 3)
            self.assertEqual(len(ledger.records(kind="EvidenceEdge")), 6)
            self.assertEqual(len(ledger.records(kind="ResearchSubmission")), 6)
            self.assertEqual(len(ledger.records(kind="ResearchTranscript")), 2)
            routing_records = ledger.records(
                kind="UniversalResearchFrontierRoutingPlan"
            )
            self.assertEqual(len(routing_records), 1)
            self.assertEqual(
                routing_records[0].content_id,
                result.frontier_routing_plan_digest,
            )
            self.assertEqual(routing_records[0].canonical_bytes, routing_bytes)
            self.assertFalse(ledger.records(kind="CampaignActivationRecord"))
            self.assertFalse(ledger.records(kind="ValidationRecord"))
            self.assertFalse(ledger.records(kind="ClosureRecord"))

        storage = FilesystemStorage(self.workspace / "content")
        for payload in (self.safe_bytes, self.literature_bytes, self.residual_bytes):
            self.assertEqual(storage.get(sha256_digest(payload)), payload)

    def test_new_routes_are_nonclosing_tests_edges(self) -> None:
        result = self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            claims = tuple(
                Claim.from_dict(json.loads(item.canonical_bytes))
                for item in ledger.records(kind="Claim")
            )
            edges = tuple(
                EvidenceEdge.from_dict(json.loads(item.canonical_bytes))
                for item in ledger.records(kind="EvidenceEdge")
            )
        graph = ClaimGraph(claims, edges)
        for digest in result.snapshot["new_tests_edge_digests"]:
            edge = graph.edge(digest)
            self.assertEqual(edge.kind, EvidenceEdgeKind.TESTS.value)
            outcome = graph.structural_closure(
                claim_digest=edge.parent_claim_digest,
                supporting_edge_digest=edge.edge_digest,
                requested_status=ClaimStatus.PROVED,
                child_statuses={},
                evidence_valid=True,
                assembly_valid=True,
                coverage_valid=True,
            )
            self.assertFalse(outcome.eligible)
            self.assertIsNone(outcome.status)

    def test_new_workers_are_independent_and_outputs_remain_opaque(self) -> None:
        result = self._run()
        new_submission_ids = {
            row["research_submission_digest"] for row in result.snapshot["research_nodes"]
        }
        new_output_ids = {
            digest
            for row in result.snapshot["research_nodes"]
            for digest in row["output_blob_digests"]
        }
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            submissions = {
                item.content_id: ResearchSubmission.from_bytes(item.canonical_bytes)
                for item in ledger.records(kind="ResearchSubmission")
                if item.content_id in new_submission_ids
            }
        self.assertEqual(set(submissions), new_submission_ids)
        for submission in submissions.values():
            self.assertTrue(new_submission_ids.isdisjoint(submission.dependency_digests))
            self.assertTrue(new_output_ids.isdisjoint(submission.dependency_digests))
            self.assertFalse(submission.authority)
            self.assertIsNone(submission.claim_status)

    def test_replay_is_idempotent_and_changed_output_fails_before_mutation(self) -> None:
        first = self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            before = tuple((item.kind, item.content_id) for item in ledger.records())
        second = self._run()
        self.assertEqual(second.snapshot_digest, first.snapshot_digest)
        self.safe.write_bytes(self.safe_bytes + b"changed\n")
        with self.assertRaisesRegex(RuntimeError, "snapshot differs"):
            self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple((item.kind, item.content_id) for item in ledger.records()), before
            )

    def test_malformed_primary_output_leaves_no_round_two_ledger(self) -> None:
        self.literature.write_bytes(b"\xff")
        with self.assertRaises(ValueError):
            self._run()
        self.assertFalse((self.workspace / "research.sqlite3").exists())
        self.assertFalse((self.workspace / "content").exists())
        self.assertFalse((self.workspace / "frontier.routing.json").exists())

    def test_exact_parent_record_set_is_required(self) -> None:
        forged_parent = Path(self.temporary.name) / "forged-parent"
        forged_parent.mkdir()
        shutil.copy2(
            PARENT_WORKSPACE / "campaign.snapshot.json",
            forged_parent / "campaign.snapshot.json",
        )
        shutil.copytree(PARENT_WORKSPACE / "content", forged_parent / "content")
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as source:
            source_records = source.records()
        replaced = False
        with SQLiteLedger(forged_parent / "research.sqlite3") as target:
            for record in source_records:
                if record.kind == "ResearchWorkerIdentity" and not replaced:
                    payload = canonical_json_bytes(
                        {
                            "authority": True,
                            "identity_profile": "proofgraph.research.forged-parent/1",
                            "schema_version": 1,
                        }
                    )
                    target.append_record(record.kind, payload)
                    replaced = True
                else:
                    target.append_record(
                        record.kind,
                        record.canonical_bytes,
                        identity_field=record.identity_field,
                        expected_id=record.content_id,
                    )
        self.assertTrue(replaced)

        with self.assertRaisesRegex(RuntimeError, "record set differs"):
            self._run_at(self.workspace, parent_workspace=forged_parent)
        self.assertFalse((self.workspace / "research.sqlite3").exists())
        self.assertFalse((self.workspace / "content").exists())

    def test_fake_existing_snapshot_rejects_before_any_ledger_or_cas_write(self) -> None:
        honest_workspace = Path(self.temporary.name) / "honest"
        honest = self._run_at(honest_workspace)
        fake_workspace = Path(self.temporary.name) / "fake"
        fake_workspace.mkdir()
        forged = dict(honest.snapshot)
        forged["authority"] = True
        (fake_workspace / "campaign.snapshot.json").write_bytes(
            canonical_json_bytes(forged)
        )

        with self.assertRaisesRegex(RuntimeError, "snapshot differs"):
            self._run_at(fake_workspace)
        self.assertFalse((fake_workspace / "research.sqlite3").exists())
        self.assertFalse((fake_workspace / "content").exists())
        self.assertFalse((fake_workspace / "frontier.routing.json").exists())

    def test_fake_existing_routing_plan_rejects_before_ledger_or_cas_write(self) -> None:
        honest_workspace = Path(self.temporary.name) / "honest"
        self._run_at(honest_workspace)
        fake_workspace = Path(self.temporary.name) / "fake-routing"
        fake_workspace.mkdir()
        shutil.copy2(
            honest_workspace / "campaign.snapshot.json",
            fake_workspace / "campaign.snapshot.json",
        )
        (fake_workspace / "frontier.routing.json").write_bytes(
            canonical_json_bytes(
                {
                    "authority": False,
                    "record_profile": "wrong-frontier-routing/1",
                    "schema_version": 1,
                }
            )
        )

        with self.assertRaisesRegex(RuntimeError, "routing plan differs"):
            self._run_at(fake_workspace)
        self.assertFalse((fake_workspace / "research.sqlite3").exists())
        self.assertFalse((fake_workspace / "content").exists())

    def test_nested_cas_symlink_rejects_before_external_write(self) -> None:
        external = Path(self.temporary.name) / "external"
        external.mkdir()
        self.workspace.mkdir()
        content = self.workspace / "content"
        content.mkdir()
        (content / "v1").symlink_to(external, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "CAS path must not be a symlink"):
            self._run()
        self.assertEqual(tuple(external.iterdir()), ())
        self.assertFalse((self.workspace / "research.sqlite3").exists())

    def test_partial_ledger_with_unexpected_record_rejects_before_growth(self) -> None:
        honest_workspace = Path(self.temporary.name) / "honest"
        self._run_at(honest_workspace)
        with SQLiteLedger(honest_workspace / "research.sqlite3") as honest_ledger:
            input_record = honest_ledger.records(kind="UniversalResearchRound2Input")[0]

        contaminated = Path(self.temporary.name) / "contaminated"
        contaminated.mkdir()
        with SQLiteLedger(contaminated / "research.sqlite3") as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
            activation = canonical_json_bytes(
                {
                    "authority": False,
                    "record_profile": "hostile-extra-record/1",
                    "schema_version": 1,
                }
            )
            ledger.append_record("CampaignActivationRecord", activation)
            before = tuple((item.kind, item.content_id) for item in ledger.records())

        with self.assertRaisesRegex(RuntimeError, "outside the exact replay topology"):
            self._run_at(contaminated)
        with SQLiteLedger(contaminated / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple((item.kind, item.content_id) for item in ledger.records()), before
            )
        self.assertFalse((contaminated / "content").exists())

    def test_direct_cli_bootstraps_without_pythonpath(self) -> None:
        workspace = Path(self.temporary.name) / "direct-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "run_spider_universal_research_round2.py"),
                "--workspace",
                str(workspace),
            ],
            cwd=ROOT,
            env=environment,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        emitted = json.loads(completed.stdout)
        self.assertEqual(emitted["campaign_id"], ROUND2_CAMPAIGN_ID)
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        self.assertTrue((workspace / "frontier.routing.json").is_file())
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), 63)


if __name__ == "__main__":
    unittest.main()
