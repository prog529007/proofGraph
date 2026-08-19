from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import Claim, ClaimStatus, EvidenceEdge
from proofgraph.research import ResearchSubmission, ResearchTranscript
from proofgraph.storage import FilesystemStorage
from tools.run_spider_universal_research import (
    CAMPAIGN_ID,
    SNAPSHOT_PROFILE,
    start_universal_spider_research_campaign,
)


class UniversalSpiderResearchCampaignTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-research-"
        )
        root = Path(self.temporary.name)
        self.workspace = root / "workspace"
        self.safe_followup = root / "safe-zone.md"
        self.hub_followup = root / "hub-zero.md"
        self.safe_bytes = (
            b"# Safe-zone follow-up\n\n"
            b"Arbitrary equations, failed branches, and a proposed lemma split.\n"
        )
        self.hub_bytes = (
            b"# Hub-zero follow-up\n\n"
            b"A bounded obstruction to one normal form, not to the premise.\n"
        )
        self.safe_followup.write_bytes(self.safe_bytes)
        self.hub_followup.write_bytes(self.hub_bytes)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _run(self):
        return start_universal_spider_research_campaign(
            self.workspace,
            safe_zone_followup_path=self.safe_followup,
            hub_zero_followup_path=self.hub_followup,
        )

    def test_real_outputs_become_opaque_submissions_and_unresolved_routes(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["node_count"], 3)
        self.assertEqual(snapshot["root_observational_status"], "unresolved")
        self.assertFalse(snapshot["authority"])
        self.assertFalse(snapshot["closure_record_created"])
        self.assertFalse(snapshot["worker_resource_measurements_complete"])
        self.assertEqual(len(snapshot["open_dependency_claim_digests"]), 2)

        snapshot_bytes = (self.workspace / "campaign.snapshot.json").read_bytes()
        self.assertEqual(snapshot_bytes, canonical_json_bytes(snapshot))
        self.assertEqual(result.snapshot_digest, sha256_digest(snapshot_bytes))

        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            self.assertEqual(len(ledger.records(kind="Claim")), 3)
            self.assertEqual(len(ledger.records(kind="EvidenceEdge")), 3)
            self.assertEqual(len(ledger.records(kind="Artifact")), 7)
            self.assertEqual(len(ledger.records(kind="ResearchSubmission")), 3)
            self.assertEqual(len(ledger.records(kind="ResearchNodeTelemetry")), 3)
            self.assertEqual(len(ledger.records(kind="ResearchTranscriptEntry")), 3)
            self.assertFalse(ledger.records(kind="ClosureRecord"))
            self.assertFalse(ledger.records(kind="ValidationRecord"))
            self.assertFalse(ledger.records(kind="CampaignActivationRecord"))

            submissions = tuple(
                ResearchSubmission.from_bytes(record.canonical_bytes)
                for record in ledger.records(kind="ResearchSubmission")
            )
            self.assertTrue(all(not item.authority for item in submissions))
            self.assertTrue(all(item.claim_status is None for item in submissions))
            submission_ids = {item.payload_digest for item in submissions}
            self.assertTrue(
                all(
                    submission_ids.isdisjoint(item.dependency_digests)
                    for item in submissions
                )
            )
            retained = {
                output.payload_digest: output.payload
                for submission in submissions
                for output in submission.outputs
            }
            self.assertEqual(retained[sha256_digest(self.safe_bytes)], self.safe_bytes)
            self.assertEqual(retained[sha256_digest(self.hub_bytes)], self.hub_bytes)
            storage = FilesystemStorage(self.workspace / "content")
            for digest, payload in retained.items():
                self.assertEqual(storage.get(digest), payload)

            transcript_record = ledger.records(kind="ResearchTranscript")
            self.assertEqual(len(transcript_record), 1)
            transcript = ResearchTranscript.from_bytes(
                transcript_record[0].canonical_bytes
            )
            self.assertEqual(len(transcript.entries), 3)
            self.assertFalse(transcript.authority)
            self.assertFalse(transcript.core_records_created)

    def test_graph_routes_preserve_and_dependencies_and_cannot_close(self) -> None:
        result = self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            claims = tuple(
                Claim.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="Claim")
            )
            edges = tuple(
                EvidenceEdge.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="EvidenceEdge")
            )
            graph = ClaimGraph(claims, edges)
            formalizes = graph.edge(result.snapshot["formalizes_edge_digest"])
            self.assertEqual(formalizes.kind, EvidenceEdgeKind.FORMALIZES.value)
            self.assertEqual(
                set(formalizes.child_claim_digests),
                set(result.snapshot["open_dependency_claim_digests"]),
            )
            self.assertIsNotNone(formalizes.assembly_artifact_digest)
            self.assertIsNotNone(formalizes.coverage_obligation_digest)

            root_result = graph.structural_closure(
                claim_digest=result.snapshot["root_claim_digest"],
                supporting_edge_digest=formalizes.edge_digest,
                requested_status=ClaimStatus.PROVED,
                child_statuses={},
                evidence_valid=False,
                assembly_valid=False,
                coverage_valid=False,
            )
            self.assertFalse(root_result.eligible)
            self.assertIsNone(root_result.status)
            self.assertIn(
                "not every required child claim is proved", root_result.reasons
            )
            for edge_digest in result.snapshot["tests_edge_digests"]:
                edge = graph.edge(edge_digest)
                self.assertEqual(edge.kind, EvidenceEdgeKind.TESTS.value)
                tested = graph.structural_closure(
                    claim_digest=edge.parent_claim_digest,
                    supporting_edge_digest=edge.edge_digest,
                    requested_status=ClaimStatus.PROVED,
                    child_statuses={},
                    evidence_valid=True,
                    assembly_valid=True,
                    coverage_valid=True,
                )
                self.assertFalse(tested.eligible)
                self.assertIn("cannot close a claim", " ".join(tested.reasons))

    def test_exact_replay_is_idempotent_and_input_drift_fails_closed(self) -> None:
        first = self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            first_ids = tuple(record.content_id for record in ledger.records())
        second = self._run()
        self.assertEqual(second.snapshot_digest, first.snapshot_digest)
        self.assertEqual(second.snapshot, first.snapshot)
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple(record.content_id for record in ledger.records()), first_ids
            )

        self.safe_followup.write_bytes(self.safe_bytes + b"changed\n")
        with self.assertRaisesRegex(RuntimeError, "snapshot differs"):
            self._run()

    def test_torn_snapshot_cannot_rebind_an_existing_ledger(self) -> None:
        first = self._run()
        (self.workspace / "campaign.snapshot.json").unlink()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            before = tuple((item.kind, item.content_id) for item in ledger.records())

        self.safe_followup.write_bytes(self.safe_bytes + b"different input\n")
        with self.assertRaisesRegex(RuntimeError, "exact replay inputs"):
            self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple((item.kind, item.content_id) for item in ledger.records()),
                before,
            )

        self.safe_followup.write_bytes(self.safe_bytes)
        recovered = self._run()
        self.assertEqual(recovered.snapshot_digest, first.snapshot_digest)

    def test_interrupted_atomic_snapshot_publication_recovers_from_ledger(self) -> None:
        with mock.patch(
            "tools.run_spider_universal_research.os.link",
            side_effect=OSError("injected publication interruption"),
        ):
            with self.assertRaisesRegex(OSError, "publication interruption"):
                self._run()
        self.assertFalse((self.workspace / "campaign.snapshot.json").exists())
        self.assertEqual(
            tuple(self.workspace.glob(".campaign.snapshot.*.tmp")),
            (),
        )
        recovered = self._run()
        self.assertTrue((self.workspace / "campaign.snapshot.json").is_file())
        self.assertEqual(
            sha256_digest((self.workspace / "campaign.snapshot.json").read_bytes()),
            recovered.snapshot_digest,
        )

    def test_opaque_followup_bytes_are_not_classified_by_filename_suffix(self) -> None:
        workspace = Path(self.temporary.name) / "opaque-json-name"
        followup = Path(self.temporary.name) / "opaque-output.json"
        payload = b"# Still Markdown\n\n{ deliberately: not canonical JSON }\n"
        followup.write_bytes(payload)
        start_universal_spider_research_campaign(
            workspace,
            safe_zone_followup_path=followup,
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            retained = {
                output.payload_digest: output.payload
                for record in ledger.records(kind="ResearchSubmission")
                for output in ResearchSubmission.from_bytes(record.canonical_bytes).outputs
            }
        self.assertEqual(retained[sha256_digest(payload)], payload)

    def test_managed_child_symlinks_fail_before_external_writes(self) -> None:
        for name, target_is_directory in (
            ("content", True),
            ("research.sqlite3", False),
            ("campaign.snapshot.json", False),
        ):
            with self.subTest(name=name):
                workspace = Path(self.temporary.name) / f"symlink-{name.replace('.', '-')}"
                workspace.mkdir()
                outside = Path(self.temporary.name) / f"outside-{name.replace('.', '-')}"
                if target_is_directory:
                    outside.mkdir()
                (workspace / name).symlink_to(
                    outside,
                    target_is_directory=target_is_directory,
                )
                with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                    start_universal_spider_research_campaign(
                        workspace,
                        safe_zone_followup_path=self.safe_followup,
                    )
                if target_is_directory:
                    self.assertEqual(tuple(outside.iterdir()), ())
                else:
                    self.assertFalse(outside.exists())

    def test_domain_projection_failures_leave_no_durable_campaign_records(self) -> None:
        malformed_payloads = (
            b"\xff",
            b" \n\t",
            b"# embedded nul\x00",
            b"x" * (512 * 1024 + 1),
        )
        for index, payload in enumerate(malformed_payloads):
            with self.subTest(index=index):
                workspace = Path(self.temporary.name) / f"invalid-{index}"
                followup = Path(self.temporary.name) / f"invalid-{index}.md"
                followup.write_bytes(payload)
                with self.assertRaises(ValueError):
                    start_universal_spider_research_campaign(
                        workspace,
                        safe_zone_followup_path=followup,
                        hub_zero_followup_path=self.hub_followup,
                    )
                self.assertFalse((workspace / "research.sqlite3").exists())
                self.assertFalse((workspace / "content").exists())
                self.assertFalse((workspace / "campaign.snapshot.json").exists())

        corrected_workspace = Path(self.temporary.name) / "invalid-0"
        corrected_followup = Path(self.temporary.name) / "invalid-0.md"
        corrected_followup.write_bytes(self.safe_bytes)
        start_universal_spider_research_campaign(
            corrected_workspace,
            safe_zone_followup_path=corrected_followup,
            hub_zero_followup_path=self.hub_followup,
        )
        with SQLiteLedger(corrected_workspace / "research.sqlite3") as ledger:
            self.assertEqual(len(ledger.records(kind="ResearchSubmission")), 3)

    def test_exact_replay_rejects_extra_ledger_records(self) -> None:
        self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            original = Claim.from_dict(
                json.loads(ledger.records(kind="Claim")[0].canonical_bytes)
            )
            contaminant = Claim(
                problem_version=original.problem_version,
                kind="unrelated-injected-claim",
                statement_artifact_digest=original.statement_artifact_digest,
                logical_scope=original.logical_scope,
            ).with_digest()
            ledger.append_record(
                "Claim",
                canonical_json_bytes(contaminant.to_dict()),
                identity_field="claim_digest",
                expected_id=contaminant.claim_digest,
            )
        with self.assertRaisesRegex(RuntimeError, "exact campaign record set"):
            self._run()


if __name__ == "__main__":
    unittest.main()
