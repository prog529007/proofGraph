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
from proofgraph.models import Artifact, Claim, ClaimStatus, EvidenceEdge
from proofgraph.research import ResearchSubmission
from proofgraph.storage import FilesystemStorage
from proofgraph_spider_universal_round2 import FrontierRoutingPlan, ROUTE_TYPE_ORDER
from tools.run_spider_universal_research_round3 import (
    PARENT_RECORD_SET_DIGEST,
    PARENT_ROUTING_PLAN_DIGEST,
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    ROUND3_CAMPAIGN_ID,
    ROUND3_ROUTING_ARTIFACT_KIND,
    ROUND3_SNAPSHOT_PROFILE,
    output_spec,
    start_universal_spider_research_round3,
)


ROOT = Path(__file__).resolve().parents[1]


class UniversalSpiderResearchRound3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round3-"
        )
        root = Path(self.temporary.name)
        self.workspace = root / "workspace"
        self.safe = root / "safe.md"
        self.safe_attachment = root / "safe.bin"
        self.one_outlier = root / "one-outlier.md"
        self.safe_bytes = (
            b"# Safe-Zone parity round three\n\nA research result, not closure.\n"
        )
        self.safe_attachment_bytes = b"\x00\xffopaque-safe-zone-attachment\n"
        self.one_outlier_bytes = (
            b"# One-outlier Q(q) round three\n\nA research result, not closure.\n"
        )
        self.safe.write_bytes(self.safe_bytes)
        self.safe_attachment.write_bytes(self.safe_attachment_bytes)
        self.one_outlier.write_bytes(self.one_outlier_bytes)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _run(self):
        return self._run_at(self.workspace)

    def _run_at(self, workspace: Path, *, parent_workspace: Path = PARENT_WORKSPACE):
        return start_universal_spider_research_round3(
            workspace,
            safe_zone_parity_outputs=(
                output_spec(self.safe, "text/markdown; charset=utf-8"),
                output_spec(self.safe_attachment, "application/octet-stream"),
            ),
            one_outlier_q_outputs=(
                output_spec(self.one_outlier, "text/markdown; charset=utf-8"),
            ),
            parent_workspace=parent_workspace,
        )

    @staticmethod
    def _parent_plan() -> FrontierRoutingPlan:
        return FrontierRoutingPlan.from_bytes(
            (PARENT_WORKSPACE / "frontier.routing.json").read_bytes()
        )

    def test_exact_cumulative_successor_and_machine_selected_route_bindings(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], ROUND3_CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], ROUND3_SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(
            snapshot["parent_routing_plan_digest"], PARENT_ROUTING_PLAN_DIGEST
        )
        self.assertEqual(
            snapshot["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST
        )
        self.assertEqual(snapshot["parent_ledger_record_count"], 63)
        self.assertEqual(snapshot["node_count"], 2)
        self.assertEqual(snapshot["selected_route_count"], 5)
        self.assertEqual(snapshot["selected_route_indexes"], [0, 1, 2, 3, 6])
        self.assertEqual(
            snapshot["selected_route_types"],
            [*ROUTE_TYPE_ORDER[0:4], ROUTE_TYPE_ORDER[6]],
        )
        self.assertEqual(snapshot["root_observational_status"], "unresolved")
        for field in (
            "activation_record_created",
            "attempt_record_created",
            "authority",
            "claim_status_record_created",
            "closure_record_created",
            "routing_selection_authority",
            "successor_classification_created",
            "validation_record_created",
            "worker_resource_measurements_complete",
        ):
            self.assertFalse(snapshot[field], field)

        plan = self._parent_plan()
        selected = (*plan.routes[0:4], plan.routes[6])
        self.assertEqual(
            snapshot["selected_route_payload_digests"],
            [item.payload_digest for item in selected],
        )
        safe_row, q_row = snapshot["research_nodes"]
        self.assertEqual(safe_row["route_indexes"], [0, 1, 2, 3])
        self.assertEqual(q_row["route_indexes"], [6])
        self.assertEqual(
            safe_row["route_types"], [item.route_type for item in plan.routes[0:4]]
        )
        self.assertEqual(q_row["route_types"], [plan.routes[6].route_type])
        self.assertEqual(
            safe_row["route_payload_digests"],
            [item.payload_digest for item in plan.routes[0:4]],
        )
        self.assertEqual(
            q_row["route_payload_digests"], [plan.routes[6].payload_digest]
        )
        self.assertEqual(
            safe_row["parent_source_binding_digests"],
            [item.source_binding_digest for item in plan.routes[0:4]],
        )
        self.assertEqual(
            q_row["parent_source_binding_digests"],
            [plan.routes[6].source_binding_digest],
        )

        snapshot_bytes = (self.workspace / "campaign.snapshot.json").read_bytes()
        self.assertEqual(snapshot_bytes, canonical_json_bytes(snapshot))
        self.assertEqual(sha256_digest(snapshot_bytes), result.snapshot_digest)
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as parent_ledger:
            parent_pairs = {
                (item.kind, item.content_id) for item in parent_ledger.records()
            }
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertFalse(ledger.attempts())
            records = ledger.records()
            current_pairs = {(item.kind, item.content_id) for item in records}
            self.assertTrue(parent_pairs < current_pairs)
            self.assertEqual(len(records), 84)
            self.assertEqual(len(ledger.records(kind="Artifact")), 15)
            self.assertEqual(len(ledger.records(kind="Claim")), 3)
            self.assertEqual(len(ledger.records(kind="EvidenceEdge")), 8)
            self.assertEqual(len(ledger.records(kind="ResearchSubmission")), 8)
            self.assertEqual(len(ledger.records(kind="ResearchNodeEnvelope")), 8)
            self.assertEqual(len(ledger.records(kind="ResearchNodeTelemetry")), 8)
            self.assertEqual(len(ledger.records(kind="ResearchTranscript")), 3)
            self.assertEqual(len(ledger.records(kind="ResearchTranscriptEntry")), 8)
            input_records = ledger.records(kind="UniversalResearchRound3Input")
            self.assertEqual(len(input_records), 1)
            replay = json.loads(input_records[0].canonical_bytes)
            for replay_row, snapshot_row in zip(
                replay["nodes"], snapshot["research_nodes"], strict=True
            ):
                for field in (
                    "parent_source_binding_digests",
                    "route_indexes",
                    "route_payload_digests",
                    "route_selection_digest",
                    "route_types",
                ):
                    self.assertEqual(replay_row[field], snapshot_row[field])
            for forbidden in (
                "AttemptRecord",
                "CampaignActivationRecord",
                "ClaimStatusRecord",
                "ClosureRecord",
                "ValidationRecord",
            ):
                self.assertFalse(ledger.records(kind=forbidden))

            artifacts = tuple(
                Artifact.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="Artifact")
            )
            routing_artifacts = tuple(
                item for item in artifacts if item.kind == ROUND3_ROUTING_ARTIFACT_KIND
            )
            self.assertEqual(len(routing_artifacts), 1)
            self.assertEqual(
                routing_artifacts[0].payload_digest, PARENT_ROUTING_PLAN_DIGEST
            )

        storage = FilesystemStorage(self.workspace / "content")
        for payload in (
            self.safe_bytes,
            self.safe_attachment_bytes,
            self.one_outlier_bytes,
            (PARENT_WORKSPACE / "campaign.snapshot.json").read_bytes(),
            (PARENT_WORKSPACE / "frontier.routing.json").read_bytes(),
        ):
            self.assertEqual(storage.get(sha256_digest(payload)), payload)

    def test_new_edges_are_nonclosing_tests_and_outputs_remain_independent(self) -> None:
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
            claims = tuple(
                Claim.from_dict(json.loads(item.canonical_bytes))
                for item in ledger.records(kind="Claim")
            )
            edges = tuple(
                EvidenceEdge.from_dict(json.loads(item.canonical_bytes))
                for item in ledger.records(kind="EvidenceEdge")
            )
            submissions = {
                item.content_id: ResearchSubmission.from_bytes(item.canonical_bytes)
                for item in ledger.records(kind="ResearchSubmission")
                if item.content_id in new_submission_ids
            }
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
        self.assertEqual(set(submissions), new_submission_ids)
        for submission in submissions.values():
            self.assertTrue(new_submission_ids.isdisjoint(submission.dependency_digests))
            self.assertTrue(new_output_ids.isdisjoint(submission.dependency_digests))
            self.assertFalse(submission.authority)
            self.assertIsNone(submission.claim_status)

    def test_replay_is_idempotent_and_changed_output_rejects_before_mutation(self) -> None:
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

    def test_honest_crash_subset_recovers_and_injected_child_record_rejects(self) -> None:
        honest = Path(self.temporary.name) / "honest"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound3Input")[0]

        partial = Path(self.temporary.name) / "partial"
        partial.mkdir()
        with SQLiteLedger(partial / "research.sqlite3") as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
        recovered = self._run_at(partial)
        self.assertEqual(
            recovered.snapshot_digest,
            sha256_digest((partial / "campaign.snapshot.json").read_bytes()),
        )
        with SQLiteLedger(partial / "research.sqlite3") as ledger:
            self.assertEqual(len(ledger.records()), 84)

        contaminated = Path(self.temporary.name) / "contaminated"
        contaminated.mkdir()
        with SQLiteLedger(contaminated / "research.sqlite3") as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
            hostile = canonical_json_bytes(
                {
                    "authority": False,
                    "record_profile": "hostile-extra-record/1",
                    "schema_version": 1,
                }
            )
            ledger.append_record("CampaignActivationRecord", hostile)
            before = tuple((item.kind, item.content_id) for item in ledger.records())
        with self.assertRaisesRegex(RuntimeError, "outside the exact replay topology"):
            self._run_at(contaminated)
        with SQLiteLedger(contaminated / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple((item.kind, item.content_id) for item in ledger.records()), before
            )
        self.assertFalse((contaminated / "content").exists())

    def test_parent_snapshot_routing_and_record_set_corruption_reject_before_write(self) -> None:
        cases: list[tuple[str, str]] = []

        bad_snapshot = Path(self.temporary.name) / "bad-parent-snapshot"
        shutil.copytree(PARENT_WORKSPACE, bad_snapshot)
        snapshot = json.loads((bad_snapshot / "campaign.snapshot.json").read_bytes())
        snapshot["authority"] = True
        (bad_snapshot / "campaign.snapshot.json").write_bytes(
            canonical_json_bytes(snapshot)
        )
        cases.append(("exact reviewed parent snapshot", str(bad_snapshot)))

        bad_routing = Path(self.temporary.name) / "bad-parent-routing"
        shutil.copytree(PARENT_WORKSPACE, bad_routing)
        routing = json.loads((bad_routing / "frontier.routing.json").read_bytes())
        routing["authority"] = True
        (bad_routing / "frontier.routing.json").write_bytes(
            canonical_json_bytes(routing)
        )
        cases.append(("exact reviewed frontier routing plan", str(bad_routing)))

        injected = Path(self.temporary.name) / "injected-parent"
        shutil.copytree(PARENT_WORKSPACE, injected)
        with SQLiteLedger(injected / "research.sqlite3") as ledger:
            ledger.append_record(
                "UniversalResearchInjectedRecord",
                canonical_json_bytes(
                    {
                        "authority": False,
                        "record_profile": "injected-parent-record/1",
                        "schema_version": 1,
                    }
                ),
            )
        cases.append(("exact reviewed topology", str(injected)))

        extra_blob = Path(self.temporary.name) / "extra-parent-blob"
        shutil.copytree(PARENT_WORKSPACE, extra_blob)
        FilesystemStorage(extra_blob / "content").put(b"unreferenced-parent-object")
        cases.append(("blob, graph, or submission inventory drifted", str(extra_blob)))

        for index, (message, parent_text) in enumerate(cases):
            child = Path(self.temporary.name) / f"rejected-child-{index}"
            with self.subTest(message=message):
                with self.assertRaisesRegex(RuntimeError, message):
                    self._run_at(child, parent_workspace=Path(parent_text))
                self.assertFalse((child / "research.sqlite3").exists())
                self.assertFalse((child / "content").exists())
                self.assertFalse((child / "campaign.snapshot.json").exists())

    def test_path_redirects_and_malformed_primary_reject_before_storage_write(self) -> None:
        external = Path(self.temporary.name) / "external"
        external.mkdir()
        redirected_workspace = Path(self.temporary.name) / "redirected-workspace"
        redirected_workspace.mkdir()
        content = redirected_workspace / "content"
        content.mkdir()
        (content / "v1").symlink_to(external, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "CAS path must not be a symlink"):
            self._run_at(redirected_workspace)
        self.assertEqual(tuple(external.iterdir()), ())
        self.assertFalse((redirected_workspace / "research.sqlite3").exists())

        nested_redirect = Path(self.temporary.name) / "nested-redirect"
        namespace = nested_redirect / "content" / "v1" / "objects" / "sha256"
        namespace.mkdir(parents=True)
        (nested_redirect / "content" / "v1" / "quarantine" / "sha256").mkdir(
            parents=True
        )
        shard_target = external / "holding-87"
        shard_target.mkdir()
        (namespace / "87").symlink_to(shard_target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "invalid shard"):
            self._run_at(nested_redirect)
        self.assertFalse((nested_redirect / "research.sqlite3").exists())
        self.assertEqual(tuple(shard_target.iterdir()), ())

        unexpected_blob = Path(self.temporary.name) / "unexpected-child-blob"
        FilesystemStorage(unexpected_blob / "content").put(
            b"unreferenced-round-three-object"
        )
        with self.assertRaisesRegex(RuntimeError, "CAS contains objects outside"):
            self._run_at(unexpected_blob)
        self.assertFalse((unexpected_blob / "research.sqlite3").exists())

        real_safe = self.safe
        redirected_safe = Path(self.temporary.name) / "safe-link.md"
        redirected_safe.symlink_to(real_safe)
        original_safe = self.safe
        self.safe = redirected_safe
        redirected_output_workspace = Path(self.temporary.name) / "redirected-output"
        try:
            with self.assertRaisesRegex(ValueError, "not a bounded regular file"):
                self._run_at(redirected_output_workspace)
        finally:
            self.safe = original_safe
        self.assertFalse((redirected_output_workspace / "research.sqlite3").exists())
        self.assertFalse((redirected_output_workspace / "content").exists())

        self.one_outlier.write_bytes(b"\xff")
        malformed_workspace = Path(self.temporary.name) / "malformed"
        with self.assertRaises(UnicodeDecodeError):
            self._run_at(malformed_workspace)
        self.assertFalse((malformed_workspace / "research.sqlite3").exists())
        self.assertFalse((malformed_workspace / "content").exists())

    def test_output_count_cap_rejects_before_paths_or_workspace_are_read(self) -> None:
        workspace = Path(self.temporary.name) / "too-many-outputs"
        missing = Path(self.temporary.name) / "missing"
        outputs = tuple(
            output_spec(
                missing / f"output-{index}.md",
                "text/markdown; charset=utf-8",
            )
            for index in range(9)
        )
        with self.assertRaisesRegex(ValueError, "require 1..8 outputs"):
            start_universal_spider_research_round3(
                workspace,
                safe_zone_parity_outputs=outputs,
                one_outlier_q_outputs=(
                    output_spec(self.one_outlier, "text/markdown; charset=utf-8"),
                ),
            )
        self.assertFalse(workspace.exists())

    def test_direct_cli_bootstraps_without_pythonpath(self) -> None:
        workspace = Path(self.temporary.name) / "direct-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "run_spider_universal_research_round3.py"),
                "--workspace",
                str(workspace),
                "--safe-zone-primary-output",
                str(self.safe),
                "--one-outlier-q-primary-output",
                str(self.one_outlier),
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
        self.assertEqual(emitted["campaign_id"], ROUND3_CAMPAIGN_ID)
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), 84)


if __name__ == "__main__":
    unittest.main()
