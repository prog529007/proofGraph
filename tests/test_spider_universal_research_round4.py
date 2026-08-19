from __future__ import annotations

from collections import Counter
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
from proofgraph_spider_universal_round2 import ROUTE_TYPE_ORDER, FrontierRoutingPlan
from tools.run_spider_universal_research_round4 import (
    PARENT_BLOB_COUNT,
    PARENT_RECORD_SET_DIGEST,
    PARENT_ROUTING_PLAN_DIGEST,
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    ROUND4_CAMPAIGN_ID,
    ROUND4_DEFAULT_BLOB_COUNT,
    ROUND4_RECORD_COUNT,
    ROUND4_ROUTE_INDEX_ORDER,
    ROUND4_ROUTING_ARTIFACT_KIND,
    ROUND4_SNAPSHOT_PROFILE,
    _cas_inventory,
    _default_endpoint_ten_outputs,
    _default_endpoint_twelve_outputs,
    _default_five_arm_complement_outputs,
    _default_one_outlier_q_outputs,
    _default_residual_cpq_discovery_outputs,
    _default_residual_cpq_formalization_outputs,
    _default_walecki_cuts_outputs,
    output_spec,
    start_universal_spider_research_round4,
)


ROOT = Path(__file__).resolve().parents[1]


class UniversalSpiderResearchRound4Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round4-"
        )
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.output_paths: list[list[Path]] = []
        counts = (3, 3, 1, 3, 3, 1, 3)
        slugs = (
            "q-formal",
            "endpoint-ten",
            "cpq-discovery",
            "cpq-formal",
            "endpoint-twelve",
            "complement",
            "walecki",
        )
        for node_index, (slug, count) in enumerate(zip(slugs, counts, strict=True)):
            paths: list[Path] = []
            for output_index in range(count):
                suffix = ".md" if output_index == 0 else ".lean"
                path = self.root / f"{slug}-{output_index}{suffix}"
                if output_index == 0:
                    payload = (
                        f"# Synthetic {slug}\n\n"
                        f"Authority-inert node {node_index}; not closure.\n"
                    ).encode("utf-8")
                else:
                    payload = (
                        f"-- synthetic retained attachment {slug} {output_index}\n"
                    ).encode("utf-8")
                path.write_bytes(payload)
                paths.append(path)
            self.output_paths.append(paths)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _specs(self) -> tuple[tuple[object, ...], ...]:
        return tuple(
            tuple(
                output_spec(
                    path,
                    "text/markdown; charset=utf-8"
                    if output_index == 0
                    else "text/x-lean; charset=utf-8",
                )
                for output_index, path in enumerate(paths)
            )
            for paths in self.output_paths
        )

    def _run(self):
        return self._run_at(self.workspace)

    def _run_at(
        self,
        workspace: Path,
        *,
        parent_workspace: Path = PARENT_WORKSPACE,
        groups: tuple[tuple[object, ...], ...] | None = None,
    ):
        selected = self._specs() if groups is None else groups
        return start_universal_spider_research_round4(
            workspace,
            one_outlier_q_outputs=selected[0],
            endpoint_ten_outputs=selected[1],
            residual_cpq_discovery_outputs=selected[2],
            residual_cpq_formalization_outputs=selected[3],
            endpoint_twelve_outputs=selected[4],
            five_arm_complement_outputs=selected[5],
            walecki_cuts_outputs=selected[6],
            parent_workspace=parent_workspace,
        )

    @staticmethod
    def _parent_plan() -> FrontierRoutingPlan:
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as ledger:
            record = ledger.records(kind="UniversalResearchFrontierRoutingPlan")[0]
        return FrontierRoutingPlan.from_bytes(record.canonical_bytes)

    @staticmethod
    def _default_groups():
        return (
            _default_one_outlier_q_outputs(),
            _default_endpoint_ten_outputs(),
            _default_residual_cpq_discovery_outputs(),
            _default_residual_cpq_formalization_outputs(),
            _default_endpoint_twelve_outputs(),
            _default_five_arm_complement_outputs(),
            _default_walecki_cuts_outputs(),
        )

    def test_exact_cumulative_successor_route_bindings_and_dependencies(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], ROUND4_CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], ROUND4_SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(
            snapshot["parent_routing_plan_digest"], PARENT_ROUTING_PLAN_DIGEST
        )
        self.assertEqual(
            snapshot["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST
        )
        self.assertEqual(snapshot["parent_ledger_record_count"], 84)
        self.assertEqual(snapshot["parent_cas_object_count"], PARENT_BLOB_COUNT)
        self.assertEqual(snapshot["expected_cumulative_ledger_record_count"], 140)
        self.assertEqual(snapshot["expected_cumulative_cas_object_count"], 58)
        self.assertEqual(snapshot["node_count"], 7)
        self.assertEqual(snapshot["selected_route_count"], 7)
        self.assertEqual(snapshot["selected_route_indexes"], list(ROUND4_ROUTE_INDEX_ORDER))
        self.assertEqual(snapshot["selected_unique_route_indexes"], [4, 5, 6])
        self.assertEqual(snapshot["predecessor_dependency_count"], 10)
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
        expected_routes = tuple(plan.routes[index] for index in ROUND4_ROUTE_INDEX_ORDER)
        self.assertEqual(
            snapshot["selected_route_types"],
            [route.route_type for route in expected_routes],
        )
        self.assertEqual(
            snapshot["selected_route_payload_digests"],
            [route.payload_digest for route in expected_routes],
        )
        rows = snapshot["research_nodes"]
        self.assertEqual([row["node_index"] for row in rows], list(range(7)))
        self.assertEqual([row["route_index"] for row in rows], list(ROUND4_ROUTE_INDEX_ORDER))
        self.assertEqual(
            [row["route_type"] for row in rows],
            [ROUTE_TYPE_ORDER[index] for index in ROUND4_ROUTE_INDEX_ORDER],
        )
        self.assertEqual(
            [
                [(item["node_index"], item["output_indexes"]) for item in row["predecessor_dependencies"]]
                for row in rows
            ],
            [
                [],
                [(0, [0, 1, 2])],
                [],
                [(0, [1]), (2, [0])],
                [(1, [0, 1, 2]), (2, [0]), (3, [0, 1])],
                [(0, [1])],
                [(0, [1]), (1, [1]), (5, [0])],
            ],
        )
        for row in rows:
            for dependency in row["predecessor_dependencies"]:
                predecessor = rows[dependency["node_index"]]
                self.assertEqual(dependency["node_id"], predecessor["node_id"])
                self.assertEqual(
                    dependency["research_submission_digest"],
                    predecessor["research_submission_digest"],
                )
                self.assertEqual(
                    dependency["discovery_artifact_digest"],
                    predecessor["discovery_artifact_digest"],
                )
                self.assertEqual(
                    dependency["output_payload_digests"],
                    [
                        predecessor["output_blob_digests"][index]
                        for index in dependency["output_indexes"]
                    ],
                )
                self.assertTrue(
                    set(dependency["output_payload_digests"]).issubset(
                        row["context_digests"]
                    )
                )

        snapshot_bytes = (self.workspace / "campaign.snapshot.json").read_bytes()
        self.assertEqual(snapshot_bytes, canonical_json_bytes(snapshot))
        self.assertEqual(sha256_digest(snapshot_bytes), result.snapshot_digest)
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as parent_ledger:
            parent_pairs = {
                (record.kind, record.content_id) for record in parent_ledger.records()
            }
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertFalse(ledger.attempts())
            records = ledger.records()
            current_pairs = {(record.kind, record.content_id) for record in records}
            self.assertTrue(parent_pairs < current_pairs)
            self.assertEqual(len(records), ROUND4_RECORD_COUNT)
            counts = Counter(record.kind for record in records)
            self.assertEqual(counts["Artifact"], 24)
            self.assertEqual(counts["Claim"], 3)
            self.assertEqual(counts["EvidenceEdge"], 15)
            for kind in (
                "ResearchNodeEnvelope",
                "ResearchNodeTelemetry",
                "ResearchSubmission",
                "ResearchTranscriptEntry",
                "ResearchWorkerIdentity",
            ):
                self.assertEqual(counts[kind], 15, kind)
            self.assertEqual(counts["ResearchTranscript"], 4)
            self.assertEqual(counts["UniversalResearchRound4Input"], 1)
            self.assertEqual(counts["UniversalResearchRound4Snapshot"], 1)
            replay_record = ledger.records(kind="UniversalResearchRound4Input")[0]
            replay = json.loads(replay_record.canonical_bytes)
            self.assertEqual(replay["round4_configuration"]["route_index_order"], [6, 6, 5, 5, 5, 4, 4])
            self.assertEqual(
                replay["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST
            )
            self.assertEqual(len(replay["nodes"]), 7)
            for replay_row, snapshot_row in zip(replay["nodes"], rows, strict=True):
                for field in (
                    "context_digests",
                    "node_id",
                    "node_index",
                    "output_payload_digests",
                    "predecessor_dependencies",
                    "route_index",
                    "route_payload_digest",
                    "route_selection_digest",
                    "route_type",
                ):
                    snapshot_field = (
                        "output_blob_digests"
                        if field == "output_payload_digests"
                        else field
                    )
                    self.assertEqual(replay_row[field], snapshot_row[snapshot_field])
            for forbidden in (
                "AttemptRecord",
                "CampaignActivationRecord",
                "ClaimStatusRecord",
                "ClosureRecord",
                "ProofReceipt",
                "SuccessorClassificationRecord",
                "ValidationRecord",
            ):
                self.assertFalse(ledger.records(kind=forbidden), forbidden)

            artifacts = tuple(
                Artifact.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="Artifact")
            )
            routing = tuple(
                artifact
                for artifact in artifacts
                if artifact.kind == ROUND4_ROUTING_ARTIFACT_KIND
            )
            # The cumulative ledger retains round three's routing Artifact and
            # adds the round-four import Artifact with fresh campaign provenance.
            self.assertEqual(len(routing), 2)
            current_routing = tuple(
                artifact
                for artifact in routing
                if artifact.artifact_digest
                == snapshot["parent_routing_plan_artifact_digest"]
            )
            self.assertEqual(len(current_routing), 1)
            self.assertEqual(
                current_routing[0].payload_digest, PARENT_ROUTING_PLAN_DIGEST
            )

        inventory = _cas_inventory(self.workspace, label="round-four test")
        self.assertEqual(len(inventory), 58)
        self.assertIn(PARENT_SNAPSHOT_DIGEST, inventory)
        self.assertIn(PARENT_ROUTING_PLAN_DIGEST, inventory)
        for paths, row in zip(self.output_paths, rows, strict=True):
            self.assertEqual(
                row["output_blob_digests"],
                [sha256_digest(path.read_bytes()) for path in paths],
            )

    def test_default_frozen_reports_lean_audits_and_exact_58_object_cas(self) -> None:
        groups = self._default_groups()
        expected = (
            (
                (5132, "sha256:d2c596e630ae5bcb9082c3983564b7a523469c5830ef94951de85be390456dce"),
                (34513, "sha256:959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203"),
                (2698, "sha256:bdd5b98f41ead9a9661cc5798cf7d7e96fe1a950cfd7277488364e5775fa0619"),
            ),
            (
                (8557, "sha256:b54797af2c73a4e997d990f3932d478032f2caabdaa6ba2ce92514e6c275d504"),
                (47721, "sha256:f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab"),
                (2154, "sha256:5c1f81634fa6d674260401328efefaeb00a416b6abf02aa46bfa67f5244e9882"),
            ),
            ((14378, "sha256:0c1ead576f49ca27fac050717518fe1dac099aed11f3811fb2834422f450a282"),),
            (
                (6866, "sha256:f784c4852a92d25c87a7ed2d56bbbd1cec9bfcafd74d8430668ef70c340e4d12"),
                (44051, "sha256:af86a98d1ba6f1881c9277213526ac059b34c3a8d25990a956c13af44abdb745"),
                (2009, "sha256:3296e3f788373852a644a449ceabc118588d118e88d647918b6a796053299e23"),
            ),
            (
                (9252, "sha256:78ceae0ab152f0d6a70c2bfc21f642cf294028845326a4339ba23d80afe44345"),
                (51705, "sha256:2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119"),
                (2118, "sha256:3b3c1c8679a691697230615b12b25d90a195f61f662aa95ca1659be8795532b3"),
            ),
            ((18326, "sha256:2007e20aa48f83a7e32750acc6ecd7dc7c7842a52582249c3c3940cf21a4f928"),),
            (
                (8359, "sha256:2c6f6a761891e8c9c52f3c334fa5581a96f571513d307e2de4e31c87dd5052b1"),
                (59527, "sha256:8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084"),
                (1245, "sha256:adcc01055b0f1a36cd07e4b95ab90a51fab8b5e4fd5b98c8e102fe7e4fc58797"),
            ),
        )
        self.assertEqual(sum(len(group) for group in groups), 17)
        for group, identities in zip(groups, expected, strict=True):
            for spec, (size, digest) in zip(group, identities, strict=True):
                payload = spec.path.read_bytes()
                self.assertEqual(len(payload), size, spec.path)
                self.assertEqual(sha256_digest(payload), digest, spec.path)
                self.assertEqual(spec.expected_size, size)
                self.assertEqual(spec.expected_digest, digest)

        default_workspace = self.root / "default-frozen"
        result = self._run_at(default_workspace, groups=groups)
        self.assertEqual(
            result.snapshot["expected_cumulative_cas_object_count"],
            ROUND4_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            len(_cas_inventory(default_workspace, label="round-four default test")),
            ROUND4_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            [
                digest
                for row in result.snapshot["research_nodes"]
                for digest in row["output_blob_digests"]
            ],
            [identity[1] for group in expected for identity in group],
        )

    def test_new_edges_are_nonclosing_and_outputs_are_authority_inert(self) -> None:
        result = self._run()
        rows = result.snapshot["research_nodes"]
        new_submission_ids = {row["research_submission_digest"] for row in rows}
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            claims = tuple(
                Claim.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="Claim")
            )
            edges = tuple(
                EvidenceEdge.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="EvidenceEdge")
            )
            submissions = {
                record.content_id: ResearchSubmission.from_bytes(record.canonical_bytes)
                for record in ledger.records(kind="ResearchSubmission")
                if record.content_id in new_submission_ids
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
        for row in rows:
            submission = submissions[row["research_submission_digest"]]
            self.assertFalse(submission.authority)
            self.assertIsNone(submission.claim_status)
            self.assertEqual(
                submission.dependency_digests,
                tuple(row["context_digests"]),
            )

    def test_replay_is_idempotent_and_changed_output_rejects_before_mutation(self) -> None:
        first = self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            before = tuple((record.kind, record.content_id) for record in ledger.records())
        before_inventory = _cas_inventory(self.workspace, label="round-four before")
        second = self._run()
        self.assertEqual(second.snapshot_digest, first.snapshot_digest)

        changed = self.output_paths[2][0]
        changed.write_bytes(changed.read_bytes() + b"changed\n")
        with self.assertRaisesRegex(RuntimeError, "snapshot differs"):
            self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple((record.kind, record.content_id) for record in ledger.records()),
                before,
            )
        self.assertEqual(
            _cas_inventory(self.workspace, label="round-four after"), before_inventory
        )

    def test_honest_prefix_recovers_and_injected_authority_record_rejects_prewrite(self) -> None:
        honest = self.root / "honest"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound4Input")[0]

        partial = self.root / "partial"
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
            self.assertEqual(len(ledger.records()), ROUND4_RECORD_COUNT)

        contaminated = self.root / "contaminated"
        contaminated.mkdir()
        hostile = canonical_json_bytes(
            {
                "authority": True,
                "record_profile": "hostile-activation/1",
                "schema_version": 1,
            }
        )
        with SQLiteLedger(contaminated / "research.sqlite3") as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
            ledger.append_record("CampaignActivationRecord", hostile)
            before = tuple((record.kind, record.content_id) for record in ledger.records())
        with self.assertRaisesRegex(RuntimeError, "outside the exact replay topology"):
            self._run_at(contaminated)
        with SQLiteLedger(contaminated / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple((record.kind, record.content_id) for record in ledger.records()),
                before,
            )
        self.assertFalse((contaminated / "content").exists())
        self.assertFalse((contaminated / "campaign.snapshot.json").exists())

    def test_parent_snapshot_record_blob_and_recursive_cas_corruption_reject_prewrite(self) -> None:
        cases: list[tuple[str, Path]] = []

        bad_snapshot = self.root / "bad-parent-snapshot"
        shutil.copytree(PARENT_WORKSPACE, bad_snapshot)
        snapshot = json.loads((bad_snapshot / "campaign.snapshot.json").read_bytes())
        snapshot["authority"] = True
        (bad_snapshot / "campaign.snapshot.json").write_bytes(
            canonical_json_bytes(snapshot)
        )
        cases.append(("exact reviewed parent snapshot", bad_snapshot))

        injected = self.root / "injected-parent"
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
        cases.append(("exact reviewed topology", injected))

        extra_blob = self.root / "extra-parent-blob"
        shutil.copytree(PARENT_WORKSPACE, extra_blob)
        FilesystemStorage(extra_blob / "content").put(b"unreferenced-parent-object")
        cases.append(("blob, graph, or submission inventory drifted", extra_blob))

        external = self.root / "external-parent-cas"
        external.mkdir()
        redirected = self.root / "redirected-parent-shard"
        shutil.copytree(PARENT_WORKSPACE, redirected)
        namespace = redirected / "content" / "v1" / "objects" / "sha256"
        shard = next(path for path in namespace.iterdir() if path.is_dir())
        shard_name = shard.name
        shutil.rmtree(shard)
        target = external / shard_name
        target.mkdir()
        (namespace / shard_name).symlink_to(target, target_is_directory=True)
        cases.append(("invalid shard", redirected))

        for index, (message, parent_workspace) in enumerate(cases):
            child = self.root / f"rejected-child-{index}"
            with self.subTest(message=message):
                with self.assertRaisesRegex((RuntimeError, ValueError), message):
                    self._run_at(child, parent_workspace=parent_workspace)
                self.assertFalse((child / "research.sqlite3").exists())
                self.assertFalse((child / "content").exists())
                self.assertFalse((child / "campaign.snapshot.json").exists())

    def test_child_cas_redirect_extra_blob_staging_and_special_entries_reject_prewrite(self) -> None:
        external = self.root / "external"
        external.mkdir()

        redirected = self.root / "redirected-child"
        namespace = redirected / "content" / "v1" / "objects" / "sha256"
        namespace.mkdir(parents=True)
        (redirected / "content" / "v1" / "quarantine" / "sha256").mkdir(
            parents=True
        )
        target = external / "aa"
        target.mkdir()
        (namespace / "aa").symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "invalid shard"):
            self._run_at(redirected)
        self.assertFalse((redirected / "research.sqlite3").exists())
        self.assertEqual(tuple(target.iterdir()), ())

        unexpected = self.root / "unexpected-child-blob"
        FilesystemStorage(unexpected / "content").put(b"unreferenced-round-four-object")
        with self.assertRaisesRegex(RuntimeError, "CAS contains objects outside"):
            self._run_at(unexpected)
        self.assertFalse((unexpected / "research.sqlite3").exists())

        staging = self.root / "staging-entry"
        staging_namespace = staging / "content" / "v1" / "objects" / "sha256"
        staging_namespace.mkdir(parents=True)
        (staging / "content" / "v1" / "quarantine" / "sha256").mkdir(
            parents=True
        )
        (staging_namespace / ".staging").mkdir()
        with self.assertRaisesRegex(ValueError, "invalid shard"):
            self._run_at(staging)
        self.assertFalse((staging / "research.sqlite3").exists())

        special = self.root / "special-entry"
        special_namespace = special / "content" / "v1" / "objects" / "sha256"
        shard = special_namespace / "ab"
        shard.mkdir(parents=True)
        (special / "content" / "v1" / "quarantine" / "sha256").mkdir(
            parents=True
        )
        os.mkfifo(shard / ("0" * 62))
        with self.assertRaisesRegex(ValueError, "invalid object"):
            self._run_at(special)
        self.assertFalse((special / "research.sqlite3").exists())

    def test_output_redirect_malformed_and_byte_cap_reject_before_storage_write(self) -> None:
        redirected_output = self.root / "redirected-output.md"
        redirected_output.symlink_to(self.output_paths[0][0])
        groups = list(self._specs())
        groups[0] = (
            output_spec(redirected_output, "text/markdown; charset=utf-8"),
            *groups[0][1:],
        )
        workspace = self.root / "redirected-output-workspace"
        with self.assertRaisesRegex(ValueError, "not a bounded regular file"):
            self._run_at(workspace, groups=tuple(groups))
        self.assertFalse((workspace / "research.sqlite3").exists())
        self.assertFalse((workspace / "content").exists())

        self.output_paths[5][0].write_bytes(b"\xff")
        malformed = self.root / "malformed"
        with self.assertRaises(UnicodeDecodeError):
            self._run_at(malformed)
        self.assertFalse((malformed / "research.sqlite3").exists())
        self.assertFalse((malformed / "content").exists())

        self.output_paths[5][0].write_bytes(b"# restored\n")
        oversized = self.root / "oversized.md"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        groups = list(self._specs())
        groups[2] = (output_spec(oversized, "text/markdown; charset=utf-8"),)
        too_large = self.root / "too-large"
        with self.assertRaisesRegex(ValueError, "not a bounded regular file"):
            self._run_at(too_large, groups=tuple(groups))
        self.assertFalse((too_large / "research.sqlite3").exists())
        self.assertFalse((too_large / "content").exists())

    def test_output_count_cap_rejects_before_paths_parent_or_workspace_are_read(self) -> None:
        workspace = self.root / "too-many-outputs"
        missing = self.root / "missing"
        groups = list(self._specs())
        groups[0] = tuple(
            output_spec(
                missing / f"output-{index}.md",
                "text/markdown; charset=utf-8",
            )
            for index in range(9)
        )
        with self.assertRaisesRegex(ValueError, "require 1..8 outputs"):
            self._run_at(
                workspace,
                parent_workspace=missing / "missing-parent",
                groups=tuple(groups),
            )
        self.assertFalse(workspace.exists())

    def test_direct_cli_bootstraps_without_pythonpath_into_temp_only(self) -> None:
        workspace = self.root / "direct-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "run_spider_universal_research_round4.py"),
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
        self.assertEqual(emitted["campaign_id"], ROUND4_CAMPAIGN_ID)
        self.assertEqual(emitted["selected_route_indexes"], [6, 6, 5, 5, 5, 4, 4])
        self.assertEqual(emitted["expected_cumulative_cas_object_count"], 58)
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND4_RECORD_COUNT)


if __name__ == "__main__":
    unittest.main()
