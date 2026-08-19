from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import shutil
import stat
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
from tools.run_spider_universal_research_round6 import (
    PARENT_BLOB_COUNT,
    PARENT_RECORD_SET_DIGEST,
    PARENT_ROUTING_PLAN_DIGEST,
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    ROUND6_CAMPAIGN_ID,
    ROUND6_DEFAULT_BLOB_COUNT,
    ROUND6_RECORD_COUNT,
    ROUND6_ROUTE_INDEX_ORDER,
    ROUND6_ROUTING_ARTIFACT_KIND,
    ROUND6_SNAPSHOT_PROFILE,
    _cas_inventory,
    _default_interior_endpoint_outputs,
    _default_literature_outputs,
    _default_recurrence_discovery_outputs,
    _default_topfive_formalization_outputs,
    _default_zipper_formalization_outputs,
    output_spec,
    start_universal_spider_research_round6,
)


ROOT = Path(__file__).resolve().parents[1]


def _tree_fingerprint(root: Path):
    if not root.exists() and not root.is_symlink():
        return ("missing",)
    paths = (root, *sorted(root.rglob("*"), key=lambda item: str(item)))
    rows = []
    for path in paths:
        metadata = path.lstat()
        relative = "." if path == root else str(path.relative_to(root))
        if stat.S_ISLNK(metadata.st_mode):
            identity = ("symlink", os.readlink(path))
        elif stat.S_ISREG(metadata.st_mode):
            identity = ("file", metadata.st_size, sha256_digest(path.read_bytes()))
        elif stat.S_ISDIR(metadata.st_mode):
            identity = ("directory",)
        else:
            identity = ("special", metadata.st_mode, metadata.st_size)
        rows.append((relative, identity))
    return tuple(rows)


class UniversalSpiderResearchRound6Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round6-"
        )
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        counts = (3, 1, 3, 1, 3)
        slugs = (
            "topfive-formalization",
            "recurrence-discovery",
            "zipper-formalization",
            "literature-audit",
            "interior-endpoint-formalization",
        )
        self.output_paths: list[list[Path]] = []
        for node_index, (slug, count) in enumerate(zip(slugs, counts, strict=True)):
            paths: list[Path] = []
            for output_index in range(count):
                suffix = ".md" if output_index == 0 else ".lean"
                path = self.root / f"{slug}-{output_index}{suffix}"
                if output_index == 0:
                    payload = (
                        f"# Synthetic {slug}\n\n"
                        f"Authority-inert round-six node {node_index}.\n"
                    ).encode()
                else:
                    payload = (
                        f"-- synthetic attachment {slug} {output_index}\n"
                    ).encode()
                path.write_bytes(payload)
                paths.append(path)
            self.output_paths.append(paths)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _specs(self):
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

    @staticmethod
    def _default_groups():
        return (
            _default_topfive_formalization_outputs(),
            _default_recurrence_discovery_outputs(),
            _default_zipper_formalization_outputs(),
            _default_literature_outputs(),
            _default_interior_endpoint_outputs(),
        )

    def _run(self):
        return self._run_at(self.workspace)

    def _run_at(
        self,
        workspace: Path,
        *,
        parent_workspace: Path = PARENT_WORKSPACE,
        groups=None,
    ):
        selected = self._specs() if groups is None else groups
        return start_universal_spider_research_round6(
            workspace,
            topfive_formalization_outputs=selected[0],
            recurrence_discovery_outputs=selected[1],
            zipper_formalization_outputs=selected[2],
            literature_outputs=selected[3],
            interior_endpoint_outputs=selected[4],
            parent_workspace=parent_workspace,
        )

    @staticmethod
    def _parent_plan() -> FrontierRoutingPlan:
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as ledger:
            record = ledger.records(kind="UniversalResearchFrontierRoutingPlan")[0]
        return FrontierRoutingPlan.from_bytes(record.canonical_bytes)

    @staticmethod
    def _parent_snapshot() -> dict[str, object]:
        return json.loads((PARENT_WORKSPACE / "campaign.snapshot.json").read_bytes())

    def test_exact_cumulative_topology_routes_and_current_predecessors(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], ROUND6_CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], ROUND6_SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(snapshot["parent_routing_plan_digest"], PARENT_ROUTING_PLAN_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_count"], 182)
        self.assertEqual(snapshot["parent_cas_object_count"], PARENT_BLOB_COUNT)
        self.assertEqual(snapshot["expected_cumulative_ledger_record_count"], 224)
        self.assertEqual(snapshot["expected_cumulative_cas_object_count"], 92)
        self.assertEqual(snapshot["node_count"], 5)
        self.assertEqual(snapshot["selected_route_count"], 5)
        self.assertEqual(snapshot["selected_route_indexes"], list(ROUND6_ROUTE_INDEX_ORDER))
        self.assertEqual(snapshot["selected_unique_route_indexes"], [4, 5])
        self.assertEqual(snapshot["predecessor_dependency_count"], 4)
        self.assertEqual(snapshot["inherited_parent_dependency_count"], 6)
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
        expected_routes = tuple(plan.routes[index] for index in ROUND6_ROUTE_INDEX_ORDER)
        self.assertEqual(
            snapshot["selected_route_types"],
            [route.route_type for route in expected_routes],
        )
        self.assertEqual(
            snapshot["selected_route_payload_digests"],
            [route.payload_digest for route in expected_routes],
        )
        rows = snapshot["research_nodes"]
        self.assertEqual([row["node_index"] for row in rows], list(range(5)))
        self.assertEqual([row["route_index"] for row in rows], [4, 4, 4, 4, 5])
        self.assertEqual(
            [row["route_type"] for row in rows],
            [ROUTE_TYPE_ORDER[index] for index in ROUND6_ROUTE_INDEX_ORDER],
        )
        self.assertEqual(
            [
                [(item["node_index"], item["output_indexes"]) for item in row["predecessor_dependencies"]]
                for row in rows
            ],
            [
                [],
                [(0, [0, 1, 2])],
                [(0, [0, 1, 2]), (1, [0])],
                [(0, [0, 1])],
                [],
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
                expected_outputs = [
                    predecessor["output_blob_digests"][index]
                    for index in dependency["output_indexes"]
                ]
                self.assertEqual(dependency["output_payload_digests"], expected_outputs)
                self.assertTrue(set(expected_outputs).issubset(row["context_digests"]))
        common_lean_contexts = {
            "sha256:6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1",
            "sha256:398a0a48101de98d0902f273e06e363d120ffdd2bb1dc4ff6ff33d55f405189a",
            "sha256:959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203",
            "sha256:8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084",
        }
        static_contexts = (
            common_lean_contexts,
            set(),
            common_lean_contexts
            | {
                "sha256:eff2ba41541d6a82f74fa3b2953ac881296d93650506aaea2fefe99396274526"
            },
            {
                "sha256:9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8"
            },
            {
                "sha256:f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab",
                "sha256:2b92dd6e27b6ae93e4fb23fabcd1b6b10e11e413c76bb20098d0141f49859119",
            },
        )
        for row, required in zip(rows, static_contexts, strict=True):
            self.assertTrue(required.issubset(row["context_digests"]))
        self.assertTrue(
            set(rows[0]["output_blob_digests"]).isdisjoint(rows[4]["context_digests"])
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
            self.assertEqual(len(records), ROUND6_RECORD_COUNT)
            counts = Counter(record.kind for record in records)
            self.assertEqual(counts["Artifact"], 38)
            self.assertEqual(counts["Claim"], 3)
            self.assertEqual(counts["EvidenceEdge"], 25)
            for kind in (
                "ResearchNodeEnvelope",
                "ResearchNodeTelemetry",
                "ResearchSubmission",
                "ResearchTranscriptEntry",
                "ResearchWorkerIdentity",
            ):
                self.assertEqual(counts[kind], 25, kind)
            self.assertEqual(counts["ResearchTranscript"], 6)
            self.assertEqual(counts["UniversalResearchRound6Input"], 1)
            self.assertEqual(counts["UniversalResearchRound6Snapshot"], 1)
            replay_record = ledger.records(kind="UniversalResearchRound6Input")[0]
            replay = json.loads(replay_record.canonical_bytes)
            self.assertEqual(replay["round6_configuration"]["route_index_order"], [4, 4, 4, 4, 5])
            self.assertEqual(
                replay["round6_runner_implementation_digest"],
                sha256_digest(
                    (ROOT / "tools" / "run_spider_universal_research_round6.py").read_bytes()
                ),
            )
            self.assertEqual(
                replay["round6_configuration"],
                {
                    "all_output_byte_cap": 16 * 1024 * 1024,
                    "node_output_blob_cap": 8,
                    "node_output_byte_cap": 4 * 1024 * 1024,
                    "output_blob_byte_cap": 1024 * 1024,
                    "route_index_order": [4, 4, 4, 4, 5],
                },
            )
            self.assertEqual(replay["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST)
            self.assertEqual(len(replay["nodes"]), 5)
            for replay_row, snapshot_row in zip(replay["nodes"], rows, strict=True):
                for field in (
                    "context_digests",
                    "inherited_parent_dependencies",
                    "node_id",
                    "node_index",
                    "predecessor_dependencies",
                    "route_index",
                    "route_payload_digest",
                    "route_selection_digest",
                    "route_type",
                ):
                    self.assertEqual(replay_row[field], snapshot_row[field])
                self.assertEqual(
                    replay_row["output_payload_digests"],
                    snapshot_row["output_blob_digests"],
                )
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
                item for item in artifacts if item.kind == ROUND6_ROUTING_ARTIFACT_KIND
            )
            self.assertEqual(len(routing), 4)
            current = tuple(
                item
                for item in routing
                if item.artifact_digest == snapshot["parent_routing_plan_artifact_digest"]
            )
            self.assertEqual(len(current), 1)
            self.assertEqual(current[0].payload_digest, PARENT_ROUTING_PLAN_DIGEST)

        inventory = _cas_inventory(self.workspace, label="round-six test")
        self.assertEqual(len(inventory), 92)
        self.assertIn(PARENT_SNAPSHOT_DIGEST, inventory)
        self.assertIn(PARENT_ROUTING_PLAN_DIGEST, inventory)

    def test_inherited_round5_output_submission_and_artifact_identities(self) -> None:
        result = self._run()
        parent = self._parent_snapshot()
        parent_rows = parent["research_nodes"]
        rows = result.snapshot["research_nodes"]
        expected_parent_indexes = [[4], [4], [3], [4], [1, 3]]
        self.assertEqual(
            [[item["parent_node_index"] for item in row["inherited_parent_dependencies"]] for row in rows],
            expected_parent_indexes,
        )
        self.assertEqual(
            [
                [item["output_indexes"] for item in row["inherited_parent_dependencies"]]
                for row in rows
            ],
            [[[0]], [[0]], [[1]], [[0]], [[1], [1]]],
        )
        for row in rows:
            for dependency in row["inherited_parent_dependencies"]:
                parent_row = parent_rows[dependency["parent_node_index"]]
                self.assertEqual(dependency["node_id"], parent_row["node_id"])
                self.assertEqual(
                    dependency["research_submission_digest"],
                    parent_row["research_submission_digest"],
                )
                self.assertEqual(
                    dependency["discovery_artifact_digest"],
                    parent_row["discovery_artifact_digest"],
                )
                expected_outputs = [
                    parent_row["output_blob_digests"][index]
                    for index in dependency["output_indexes"]
                ]
                self.assertEqual(dependency["output_payload_digests"], expected_outputs)
                self.assertTrue(set(expected_outputs).issubset(row["context_digests"]))

        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            artifact_records = {
                record.content_id: Artifact.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="Artifact")
            }
        for row in rows:
            artifact = artifact_records[row["discovery_artifact_digest"]]
            expected_parent_artifacts = {
                item["discovery_artifact_digest"]
                for item in row["inherited_parent_dependencies"]
            } | {
                item["discovery_artifact_digest"]
                for item in row["predecessor_dependencies"]
            }
            self.assertTrue(expected_parent_artifacts.issubset(artifact.parent_artifact_digests))

    def test_default_frozen_eleven_attachments_and_exact_92_object_cas(self) -> None:
        groups = self._default_groups()
        expected = (
            (
                (6876, "sha256:2f19042913f2ffc9c81f20f502c7f900aa4f10a1f7452031fc6d8afa80e4e82e"),
                (16044, "sha256:6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224"),
                (2075, "sha256:cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20"),
            ),
            ((15481, "sha256:a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7"),),
            (
                (7695, "sha256:ad6fdd20f42029d5e6127a22258b67b282d6925a572b2595cd8b1005eed2c966"),
                (58294, "sha256:8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067"),
                (2685, "sha256:3cd2f186c0934ea8be8e8e9d4733127f9ee3b83c9330899f673ef7dea4a87ef3"),
            ),
            ((14963, "sha256:1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8"),),
            (
                (5001, "sha256:45c9ed9a10546fca29c7a9cd5be86293313d9b9d5dd7d5ae2f2c12d18a8471e7"),
                (23210, "sha256:ae514e32250eed39eec86867c0cd015668d784ab725a1006d062a58193784b62"),
                (2173, "sha256:be7d8a55bc20934e2eb0955a56c91ca05875cec5620da11210244a6d1a7c07a5"),
            ),
        )
        self.assertEqual(sum(len(group) for group in groups), 11)
        for group, identities in zip(groups, expected, strict=True):
            for spec, (size, digest) in zip(group, identities, strict=True):
                payload = spec.path.read_bytes()
                self.assertEqual(len(payload), size, spec.path)
                self.assertEqual(sha256_digest(payload), digest, spec.path)
                self.assertEqual(spec.expected_size, size)
                self.assertEqual(spec.expected_digest, digest)

        workspace = self.root / "default-frozen"
        result = self._run_at(workspace, groups=groups)
        self.assertEqual(
            result.snapshot["expected_cumulative_cas_object_count"],
            ROUND6_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            len(_cas_inventory(workspace, label="round-six default test")),
            ROUND6_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            [digest for row in result.snapshot["research_nodes"] for digest in row["output_blob_digests"]],
            [identity[1] for group in expected for identity in group],
        )

    def test_new_edges_are_nonclosing_and_submissions_remain_inert(self) -> None:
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
            self.assertEqual(submission.dependency_digests, tuple(row["context_digests"]))

    def test_replay_idempotence_and_changed_output_reject_without_mutation(self) -> None:
        first = self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            before = tuple((record.kind, record.content_id) for record in ledger.records())
        before_inventory = _cas_inventory(self.workspace, label="round-six before")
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
        self.assertEqual(_cas_inventory(self.workspace, label="round-six after"), before_inventory)

    def test_honest_ledger_and_cas_prefixes_recover(self) -> None:
        honest = self.root / "honest"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound6Input")[0]

        partial = self.root / "partial-ledger"
        partial.mkdir()
        with SQLiteLedger(partial / "research.sqlite3") as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
        recovered = self._run_at(partial)
        self.assertEqual(recovered.snapshot_digest, sha256_digest((partial / "campaign.snapshot.json").read_bytes()))
        with SQLiteLedger(partial / "research.sqlite3") as ledger:
            self.assertEqual(len(ledger.records()), ROUND6_RECORD_COUNT)

        cas_prefix = self.root / "partial-cas"
        first_payload = self.output_paths[0][0].read_bytes()
        FilesystemStorage(cas_prefix / "content").put(first_payload)
        recovered_cas = self._run_at(cas_prefix)
        self.assertEqual(recovered_cas.snapshot["expected_cumulative_cas_object_count"], 92)
        self.assertEqual(len(_cas_inventory(cas_prefix, label="recovered cas")), 92)

    def test_injected_authority_record_and_malformed_child_ledger_reject_prewrite(self) -> None:
        honest = self.root / "honest-input"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound6Input")[0]

        contaminated = self.root / "contaminated"
        contaminated.mkdir()
        hostile = canonical_json_bytes(
            {"authority": True, "record_profile": "hostile-activation/1", "schema_version": 1}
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
            self.assertEqual(tuple((record.kind, record.content_id) for record in ledger.records()), before)
        self.assertFalse((contaminated / "content").exists())

        malformed = self.root / "malformed-ledger"
        malformed.mkdir()
        (malformed / "research.sqlite3").write_bytes(b"not sqlite")
        with self.assertRaisesRegex(RuntimeError, "cannot be read safely"):
            self._run_at(malformed)
        self.assertFalse((malformed / "content").exists())
        self.assertFalse((malformed / "campaign.snapshot.json").exists())

    def test_parent_snapshot_record_blob_missing_and_recursive_redirect_reject_prewrite(self) -> None:
        cases: list[tuple[str, Path]] = []
        bad_snapshot = self.root / "bad-parent-snapshot"
        shutil.copytree(PARENT_WORKSPACE, bad_snapshot)
        snapshot = json.loads((bad_snapshot / "campaign.snapshot.json").read_bytes())
        snapshot["authority"] = True
        (bad_snapshot / "campaign.snapshot.json").write_bytes(canonical_json_bytes(snapshot))
        cases.append(("exact reviewed parent snapshot", bad_snapshot))

        injected = self.root / "injected-parent"
        shutil.copytree(PARENT_WORKSPACE, injected)
        with SQLiteLedger(injected / "research.sqlite3") as ledger:
            ledger.append_record(
                "UniversalResearchInjectedRecord",
                canonical_json_bytes(
                    {"authority": False, "record_profile": "injected-parent/1", "schema_version": 1}
                ),
            )
        cases.append(("exact reviewed topology", injected))

        extra_blob = self.root / "extra-parent-blob"
        shutil.copytree(PARENT_WORKSPACE, extra_blob)
        FilesystemStorage(extra_blob / "content").put(b"unreferenced-parent-object")
        cases.append(("blob, graph, or submission inventory drifted", extra_blob))

        missing_blob = self.root / "missing-parent-blob"
        shutil.copytree(PARENT_WORKSPACE, missing_blob)
        namespace = missing_blob / "content" / "v1" / "objects" / "sha256"
        shard = next(path for path in namespace.iterdir() if path.is_dir())
        victim = next(path for path in shard.iterdir() if path.is_file())
        victim.unlink()
        cases.append(("lacks retained bytes", missing_blob))

        external = self.root / "external-parent"
        external.mkdir()
        redirected = self.root / "redirected-parent"
        shutil.copytree(PARENT_WORKSPACE, redirected)
        redirected_namespace = redirected / "content" / "v1" / "objects" / "sha256"
        redirected_shard = next(path for path in redirected_namespace.iterdir() if path.is_dir())
        shard_name = redirected_shard.name
        shutil.rmtree(redirected_shard)
        target = external / shard_name
        target.mkdir()
        (redirected_namespace / shard_name).symlink_to(target, target_is_directory=True)
        cases.append(("invalid shard", redirected))

        for index, (message, parent_workspace) in enumerate(cases):
            child = self.root / f"rejected-child-{index}"
            with self.subTest(message=message):
                with self.assertRaisesRegex((RuntimeError, ValueError), message):
                    self._run_at(child, parent_workspace=parent_workspace)
                self.assertFalse((child / "research.sqlite3").exists())
                self.assertFalse((child / "content").exists())
                self.assertFalse((child / "campaign.snapshot.json").exists())

    def test_missing_symlink_and_nonregular_parent_ledger_leave_parent_and_child_unchanged(self) -> None:
        cases: list[tuple[str, Path, tuple[Path, ...]]] = []

        missing = self.root / "parent-ledger-missing"
        shutil.copytree(PARENT_WORKSPACE, missing)
        (missing / "research.sqlite3").unlink()
        cases.append(("missing", missing, ()))

        symlinked = self.root / "parent-ledger-symlink"
        shutil.copytree(PARENT_WORKSPACE, symlinked)
        external_ledger = self.root / "external-parent-ledger.sqlite3"
        (symlinked / "research.sqlite3").replace(external_ledger)
        (symlinked / "research.sqlite3").symlink_to(external_ledger)
        cases.append(("symlink", symlinked, (external_ledger,)))

        nonregular = self.root / "parent-ledger-directory"
        shutil.copytree(PARENT_WORKSPACE, nonregular)
        (nonregular / "research.sqlite3").unlink()
        (nonregular / "research.sqlite3").mkdir()
        cases.append(("nonregular", nonregular, ()))

        for index, (label, parent, external_paths) in enumerate(cases):
            child = self.root / f"bad-parent-ledger-child-{index}"
            parent_before = _tree_fingerprint(parent)
            external_before = tuple(
                (path, path.read_bytes()) for path in external_paths
            )
            child_before = _tree_fingerprint(child)
            with self.subTest(label=label):
                with self.assertRaisesRegex(
                    ValueError,
                    "parent ledger must be an existing regular non-symlink file",
                ):
                    self._run_at(child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(parent), parent_before)
                self.assertEqual(_tree_fingerprint(child), child_before)
                self.assertFalse(child.exists())
                for path, payload in external_before:
                    self.assertEqual(path.read_bytes(), payload)

    def test_child_cas_redirect_extra_staging_and_special_entries_reject_prewrite(self) -> None:
        external = self.root / "external"
        external.mkdir()
        redirected = self.root / "redirected-child"
        namespace = redirected / "content" / "v1" / "objects" / "sha256"
        namespace.mkdir(parents=True)
        (redirected / "content" / "v1" / "quarantine" / "sha256").mkdir(parents=True)
        target = external / "aa"
        target.mkdir()
        (namespace / "aa").symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "invalid shard"):
            self._run_at(redirected)
        self.assertFalse((redirected / "research.sqlite3").exists())

        unexpected = self.root / "unexpected-child-blob"
        FilesystemStorage(unexpected / "content").put(b"unreferenced-round-six-object")
        with self.assertRaisesRegex(RuntimeError, "CAS contains objects outside"):
            self._run_at(unexpected)
        self.assertFalse((unexpected / "research.sqlite3").exists())

        staging = self.root / "staging-entry"
        staging_namespace = staging / "content" / "v1" / "objects" / "sha256"
        staging_namespace.mkdir(parents=True)
        (staging / "content" / "v1" / "quarantine" / "sha256").mkdir(parents=True)
        (staging_namespace / ".staging").mkdir()
        with self.assertRaisesRegex(ValueError, "invalid shard"):
            self._run_at(staging)
        self.assertFalse((staging / "research.sqlite3").exists())

        special = self.root / "special-entry"
        special_shard = special / "content" / "v1" / "objects" / "sha256" / "ab"
        special_shard.mkdir(parents=True)
        (special / "content" / "v1" / "quarantine" / "sha256").mkdir(parents=True)
        os.mkfifo(special_shard / ("0" * 62))
        with self.assertRaisesRegex(ValueError, "invalid object"):
            self._run_at(special)
        self.assertFalse((special / "research.sqlite3").exists())

    def test_output_missing_redirect_malformed_and_oversized_raise_bounded_errors(self) -> None:
        groups = list(self._specs())
        missing = self.root / "missing-output.md"
        groups[0] = (
            output_spec(missing, "text/markdown; charset=utf-8"),
            *groups[0][1:],
        )
        workspace = self.root / "missing-output-workspace"
        with self.assertRaisesRegex(ValueError, "cannot be read safely"):
            self._run_at(workspace, groups=tuple(groups))
        self.assertFalse((workspace / "research.sqlite3").exists())
        self.assertFalse((workspace / "content").exists())

        redirect = self.root / "redirect.md"
        redirect.symlink_to(self.output_paths[0][0])
        groups = list(self._specs())
        groups[0] = (
            output_spec(redirect, "text/markdown; charset=utf-8"),
            *groups[0][1:],
        )
        redirected = self.root / "redirected-output"
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            self._run_at(redirected, groups=tuple(groups))
        self.assertFalse((redirected / "content").exists())

        self.output_paths[4][0].write_bytes(b"\xff")
        malformed = self.root / "malformed-output"
        with self.assertRaisesRegex(ValueError, "must be UTF-8"):
            self._run_at(malformed)
        self.assertFalse((malformed / "content").exists())

        self.output_paths[4][0].write_bytes(b"# restored\n")
        oversized = self.root / "oversized.md"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        groups = list(self._specs())
        groups[2] = (output_spec(oversized, "text/markdown; charset=utf-8"),)
        too_large = self.root / "too-large"
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            self._run_at(too_large, groups=tuple(groups))
        self.assertFalse((too_large / "content").exists())

    def test_output_count_cap_precedes_all_path_parent_and_workspace_reads(self) -> None:
        workspace = self.root / "too-many-outputs"
        missing = self.root / "missing"
        groups = list(self._specs())
        groups[0] = tuple(
            output_spec(missing / f"output-{index}.md", "text/markdown; charset=utf-8")
            for index in range(9)
        )
        with self.assertRaisesRegex(ValueError, "require 1..8 outputs"):
            self._run_at(
                workspace,
                parent_workspace=missing / "missing-parent",
                groups=tuple(groups),
            )
        self.assertFalse(workspace.exists())

    def test_required_predecessor_output_indexes_reject_before_any_reads(self) -> None:
        workspace = self.root / "insufficient-topfive-outputs"
        missing = self.root / "missing"
        groups = list(self._specs())
        groups[0] = (
            output_spec(missing / "topfive-only.md", "text/markdown; charset=utf-8"),
        )
        with self.assertRaisesRegex(
            ValueError,
            "TopFive formalization requires at least three outputs",
        ):
            self._run_at(
                workspace,
                parent_workspace=missing / "missing-parent",
                groups=tuple(groups),
            )
        self.assertFalse(workspace.exists())

    def test_node_and_campaign_output_byte_caps_reject_before_storage_write(self) -> None:
        one_megabyte = self.root / "one-megabyte.md"
        one_megabyte.write_bytes(b"#" + b"x" * (1024 * 1024 - 1))

        node_groups = list(self._specs())
        node_groups[0] = tuple(
            output_spec(one_megabyte, "text/markdown; charset=utf-8")
            for _ in range(5)
        )
        node_workspace = self.root / "node-aggregate-too-large"
        with self.assertRaisesRegex(ValueError, "node output aggregate"):
            self._run_at(node_workspace, groups=tuple(node_groups))
        self.assertFalse((node_workspace / "research.sqlite3").exists())
        self.assertFalse((node_workspace / "content").exists())

        campaign_groups = tuple(
            tuple(
                output_spec(one_megabyte, "text/markdown; charset=utf-8")
                for _ in range(4)
            )
            for _ in range(5)
        )
        campaign_workspace = self.root / "campaign-aggregate-too-large"
        with self.assertRaisesRegex(ValueError, "campaign output aggregate"):
            self._run_at(campaign_workspace, groups=campaign_groups)
        self.assertFalse((campaign_workspace / "research.sqlite3").exists())
        self.assertFalse((campaign_workspace / "content").exists())

    def test_direct_cli_bootstraps_without_pythonpath_into_temp_only(self) -> None:
        workspace = self.root / "direct-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "run_spider_universal_research_round6.py"),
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
        self.assertEqual(emitted["campaign_id"], ROUND6_CAMPAIGN_ID)
        self.assertEqual(emitted["selected_route_indexes"], [4, 4, 4, 4, 5])
        self.assertEqual(emitted["expected_cumulative_cas_object_count"], 92)
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND6_RECORD_COUNT)


if __name__ == "__main__":
    unittest.main()
