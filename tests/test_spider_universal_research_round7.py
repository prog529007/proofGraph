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
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import Artifact, Claim, ClaimStatus, EvidenceEdge
from proofgraph.research import ResearchSubmission
from proofgraph.storage import FilesystemStorage
from proofgraph_spider_universal_round2 import ROUTE_TYPE_ORDER, FrontierRoutingPlan
from tools.run_spider_universal_research_round7 import (
    PARENT_BLOB_COUNT,
    PARENT_RECORD_COUNT,
    PARENT_RECORD_SET_DIGEST,
    PARENT_REPLAY_INPUT_DIGEST,
    PARENT_ROUTING_PLAN_DIGEST,
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    ROUND7_CAMPAIGN_ID,
    ROUND7_DEFAULT_BLOB_COUNT,
    ROUND7_RECORD_COUNT,
    ROUND7_ROUTE_INDEX_ORDER,
    ROUND7_ROUTING_ARTIFACT_KIND,
    ROUND7_SNAPSHOT_PROFILE,
    _cas_inventory,
    _default_all_generator_formalization_outputs,
    _default_complement_refresh_outputs,
    _default_even_alpha_outputs,
    _default_frontier_synthesis_outputs,
    output_spec,
    start_universal_spider_research_round7,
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


def _hardlink_fingerprint(path: Path):
    metadata = path.lstat()
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_nlink,
        metadata.st_mode,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
        sha256_digest(path.read_bytes()),
    )


class UniversalSpiderResearchRound7Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round7-"
        )
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        counts = (3, 1, 1, 4)
        slugs = (
            "all-generator-formalization",
            "all-even-alpha",
            "complement-refresh",
            "typed-frontier",
        )
        self.output_paths: list[list[Path]] = []
        for node_index, (slug, count) in enumerate(zip(slugs, counts, strict=True)):
            paths: list[Path] = []
            for output_index in range(count):
                if node_index == 3:
                    suffix = ".json" if output_index == 0 else ".py"
                else:
                    suffix = ".md" if output_index == 0 else ".lean"
                path = self.root / f"{slug}-{output_index}{suffix}"
                if node_index == 3 and output_index == 0:
                    payload = canonical_json_bytes(
                        {
                            "authority": False,
                            "profile": "synthetic-round7-frontier/1",
                            "schema_version": 1,
                        }
                    )
                elif output_index == 0:
                    payload = (
                        f"# Synthetic {slug}\n\n"
                        f"Authority-inert round-seven node {node_index}.\n"
                    ).encode()
                else:
                    payload = (
                        f"-- synthetic attachment {slug} {output_index}\n"
                        if suffix == ".lean"
                        else f"# synthetic attachment {slug} {output_index}\n"
                    ).encode()
                path.write_bytes(payload)
                paths.append(path)
            self.output_paths.append(paths)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _specs(self):
        media = (
            (
                "text/markdown; charset=utf-8",
                "text/x-lean; charset=utf-8",
                "text/x-lean; charset=utf-8",
            ),
            ("text/markdown; charset=utf-8",),
            ("text/markdown; charset=utf-8",),
            (
                "application/json",
                "text/x-python; charset=utf-8",
                "text/x-python; charset=utf-8",
                "text/x-python; charset=utf-8",
            ),
        )
        return tuple(
            tuple(
                output_spec(path, media_type)
                for path, media_type in zip(paths, media_types, strict=True)
            )
            for paths, media_types in zip(self.output_paths, media, strict=True)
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
        return start_universal_spider_research_round7(
            workspace,
            all_generator_formalization_outputs=selected[0],
            even_alpha_outputs=selected[1],
            complement_refresh_outputs=selected[2],
            frontier_synthesis_outputs=selected[3],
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

    def test_exact_cumulative_topology_and_authority_boundary(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], ROUND7_CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], ROUND7_SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(snapshot["parent_routing_plan_digest"], PARENT_ROUTING_PLAN_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_count"], PARENT_RECORD_COUNT)
        self.assertEqual(snapshot["parent_cas_object_count"], PARENT_BLOB_COUNT)
        self.assertEqual(snapshot["expected_cumulative_ledger_record_count"], 259)
        self.assertEqual(
            snapshot["expected_cumulative_cas_object_count"],
            ROUND7_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(snapshot["node_count"], 4)
        self.assertEqual(snapshot["selected_route_count"], 4)
        self.assertEqual(snapshot["selected_route_indexes"], [4, 4, 4, 4])
        self.assertEqual(snapshot["selected_unique_route_indexes"], [4])
        self.assertEqual(snapshot["predecessor_dependency_count"], 3)
        self.assertEqual(snapshot["inherited_parent_dependency_count"], 8)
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
        expected_route = plan.routes[4]
        self.assertEqual(
            snapshot["selected_route_types"], [expected_route.route_type] * 4
        )
        self.assertEqual(
            snapshot["selected_route_payload_digests"],
            [expected_route.payload_digest] * 4,
        )
        rows = snapshot["research_nodes"]
        self.assertEqual([row["node_index"] for row in rows], list(range(4)))
        self.assertEqual([row["route_index"] for row in rows], [4, 4, 4, 4])
        self.assertEqual(
            [row["route_type"] for row in rows], [ROUTE_TYPE_ORDER[4]] * 4
        )
        self.assertEqual(
            [
                [
                    (item["node_index"], item["output_indexes"])
                    for item in row["predecessor_dependencies"]
                ]
                for row in rows
            ],
            [[], [], [], [(0, [0, 1, 2]), (1, [0]), (2, [0])]],
        )
        for row in rows:
            self.assertEqual(row["measurement_state"], "unmeasured_external_import")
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
                expected = [
                    predecessor["output_blob_digests"][index]
                    for index in dependency["output_indexes"]
                ]
                self.assertEqual(dependency["output_payload_digests"], expected)
                self.assertTrue(set(expected).issubset(row["context_digests"]))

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
            self.assertEqual(len(records), ROUND7_RECORD_COUNT)
            counts = Counter(record.kind for record in records)
            self.assertEqual(counts["Artifact"], 44)
            self.assertEqual(counts["Claim"], 3)
            self.assertEqual(counts["EvidenceEdge"], 29)
            for kind in (
                "ResearchNodeEnvelope",
                "ResearchNodeTelemetry",
                "ResearchSubmission",
                "ResearchTranscriptEntry",
                "ResearchWorkerIdentity",
            ):
                self.assertEqual(counts[kind], 29, kind)
            self.assertEqual(counts["ResearchTranscript"], 7)
            self.assertEqual(counts["UniversalResearchRound7Input"], 1)
            self.assertEqual(counts["UniversalResearchRound7Snapshot"], 1)
            replay_record = ledger.records(kind="UniversalResearchRound7Input")[0]
            replay = json.loads(replay_record.canonical_bytes)
            self.assertEqual(replay["parent_replay_input_digest"], PARENT_REPLAY_INPUT_DIGEST)
            self.assertEqual(
                replay["round7_configuration"],
                {
                    "all_output_byte_cap": 16 * 1024 * 1024,
                    "node_output_blob_cap": 8,
                    "node_output_byte_cap": 4 * 1024 * 1024,
                    "output_blob_byte_cap": 1024 * 1024,
                    "route_index_order": [4, 4, 4, 4],
                },
            )
            self.assertEqual(
                replay["round7_runner_implementation_digest"],
                sha256_digest(
                    (ROOT / "tools" / "run_spider_universal_research_round7.py").read_bytes()
                ),
            )
            self.assertEqual(replay["network_policy"]["mode"], "disabled")
            self.assertEqual(len(replay["nodes"]), 4)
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
                item for item in artifacts if item.kind == ROUND7_ROUTING_ARTIFACT_KIND
            )
            self.assertEqual(len(routing), 5)
            current = tuple(
                item
                for item in routing
                if item.artifact_digest == snapshot["parent_routing_plan_artifact_digest"]
            )
            self.assertEqual(len(current), 1)
            self.assertEqual(current[0].payload_digest, PARENT_ROUTING_PLAN_DIGEST)

        inventory = _cas_inventory(self.workspace, label="round-seven test")
        self.assertEqual(len(inventory), ROUND7_DEFAULT_BLOB_COUNT)
        self.assertIn(PARENT_SNAPSHOT_DIGEST, inventory)
        self.assertIn(PARENT_ROUTING_PLAN_DIGEST, inventory)

    def test_exact_inherited_round6_output_and_artifact_identities(self) -> None:
        result = self._run()
        parent = self._parent_snapshot()
        parent_rows = parent["research_nodes"]
        rows = result.snapshot["research_nodes"]
        self.assertEqual(
            [
                [item["parent_node_index"] for item in row["inherited_parent_dependencies"]]
                for row in rows
            ],
            [[1, 2], [0, 1, 2], [0, 1, 3], []],
        )
        self.assertEqual(
            [
                [item["output_indexes"] for item in row["inherited_parent_dependencies"]]
                for row in rows
            ],
            [[[0], [0, 1, 2]], [[1], [0], [0, 1]], [[1], [0], [0]], []],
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
                expected = [
                    parent_row["output_blob_digests"][index]
                    for index in dependency["output_indexes"]
                ]
                self.assertEqual(dependency["output_payload_digests"], expected)
                self.assertTrue(set(expected).issubset(row["context_digests"]))

        core = "sha256:f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e"
        self.assertNotIn(core, rows[0]["context_digests"])
        self.assertIn(core, rows[1]["context_digests"])
        self.assertIn(core, rows[2]["context_digests"])
        self.assertNotIn(core, rows[3]["context_digests"])

        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            artifact_records = {
                record.content_id: Artifact.from_dict(json.loads(record.canonical_bytes))
                for record in ledger.records(kind="Artifact")
            }
        for row in rows:
            artifact = artifact_records[row["discovery_artifact_digest"]]
            expected_parents = {
                item["discovery_artifact_digest"]
                for item in row["inherited_parent_dependencies"]
            } | {
                item["discovery_artifact_digest"]
                for item in row["predecessor_dependencies"]
            }
            self.assertTrue(expected_parents.issubset(artifact.parent_artifact_digests))

    def test_all_frozen_defaults_and_default_cli_exact_replay(self) -> None:
        groups = (
            _default_all_generator_formalization_outputs(),
            _default_even_alpha_outputs(),
            _default_complement_refresh_outputs(),
            _default_frontier_synthesis_outputs(),
        )
        self.assertEqual(tuple(map(len, groups)), (3, 1, 1, 4))
        self.assertEqual(
            tuple(
                (spec.expected_size, spec.expected_digest)
                for group in groups
                for spec in group
            ),
            (
                (7946, "sha256:6f7fc50621152f75b1c901373377578e08549e9533e739b910d0924618b84256"),
                (58730, "sha256:6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3"),
                (5753, "sha256:43e568666e2190f3c68d9b72d2310205f3a0b2b42c327f0c418cb7d480327c1d"),
                (14990, "sha256:56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2"),
                (18206, "sha256:803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3"),
                (5759, "sha256:ef8b694cb3220332d361c11f87ffff2a3a6bd6767d532e25ddf832f6f00f2a58"),
                (57736, "sha256:87dee9c49b38c4eadaa43cec42b94228817881b1292fceb5f31aaeee259efc80"),
                (1826, "sha256:6058100d9087e63d884fa97abec589f0c1e192f670e5d56016032bbf423f1831"),
                (38617, "sha256:0a4b8f5062344a971fe6a7568cf97bde985e7bb80b9cce5c008fd1b77e6cf134"),
            ),
        )
        for spec in (spec for group in groups for spec in group):
            payload = spec.path.read_bytes()
            self.assertEqual(len(payload), spec.expected_size)
            self.assertEqual(sha256_digest(payload), spec.expected_digest)

        workspace = self.root / "default-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "run_spider_universal_research_round7.py"),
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
        self.assertEqual(emitted["expected_cumulative_ledger_record_count"], 259)
        self.assertEqual(
            emitted["expected_cumulative_cas_object_count"],
            ROUND7_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            self.assertEqual(len(ledger.records()), ROUND7_RECORD_COUNT)
        self.assertEqual(
            len(_cas_inventory(workspace, label="default CLI")),
            ROUND7_DEFAULT_BLOB_COUNT,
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
        self.assertEqual(len(result.snapshot["new_tests_edge_digests"]), 4)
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
        before_inventory = _cas_inventory(self.workspace, label="round-seven before")
        second = self._run()
        self.assertEqual(second.snapshot_digest, first.snapshot_digest)
        changed = self.output_paths[0][0]
        changed.write_bytes(changed.read_bytes() + b"changed\n")
        with self.assertRaisesRegex(RuntimeError, "snapshot differs"):
            self._run()
        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            self.assertEqual(
                tuple((record.kind, record.content_id) for record in ledger.records()),
                before,
            )
        self.assertEqual(
            _cas_inventory(self.workspace, label="round-seven after"), before_inventory
        )

    def test_honest_ledger_and_cas_prefixes_recover(self) -> None:
        honest = self.root / "honest"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound7Input")[0]

        partial = self.root / "partial-ledger"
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
            self.assertEqual(len(ledger.records()), ROUND7_RECORD_COUNT)

        cas_prefix = self.root / "partial-cas"
        first_payload = self.output_paths[0][0].read_bytes()
        FilesystemStorage(cas_prefix / "content").put(first_payload)
        recovered_cas = self._run_at(cas_prefix)
        self.assertEqual(
            recovered_cas.snapshot["expected_cumulative_cas_object_count"],
            ROUND7_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            len(_cas_inventory(cas_prefix, label="recovered cas")),
            ROUND7_DEFAULT_BLOB_COUNT,
        )

    def test_injected_authority_and_malformed_child_ledger_reject_prewrite(self) -> None:
        honest = self.root / "honest-input"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound7Input")[0]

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
                tuple((record.kind, record.content_id) for record in ledger.records()), before
            )
        self.assertFalse((contaminated / "content").exists())

        malformed = self.root / "malformed-ledger"
        malformed.mkdir()
        (malformed / "research.sqlite3").write_bytes(b"not sqlite")
        with self.assertRaisesRegex(RuntimeError, "cannot be read safely"):
            self._run_at(malformed)
        self.assertFalse((malformed / "content").exists())
        self.assertFalse((malformed / "campaign.snapshot.json").exists())

    def test_parent_tampering_and_recursive_redirect_reject_prewrite(self) -> None:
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
                    {
                        "authority": False,
                        "record_profile": "injected-parent/1",
                        "schema_version": 1,
                    }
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
        next(path for path in shard.iterdir() if path.is_file()).unlink()
        cases.append(("lacks retained bytes", missing_blob))

        external = self.root / "external-parent"
        external.mkdir()
        redirected = self.root / "redirected-parent"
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

    def test_parent_ledger_file_types_leave_parent_and_child_unchanged(self) -> None:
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
            external_before = tuple((path, path.read_bytes()) for path in external_paths)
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

    def test_parent_and_child_workspace_roots_must_be_disjoint_prewrite(self) -> None:
        same = self.root / "same-parent-child"
        shutil.copytree(PARENT_WORKSPACE, same)

        nested_parent = self.root / "nested-child-parent"
        shutil.copytree(PARENT_WORKSPACE, nested_parent)
        nested_child = nested_parent / "content" / "nested-round-seven"

        outer_child = self.root / "outer-child"
        outer_parent = outer_child / "nested-parent"
        shutil.copytree(PARENT_WORKSPACE, outer_parent)

        aliased_parent = self.root / "symlink-resolved-parent"
        shutil.copytree(PARENT_WORKSPACE, aliased_parent)
        parent_alias = self.root / "parent-alias"
        parent_alias.symlink_to(aliased_parent, target_is_directory=True)
        aliased_child = parent_alias / "content" / "nested-round-seven"

        cases = (
            ("same", same, same),
            ("child-under-parent", nested_child, nested_parent),
            ("parent-under-child", outer_child, outer_parent),
            ("symlink-resolved-child-under-parent", aliased_child, aliased_parent),
        )
        for label, child, parent in cases:
            child_before = _tree_fingerprint(child)
            parent_before = _tree_fingerprint(parent)
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, "workspaces must be disjoint"):
                    self._run_at(child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(child), child_before)
                self.assertEqual(_tree_fingerprint(parent), parent_before)

        source_child = self.root / "source-overlap-child"
        source_child.mkdir()
        nested_output = source_child / "retained-output.md"
        nested_output.write_bytes(self.output_paths[0][0].read_bytes())
        groups = list(self._specs())
        groups[0] = (
            output_spec(nested_output, "text/markdown; charset=utf-8"),
            *groups[0][1:],
        )
        child_before = _tree_fingerprint(source_child)
        with self.assertRaisesRegex(ValueError, "workspace and source paths"):
            self._run_at(source_child, groups=tuple(groups))
        self.assertEqual(_tree_fingerprint(source_child), child_before)
        self.assertFalse((source_child / "research.sqlite3").exists())

    def test_child_exact_input_ledger_hardlink_rejects_without_external_mutation(
        self,
    ) -> None:
        honest = self.root / "hardlink-input-source"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound7Input")[0]

        external = self.root / "external-exact-input.sqlite3"
        with SQLiteLedger(external) as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
        child = self.root / "hardlinked-exact-input-child"
        child.mkdir()
        child_ledger = child / "research.sqlite3"
        os.link(external, child_ledger)
        self.assertEqual(external.stat().st_nlink, 2)
        external_before = _hardlink_fingerprint(external)
        child_before = _hardlink_fingerprint(child_ledger)
        tree_before = _tree_fingerprint(child)

        with self.assertRaisesRegex(ValueError, "exactly one hard link"):
            self._run_at(child)

        self.assertEqual(_hardlink_fingerprint(external), external_before)
        self.assertEqual(_hardlink_fingerprint(child_ledger), child_before)
        self.assertEqual(_tree_fingerprint(child), tree_before)
        self.assertFalse((child / "content").exists())
        self.assertFalse((child / "campaign.snapshot.json").exists())

    def test_child_snapshot_sidecar_and_cas_hardlinks_reject_prewrite(self) -> None:
        template = self.root / "hardlink-template"
        self._run_at(template)
        cases: list[tuple[str, Path, Path]] = []

        snapshot_child = self.root / "hardlinked-snapshot-child"
        snapshot_child.mkdir()
        snapshot_external = self.root / "external-snapshot.json"
        shutil.copyfile(template / "campaign.snapshot.json", snapshot_external)
        snapshot_path = snapshot_child / "campaign.snapshot.json"
        os.link(snapshot_external, snapshot_path)
        cases.append(("snapshot", snapshot_child, snapshot_external))

        for suffix in ("-wal", "-shm", "-journal"):
            child = self.root / f"hardlinked-sidecar{suffix}"
            child.mkdir()
            external = self.root / f"external-sidecar{suffix}"
            external.write_bytes(f"external {suffix}\n".encode())
            os.link(external, child / f"research.sqlite3{suffix}")
            cases.append((suffix, child, external))

        cas_child = self.root / "hardlinked-cas-child"
        digest_hex = PARENT_SNAPSHOT_DIGEST.removeprefix("sha256:")
        cas_path = (
            cas_child
            / "content"
            / "v1"
            / "objects"
            / "sha256"
            / digest_hex[:2]
            / digest_hex[2:]
        )
        cas_path.parent.mkdir(parents=True)
        cas_external = self.root / "external-parent-snapshot-cas"
        cas_external.write_bytes(
            (PARENT_WORKSPACE / "campaign.snapshot.json").read_bytes()
        )
        self.assertEqual(sha256_digest(cas_external.read_bytes()), PARENT_SNAPSHOT_DIGEST)
        os.link(cas_external, cas_path)
        cases.append(("CAS object", cas_child, cas_external))

        staging_child = self.root / "hardlinked-cas-staging-child"
        staging_path = (
            staging_child
            / "content"
            / "v1"
            / "objects"
            / "sha256"
            / "aa"
            / ".pending-hostile"
        )
        staging_path.parent.mkdir(parents=True)
        staging_external = self.root / "external-cas-staging"
        staging_external.write_bytes(b"external CAS staging\n")
        os.link(staging_external, staging_path)
        cases.append(("CAS staging", staging_child, staging_external))

        for label, child, external in cases:
            linked = next(
                path
                for path in child.rglob("*")
                if path.is_file() and path.stat().st_ino == external.stat().st_ino
            )
            external_before = _hardlink_fingerprint(external)
            linked_before = _hardlink_fingerprint(linked)
            tree_before = _tree_fingerprint(child)
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, "exactly one hard link"):
                    self._run_at(child)
                self.assertEqual(_hardlink_fingerprint(external), external_before)
                self.assertEqual(_hardlink_fingerprint(linked), linked_before)
                self.assertEqual(_tree_fingerprint(child), tree_before)
                self.assertFalse((child / "research.sqlite3").exists())

    def test_parent_managed_hardlinks_reject_without_parent_or_child_mutation(
        self,
    ) -> None:
        for label in ("ledger", "snapshot", "CAS object"):
            parent = self.root / f"hardlinked-parent-{label.replace(' ', '-')}"
            shutil.copytree(PARENT_WORKSPACE, parent)
            if label == "ledger":
                linked = parent / "research.sqlite3"
            elif label == "snapshot":
                linked = parent / "campaign.snapshot.json"
            else:
                linked = next(
                    path
                    for path in (parent / "content" / "v1" / "objects" / "sha256").glob(
                        "*/*"
                    )
                    if path.is_file()
                )
            external = self.root / f"external-parent-{label.replace(' ', '-')}"
            linked.replace(external)
            os.link(external, linked)
            child = self.root / f"hardlinked-parent-child-{label.replace(' ', '-')}"
            parent_before = _tree_fingerprint(parent)
            external_before = _hardlink_fingerprint(external)
            linked_before = _hardlink_fingerprint(linked)
            child_before = _tree_fingerprint(child)
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, "exactly one hard link"):
                    self._run_at(child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(parent), parent_before)
                self.assertEqual(_hardlink_fingerprint(external), external_before)
                self.assertEqual(_hardlink_fingerprint(linked), linked_before)
                self.assertEqual(_tree_fingerprint(child), child_before)
                self.assertFalse(child.exists())

    def test_child_cas_redirect_extra_staging_and_special_reject_prewrite(self) -> None:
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

        unexpected = self.root / "unexpected-child-blob"
        FilesystemStorage(unexpected / "content").put(b"unreferenced-round-seven-object")
        with self.assertRaisesRegex(RuntimeError, "CAS contains objects outside"):
            self._run_at(unexpected)
        self.assertFalse((unexpected / "research.sqlite3").exists())

        staging = self.root / "staging-entry"
        namespace = staging / "content" / "v1" / "objects" / "sha256"
        namespace.mkdir(parents=True)
        (staging / "content" / "v1" / "quarantine" / "sha256").mkdir(parents=True)
        (namespace / ".staging").mkdir()
        with self.assertRaisesRegex(ValueError, "invalid shard"):
            self._run_at(staging)
        self.assertFalse((staging / "research.sqlite3").exists())

        special = self.root / "special-entry"
        shard = special / "content" / "v1" / "objects" / "sha256" / "ab"
        shard.mkdir(parents=True)
        (special / "content" / "v1" / "quarantine" / "sha256").mkdir(parents=True)
        os.mkfifo(shard / ("0" * 62))
        with self.assertRaisesRegex(ValueError, "invalid object"):
            self._run_at(special)
        self.assertFalse((special / "research.sqlite3").exists())

    def test_output_failures_and_canonical_frontier_reject_before_storage(self) -> None:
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
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            self._run_at(self.root / "redirected-output", groups=tuple(groups))

        self.output_paths[2][0].write_bytes(b"\xff")
        with self.assertRaisesRegex(ValueError, "must be UTF-8"):
            self._run_at(self.root / "malformed-output")
        self.output_paths[2][0].write_bytes(b"# restored\n")

        self.output_paths[3][0].write_bytes(b'{"schema_version":1}\n')
        with self.assertRaisesRegex(ValueError, "canonical JSON"):
            self._run_at(self.root / "noncanonical-frontier")
        self.output_paths[3][0].write_bytes(
            canonical_json_bytes(
                {
                    "authority": False,
                    "profile": "synthetic-round7-frontier/1",
                    "schema_version": 1,
                }
            )
        )

        oversized = self.root / "oversized.md"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        groups = list(self._specs())
        groups[1] = (output_spec(oversized, "text/markdown; charset=utf-8"),)
        too_large = self.root / "too-large"
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            self._run_at(too_large, groups=tuple(groups))
        self.assertFalse((too_large / "content").exists())

    def test_count_and_required_dependency_guards_precede_all_reads(self) -> None:
        missing = self.root / "missing"
        groups = list(self._specs())
        groups[0] = tuple(
            output_spec(
                missing / f"output-{index}.md", "text/markdown; charset=utf-8"
            )
            for index in range(9)
        )
        workspace = self.root / "too-many-outputs"
        with self.assertRaisesRegex(ValueError, "require 1..8 outputs"):
            self._run_at(
                workspace,
                parent_workspace=missing / "missing-parent",
                groups=tuple(groups),
            )
        self.assertFalse(workspace.exists())

        groups = list(self._specs())
        groups[0] = (
            output_spec(missing / "n0.md", "text/markdown; charset=utf-8"),
        )
        with self.assertRaisesRegex(ValueError, "at least three outputs"):
            self._run_at(
                self.root / "short-n0",
                parent_workspace=missing / "missing-parent",
                groups=tuple(groups),
            )
        groups = list(self._specs())
        groups[3] = tuple(groups[3][:3])
        with self.assertRaisesRegex(ValueError, "at least four outputs"):
            self._run_at(
                self.root / "short-n3",
                parent_workspace=missing / "missing-parent",
                groups=tuple(groups),
            )

    def test_node_and_campaign_output_byte_caps_reject_prewrite(self) -> None:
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

        campaign_groups = list(self._specs())
        for index in range(4):
            count = 5 if index == 3 else 4
            media_type = "application/json" if index == 3 else "text/markdown; charset=utf-8"
            paths = []
            for output_index in range(count):
                if index == 3 and output_index == 0:
                    paths.append(campaign_groups[3][0])
                else:
                    paths.append(output_spec(one_megabyte, media_type if output_index == 0 else "application/octet-stream"))
            campaign_groups[index] = tuple(paths)
        campaign_workspace = self.root / "campaign-aggregate-too-large"
        with patch(
            "tools.run_spider_universal_research_round7.MAX_ROUND7_NODE_OUTPUT_BYTES",
            8 * 1024 * 1024,
        ):
            with self.assertRaisesRegex(ValueError, "campaign output aggregate"):
                self._run_at(campaign_workspace, groups=tuple(campaign_groups))
        self.assertFalse((campaign_workspace / "research.sqlite3").exists())
        self.assertFalse((campaign_workspace / "content").exists())

    def test_direct_cli_bootstraps_without_pythonpath_with_explicit_outputs(self) -> None:
        workspace = self.root / "direct-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        command = [
            sys.executable,
            str(ROOT / "tools" / "run_spider_universal_research_round7.py"),
            "--workspace",
            str(workspace),
        ]
        flags = (
            "--all-generator-output",
            "--even-alpha-output",
            "--complement-refresh-output",
            "--frontier-synthesis-output",
        )
        for flag, paths in zip(flags, self.output_paths, strict=True):
            for path in paths:
                command.extend((flag, str(path)))
        completed = subprocess.run(
            command,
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
        self.assertEqual(emitted["campaign_id"], ROUND7_CAMPAIGN_ID)
        self.assertEqual(emitted["selected_route_indexes"], [4, 4, 4, 4])
        self.assertEqual(
            emitted["expected_cumulative_cas_object_count"],
            ROUND7_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND7_RECORD_COUNT)


if __name__ == "__main__":
    unittest.main()
