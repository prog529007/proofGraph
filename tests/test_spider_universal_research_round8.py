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
from tools.run_spider_universal_research_round8 import (
    DEFAULT_OUTPUTS_RELEASED,
    PARENT_BLOB_COUNT,
    PARENT_RECORD_COUNT,
    PARENT_RECORD_SET_DIGEST,
    PARENT_REPLAY_INPUT_DIGEST,
    PARENT_ROUTING_PLAN_DIGEST,
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    ROUND8_CAMPAIGN_ID,
    ROUND8_DEFAULT_BLOB_COUNT,
    ROUND8_RECORD_COUNT,
    ROUND8_ROUTE_INDEX_ORDER,
    ROUND8_ROUTING_ARTIFACT_KIND,
    ROUND8_SNAPSHOT_PROFILE,
    _cas_inventory,
    _default_complement_refresh_g_outputs,
    _default_complement_refresh_h_outputs,
    _default_frontier_synthesis_outputs,
    _default_generic_f_sorting_outputs,
    _default_refresh_h_discovery_outputs,
    output_spec,
    start_universal_spider_research_round8,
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


class UniversalSpiderResearchRound8Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round8-"
        )
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        counts = (3, 3, 1, 3, 4)
        slugs = (
            "generic-f-sorting",
            "complement-refresh-g",
            "refresh-h-discovery",
            "complement-refresh-h",
            "typed-frontier",
        )
        self.output_paths: list[list[Path]] = []
        for node_index, (slug, count) in enumerate(zip(slugs, counts, strict=True)):
            paths: list[Path] = []
            for output_index in range(count):
                if node_index == 4:
                    suffix = ".json" if output_index == 0 else ".py"
                else:
                    suffix = ".md" if output_index == 0 else ".lean"
                path = self.root / f"{slug}-{output_index}{suffix}"
                if node_index == 4 and output_index == 0:
                    payload = canonical_json_bytes(
                        {
                            "authority": False,
                            "profile": "synthetic-round8-frontier/1",
                            "schema_version": 1,
                        }
                    )
                elif output_index == 0:
                    payload = (
                        f"# Synthetic {slug}\n\n"
                        f"Authority-inert round-eight node {node_index}.\n"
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
            (
                "text/markdown; charset=utf-8",
                "text/x-lean; charset=utf-8",
                "text/x-lean; charset=utf-8",
            ),
            ("text/markdown; charset=utf-8",),
            (
                "text/markdown; charset=utf-8",
                "text/x-lean; charset=utf-8",
                "text/x-lean; charset=utf-8",
            ),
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
        return start_universal_spider_research_round8(
            workspace,
            generic_f_sorting_outputs=selected[0],
            complement_refresh_g_outputs=selected[1],
            refresh_h_discovery_outputs=selected[2],
            complement_refresh_h_outputs=selected[3],
            frontier_synthesis_outputs=selected[4],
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

    def test_exact_cumulative_topology_dependencies_and_authority_boundary(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], ROUND8_CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], ROUND8_SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(snapshot["parent_routing_plan_digest"], PARENT_ROUTING_PLAN_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_count"], PARENT_RECORD_COUNT)
        self.assertEqual(snapshot["parent_cas_object_count"], PARENT_BLOB_COUNT)
        self.assertEqual(snapshot["expected_cumulative_ledger_record_count"], 301)
        self.assertEqual(
            snapshot["expected_cumulative_cas_object_count"],
            ROUND8_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(snapshot["node_count"], 5)
        self.assertEqual(snapshot["selected_route_count"], 5)
        self.assertEqual(snapshot["selected_route_indexes"], [4, 4, 4, 4, 4])
        self.assertEqual(snapshot["selected_unique_route_indexes"], [4])
        self.assertEqual(snapshot["predecessor_dependency_count"], 5)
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
        route = plan.routes[4]
        self.assertEqual(snapshot["selected_route_types"], [route.route_type] * 5)
        self.assertEqual(
            snapshot["selected_route_payload_digests"], [route.payload_digest] * 5
        )
        rows = snapshot["research_nodes"]
        self.assertEqual([row["node_index"] for row in rows], list(range(5)))
        self.assertEqual([row["route_index"] for row in rows], [4] * 5)
        self.assertEqual([row["route_type"] for row in rows], [ROUTE_TYPE_ORDER[4]] * 5)
        self.assertEqual(
            [
                [
                    (item["node_index"], item["output_indexes"])
                    for item in row["predecessor_dependencies"]
                ]
                for row in rows
            ],
            [
                [],
                [],
                [],
                [(1, [0, 1, 2]), (2, [0])],
                [(0, [0, 1, 2]), (1, [0, 1, 2]), (2, [0])],
            ],
        )
        self.assertEqual(
            [
                [item["parent_node_index"] for item in row["inherited_parent_dependencies"]]
                for row in rows
            ],
            [[0], [2], [1, 2, 3], [1], []],
        )
        self.assertEqual(
            [
                [item["output_indexes"] for item in row["inherited_parent_dependencies"]]
                for row in rows
            ],
            [[[0, 1, 2]], [[0]], [[0], [0], [0, 1]], [[0]], []],
        )

        parent_rows = self._parent_snapshot()["research_nodes"]
        for row in rows:
            self.assertEqual(row["measurement_state"], "unmeasured_external_import")
            for dependency in row["inherited_parent_dependencies"]:
                parent_row = parent_rows[dependency["parent_node_index"]]
                expected = [
                    parent_row["output_blob_digests"][index]
                    for index in dependency["output_indexes"]
                ]
                self.assertEqual(dependency["node_id"], parent_row["node_id"])
                self.assertEqual(dependency["output_payload_digests"], expected)
                self.assertTrue(set(expected).issubset(row["context_digests"]))
            for dependency in row["predecessor_dependencies"]:
                predecessor = rows[dependency["node_index"]]
                expected = [
                    predecessor["output_blob_digests"][index]
                    for index in dependency["output_indexes"]
                ]
                self.assertEqual(dependency["node_id"], predecessor["node_id"])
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
            self.assertEqual(len(records), ROUND8_RECORD_COUNT)
            counts = Counter(record.kind for record in records)
            self.assertEqual(counts["Artifact"], 51)
            self.assertEqual(counts["Claim"], 3)
            self.assertEqual(counts["EvidenceEdge"], 34)
            for kind in (
                "ResearchNodeEnvelope",
                "ResearchNodeTelemetry",
                "ResearchSubmission",
                "ResearchTranscriptEntry",
                "ResearchWorkerIdentity",
            ):
                self.assertEqual(counts[kind], 34, kind)
            self.assertEqual(counts["ResearchTranscript"], 8)
            self.assertEqual(counts["UniversalResearchRound8Input"], 1)
            self.assertEqual(counts["UniversalResearchRound8Snapshot"], 1)
            replay_record = ledger.records(kind="UniversalResearchRound8Input")[0]
            replay = json.loads(replay_record.canonical_bytes)
            self.assertEqual(replay["parent_replay_input_digest"], PARENT_REPLAY_INPUT_DIGEST)
            self.assertEqual(
                replay["round8_configuration"],
                {
                    "all_output_byte_cap": 16 * 1024 * 1024,
                    "node_output_blob_cap": 8,
                    "node_output_byte_cap": 4 * 1024 * 1024,
                    "output_blob_byte_cap": 1024 * 1024,
                    "route_index_order": [4, 4, 4, 4, 4],
                },
            )
            self.assertEqual(
                replay["round8_runner_implementation_digest"],
                sha256_digest(
                    (ROOT / "tools" / "run_spider_universal_research_round8.py").read_bytes()
                ),
            )
            self.assertEqual(replay["network_policy"]["mode"], "disabled")
            self.assertEqual(len(replay["nodes"]), 5)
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
                item for item in artifacts if item.kind == ROUND8_ROUTING_ARTIFACT_KIND
            )
            self.assertEqual(len(routing), 6)
            current = tuple(
                item
                for item in routing
                if item.artifact_digest == snapshot["parent_routing_plan_artifact_digest"]
            )
            self.assertEqual(len(current), 1)
            self.assertEqual(current[0].payload_digest, PARENT_ROUTING_PLAN_DIGEST)

        inventory = _cas_inventory(self.workspace, label="round-eight test")
        self.assertEqual(len(inventory), ROUND8_DEFAULT_BLOB_COUNT)
        self.assertIn(PARENT_SNAPSHOT_DIGEST, inventory)
        self.assertIn(PARENT_ROUTING_PLAN_DIGEST, inventory)

    def test_defaults_are_exact_and_default_cli_replays_in_temp_only(self) -> None:
        self.assertIs(DEFAULT_OUTPUTS_RELEASED, True)
        groups = (
            _default_generic_f_sorting_outputs(),
            _default_complement_refresh_g_outputs(),
            _default_refresh_h_discovery_outputs(),
            _default_complement_refresh_h_outputs(),
            _default_frontier_synthesis_outputs(),
        )
        self.assertEqual(tuple(map(len, groups)), (3, 3, 1, 3, 4))
        expected = (
            (5118, "sha256:d3aff57347f224369e938adf76cb68662bd02f54617a17ba345300aa9657bac6"),
            (9392, "sha256:c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200"),
            (3303, "sha256:f4ce2c4a3658b696065b8badfcb9ebfe157b951fffc739ffc2fd3b4e9ab73a5a"),
            (8431, "sha256:da177afc9d8355274b7270d5a63f001d504a441ae61b893bab0e3dadc446fa38"),
            (54088, "sha256:9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6"),
            (4423, "sha256:a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256"),
            (23147, "sha256:8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42"),
            (8613, "sha256:16c338bcb94711597260c88927c48103a5dae4f2df93d45e56173a7ffb098ce2"),
            (8454, "sha256:745c82355db93297c6884db64cfa59c24c82e91a2e5d34c4d426e022cc9b561e"),
            (3919, "sha256:be9df8f3655145411b9b0dd4a5ecae7adadc339d5e2d249ca822fc14075a64ed"),
            (11397, "sha256:6db7c8959a7ca3a659d94e036a8cd3e1d5046078be4a0e73d9023325724eb782"),
            (50128, "sha256:fbdac25de44b8a7e96ea38f277d20ddfd31275eb8d5c0fe71a7c372de5e799b9"),
            (1418, "sha256:49dae086d4d321c54d9fb279f2f59fac0cff3d9171d600e18c62c0aeda8caa72"),
            (33886, "sha256:0609112659a918715ab0e26033aac6761f6bc5fcf053439a72e182a08a6ad408"),
        )
        self.assertEqual(
            tuple(
                (spec.expected_size, spec.expected_digest)
                for group in groups
                for spec in group
            ),
            expected,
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
                str(ROOT / "tools" / "run_spider_universal_research_round8.py"),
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
        self.assertEqual(emitted["expected_cumulative_ledger_record_count"], 301)
        self.assertEqual(
            emitted["expected_cumulative_cas_object_count"], ROUND8_DEFAULT_BLOB_COUNT
        )
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        durable = ROOT / "runtime" / "spider_universal_eighth_campaign"
        snapshot_bytes = (durable / "campaign.snapshot.json").read_bytes()
        self.assertEqual(len(snapshot_bytes), 20_870)
        self.assertEqual(
            sha256_digest(snapshot_bytes),
            "sha256:ac237bf051314ea9a96d232a066d2da0f1251002a50099ef35991e3deb0ca569",
        )
        with SQLiteLedger(durable / "research.sqlite3") as ledger:
            self.assertEqual(len(ledger.records()), ROUND8_RECORD_COUNT)
            self.assertFalse(ledger.attempts())
        self.assertEqual(
            len(_cas_inventory(durable, label="durable round-eight campaign")),
            ROUND8_DEFAULT_BLOB_COUNT,
        )

    def test_new_edges_are_nonclosing_and_submissions_are_authority_inert(self) -> None:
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
        self.assertEqual(len(result.snapshot["new_tests_edge_digests"]), 5)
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

    def test_replay_recovery_and_changed_output_fail_without_mutation(self) -> None:
        first = self._run()
        before = _tree_fingerprint(self.workspace)
        second = self._run()
        self.assertEqual(second.snapshot_digest, first.snapshot_digest)
        self.assertEqual(_tree_fingerprint(self.workspace), before)

        changed = self.output_paths[0][0]
        changed.write_bytes(changed.read_bytes() + b"changed\n")
        with self.assertRaisesRegex(RuntimeError, "snapshot differs"):
            self._run()
        self.assertEqual(_tree_fingerprint(self.workspace), before)

        honest = self.root / "honest"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound8Input")[0]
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
            self.assertEqual(len(ledger.records()), ROUND8_RECORD_COUNT)

        cas_prefix = self.root / "partial-cas"
        FilesystemStorage(cas_prefix / "content").put(self.output_paths[1][1].read_bytes())
        recovered_cas = self._run_at(cas_prefix)
        self.assertEqual(
            recovered_cas.snapshot["expected_cumulative_cas_object_count"],
            ROUND8_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            len(_cas_inventory(cas_prefix, label="recovered round-eight CAS")),
            ROUND8_DEFAULT_BLOB_COUNT,
        )

    def test_existing_child_injection_and_malformed_ledger_reject_prewrite(self) -> None:
        honest = self.root / "honest-input"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound8Input")[0]

        contaminated = self.root / "contaminated"
        contaminated.mkdir()
        with SQLiteLedger(contaminated / "research.sqlite3") as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
            ledger.append_record(
                "CampaignActivationRecord",
                canonical_json_bytes(
                    {"authority": True, "record_profile": "injected/1", "schema_version": 1}
                ),
            )
        before = _tree_fingerprint(contaminated)
        with self.assertRaisesRegex(RuntimeError, "outside the exact replay topology"):
            self._run_at(contaminated)
        self.assertEqual(_tree_fingerprint(contaminated), before)
        self.assertFalse((contaminated / "content").exists())

        malformed = self.root / "malformed-ledger"
        malformed.mkdir()
        (malformed / "research.sqlite3").write_bytes(b"not sqlite")
        before = _tree_fingerprint(malformed)
        with self.assertRaisesRegex(RuntimeError, "cannot be read safely"):
            self._run_at(malformed)
        self.assertEqual(_tree_fingerprint(malformed), before)
        self.assertFalse((malformed / "content").exists())

    def test_parent_tampering_redirects_and_file_types_reject_prewrite(self) -> None:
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
                    {"authority": False, "record_profile": "injected/1", "schema_version": 1}
                ),
            )
        cases.append(("exact reviewed topology", injected))

        extra_blob = self.root / "extra-parent-blob"
        shutil.copytree(PARENT_WORKSPACE, extra_blob)
        FilesystemStorage(extra_blob / "content").put(b"unreferenced-parent-object")
        cases.append(("inventory drifted", extra_blob))

        redirected = self.root / "redirected-parent"
        shutil.copytree(PARENT_WORKSPACE, redirected)
        namespace = redirected / "content" / "v1" / "objects" / "sha256"
        shard = next(path for path in namespace.iterdir() if path.is_dir())
        name = shard.name
        shutil.rmtree(shard)
        external = self.root / "external-parent-shard"
        external.mkdir()
        (namespace / name).symlink_to(external, target_is_directory=True)
        cases.append(("invalid shard", redirected))

        for index, (message, parent) in enumerate(cases):
            child = self.root / f"rejected-child-{index}"
            parent_before = _tree_fingerprint(parent)
            with self.subTest(message=message):
                with self.assertRaisesRegex((RuntimeError, ValueError), message):
                    self._run_at(child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(parent), parent_before)
                self.assertFalse(child.exists())

        for label in ("missing", "symlink", "directory"):
            parent = self.root / f"parent-ledger-{label}"
            shutil.copytree(PARENT_WORKSPACE, parent)
            ledger_path = parent / "research.sqlite3"
            external_ledger = None
            if label == "missing":
                ledger_path.unlink()
            elif label == "symlink":
                external_ledger = self.root / "external-parent-ledger.sqlite3"
                ledger_path.replace(external_ledger)
                ledger_path.symlink_to(external_ledger)
            else:
                ledger_path.unlink()
                ledger_path.mkdir()
            parent_before = _tree_fingerprint(parent)
            external_before = (
                None if external_ledger is None else external_ledger.read_bytes()
            )
            child = self.root / f"bad-ledger-child-{label}"
            with self.subTest(label=label):
                with self.assertRaisesRegex(
                    ValueError, "parent ledger must be an existing regular non-symlink file"
                ):
                    self._run_at(child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(parent), parent_before)
                self.assertFalse(child.exists())
                if external_ledger is not None:
                    self.assertEqual(external_ledger.read_bytes(), external_before)

    def test_parent_child_and_source_roots_are_disjoint_before_write(self) -> None:
        same = self.root / "same-parent-child"
        shutil.copytree(PARENT_WORKSPACE, same)
        nested_parent = self.root / "nested-child-parent"
        shutil.copytree(PARENT_WORKSPACE, nested_parent)
        nested_child = nested_parent / "content" / "nested-round-eight"
        outer_child = self.root / "outer-child"
        outer_parent = outer_child / "nested-parent"
        shutil.copytree(PARENT_WORKSPACE, outer_parent)
        alias_target = self.root / "alias-target"
        shutil.copytree(PARENT_WORKSPACE, alias_target)
        parent_alias = self.root / "parent-alias"
        parent_alias.symlink_to(alias_target, target_is_directory=True)
        alias_child = parent_alias / "content" / "nested-round-eight"
        cases = (
            ("same", same, same),
            ("child-under-parent", nested_child, nested_parent),
            ("parent-under-child", outer_child, outer_parent),
            ("resolved-alias", alias_child, alias_target),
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
        before = _tree_fingerprint(source_child)
        with self.assertRaisesRegex(ValueError, "workspace and source paths"):
            self._run_at(source_child, groups=tuple(groups))
        self.assertEqual(_tree_fingerprint(source_child), before)

    def test_child_and_parent_hardlinks_reject_without_external_mutation(self) -> None:
        honest = self.root / "hardlink-input-source"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound8Input")[0]
        external = self.root / "external-input.sqlite3"
        with SQLiteLedger(external) as ledger:
            ledger.append_record(
                input_record.kind,
                input_record.canonical_bytes,
                expected_id=input_record.content_id,
            )
        child = self.root / "hardlinked-input-child"
        child.mkdir()
        linked = child / "research.sqlite3"
        os.link(external, linked)
        external_before = _hardlink_fingerprint(external)
        child_before = _tree_fingerprint(child)
        with self.assertRaisesRegex(ValueError, "exactly one hard link"):
            self._run_at(child)
        self.assertEqual(_hardlink_fingerprint(external), external_before)
        self.assertEqual(_tree_fingerprint(child), child_before)

        template = self.root / "hardlink-template"
        self._run_at(template)
        child_cases: list[tuple[str, Path, Path]] = []
        snapshot_child = self.root / "hardlinked-snapshot-child"
        snapshot_child.mkdir()
        snapshot_external = self.root / "external-snapshot.json"
        shutil.copyfile(template / "campaign.snapshot.json", snapshot_external)
        os.link(snapshot_external, snapshot_child / "campaign.snapshot.json")
        child_cases.append(("snapshot", snapshot_child, snapshot_external))
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar_child = self.root / f"hardlinked-sidecar{suffix}"
            sidecar_child.mkdir()
            sidecar_external = self.root / f"external-sidecar{suffix}"
            sidecar_external.write_bytes(suffix.encode())
            os.link(sidecar_external, sidecar_child / f"research.sqlite3{suffix}")
            child_cases.append((suffix, sidecar_child, sidecar_external))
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
        cas_external.write_bytes((PARENT_WORKSPACE / "campaign.snapshot.json").read_bytes())
        os.link(cas_external, cas_path)
        child_cases.append(("CAS", cas_child, cas_external))
        staging_child = self.root / "hardlinked-staging-child"
        staging = (
            staging_child
            / "content"
            / "v1"
            / "objects"
            / "sha256"
            / "aa"
            / ".pending"
        )
        staging.parent.mkdir(parents=True)
        staging_external = self.root / "external-staging"
        staging_external.write_bytes(b"pending")
        os.link(staging_external, staging)
        child_cases.append(("staging", staging_child, staging_external))
        for label, candidate, outside in child_cases:
            before_tree = _tree_fingerprint(candidate)
            before_outside = _hardlink_fingerprint(outside)
            with self.subTest(child_hardlink=label):
                with self.assertRaisesRegex(ValueError, "exactly one hard link"):
                    self._run_at(candidate)
                self.assertEqual(_tree_fingerprint(candidate), before_tree)
                self.assertEqual(_hardlink_fingerprint(outside), before_outside)

        for label in ("ledger", "snapshot", "CAS"):
            parent = self.root / f"hardlinked-parent-{label}"
            shutil.copytree(PARENT_WORKSPACE, parent)
            if label == "ledger":
                parent_link = parent / "research.sqlite3"
            elif label == "snapshot":
                parent_link = parent / "campaign.snapshot.json"
            else:
                parent_link = next(
                    path
                    for path in (parent / "content" / "v1" / "objects" / "sha256").glob("*/*")
                    if path.is_file()
                )
            outside = self.root / f"external-parent-{label}"
            parent_link.replace(outside)
            os.link(outside, parent_link)
            before_parent = _tree_fingerprint(parent)
            before_outside = _hardlink_fingerprint(outside)
            rejected_child = self.root / f"hardlinked-parent-child-{label}"
            with self.subTest(parent_hardlink=label):
                with self.assertRaisesRegex(ValueError, "exactly one hard link"):
                    self._run_at(rejected_child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(parent), before_parent)
                self.assertEqual(_hardlink_fingerprint(outside), before_outside)
                self.assertFalse(rejected_child.exists())

    def test_child_cas_layout_and_extra_inventory_reject_prewrite(self) -> None:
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
        FilesystemStorage(unexpected / "content").put(b"unreferenced-round-eight-object")
        with self.assertRaisesRegex(RuntimeError, "CAS contains objects outside"):
            self._run_at(unexpected)
        self.assertFalse((unexpected / "research.sqlite3").exists())

        staging_root = self.root / "staging-entry"
        namespace = staging_root / "content" / "v1" / "objects" / "sha256"
        namespace.mkdir(parents=True)
        (staging_root / "content" / "v1" / "quarantine" / "sha256").mkdir(parents=True)
        (namespace / ".staging").mkdir()
        with self.assertRaisesRegex(ValueError, "invalid shard"):
            self._run_at(staging_root)

        special = self.root / "special-entry"
        shard = special / "content" / "v1" / "objects" / "sha256" / "ab"
        shard.mkdir(parents=True)
        (special / "content" / "v1" / "quarantine" / "sha256").mkdir(parents=True)
        os.mkfifo(shard / ("0" * 62))
        with self.assertRaisesRegex(ValueError, "invalid object"):
            self._run_at(special)

    def test_output_schema_count_and_byte_caps_fail_before_storage(self) -> None:
        groups = list(self._specs())
        groups[0] = (
            output_spec(self.root / "missing.md", "text/markdown; charset=utf-8"),
            *groups[0][1:],
        )
        workspace = self.root / "missing-output"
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
        self.output_paths[4][0].write_bytes(b'{"schema_version":1}\n')
        with self.assertRaisesRegex(ValueError, "canonical JSON"):
            self._run_at(self.root / "noncanonical-frontier")
        self.output_paths[4][0].write_bytes(
            canonical_json_bytes(
                {
                    "authority": False,
                    "profile": "synthetic-round8-frontier/1",
                    "schema_version": 1,
                }
            )
        )

        missing = self.root / "missing"
        groups = list(self._specs())
        groups[0] = tuple(
            output_spec(missing / f"output-{index}.md", "text/markdown; charset=utf-8")
            for index in range(9)
        )
        count_workspace = self.root / "too-many"
        with self.assertRaisesRegex(ValueError, "require 1..8 outputs"):
            self._run_at(
                count_workspace,
                parent_workspace=missing / "missing-parent",
                groups=tuple(groups),
            )
        self.assertFalse(count_workspace.exists())
        for group_index, minimum, message in (
            (0, 2, "generic-F sorting requires at least three"),
            (1, 2, "G formalization requires at least three"),
            (3, 2, "H formalization requires at least three"),
            (4, 3, "typed frontier synthesis requires at least four"),
        ):
            groups = list(self._specs())
            groups[group_index] = tuple(groups[group_index][:minimum])
            with self.subTest(short_group=group_index):
                with self.assertRaisesRegex(ValueError, message):
                    self._run_at(
                        self.root / f"short-{group_index}",
                        parent_workspace=missing / "missing-parent",
                        groups=tuple(groups),
                    )

        oversized = self.root / "oversized.md"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        groups = list(self._specs())
        groups[2] = (output_spec(oversized, "text/markdown; charset=utf-8"),)
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            self._run_at(self.root / "oversized", groups=tuple(groups))

        one_megabyte = self.root / "one-megabyte.md"
        one_megabyte.write_bytes(b"#" + b"x" * (1024 * 1024 - 1))
        groups = list(self._specs())
        groups[0] = tuple(
            output_spec(one_megabyte, "text/markdown; charset=utf-8") for _ in range(5)
        )
        with self.assertRaisesRegex(ValueError, "node output aggregate"):
            self._run_at(self.root / "node-cap", groups=tuple(groups))

        groups = list(self._specs())
        for index in range(4):
            groups[index] = tuple(
                output_spec(one_megabyte, "text/markdown; charset=utf-8")
                for _ in range(5)
            )
        with patch(
            "tools.run_spider_universal_research_round8.MAX_ROUND8_NODE_OUTPUT_BYTES",
            8 * 1024 * 1024,
        ):
            with self.assertRaisesRegex(ValueError, "campaign output aggregate"):
                self._run_at(self.root / "campaign-cap", groups=tuple(groups))

    def test_direct_cli_bootstraps_without_pythonpath_with_explicit_outputs(self) -> None:
        workspace = self.root / "direct-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        command = [
            sys.executable,
            str(ROOT / "tools" / "run_spider_universal_research_round8.py"),
            "--workspace",
            str(workspace),
        ]
        flags = (
            "--generic-f-sorting-output",
            "--complement-refresh-g-output",
            "--refresh-h-discovery-output",
            "--complement-refresh-h-output",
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
        self.assertEqual(emitted["campaign_id"], ROUND8_CAMPAIGN_ID)
        self.assertEqual(emitted["selected_route_indexes"], list(ROUND8_ROUTE_INDEX_ORDER))
        self.assertEqual(
            emitted["expected_cumulative_cas_object_count"], ROUND8_DEFAULT_BLOB_COUNT
        )
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND8_RECORD_COUNT)


if __name__ == "__main__":
    unittest.main()
