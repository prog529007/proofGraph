from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import Claim, ClaimStatus, EvidenceEdge
from proofgraph.research import ResearchSubmission
from proofgraph.storage import FilesystemStorage
from proofgraph_spider_universal_round2 import ROUTE_TYPE_ORDER, FrontierRoutingPlan
from tools.bootstrap_spider_universal_fixtures import (
    round12_external_inputs_available,
)
import tools.run_spider_universal_research_round12 as round12_materializer
from tools.run_spider_universal_research_round12 import (
    DEFAULT_OUTPUTS_RELEASED,
    DURABLE_WORKSPACE,
    PARENT_BLOB_COUNT,
    PARENT_LEDGER_DIGEST,
    PARENT_LEDGER_SIZE,
    PARENT_RECORD_COUNT,
    PARENT_RECORD_SET_DIGEST,
    PARENT_REPLAY_INPUT_DIGEST,
    PARENT_ROUTING_PLAN_DIGEST,
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    ROUND12_CAMPAIGN_ID,
    ROUND12_DEFAULT_BLOB_COUNT,
    ROUND12_OUTPUT_ARITIES,
    ROUND12_RECORD_COUNT,
    ROUND12_ROUTE_INDEX_ORDER,
    ROUND12_ROUTING_ARTIFACT_KIND,
    ROUND12_SNAPSHOT_PROFILE,
    STATIC_CONTEXTS,
    TEMP_ONLY_DEFAULT_REPLAY,
    _cas_inventory,
    _default_hub_zero_recenter_outputs,
    output_spec,
    start_universal_spider_research_round12,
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


def _inode_tree_fingerprint(root: Path):
    """Capture exact names, inodes, metadata, link targets, and regular bytes."""

    if not root.exists() and not root.is_symlink():
        return ("missing",)
    paths = (root, *sorted(root.rglob("*"), key=lambda item: str(item)))
    rows = []
    for path in paths:
        metadata = path.lstat()
        relative = "." if path == root else str(path.relative_to(root))
        identity = (
            metadata.st_dev,
            metadata.st_ino,
            metadata.st_mode,
            metadata.st_nlink,
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )
        if stat.S_ISLNK(metadata.st_mode):
            payload = ("symlink", os.readlink(path))
        elif stat.S_ISREG(metadata.st_mode):
            payload = ("file", sha256_digest(path.read_bytes()))
        elif stat.S_ISDIR(metadata.st_mode):
            payload = ("directory",)
        else:
            payload = ("special",)
        rows.append((relative, identity, payload))
    return tuple(rows)


@unittest.skipUnless(
    round12_external_inputs_available(),
    "exact external Shan--Zhong PDF and pdftotext -layout inputs are unavailable",
)
class UniversalSpiderResearchRound12Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round12-"
        )
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        slugs = ("hub-zero-recenter",)
        self.output_paths: list[list[Path]] = []
        for node_index, (slug, count) in enumerate(
            zip(slugs, ROUND12_OUTPUT_ARITIES, strict=True)
        ):
            paths: list[Path] = []
            for output_index in range(count):
                suffix = ".md" if output_index == 0 else ".lean"
                path = self.root / f"{slug}-{output_index}{suffix}"
                if output_index == 0:
                    payload = (
                        f"# Synthetic {slug}\n\n"
                        f"Authority-inert round-twelve node {node_index}.\n"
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
        media = tuple(
            tuple(
                "text/markdown; charset=utf-8"
                if index == 0
                else "text/x-lean; charset=utf-8"
                for index in range(count)
            )
            for count in ROUND12_OUTPUT_ARITIES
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
        return start_universal_spider_research_round12(
            workspace,
            hub_zero_recenter_outputs=selected[0],
            parent_workspace=parent_workspace,
        )

    def _assert_fresh_rejection(
        self,
        workspace: Path,
        exception,
        message: str,
        operation,
    ) -> None:
        self.assertFalse(workspace.exists())
        with self.assertRaisesRegex(exception, message):
            operation()
        self.assertFalse(workspace.exists())

    @staticmethod
    def _parent_plan() -> FrontierRoutingPlan:
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as ledger:
            record = ledger.records(kind="UniversalResearchFrontierRoutingPlan")[0]
        return FrontierRoutingPlan.from_bytes(record.canonical_bytes)

    def test_exact_topology_dependencies_authority_and_exclusions(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], ROUND12_CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], ROUND12_SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(snapshot["parent_routing_plan_digest"], PARENT_ROUTING_PLAN_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_count"], PARENT_RECORD_COUNT)
        self.assertEqual(snapshot["parent_cas_object_count"], PARENT_BLOB_COUNT)
        self.assertEqual(
            snapshot["expected_cumulative_ledger_record_count"],
            ROUND12_RECORD_COUNT,
        )
        self.assertEqual(
            snapshot["expected_cumulative_cas_object_count"],
            ROUND12_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(snapshot["node_count"], 1)
        self.assertEqual(snapshot["output_arities"], [1])
        self.assertEqual(snapshot["selected_route_count"], 1)
        self.assertEqual(snapshot["selected_route_indexes"], [4])
        self.assertEqual(snapshot["selected_unique_route_indexes"], [4])
        self.assertEqual(snapshot["predecessor_dependency_count"], 0)
        self.assertEqual(snapshot["inherited_parent_dependency_count"], 0)
        self.assertEqual(snapshot["root_observational_status"], "unresolved")
        self.assertIs(snapshot["temp_only_default_replay"], True)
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
        self.assertEqual(snapshot["selected_route_types"], [route.route_type])
        self.assertEqual(
            snapshot["selected_route_payload_digests"], [route.payload_digest]
        )
        rows = snapshot["research_nodes"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["node_index"], 0)
        self.assertEqual(row["node_id"], "hub-zero-recenter-transformations-round12")
        self.assertEqual(row["route_index"], 4)
        self.assertEqual(row["route_type"], ROUTE_TYPE_ORDER[4])
        self.assertEqual(len(row["output_blob_digests"]), 1)
        self.assertEqual(row["inherited_parent_dependencies"], [])
        self.assertEqual(row["predecessor_dependencies"], [])
        self.assertEqual(row["measurement_state"], "unmeasured_external_import")

        expected_static = [
            {"payload_digest": item.digest, "payload_size": item.size}
            for item in STATIC_CONTEXTS
        ]
        self.assertEqual(row["static_context_dependencies"], expected_static)
        self.assertEqual(len(expected_static), 7)
        output_digest = sha256_digest(self.output_paths[0][0].read_bytes())
        self.assertEqual(row["output_blob_digests"], [output_digest])

        parent_inventory = _cas_inventory(
            PARENT_WORKSPACE, label="round-eleven parent"
        )
        for item in STATIC_CONTEXTS[:5]:
            self.assertIn(item.digest, parent_inventory)
        for item in STATIC_CONTEXTS[5:]:
            self.assertNotIn(item.digest, parent_inventory)

        checker_digest = (
            "sha256:14165b562c491776192c7519823620c238da8dcb976d3117d5b7913bea75e14f"
        )
        static_digests = {item["payload_digest"] for item in expected_static}
        self.assertNotIn(checker_digest, static_digests)
        self.assertNotIn(checker_digest, row["output_blob_digests"])

        inventory = _cas_inventory(self.workspace, label="round-twelve test")
        self.assertEqual(len(inventory), ROUND12_DEFAULT_BLOB_COUNT)
        self.assertIn(PARENT_SNAPSHOT_DIGEST, inventory)
        self.assertIn(PARENT_ROUTING_PLAN_DIGEST, inventory)
        self.assertIn(output_digest, inventory)
        self.assertNotIn(checker_digest, inventory)
        for item in STATIC_CONTEXTS[5:]:
            self.assertNotIn(item.digest, inventory)

        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND12_RECORD_COUNT)
            self.assertFalse(ledger.attempts())
            counts = Counter(record.kind for record in ledger.records())
            self.assertEqual(counts["Artifact"], 77)
            self.assertEqual(counts["EvidenceEdge"], 52)
            self.assertEqual(counts["ResearchNodeEnvelope"], 52)
            self.assertEqual(counts["ResearchNodeTelemetry"], 52)
            self.assertEqual(counts["ResearchSubmission"], 52)
            self.assertEqual(counts["ResearchTranscriptEntry"], 52)
            self.assertEqual(counts["ResearchWorkerIdentity"], 52)
            self.assertEqual(counts["ResearchTranscript"], 12)
            self.assertEqual(counts["ResearchSandboxPolicy"], 12)
            self.assertEqual(counts["UniversalResearchParentImport"], 11)
            self.assertEqual(counts["UniversalResearchRound12Input"], 1)
            self.assertEqual(counts["UniversalResearchRound12Snapshot"], 1)
            for kind in (
                "AttemptRecord",
                "CampaignActivationRecord",
                "ClaimStatusRecord",
                "ClosureRecord",
                "ProofReceipt",
                "SuccessorClassificationRecord",
                "ValidationRecord",
            ):
                self.assertFalse(ledger.records(kind=kind), kind)

    def test_defaults_exact_and_cli_default_is_temporary(self) -> None:
        self.assertIs(DEFAULT_OUTPUTS_RELEASED, True)
        self.assertIs(TEMP_ONLY_DEFAULT_REPLAY, True)
        groups = (_default_hub_zero_recenter_outputs(),)
        self.assertEqual(tuple(map(len, groups)), ROUND12_OUTPUT_ARITIES)
        expected = (
            (
                24808,
                "sha256:7b9a8afe43578210da4069d644dc8c91b8002512c85f1888dd65d61514a3568a",
            ),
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

        for item in STATIC_CONTEXTS:
            payload = item.path.read_bytes()
            self.assertEqual(len(payload), item.size)
            self.assertEqual(sha256_digest(payload), item.digest)
        extracted = subprocess.run(
            [
                "/usr/bin/pdftotext",
                "-layout",
                str(STATIC_CONTEXTS[5].path),
                "-",
            ],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        self.assertEqual(extracted.returncode, 0, extracted.stderr)
        self.assertEqual(extracted.stdout, STATIC_CONTEXTS[6].path.read_bytes())

        temp_base = self.root / "cli-temporary-base"
        temp_base.mkdir()
        durable_before = _tree_fingerprint(DURABLE_WORKSPACE)
        parent_before = _tree_fingerprint(PARENT_WORKSPACE)
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        environment["TMPDIR"] = str(temp_base)
        completed = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools" / "run_spider_universal_research_round12.py"),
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
        self.assertEqual(
            emitted["expected_cumulative_ledger_record_count"],
            ROUND12_RECORD_COUNT,
        )
        self.assertEqual(
            emitted["expected_cumulative_cas_object_count"],
            ROUND12_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            [
                digest
                for row in emitted["research_nodes"]
                for digest in row["output_blob_digests"]
            ],
            [digest for _, digest in expected],
        )
        self.assertEqual(list(temp_base.iterdir()), [])
        self.assertEqual(_tree_fingerprint(DURABLE_WORKSPACE), durable_before)
        self.assertEqual(_tree_fingerprint(PARENT_WORKSPACE), parent_before)

    def test_new_edges_nonclosing_and_submissions_authority_inert(self) -> None:
        result = self._run()
        rows = result.snapshot["research_nodes"]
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
            }
        new_edge_digests = set(result.snapshot["new_tests_edge_digests"])
        new_edges = tuple(edge for edge in edges if edge.edge_digest in new_edge_digests)
        self.assertEqual(len(new_edges), 1)
        graph = ClaimGraph(claims, edges)
        for edge in new_edges:
            self.assertEqual(edge.kind, EvidenceEdgeKind.TESTS.value)
            closure = graph.structural_closure(
                claim_digest=edge.parent_claim_digest,
                supporting_edge_digest=edge.edge_digest,
                requested_status=ClaimStatus.PROVED,
                child_statuses={},
                evidence_valid=True,
                assembly_valid=True,
                coverage_valid=True,
            )
            self.assertFalse(closure.eligible)
            self.assertIsNone(closure.status)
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
            input_record = ledger.records(kind="UniversalResearchRound12Input")[0]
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
            self.assertEqual(len(ledger.records()), ROUND12_RECORD_COUNT)

        cas_prefix = self.root / "partial-cas"
        FilesystemStorage(cas_prefix / "content").put(self.output_paths[0][0].read_bytes())
        recovered_cas = self._run_at(cas_prefix)
        self.assertEqual(
            recovered_cas.snapshot["expected_cumulative_cas_object_count"],
            ROUND12_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            len(_cas_inventory(cas_prefix, label="recovered round-twelve CAS")),
            ROUND12_DEFAULT_BLOB_COUNT,
        )

    def test_existing_injection_and_malformed_ledger_reject_prewrite(self) -> None:
        honest = self.root / "honest-input"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound12Input")[0]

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
        cases.append(("exact reviewed parent ledger", injected))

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
            external_before = None if external_ledger is None else external_ledger.read_bytes()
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

    def test_parent_ledger_bytes_schema_and_sidecars_reject_without_mutation(self) -> None:
        reviewed_ledger = PARENT_WORKSPACE / "research.sqlite3"
        reviewed_payload = reviewed_ledger.read_bytes()
        self.assertEqual(len(reviewed_payload), PARENT_LEDGER_SIZE)
        self.assertEqual(sha256_digest(reviewed_payload), PARENT_LEDGER_DIGEST)

        byte_cases: list[tuple[str, Path]] = []
        zero = self.root / "zero-parent-ledger"
        shutil.copytree(PARENT_WORKSPACE, zero)
        (zero / "research.sqlite3").write_bytes(b"")
        byte_cases.append(("zero", zero))

        truncated = self.root / "truncated-parent-ledger"
        shutil.copytree(PARENT_WORKSPACE, truncated)
        (truncated / "research.sqlite3").write_bytes(reviewed_payload[:4096])
        byte_cases.append(("truncated", truncated))

        malformed_header = self.root / "malformed-header-parent-ledger"
        shutil.copytree(PARENT_WORKSPACE, malformed_header)
        malformed_payload = bytearray(reviewed_payload)
        malformed_payload[:16] = b"not sqlite data!"
        (malformed_header / "research.sqlite3").write_bytes(malformed_payload)
        byte_cases.append(("malformed-header", malformed_header))

        wrong_schema = self.root / "wrong-schema-parent-ledger"
        shutil.copytree(PARENT_WORKSPACE, wrong_schema)
        wrong_schema_ledger = wrong_schema / "research.sqlite3"
        wrong_schema_ledger.unlink()
        connection = sqlite3.connect(wrong_schema_ledger)
        try:
            connection.execute("CREATE TABLE unrelated(value TEXT)")
            connection.execute("PRAGMA user_version = 999")
            connection.commit()
        finally:
            connection.close()
        byte_cases.append(("wrong-schema", wrong_schema))

        for label, parent in byte_cases:
            child = self.root / f"rejected-byte-child-{label}"
            parent_before = _tree_fingerprint(parent)
            ledger_before = _hardlink_fingerprint(parent / "research.sqlite3")
            with self.subTest(parent_ledger=label):
                with self.assertRaisesRegex(
                    RuntimeError, "exact reviewed parent ledger"
                ):
                    self._run_at(child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(parent), parent_before)
                self.assertEqual(
                    _hardlink_fingerprint(parent / "research.sqlite3"), ledger_before
                )
                self.assertFalse(child.exists())

        for suffix in ("-wal", "-shm", "-journal"):
            parent = self.root / f"parent-sidecar{suffix}"
            shutil.copytree(PARENT_WORKSPACE, parent)
            sidecar = parent / f"research.sqlite3{suffix}"
            sidecar.write_bytes(suffix.encode())
            child = self.root / f"rejected-sidecar-child{suffix}"
            parent_before = _tree_fingerprint(parent)
            ledger_before = _hardlink_fingerprint(parent / "research.sqlite3")
            sidecar_before = _hardlink_fingerprint(sidecar)
            with self.subTest(parent_sidecar=suffix):
                with self.assertRaisesRegex(ValueError, "must not have SQLite sidecars"):
                    self._run_at(child, parent_workspace=parent)
                self.assertEqual(_tree_fingerprint(parent), parent_before)
                self.assertEqual(
                    _hardlink_fingerprint(parent / "research.sqlite3"), ledger_before
                )
                self.assertEqual(_hardlink_fingerprint(sidecar), sidecar_before)
                self.assertFalse(child.exists())

        hardlinked = self.root / "hardlinked-parent-sidecar"
        shutil.copytree(PARENT_WORKSPACE, hardlinked)
        outside = self.root / "external-parent-wal"
        outside.write_bytes(b"external wal")
        os.link(outside, hardlinked / "research.sqlite3-wal")
        child = self.root / "rejected-hardlinked-sidecar-child"
        parent_before = _tree_fingerprint(hardlinked)
        outside_before = _hardlink_fingerprint(outside)
        ledger_before = _hardlink_fingerprint(hardlinked / "research.sqlite3")
        with self.assertRaisesRegex(ValueError, "exactly one hard link"):
            self._run_at(child, parent_workspace=hardlinked)
        self.assertEqual(_tree_fingerprint(hardlinked), parent_before)
        self.assertEqual(_hardlink_fingerprint(outside), outside_before)
        self.assertEqual(
            _hardlink_fingerprint(hardlinked / "research.sqlite3"), ledger_before
        )
        self.assertFalse(child.exists())

        parent_before = _tree_fingerprint(PARENT_WORKSPACE)
        ledger_before = _hardlink_fingerprint(reviewed_ledger)
        self._run_at(self.root / "exact-parent-success")
        self.assertEqual(_tree_fingerprint(PARENT_WORKSPACE), parent_before)
        self.assertEqual(_hardlink_fingerprint(reviewed_ledger), ledger_before)

    def test_parent_cas_skeleton_is_required_and_never_recreated(self) -> None:
        required_directories = (
            "content",
            "content/v1",
            "content/v1/objects",
            "content/v1/objects/sha256",
            "content/v1/quarantine",
            "content/v1/quarantine/sha256",
        )
        for index, relative in enumerate(required_directories):
            parent = self.root / f"missing-parent-cas-directory-{index}"
            shutil.copytree(PARENT_WORKSPACE, parent)
            missing = parent / relative
            displaced = self.root / f"displaced-parent-cas-directory-{index}"
            missing.replace(displaced)
            child = self.root / f"missing-parent-cas-child-{index}"
            parent_before = _inode_tree_fingerprint(parent)
            displaced_before = _inode_tree_fingerprint(displaced)
            with self.subTest(missing_parent_cas_directory=relative):
                self._assert_fresh_rejection(
                    child,
                    ValueError,
                    "exact existing CAS directory",
                    lambda child=child, parent=parent: self._run_at(
                        child, parent_workspace=parent
                    ),
                )
                self.assertEqual(_inode_tree_fingerprint(parent), parent_before)
                self.assertEqual(_inode_tree_fingerprint(displaced), displaced_before)

        parent = self.root / "missing-quarantine-and-bad-output-parent"
        shutil.copytree(PARENT_WORKSPACE, parent)
        missing_quarantine = parent / "content" / "v1" / "quarantine"
        displaced_quarantine = self.root / "displaced-quarantine-for-bad-output"
        missing_quarantine.replace(displaced_quarantine)
        bad_groups = (
            (
                output_spec(
                    self.root / "also-missing-output.md",
                    "text/markdown; charset=utf-8",
                ),
            ),
        )
        child = self.root / "missing-quarantine-and-bad-output-child"
        parent_before = _inode_tree_fingerprint(parent)
        displaced_before = _inode_tree_fingerprint(displaced_quarantine)
        self._assert_fresh_rejection(
            child,
            ValueError,
            "exact existing CAS directory",
            lambda: self._run_at(child, parent_workspace=parent, groups=bad_groups),
        )
        self.assertEqual(_inode_tree_fingerprint(parent), parent_before)
        self.assertEqual(
            _inode_tree_fingerprint(displaced_quarantine), displaced_before
        )

        parent_before = _inode_tree_fingerprint(PARENT_WORKSPACE)
        self._run_at(self.root / "read-only-parent-cas-success")
        self.assertEqual(_inode_tree_fingerprint(PARENT_WORKSPACE), parent_before)

    def test_parent_child_and_source_overlap_reject_before_write(self) -> None:
        same = self.root / "same-parent-child"
        shutil.copytree(PARENT_WORKSPACE, same)
        nested_parent = self.root / "nested-child-parent"
        shutil.copytree(PARENT_WORKSPACE, nested_parent)
        nested_child = nested_parent / "content" / "nested-round-twelve"
        outer_child = self.root / "outer-child"
        outer_parent = outer_child / "nested-parent"
        shutil.copytree(PARENT_WORKSPACE, outer_parent)
        alias_target = self.root / "alias-target"
        shutil.copytree(PARENT_WORKSPACE, alias_target)
        parent_alias = self.root / "parent-alias"
        parent_alias.symlink_to(alias_target, target_is_directory=True)
        alias_child = parent_alias / "content" / "nested-round-twelve"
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
        groups[0] = (output_spec(nested_output, "text/markdown; charset=utf-8"),)
        before = _tree_fingerprint(source_child)
        with self.assertRaisesRegex(ValueError, "workspace and source paths"):
            self._run_at(source_child, groups=tuple(groups))
        self.assertEqual(_tree_fingerprint(source_child), before)

        inherited_source_child = (
            ROOT
            / "runtime"
            / "spider_universal_round6"
            / "round12-rejected-source-overlap"
        )
        self.assertFalse(inherited_source_child.exists())
        with self.assertRaisesRegex(ValueError, "repository source trees"):
            self._run_at(inherited_source_child)
        self.assertFalse(inherited_source_child.exists())

    def test_child_and_parent_hardlinks_reject_without_external_mutation(self) -> None:
        honest = self.root / "hardlink-input-source"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound12Input")[0]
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
        FilesystemStorage(unexpected / "content").put(b"unreferenced-round-twelve-object")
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

    def test_output_schema_arity_and_byte_caps_fail_before_storage(self) -> None:
        groups = list(self._specs())
        groups[0] = (
            output_spec(
                self.root / "missing.md",
                "text/markdown; charset=utf-8",
            ),
        )
        workspace = self.root / "missing-output"
        self._assert_fresh_rejection(
            workspace,
            ValueError,
            "cannot be read safely",
            lambda: self._run_at(workspace, groups=tuple(groups)),
        )

        redirect = self.root / "redirect.md"
        redirect.symlink_to(self.output_paths[0][0])
        groups = list(self._specs())
        groups[0] = (
            output_spec(redirect, "text/markdown; charset=utf-8"),
        )
        redirected_workspace = self.root / "redirected-output"
        self._assert_fresh_rejection(
            redirected_workspace,
            ValueError,
            "bounded regular file",
            lambda: self._run_at(redirected_workspace, groups=tuple(groups)),
        )

        self.output_paths[0][0].write_bytes(b"\xff")
        malformed_workspace = self.root / "malformed-output"
        self._assert_fresh_rejection(
            malformed_workspace,
            ValueError,
            "must be UTF-8",
            lambda: self._run_at(malformed_workspace),
        )
        self.output_paths[0][0].write_bytes(b" \n")
        empty_workspace = self.root / "empty-markdown"
        self._assert_fresh_rejection(
            empty_workspace,
            ValueError,
            "primary Markdown output is empty",
            lambda: self._run_at(empty_workspace),
        )
        self.output_paths[0][0].write_bytes(b"# restored\n")

        frozen = _default_hub_zero_recenter_outputs()[0]
        drift_payload = bytearray(frozen.path.read_bytes())
        drift_payload[-1] = 32 if drift_payload[-1] != 32 else 10
        drift_path = self.root / "frozen-output-drift.md"
        drift_path.write_bytes(drift_payload)
        drift_spec = type(frozen)(
            drift_path,
            frozen.media_type,
            frozen.expected_size,
            frozen.expected_digest,
        )
        drift_workspace = self.root / "frozen-output-drift"
        self._assert_fresh_rejection(
            drift_workspace,
            RuntimeError,
            "frozen round-twelve output drifted",
            lambda: self._run_at(drift_workspace, groups=((drift_spec,),)),
        )

        original = self._specs()[0][0]
        for label, wrong in (
            ("empty", ()),
            ("extra", (original, original)),
        ):
            with self.subTest(wrong_arity=label):
                workspace = self.root / f"wrong-arity-{label}"
                self._assert_fresh_rejection(
                    workspace,
                    ValueError,
                    "requires exactly",
                    lambda workspace=workspace, wrong=wrong: self._run_at(
                        workspace,
                        parent_workspace=self.root / "missing-parent",
                        groups=(wrong,),
                    ),
                )

        list_workspace = self.root / "list-output"
        self._assert_fresh_rejection(
            list_workspace,
            TypeError,
            "exact _OutputSpec tuples",
            lambda: start_universal_spider_research_round12(
                list_workspace,
                hub_zero_recenter_outputs=[original],
            ),
        )

        wrong_media = (
            output_spec(self.output_paths[0][0], "text/plain; charset=utf-8"),
        )
        wrong_media_workspace = self.root / "wrong-media"
        self._assert_fresh_rejection(
            wrong_media_workspace,
            ValueError,
            "primary output must be Markdown",
            lambda: self._run_at(wrong_media_workspace, groups=(wrong_media,)),
        )

        oversized = self.root / "oversized.md"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        groups = (
            (output_spec(oversized, "text/markdown; charset=utf-8"),),
        )
        oversized_workspace = self.root / "oversized"
        self._assert_fresh_rejection(
            oversized_workspace,
            ValueError,
            "bounded regular file",
            lambda: self._run_at(oversized_workspace, groups=groups),
        )

        bounded = self.root / "bounded.md"
        bounded_payload = b"#" + b"x" * (64 * 1024 - 1)
        bounded.write_bytes(bounded_payload)
        bounded_groups = (
            (output_spec(bounded, "text/markdown; charset=utf-8"),),
        )
        with patch(
            "tools.run_spider_universal_research_round12.MAX_ROUND12_OUTPUT_BLOB_BYTES",
            128 * 1024,
        ), patch(
            "tools.run_spider_universal_research_round12.MAX_ROUND12_NODE_OUTPUT_BYTES",
            len(bounded_payload) - 1,
        ):
            node_cap_workspace = self.root / "node-cap"
            self._assert_fresh_rejection(
                node_cap_workspace,
                ValueError,
                "node output aggregate",
                lambda: self._run_at(node_cap_workspace, groups=bounded_groups),
            )

        with patch(
            "tools.run_spider_universal_research_round12.MAX_ROUND12_OUTPUT_BLOB_BYTES",
            128 * 1024,
        ), patch(
            "tools.run_spider_universal_research_round12.MAX_ROUND12_NODE_OUTPUT_BYTES",
            128 * 1024,
        ), patch(
            "tools.run_spider_universal_research_round12.MAX_ROUND12_ALL_OUTPUT_BYTES",
            len(bounded_payload) - 1,
        ):
            campaign_cap_workspace = self.root / "campaign-cap"
            self._assert_fresh_rejection(
                campaign_cap_workspace,
                ValueError,
                "campaign output aggregate",
                lambda: self._run_at(
                    campaign_cap_workspace, groups=bounded_groups
                ),
            )

        completed = subprocess.CompletedProcess(
            args=["pdftotext"],
            returncode=0,
            stdout=b"mutated extraction",
            stderr=b"",
        )
        derivation_workspace = self.root / "bad-derivation"
        with patch(
            "tools.run_spider_universal_research_round12.subprocess.run",
            return_value=completed,
        ):
            self._assert_fresh_rejection(
                derivation_workspace,
                RuntimeError,
                "exact pdftotext -layout",
                lambda: self._run_at(derivation_workspace),
            )

    def test_context_seed_source_and_topology_preflights_leave_fresh_child_absent(
        self,
    ) -> None:
        context_workspace = self.root / "static-context-read-failure"
        with patch(
            "tools.run_spider_universal_research_round12._read_frozen_file",
            side_effect=RuntimeError("synthetic static-context read failure"),
        ):
            self._assert_fresh_rejection(
                context_workspace,
                RuntimeError,
                "synthetic static-context read failure",
                lambda: self._run_at(context_workspace),
            )

        seed_workspace = self.root / "seed-read-failure"
        with patch.object(
            round12_materializer,
            "SOURCE_SEED_PATH",
            self.root / "missing-campaign-seed.json",
        ):
            self._assert_fresh_rejection(
                seed_workspace,
                ValueError,
                "source cannot be read safely",
                lambda: self._run_at(seed_workspace),
            )

        original_read_source = round12_materializer._read_source
        rejected_implementation = ROOT / "tools" / "run_spider_universal_research_round11.py"

        def reject_implementation_source(
            path: Path, *, maximum: int, canonical_json: bool = False
        ) -> bytes:
            if path == rejected_implementation:
                raise ValueError("synthetic implementation-source read failure")
            return original_read_source(
                path,
                maximum=maximum,
                canonical_json=canonical_json,
            )

        implementation_workspace = self.root / "implementation-read-failure"
        with patch.object(
            round12_materializer,
            "_read_source",
            side_effect=reject_implementation_source,
        ):
            self._assert_fresh_rejection(
                implementation_workspace,
                ValueError,
                "synthetic implementation-source read failure",
                lambda: self._run_at(implementation_workspace),
            )

        topology_workspace = self.root / "topology-construction-failure"
        with patch.object(
            ClaimGraph,
            "structural_closure",
            side_effect=RuntimeError("synthetic topology construction failure"),
        ):
            self._assert_fresh_rejection(
                topology_workspace,
                RuntimeError,
                "synthetic topology construction failure",
                lambda: self._run_at(topology_workspace),
            )

    def test_direct_cli_bootstraps_without_pythonpath_with_explicit_outputs(self) -> None:
        workspace = self.root / "direct-cli"
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        command = [
            sys.executable,
            str(ROOT / "tools" / "run_spider_universal_research_round12.py"),
            "--workspace",
            str(workspace),
            "--hub-zero-recenter-output",
            str(self.output_paths[0][0]),
        ]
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
        self.assertEqual(emitted["campaign_id"], ROUND12_CAMPAIGN_ID)
        self.assertEqual(
            emitted["selected_route_indexes"],
            list(ROUND12_ROUTE_INDEX_ORDER),
        )
        self.assertEqual(
            emitted["expected_cumulative_cas_object_count"],
            ROUND12_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND12_RECORD_COUNT)


if __name__ == "__main__":
    unittest.main()
