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
from tools.run_spider_universal_research_round10 import (
    DEFAULT_OUTPUTS_RELEASED,
    DURABLE_WORKSPACE,
    PARENT_BLOB_COUNT,
    PARENT_RECORD_COUNT,
    PARENT_RECORD_SET_DIGEST,
    PARENT_REPLAY_INPUT_DIGEST,
    PARENT_ROUTING_PLAN_DIGEST,
    PARENT_SNAPSHOT_DIGEST,
    PARENT_WORKSPACE,
    PARTIAL_C3_REPORT,
    ROUND10_CAMPAIGN_ID,
    ROUND10_DEFAULT_BLOB_COUNT,
    ROUND10_OUTPUT_ARITIES,
    ROUND10_RECORD_COUNT,
    ROUND10_ROUTE_INDEX_ORDER,
    ROUND10_ROUTING_ARTIFACT_KIND,
    ROUND10_SNAPSHOT_PROFILE,
    TEMP_ONLY_DEFAULT_REPLAY,
    _cas_inventory,
    _default_a0_inverse_outputs,
    _default_c3_complete_lean_outputs,
    _default_c3_complete_paper_outputs,
    _default_long_tail_lean_outputs,
    _default_long_tail_paper_outputs,
    _default_terminal_j_lean_outputs,
    _default_terminal_j_paper_outputs,
    output_spec,
    start_universal_spider_research_round10,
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


class UniversalSpiderResearchRound10Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-universal-spider-round10-"
        )
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        slugs = (
            "long-tail-paper",
            "long-tail-lean",
            "terminal-j-paper",
            "terminal-j-lean",
            "a0-inverse",
            "c3-complete-paper",
            "c3-complete-lean",
        )
        self.output_paths: list[list[Path]] = []
        for node_index, (slug, count) in enumerate(
            zip(slugs, ROUND10_OUTPUT_ARITIES, strict=True)
        ):
            paths: list[Path] = []
            for output_index in range(count):
                suffix = ".md" if output_index == 0 else ".lean"
                path = self.root / f"{slug}-{output_index}{suffix}"
                if output_index == 0:
                    payload = (
                        f"# Synthetic {slug}\n\n"
                        f"Authority-inert round-ten node {node_index}.\n"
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
            for count in ROUND10_OUTPUT_ARITIES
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
        return start_universal_spider_research_round10(
            workspace,
            long_tail_paper_outputs=selected[0],
            long_tail_lean_outputs=selected[1],
            terminal_j_paper_outputs=selected[2],
            terminal_j_lean_outputs=selected[3],
            a0_inverse_outputs=selected[4],
            c3_complete_paper_outputs=selected[5],
            c3_complete_lean_outputs=selected[6],
            parent_workspace=parent_workspace,
        )

    @staticmethod
    def _parent_plan() -> FrontierRoutingPlan:
        with SQLiteLedger(PARENT_WORKSPACE / "research.sqlite3") as ledger:
            record = ledger.records(kind="UniversalResearchFrontierRoutingPlan")[0]
        return FrontierRoutingPlan.from_bytes(record.canonical_bytes)

    def test_exact_topology_dependencies_authority_and_exclusions(self) -> None:
        result = self._run()
        snapshot = result.snapshot
        self.assertEqual(snapshot["campaign_id"], ROUND10_CAMPAIGN_ID)
        self.assertEqual(snapshot["snapshot_profile"], ROUND10_SNAPSHOT_PROFILE)
        self.assertEqual(snapshot["parent_snapshot_digest"], PARENT_SNAPSHOT_DIGEST)
        self.assertEqual(snapshot["parent_routing_plan_digest"], PARENT_ROUTING_PLAN_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_set_digest"], PARENT_RECORD_SET_DIGEST)
        self.assertEqual(snapshot["parent_ledger_record_count"], PARENT_RECORD_COUNT)
        self.assertEqual(snapshot["parent_cas_object_count"], PARENT_BLOB_COUNT)
        self.assertEqual(snapshot["expected_cumulative_ledger_record_count"], 392)
        self.assertEqual(
            snapshot["expected_cumulative_cas_object_count"],
            ROUND10_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(snapshot["node_count"], 7)
        self.assertEqual(snapshot["output_arities"], [1, 3, 1, 3, 1, 1, 3])
        self.assertEqual(snapshot["selected_route_count"], 7)
        self.assertEqual(snapshot["selected_route_indexes"], [4] * 7)
        self.assertEqual(snapshot["selected_unique_route_indexes"], [4])
        self.assertEqual(snapshot["predecessor_dependency_count"], 8)
        self.assertEqual(snapshot["inherited_parent_dependency_count"], 7)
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
        self.assertEqual(snapshot["selected_route_types"], [route.route_type] * 7)
        self.assertEqual(
            snapshot["selected_route_payload_digests"], [route.payload_digest] * 7
        )
        rows = snapshot["research_nodes"]
        expected_ids = [
            "terminal-boundary-long-tail-paper-round10",
            "terminal-boundary-long-tail-lean-round10",
            "terminal-j-alpha-forest-paper-round10",
            "terminal-j-alpha-forest-lean-round10",
            "terminal-a0-inverse-threshold-round10",
            "terminal-c3-complete-paper-round10",
            "terminal-c3-complete-lean-round10",
        ]
        self.assertEqual([row["node_index"] for row in rows], list(range(7)))
        self.assertEqual([row["node_id"] for row in rows], expected_ids)
        self.assertEqual([row["route_index"] for row in rows], [4] * 7)
        self.assertEqual([row["route_type"] for row in rows], [ROUTE_TYPE_ORDER[4]] * 7)
        self.assertEqual([len(row["output_blob_digests"]) for row in rows], list(ROUND10_OUTPUT_ARITIES))

        inherited = [
            [(item["parent_node_index"], item["output_indexes"]) for item in row["inherited_parent_dependencies"]]
            for row in rows
        ]
        self.assertEqual(
            inherited,
            [
                [(0, [0]), (2, [0])],
                [],
                [(0, [0]), (2, [0]), (3, [0, 1])],
                [],
                [(0, [0])],
                [(2, [0])],
                [],
            ],
        )
        predecessors = [
            [(item["node_index"], item["output_indexes"]) for item in row["predecessor_dependencies"]]
            for row in rows
        ]
        self.assertEqual(
            predecessors,
            [
                [],
                [(0, [0])],
                [(0, [0])],
                [(2, [0])],
                [(0, [0]), (2, [0])],
                [(0, [0])],
                [(1, [1]), (5, [0])],
            ],
        )
        expected_static = [
            [
                ("sha256:1a80f19e882d5bfab79d8fadc2c33ebf0548745df60c8382f7e19e2c7659eec8", 14963),
                ("sha256:f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e", 21094),
                ("sha256:6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1", 7937),
            ],
            [
                ("sha256:5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e", 15901),
                ("sha256:8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084", 59527),
            ],
            [
                ("sha256:6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224", 16044),
                ("sha256:8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067", 58294),
                ("sha256:6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3", 58730),
                ("sha256:c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200", 9392),
            ],
            [
                ("sha256:8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067", 58294),
            ],
            [
                ("sha256:f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e", 21094),
                ("sha256:a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7", 15481),
                ("sha256:56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2", 14990),
                ("sha256:803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3", 18206),
                ("sha256:8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42", 23147),
                ("sha256:6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224", 16044),
                ("sha256:8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067", 58294),
            ],
            [
                ("sha256:6a7f359c7ca467b68b3449b2baf542a88328599da25759655c8a4d11c8b1c5fb", 17022),
                ("sha256:6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224", 16044),
            ],
            [
                ("sha256:ae514e32250eed39eec86867c0cd015668d784ab725a1006d062a58193784b62", 23210),
                ("sha256:8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067", 58294),
            ],
        ]
        self.assertEqual(
            [
                [
                    (item["payload_digest"], item["payload_size"])
                    for item in row["static_context_dependencies"]
                ]
                for row in rows
            ],
            expected_static,
        )
        partial_rows = rows[5]["static_context_dependencies"]
        self.assertIn(
            {"payload_digest": PARTIAL_C3_REPORT.digest, "payload_size": 17022},
            partial_rows,
        )
        all_outputs = {
            digest for row in rows for digest in row["output_blob_digests"]
        }
        self.assertNotIn(PARTIAL_C3_REPORT.digest, all_outputs)
        parent_inventory = _cas_inventory(PARENT_WORKSPACE, label="round-nine parent")
        for dependency_rows in expected_static:
            for digest, _ in dependency_rows:
                if digest != PARTIAL_C3_REPORT.digest:
                    self.assertIn(digest, parent_inventory)
        self.assertNotIn(PARTIAL_C3_REPORT.digest, parent_inventory)

        forbidden_paths = (
            ROOT / "runtime/spider_universal_round14/terminal_a0a1_three_cge4_alpha_forests.md",
            ROOT / "runtime/spider_universal_round14/terminal_c3_seam5_fixed_endpoint_obstruction.md",
            ROOT / "runtime/spider_universal_round15/terminal_cge4_finite_carrier_obstruction.md",
            ROOT / "runtime/spider_universal_round15/terminal_u_ray_hubzero.md",
            ROOT / "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURay.lean",
            ROOT / "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalURayAudit.lean",
        )
        forbidden_digests = {
            sha256_digest(path.read_bytes()) for path in forbidden_paths if path.exists()
        }
        inventory = _cas_inventory(self.workspace, label="round-ten test")
        self.assertTrue(forbidden_digests.isdisjoint(inventory))
        self.assertNotIn(PARTIAL_C3_REPORT.digest, inventory)
        self.assertEqual(len(inventory), ROUND10_DEFAULT_BLOB_COUNT)
        self.assertIn(PARENT_SNAPSHOT_DIGEST, inventory)
        self.assertIn(PARENT_ROUTING_PLAN_DIGEST, inventory)

        with SQLiteLedger(self.workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND10_RECORD_COUNT)
            self.assertFalse(ledger.attempts())
            counts = Counter(record.kind for record in ledger.records())
            self.assertEqual(counts["Artifact"], 66)
            self.assertEqual(counts["EvidenceEdge"], 45)
            self.assertEqual(counts["ResearchNodeEnvelope"], 45)
            self.assertEqual(counts["ResearchNodeTelemetry"], 45)
            self.assertEqual(counts["ResearchSubmission"], 45)
            self.assertEqual(counts["ResearchTranscriptEntry"], 45)
            self.assertEqual(counts["ResearchWorkerIdentity"], 45)
            self.assertEqual(counts["ResearchTranscript"], 10)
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
        groups = (
            _default_long_tail_paper_outputs(),
            _default_long_tail_lean_outputs(),
            _default_terminal_j_paper_outputs(),
            _default_terminal_j_lean_outputs(),
            _default_a0_inverse_outputs(),
            _default_c3_complete_paper_outputs(),
            _default_c3_complete_lean_outputs(),
        )
        self.assertEqual(tuple(map(len, groups)), ROUND10_OUTPUT_ARITIES)
        expected = (
            (12268, "sha256:5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba"),
            (5844, "sha256:ce19977b72eb8f36fb29cb363594d51246ac8d99af32fc25498a650a48b32c29"),
            (23789, "sha256:71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094"),
            (4512, "sha256:83d998c85091e3ac64d191cf98e9c26655a0258f415813d6a7b4b5cae376c232"),
            (17934, "sha256:abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687"),
            (8403, "sha256:895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9"),
            (68300, "sha256:a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8"),
            (8548, "sha256:1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1"),
            (20800, "sha256:df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e"),
            (19493, "sha256:919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec"),
            (7459, "sha256:4887fc0e56a1cc9e368d9107d64ecb6dafd1d2684079354aba857c80bd127068"),
            (119959, "sha256:3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377"),
            (14407, "sha256:aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69"),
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
                str(ROOT / "tools" / "run_spider_universal_research_round10.py"),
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
        self.assertEqual(emitted["expected_cumulative_ledger_record_count"], 392)
        self.assertEqual(emitted["expected_cumulative_cas_object_count"], 160)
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
        self.assertEqual(len(new_edges), 7)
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
            input_record = ledger.records(kind="UniversalResearchRound10Input")[0]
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
            self.assertEqual(len(ledger.records()), ROUND10_RECORD_COUNT)

        cas_prefix = self.root / "partial-cas"
        FilesystemStorage(cas_prefix / "content").put(self.output_paths[1][1].read_bytes())
        recovered_cas = self._run_at(cas_prefix)
        self.assertEqual(
            recovered_cas.snapshot["expected_cumulative_cas_object_count"],
            ROUND10_DEFAULT_BLOB_COUNT,
        )
        self.assertEqual(
            len(_cas_inventory(cas_prefix, label="recovered round-ten CAS")),
            ROUND10_DEFAULT_BLOB_COUNT,
        )

    def test_existing_injection_and_malformed_ledger_reject_prewrite(self) -> None:
        honest = self.root / "honest-input"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound10Input")[0]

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

    def test_parent_child_and_source_overlap_reject_before_write(self) -> None:
        same = self.root / "same-parent-child"
        shutil.copytree(PARENT_WORKSPACE, same)
        nested_parent = self.root / "nested-child-parent"
        shutil.copytree(PARENT_WORKSPACE, nested_parent)
        nested_child = nested_parent / "content" / "nested-round-ten"
        outer_child = self.root / "outer-child"
        outer_parent = outer_child / "nested-parent"
        shutil.copytree(PARENT_WORKSPACE, outer_parent)
        alias_target = self.root / "alias-target"
        shutil.copytree(PARENT_WORKSPACE, alias_target)
        parent_alias = self.root / "parent-alias"
        parent_alias.symlink_to(alias_target, target_is_directory=True)
        alias_child = parent_alias / "content" / "nested-round-ten"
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

    def test_child_and_parent_hardlinks_reject_without_external_mutation(self) -> None:
        honest = self.root / "hardlink-input-source"
        self._run_at(honest)
        with SQLiteLedger(honest / "research.sqlite3") as ledger:
            input_record = ledger.records(kind="UniversalResearchRound10Input")[0]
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
        FilesystemStorage(unexpected / "content").put(b"unreferenced-round-ten-object")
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
        groups[0] = (output_spec(self.root / "missing.md", "text/markdown; charset=utf-8"),)
        workspace = self.root / "missing-output"
        with self.assertRaisesRegex(ValueError, "cannot be read safely"):
            self._run_at(workspace, groups=tuple(groups))
        self.assertFalse((workspace / "research.sqlite3").exists())
        self.assertFalse((workspace / "content").exists())

        redirect = self.root / "redirect.md"
        redirect.symlink_to(self.output_paths[0][0])
        groups = list(self._specs())
        groups[0] = (output_spec(redirect, "text/markdown; charset=utf-8"),)
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            self._run_at(self.root / "redirected-output", groups=tuple(groups))

        self.output_paths[4][0].write_bytes(b"\xff")
        with self.assertRaisesRegex(ValueError, "must be UTF-8"):
            self._run_at(self.root / "malformed-output")
        self.output_paths[4][0].write_bytes(b" \n")
        with self.assertRaisesRegex(ValueError, "primary Markdown output is empty"):
            self._run_at(self.root / "empty-markdown")
        self.output_paths[4][0].write_bytes(b"# restored\n")

        missing = self.root / "missing"
        for group_index, count in enumerate(ROUND10_OUTPUT_ARITIES):
            groups = list(self._specs())
            wrong_count = 2 if count == 1 else 2
            groups[group_index] = tuple(groups[group_index][:wrong_count])
            if len(groups[group_index]) == count:
                groups[group_index] = (*groups[group_index], groups[group_index][0])
            with self.subTest(wrong_arity=group_index):
                with self.assertRaisesRegex(ValueError, "requires exactly"):
                    self._run_at(
                        self.root / f"wrong-arity-{group_index}",
                        parent_workspace=missing / "missing-parent",
                        groups=tuple(groups),
                    )

        oversized = self.root / "oversized.md"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        groups = list(self._specs())
        groups[4] = (output_spec(oversized, "text/markdown; charset=utf-8"),)
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            self._run_at(self.root / "oversized", groups=tuple(groups))

        one_megabyte = self.root / "one-megabyte.md"
        one_megabyte.write_bytes(b"#" + b"x" * (1024 * 1024 - 1))
        groups = list(self._specs())
        groups[1] = tuple(
            output_spec(one_megabyte, "text/markdown; charset=utf-8") for _ in range(3)
        )
        with patch(
            "tools.run_spider_universal_research_round10.MAX_ROUND10_NODE_OUTPUT_BYTES",
            2 * 1024 * 1024,
        ):
            with self.assertRaisesRegex(ValueError, "node output aggregate"):
                self._run_at(self.root / "node-cap", groups=tuple(groups))

        groups = list(self._specs())
        for index, arity in enumerate(ROUND10_OUTPUT_ARITIES):
            groups[index] = tuple(
                output_spec(one_megabyte, "text/markdown; charset=utf-8")
                for _ in range(arity)
            )
        with patch(
            "tools.run_spider_universal_research_round10.MAX_ROUND10_NODE_OUTPUT_BYTES",
            8 * 1024 * 1024,
        ), patch(
            "tools.run_spider_universal_research_round10.MAX_ROUND10_ALL_OUTPUT_BYTES",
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
            str(ROOT / "tools" / "run_spider_universal_research_round10.py"),
            "--workspace",
            str(workspace),
        ]
        flags = (
            "--long-tail-paper-output",
            "--long-tail-lean-output",
            "--terminal-j-paper-output",
            "--terminal-j-lean-output",
            "--a0-inverse-output",
            "--c3-complete-paper-output",
            "--c3-complete-lean-output",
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
        self.assertEqual(emitted["campaign_id"], ROUND10_CAMPAIGN_ID)
        self.assertEqual(emitted["selected_route_indexes"], list(ROUND10_ROUTE_INDEX_ORDER))
        self.assertEqual(emitted["expected_cumulative_cas_object_count"], 160)
        self.assertEqual(
            canonical_json_bytes(emitted),
            (workspace / "campaign.snapshot.json").read_bytes(),
        )
        with SQLiteLedger(workspace / "research.sqlite3") as ledger:
            ledger.validate_integrity()
            self.assertEqual(len(ledger.records()), ROUND10_RECORD_COUNT)


if __name__ == "__main__":
    unittest.main()
