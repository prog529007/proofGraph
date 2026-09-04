from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
import proofgraph_spider_exact_batch.seed as exact_batch_seed
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.seed import (
    EXACT_SPIDER_BATCH_BASE_COORDINATOR_SOURCES,
    EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES,
    ExactSpiderBatchSeedError,
    exact_spider_batch_coordinator_derivation_identity_digest,
    exact_spider_batch_coordinator_source_inventory,
    prepare_exact_spider_batch_seed,
)
from proofgraph_spider_exact_batch.wire import (
    BATCH_SCOPE,
    CAMPAIGN_STAGE_ORDER,
    CANDIDATE_ROUTE_STAGES,
    LEAF_ROUTE_DFS_FALLBACK,
    LEAF_ROUTE_PROMOTION,
    LEAF_SCOPES,
    LEAF_STAGE_ORDER,
    STAGE_BOUNDED_DFS_FALLBACK,
    STAGE_EXACT_CANDIDATE_PROMOTION,
    STAGE_FINAL_AUDIT,
    STAGE_LEAN_LEAF,
    STAGE_LIVE_EXPLORATION,
    STAGE_SKEPTIC,
    STAGE_THREE_LEAF_ASSEMBLY,
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchWireError,
    ExactSpiderBatchWorkflow,
    ExactSpiderCandidateRoute,
    ExactSpiderFinalAuditRequest,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


class ExactSpiderBatchWireSeedTests(unittest.TestCase):
    def setUp(self) -> None:
        # Complete exact-16 input enumeration is intentionally tiny and does
        # not execute the exact-41 target or any graceful-labeling finder.
        self.pool = ExactSpiderSelectionPool.from_edge_count(16)
        self.selection = ExactSpiderHashSelection.from_pool(
            self.pool,
            selection_domain="synthetic-exact16-preflight-v1",
            source_commit="1" * 40,
        )
        self.manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-exact16-three-batch-v1",
            pool=self.pool,
            selection=self.selection,
        )
        self.workflow = ExactSpiderBatchWorkflow.from_manifest(
            self.manifest,
            dfs_node_limit=10_000,
            coordinator_derivation_identity_digest=_digest(
                "synthetic coordinator derivation"
            ),
        )

    def _leaf_request(
        self,
        *,
        stage: str,
        ordinal: int,
        trailing: tuple[str, ...],
    ) -> ExactSpiderBatchStageRequest:
        instance_digest = self.workflow.ordered_instance_payload_digests[ordinal]
        request = ExactSpiderBatchStageRequest(
            stage=stage,
            scope=LEAF_SCOPES[ordinal],
            subject_claim_digest=_digest(f"leaf claim {ordinal}"),
            subject_payload_digest=instance_digest,
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.manifest.payload_digest,
                self.workflow.payload_digest,
                instance_digest,
                *trailing,
            ),
        )
        request.require_matches(self.workflow)
        return request

    def test_workflow_roundtrip_freezes_exact_branch_and_stage_order(self) -> None:
        parsed = ExactSpiderBatchWorkflow.from_bytes(self.workflow.to_bytes())
        self.assertEqual(parsed, self.workflow)
        self.workflow.require_matches(self.manifest)
        wire = self.workflow.to_dict()
        self.assertEqual(tuple(wire["leaf_stage_order"]), LEAF_STAGE_ORDER)
        self.assertEqual(
            tuple(wire["candidate_route_stages"]),
            CANDIDATE_ROUTE_STAGES,
        )
        self.assertEqual(
            tuple(wire["campaign_stage_order"]),
            CAMPAIGN_STAGE_ORDER,
        )
        self.assertEqual(wire["dfs_node_limit"], 10_000)
        self.assertEqual(wire["authority_effect"], "none")
        self.assertFalse(wire["authoritative_status_created"])
        self.assertFalse(wire["closure_created"])
        self.assertFalse(wire["universal_claim_created"])

    def test_all_leaf_routes_and_campaign_stages_have_exact_requests(self) -> None:
        strategy_digests = tuple(sorted((_digest("strategy b"), _digest("strategy a"))))
        exploration = self._leaf_request(
            stage=STAGE_LIVE_EXPLORATION,
            ordinal=0,
            trailing=strategy_digests,
        )
        promotion = self._leaf_request(
            stage=STAGE_EXACT_CANDIDATE_PROMOTION,
            ordinal=0,
            trailing=(_digest("live memo"), _digest("live candidate")),
        )
        fallback = self._leaf_request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            ordinal=1,
            trailing=(_digest("null live memo"),),
        )
        guided_fallback = self._leaf_request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            ordinal=1,
            trailing=(
                _digest("structured-hint live memo"),
                _digest("structured near-labeling hint"),
            ),
        )
        lean_leaf = self._leaf_request(
            stage=STAGE_LEAN_LEAF,
            ordinal=2,
            trailing=(_digest("exact certificate"), _digest("lean base")),
        )
        for request in (
            exploration,
            promotion,
            fallback,
            guided_fallback,
            lean_leaf,
        ):
            self.assertEqual(
                ExactSpiderBatchStageRequest.from_bytes(request.to_bytes()),
                request,
            )

        leaf_receipts = tuple(_digest(f"leaf receipt {ordinal}") for ordinal in range(3))
        assembly = ExactSpiderBatchStageRequest(
            stage=STAGE_THREE_LEAF_ASSEMBLY,
            scope=BATCH_SCOPE,
            subject_claim_digest=_digest("root claim"),
            subject_payload_digest=self.manifest.payload_digest,
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.manifest.payload_digest,
                self.workflow.payload_digest,
                *leaf_receipts,
            ),
        )
        assembly.require_matches(self.workflow)
        self.assertEqual(assembly.ordered_input_digests[2:], leaf_receipts)

        for stage in (STAGE_SKEPTIC, STAGE_FINAL_AUDIT):
            request = ExactSpiderBatchStageRequest(
                stage=stage,
                scope=BATCH_SCOPE,
                subject_claim_digest=_digest("root claim"),
                subject_payload_digest=self.manifest.payload_digest,
                manifest_payload_digest=self.manifest.payload_digest,
                workflow_payload_digest=self.workflow.payload_digest,
                ordered_input_digests=(
                    self.manifest.payload_digest,
                    self.workflow.payload_digest,
                    *tuple(_digest(f"{stage} input {index}") for index in range(6)),
                ),
            )
            request.require_matches(self.workflow)
            self.assertEqual(
                ExactSpiderBatchStageRequest.from_bytes(request.to_bytes()),
                request,
            )

    def test_candidate_route_preserves_promotion_or_bounded_fallback_causality(self) -> None:
        common = {
            "manifest_payload_digest": self.manifest.payload_digest,
            "workflow_payload_digest": self.workflow.payload_digest,
            "instance_payload_digest": self.workflow.ordered_instance_payload_digests[0],
            "leaf_ordinal": 0,
            "exploration_memo_payload_digest": _digest("exploration memo"),
            "candidate_payload_digest": _digest("candidate"),
            "configured_dfs_node_limit": self.workflow.dfs_node_limit,
        }
        promoted = ExactSpiderCandidateRoute(
            **common,
            route=LEAF_ROUTE_PROMOTION,
            route_receipt_payload_digest=_digest("promotion receipt"),
            dfs_nodes_visited=0,
        )
        promoted.require_matches(self.workflow)
        self.assertEqual(
            ExactSpiderCandidateRoute.from_bytes(promoted.to_bytes()),
            promoted,
        )

        fallback = ExactSpiderCandidateRoute(
            **common,
            route=LEAF_ROUTE_DFS_FALLBACK,
            route_receipt_payload_digest=_digest("DFS receipt"),
            dfs_nodes_visited=999,
        )
        fallback.require_matches(self.workflow)
        self.assertEqual(
            ExactSpiderCandidateRoute.from_bytes(fallback.to_bytes()),
            fallback,
        )
        self.assertNotEqual(promoted.payload_digest, fallback.payload_digest)

        with self.assertRaisesRegex(ExactSpiderBatchWireError, "cannot claim DFS"):
            replace(promoted, dfs_nodes_visited=1)
        with self.assertRaisesRegex(ExactSpiderBatchWireError, "visit at least one"):
            replace(fallback, dfs_nodes_visited=0)
        with self.assertRaisesRegex(ExactSpiderBatchWireError, "exact workflow"):
            replace(fallback, instance_payload_digest=_digest("another instance")).require_matches(
                self.workflow
            )

    def test_final_audit_inventory_is_exactly_three_ordered_routes_and_leaves(self) -> None:
        request = ExactSpiderFinalAuditRequest(
            manifest_payload_digest=self.manifest.payload_digest,
            selection_pool_payload_digest=self.pool.payload_digest,
            selection_payload_digest=self.selection.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            candidate_route_payload_digests=tuple(
                _digest(f"candidate route {ordinal}") for ordinal in range(3)
            ),
            lean_leaf_receipt_payload_digests=tuple(
                _digest(f"lean receipt {ordinal}") for ordinal in range(3)
            ),
            assembly_receipt_payload_digest=_digest("assembly receipt"),
            skeptic_report_payload_digest=_digest("skeptic report"),
        )
        request.require_matches(self.workflow)
        self.assertEqual(
            ExactSpiderFinalAuditRequest.from_bytes(request.to_bytes()),
            request,
        )
        with self.assertRaisesRegex(ExactSpiderBatchWireError, "3\\.\\.3"):
            replace(
                request,
                candidate_route_payload_digests=request.candidate_route_payload_digests[:2],
            )
        forged = request.to_dict()
        forged["authority_effect"] = "certify"
        with self.assertRaises(ExactSpiderBatchWireError):
            ExactSpiderFinalAuditRequest.from_bytes(canonical_json_bytes(forged))

    def test_stage_cross_scope_and_cross_leaf_splices_fail_closed(self) -> None:
        with self.assertRaisesRegex(ExactSpiderBatchWireError, "scope and stage disagree"):
            ExactSpiderBatchStageRequest(
                stage=STAGE_LIVE_EXPLORATION,
                scope=BATCH_SCOPE,
                subject_claim_digest=_digest("root"),
                subject_payload_digest=self.manifest.payload_digest,
                manifest_payload_digest=self.manifest.payload_digest,
                workflow_payload_digest=self.workflow.payload_digest,
                ordered_input_digests=(
                    self.manifest.payload_digest,
                    self.workflow.payload_digest,
                    self.workflow.ordered_instance_payload_digests[0],
                ),
            )

        request = self._leaf_request(
            stage=STAGE_LIVE_EXPLORATION,
            ordinal=0,
            trailing=(),
        )
        cross_leaf = replace(request, scope=LEAF_SCOPES[1])
        with self.assertRaisesRegex(ExactSpiderBatchWireError, "ordered instance"):
            cross_leaf.require_matches(self.workflow)

    def test_seed_is_an_unresolved_exact_conjunction_with_code_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            seed = prepare_exact_spider_batch_seed(
                pool=self.pool,
                selection=self.selection,
                manifest=self.manifest,
                dfs_node_limit=10_000,
                store=store,
            )
            self.assertEqual(len(seed.initial_graph.claims), 4)
            self.assertEqual(len(seed.initial_graph.edges), 1)
            self.assertEqual(seed.initial_graph.assessments, ())
            self.assertEqual(seed.dependency_edge.kind, "depends_on")
            self.assertIsNone(seed.dependency_edge.assembly_artifact_digest)
            self.assertIsNone(seed.dependency_edge.coverage_obligation_digest)
            self.assertEqual(seed.dependency_edge.evidence_artifact_digests, ())
            self.assertEqual(
                seed.workflow.coordinator_derivation_identity_digest,
                exact_spider_batch_coordinator_derivation_identity_digest(),
            )
            self.assertEqual(seed.initial_graph.authority_effect, "none")
            self.assertFalse(seed.initial_graph.closure_created)
            self.assertFalse(seed.initial_graph.authoritative_status_created)
            self.assertIn(b"Exact finite conjunction", store.get(seed.root_statement.payload_digest))
            self.assertIn(b"makes no claim", store.get(seed.root_statement.payload_digest))
            for digest, payload in seed.payloads.items():
                self.assertEqual(store.get(digest), payload)

            mismatched_workflow = replace(
                seed.workflow,
                coordinator_derivation_identity_digest=_digest("wrong derivation"),
            )
            with self.assertRaisesRegex(
                ExactSpiderBatchSeedError,
                "coordinator derivation identity",
            ):
                replace(seed, workflow=mismatched_workflow)

    def test_coordinator_source_inventory_auto_reserves_full_handoff_closure(self) -> None:
        inventory = dict(exact_spider_batch_coordinator_source_inventory())
        self.assertEqual(
            set(inventory),
            {
                *EXACT_SPIDER_BATCH_BASE_COORDINATOR_SOURCES,
                *EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES,
            },
        )
        for filename in EXACT_SPIDER_BATCH_BASE_COORDINATOR_SOURCES:
            self.assertIsNotNone(inventory[filename])
        # The assertion remains correct after handoff: any future source that
        # already exists must have a digest; otherwise its explicit absence is
        # itself identity-bound and flips automatically when the file appears.
        for filename in EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES:
            value = inventory[filename]
            self.assertTrue(value is None or value.startswith("sha256:"))
        self.assertIsNotNone(inventory["guided_search.py"])

        base_identity = exact_spider_batch_coordinator_derivation_identity_digest()
        extension_name = "post_handoff_extension.py"
        extended_identity = exact_spider_batch_coordinator_derivation_identity_digest(
            additional_source_filenames=(extension_name,)
        )
        self.assertNotEqual(base_identity, extended_identity)
        seed = prepare_exact_spider_batch_seed(
            pool=self.pool,
            selection=self.selection,
            manifest=self.manifest,
            dfs_node_limit=10_000,
            additional_coordinator_source_filenames=(extension_name,),
        )
        self.assertEqual(
            seed.additional_coordinator_source_filenames,
            (extension_name,),
        )
        self.assertEqual(
            seed.workflow.coordinator_derivation_identity_digest,
            extended_identity,
        )
        with self.assertRaisesRegex(ExactSpiderBatchSeedError, "direct .py"):
            exact_spider_batch_coordinator_derivation_identity_digest(
                additional_source_filenames=("../outside.py",)
            )
        with self.assertRaisesRegex(ExactSpiderBatchSeedError, "sorted"):
            exact_spider_batch_coordinator_derivation_identity_digest(
                additional_source_filenames=("z_extension.py", "a_extension.py")
            )
        with self.assertRaisesRegex(ExactSpiderBatchSeedError, "reserved"):
            exact_spider_batch_coordinator_derivation_identity_digest(
                additional_source_filenames=("package.py",)
            )

    def test_coordinator_source_inventory_rejects_broken_symlink_as_present(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source_root = Path(temporary) / "synthetic_package"
            source_root.mkdir()
            (source_root / "broken.py").symlink_to(source_root / "missing.py")
            with patch.object(
                exact_batch_seed,
                "__file__",
                str(source_root / "seed.py"),
            ):
                with self.assertRaisesRegex(
                    ExactSpiderBatchSeedError,
                    "not a real file",
                ):
                    exact_spider_batch_coordinator_source_inventory(
                        additional_source_filenames=("broken.py",)
                    )


if __name__ == "__main__":
    unittest.main()
