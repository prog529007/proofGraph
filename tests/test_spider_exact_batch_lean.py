from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_spider_exact_batch.lean import (
    ExactSpiderLeanError,
    build_exact_spider_lean_action,
    exact_spider_assembly_expected_type,
    exact_spider_lean_implementation_identity,
    prepare_exact_spider_assembly_lean_goal,
    prepare_exact_spider_leaf_lean_goal,
    render_exact_spider_assembly_source,
    render_exact_spider_leaf_source,
)
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.wire import (
    LEAF_ROUTE_PROMOTION,
    ExactSpiderBatchWorkflow,
    ExactSpiderCandidateRoute,
)
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import GracefulLabelingCertificate


_LABELS = (
    (0, 16, 6, 15, 7, 14, 5, 13, 10, 12, 8, 3, 9, 11, 4, 2, 1),
    (0, 16, 6, 15, 7, 14, 8, 5, 13, 9, 4, 12, 10, 3, 11, 2, 1),
    (0, 16, 6, 15, 7, 14, 5, 13, 9, 4, 12, 10, 3, 11, 8, 2, 1),
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


class ExactSpiderBatchLeanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        pool = ExactSpiderSelectionPool.from_edge_count(16)
        selection = ExactSpiderHashSelection.from_pool(
            pool,
            selection_domain="synthetic-exact16-preflight-v1",
            source_commit="1" * 40,
        )
        cls.manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-exact16-three-batch-v1",
            pool=pool,
            selection=selection,
        )
        cls.workflow = ExactSpiderBatchWorkflow.from_manifest(
            cls.manifest,
            dfs_node_limit=10_000,
            coordinator_derivation_identity_digest=_digest("coordinator"),
        )
        cls.certificates = tuple(
            GracefulLabelingCertificate(
                instance_payload_digest=instance.payload_digest,
                graph_payload_digest=spider_graph(instance).payload_digest,
                vertex_labels=labels,
            )
            for instance, labels in zip(cls.manifest.instances, _LABELS, strict=True)
        )
        cls.routes = tuple(
            ExactSpiderCandidateRoute(
                manifest_payload_digest=cls.manifest.payload_digest,
                workflow_payload_digest=cls.workflow.payload_digest,
                instance_payload_digest=instance.payload_digest,
                leaf_ordinal=ordinal,
                exploration_memo_payload_digest=_digest(f"memo {ordinal}"),
                route=LEAF_ROUTE_PROMOTION,
                candidate_payload_digest=certificate.payload_digest,
                route_receipt_payload_digest=_digest(f"route receipt {ordinal}"),
                configured_dfs_node_limit=cls.workflow.dfs_node_limit,
                dfs_nodes_visited=0,
            )
            for ordinal, (instance, certificate) in enumerate(
                zip(cls.manifest.instances, cls.certificates, strict=True)
            )
        )

    def test_leaf_source_is_exact_witness_theorem_without_escape_tokens(self) -> None:
        source = render_exact_spider_leaf_source(
            self.manifest.instances[0],
            self.certificates[0],
            leaf_ordinal=0,
            causal_comment_digests=(
                self.manifest.payload_digest,
                self.routes[0].payload_digest,
            ),
        )
        self.assertIn(b"namespace ProofGraphSpiderExactBatch", source)
        self.assertIn(b"def leaf0Spider", source)
        self.assertIn(b"def leaf0Certificate", source)
        self.assertIn(b"theorem leaf0Graceful", source)
        self.assertIn(b"set_option maxRecDepth 100000", source)
        for token in (b"admit", b"axiom", b"native_decide", b"sorry", b"unsafe"):
            self.assertNotIn(token, source)

        broken = replace(
            self.certificates[0],
            vertex_labels=self.certificates[0].vertex_labels[:-1] + (0,),
        )
        with self.assertRaisesRegex(ExactSpiderLeanError, "both checkers"):
            render_exact_spider_leaf_source(
                self.manifest.instances[0],
                broken,
                leaf_ordinal=0,
            )

    def test_assembly_rechecks_three_ordered_certificates(self) -> None:
        source = render_exact_spider_assembly_source(
            self.manifest.instances,
            self.certificates,
            causal_comment_digests=tuple(route.payload_digest for route in self.routes),
        )
        for ordinal in range(3):
            self.assertIn(f"theorem leaf{ordinal}Graceful".encode(), source)
        self.assertIn(b"theorem exactBatchGraceful", source)
        self.assertIn(
            b"And.intro leaf0Graceful (And.intro leaf1Graceful leaf2Graceful)",
            source,
        )
        expected = exact_spider_assembly_expected_type()
        self.assertEqual(expected.count("ProofGraphSpiders.IsGraceful"), 3)

        with self.assertRaisesRegex(ExactSpiderLeanError, "both checkers"):
            render_exact_spider_assembly_source(
                self.manifest.instances,
                (self.certificates[1], self.certificates[0], self.certificates[2]),
                causal_comment_digests=tuple(
                    route.payload_digest for route in self.routes
                ),
            )

    def test_goal_preparation_binds_route_source_base_and_assembly_receipts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "cas")
            base_digest = store.put(b"synthetic base archive identity")
            leaf = prepare_exact_spider_leaf_lean_goal(
                store,
                manifest=self.manifest,
                workflow=self.workflow,
                leaf_ordinal=0,
                task_claim_digest=_digest("leaf claim 0"),
                certificate=self.certificates[0],
                candidate_route=self.routes[0],
                base_project_payload_digest=base_digest,
            )
            self.assertEqual(store.get(leaf.payload_digest), leaf.to_bytes())
            self.assertEqual(leaf.base_project_payload_digest, base_digest)
            self.assertIn(b"leaf0Graceful", store.get(leaf.source_payload_digest))

            action = build_exact_spider_lean_action(
                adapter_id="proofgraph.spiders.exact-batch.adapter/1",
                frontier_digest=_digest("frontier"),
                goal=leaf,
            )
            self.assertEqual(action.envelope.target_digest, leaf.payload_digest)
            self.assertEqual(
                set(action.envelope.context_digests),
                {base_digest, leaf.source_payload_digest},
            )

            receipts = tuple(_digest(f"Lean receipt {ordinal}") for ordinal in range(3))
            assembly = prepare_exact_spider_assembly_lean_goal(
                store,
                manifest=self.manifest,
                workflow=self.workflow,
                task_claim_digest=_digest("root claim"),
                certificates=self.certificates,
                candidate_routes=self.routes,
                leaf_receipt_payload_digests=receipts,
                base_project_payload_digest=base_digest,
            )
            self.assertEqual(store.get(assembly.payload_digest), assembly.to_bytes())
            self.assertEqual(
                assembly.expected_rendered_type,
                exact_spider_assembly_expected_type(),
            )

            with self.assertRaisesRegex(ExactSpiderLeanError, "candidate route"):
                prepare_exact_spider_leaf_lean_goal(
                    store,
                    manifest=self.manifest,
                    workflow=self.workflow,
                    leaf_ordinal=0,
                    task_claim_digest=_digest("leaf claim 0"),
                    certificate=self.certificates[0],
                    candidate_route=self.routes[1],
                    base_project_payload_digest=base_digest,
                )

    def test_implementation_identity_binds_manifest_workflow_and_base(self) -> None:
        first = exact_spider_lean_implementation_identity(
            manifest=self.manifest,
            workflow=self.workflow,
            base_project_payload_digest=_digest("base one"),
        )
        self.assertEqual(
            first,
            exact_spider_lean_implementation_identity(
                manifest=self.manifest,
                workflow=self.workflow,
                base_project_payload_digest=_digest("base one"),
            ),
        )
        self.assertNotEqual(
            first,
            exact_spider_lean_implementation_identity(
                manifest=self.manifest,
                workflow=self.workflow,
                base_project_payload_digest=_digest("base two"),
            ),
        )


if __name__ == "__main__":
    unittest.main()
