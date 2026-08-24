from __future__ import annotations

from dataclasses import replace
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_spider_exact_batch.hints import (
    ExactSpiderNearLabelingHint,
    ExactSpiderNearLabelingHintError,
)
from proofgraph_spider_exact_batch.guided_search import (
    search_graceful_spider_guided,
)
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.wire import (
    LEAF_SCOPES,
    STAGE_LIVE_EXPLORATION,
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchWorkflow,
)
from proofgraph_spiders.search import SpiderSearchStatus


_EXACT_LABELS = (
    0,
    16,
    6,
    15,
    7,
    14,
    8,
    5,
    13,
    9,
    4,
    12,
    10,
    3,
    11,
    2,
    1,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


class ExactSpiderNearLabelingHintTests(unittest.TestCase):
    def setUp(self) -> None:
        pool = ExactSpiderSelectionPool.from_edge_count(16)
        selection = ExactSpiderHashSelection.from_pool(
            pool,
            selection_domain="synthetic-components-exact16-v1",
            source_commit="2" * 40,
        )
        manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-components-exact16-v1",
            pool=pool,
            selection=selection,
        )
        self.workflow = ExactSpiderBatchWorkflow.from_manifest(
            manifest,
            dfs_node_limit=1_000,
            coordinator_derivation_identity_digest=_digest(
                "synthetic near-labeling coordinator"
            ),
        )
        self.instance = manifest.instances[0]
        self.request = ExactSpiderBatchStageRequest(
            stage=STAGE_LIVE_EXPLORATION,
            scope=LEAF_SCOPES[0],
            subject_claim_digest=_digest("synthetic near-labeling leaf claim"),
            subject_payload_digest=self.instance.payload_digest,
            manifest_payload_digest=manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                manifest.payload_digest,
                self.workflow.payload_digest,
                self.instance.payload_digest,
            ),
        )

    def test_exact_hint_round_trips_and_guides_fixture_in_vertex_count_nodes(
        self,
    ) -> None:
        hint = ExactSpiderNearLabelingHint.for_request(
            self.request,
            self.workflow,
            self.instance,
            vertex_labels=_EXACT_LABELS,
        )

        self.assertEqual(hint.collision_count, 0)
        self.assertEqual(hint.missing_differences, ())
        self.assertEqual(hint.repeated_differences, ())
        self.assertEqual(
            ExactSpiderNearLabelingHint.from_bytes(hint.to_bytes()), hint
        )
        result = search_graceful_spider_guided(
            self.instance,
            node_limit=self.instance.vertex_count,
            preferred_vertex_labels=hint.vertex_labels,
        )
        self.assertIs(result.status, SpiderSearchStatus.FOUND)
        self.assertEqual(result.nodes_visited, self.instance.vertex_count)
        assert result.certificate is not None
        self.assertEqual(result.certificate.vertex_labels, _EXACT_LABELS)

    def test_one_collision_statistics_are_derived_and_tampering_is_rejected(
        self,
    ) -> None:
        labels = list(_EXACT_LABELS)
        labels[1], labels[2] = labels[2], labels[1]
        hint = ExactSpiderNearLabelingHint.for_request(
            self.request,
            self.workflow,
            self.instance,
            vertex_labels=tuple(labels),
        )

        self.assertEqual(hint.collision_count, 1)
        self.assertEqual(hint.missing_differences, (16,))
        self.assertEqual(hint.repeated_differences, (6,))
        with self.assertRaisesRegex(
            ExactSpiderNearLabelingHintError,
            "differs from exact replay",
        ):
            replace(
                hint,
                missing_differences=(15,),
            ).require_for(self.request, self.workflow, self.instance)

    def test_invalid_permutation_and_cross_bound_request_are_rejected(self) -> None:
        with self.assertRaisesRegex(
            ExactSpiderNearLabelingHintError,
            "exact permutation",
        ):
            ExactSpiderNearLabelingHint.for_request(
                self.request,
                self.workflow,
                self.instance,
                vertex_labels=(0,) * self.instance.vertex_count,
            )

        hint = ExactSpiderNearLabelingHint.for_request(
            self.request,
            self.workflow,
            self.instance,
            vertex_labels=_EXACT_LABELS,
        )
        other_request = replace(
            self.request,
            subject_claim_digest=_digest("another exact leaf claim"),
        )
        with self.assertRaisesRegex(
            ExactSpiderNearLabelingHintError,
            "differs from its exact leaf request",
        ):
            hint.require_for(other_request, self.workflow, self.instance)


if __name__ == "__main__":
    unittest.main()
