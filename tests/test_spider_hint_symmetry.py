from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spider_exact_batch.hints import canonical_hint_labels
from proofgraph_spider_exact_batch.adapter import ExactSpiderBatchResearchCampaignAdapter


class HintSymmetryTests(unittest.TestCase):
    def test_equal_arm_swaps_and_complement_share_identity(self):
        instance = SixArmSpiderInstance((2, 2, 3, 3, 4, 4))
        original = tuple(range(instance.vertex_count))
        swapped = list(original)
        for a, b in zip(instance.arm_vertices(0), instance.arm_vertices(1), strict=True):
            swapped[a], swapped[b] = swapped[b], swapped[a]
        canonical = canonical_hint_labels(instance, original)
        self.assertEqual(canonical, canonical_hint_labels(instance, tuple(swapped)))
        self.assertEqual(canonical, canonical_hint_labels(instance, tuple(instance.edge_count - v for v in swapped)))
        swapped[-1], swapped[-2] = swapped[-2], swapped[-1]
        self.assertNotEqual(canonical, canonical_hint_labels(instance, tuple(swapped)))

    def test_scheduler_rejects_symmetric_guidance_even_with_distinct_prefix(self):
        instance = SixArmSpiderInstance((2,) * 6)
        left = tuple(range(instance.vertex_count))
        right = list(left)
        right[1:3], right[3:5] = right[3:5], right[1:3]
        adapter = object.__new__(ExactSpiderBatchResearchCampaignAdapter)
        # The route predicate uses a real exact instance and deliberately unequal
        # entered-state keys, exercising the additional symmetry rejection.
        with patch.object(ExactSpiderBatchResearchCampaignAdapter, '_dfs_entered_state_route_key',
                          side_effect=[((0, 1),), ((0, 3),)]):
            adapter.frozen_package = SimpleNamespace(manifest=SimpleNamespace(instances=[instance]))
            self.assertTrue(adapter._dfs_same_route(0, SimpleNamespace(vertex_labels=left),
                                                    SimpleNamespace(vertex_labels=tuple(right))))

    def test_invalid_permutations_fail(self):
        with self.assertRaises(ValueError):
            canonical_hint_labels(SixArmSpiderInstance((2,) * 6), (0,) * 13)
