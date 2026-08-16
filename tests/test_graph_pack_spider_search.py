from __future__ import annotations

from dataclasses import replace
import unittest
from unittest import mock

from proofgraph_graphs.errors import (
    GraphCertificateError,
    GraphLimitError,
    GraphSchemaError,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.search import (
    MAX_ENUMERATED_SPIDER_EDGE_COUNT,
    MAX_SEARCHED_SPIDER_EDGE_COUNT,
    SpiderSearchResult,
    SpiderSearchStatus,
    enumerate_six_arm_profiles,
    search_graceful_spider,
)


class GraphPackSpiderSearchTests(unittest.TestCase):
    def test_profile_enumerator_is_complete_unique_and_lexicographic(self) -> None:
        self.assertEqual(enumerate_six_arm_profiles(11), ())
        observed = enumerate_six_arm_profiles(15)
        self.assertEqual(
            tuple(instance.arm_lengths for instance in observed),
            (
                (2, 2, 2, 2, 2, 2),
                (2, 2, 2, 2, 2, 3),
                (2, 2, 2, 2, 2, 4),
                (2, 2, 2, 2, 2, 5),
                (2, 2, 2, 2, 3, 3),
                (2, 2, 2, 2, 3, 4),
                (2, 2, 2, 3, 3, 3),
            ),
        )
        self.assertEqual(len(observed), len(set(observed)))
        self.assertTrue(all(instance.edge_count <= 15 for instance in observed))

    def test_six_length_two_search_is_deterministic_and_doubly_checked(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
        first = search_graceful_spider(instance, node_limit=1_000)
        second = search_graceful_spider(instance, node_limit=1_000)

        self.assertEqual(first, second)
        self.assertIs(first.status, SpiderSearchStatus.FOUND)
        self.assertEqual(first.nodes_visited, 57)
        self.assertIsNotNone(first.certificate)
        assert first.certificate is not None
        self.assertEqual(
            first.certificate.vertex_labels,
            (0, 12, 5, 11, 6, 10, 7, 9, 3, 8, 4, 2, 1),
        )
        self.assertTrue(verify_graceful_labeling(instance, first.certificate))
        self.assertTrue(
            verify_graceful_labeling_independent(instance, first.certificate)
        )

    def test_every_profile_through_fifteen_edges_is_found_with_small_budget(self) -> None:
        for instance in enumerate_six_arm_profiles(15):
            with self.subTest(arm_lengths=instance.arm_lengths):
                result = search_graceful_spider(instance, node_limit=2_000)
                self.assertIs(result.status, SpiderSearchStatus.FOUND)
                self.assertLess(result.nodes_visited, 2_000)
                self.assertIsNotNone(result.certificate)
                assert result.certificate is not None
                self.assertTrue(verify_graceful_labeling(instance, result.certificate))
                self.assertTrue(
                    verify_graceful_labeling_independent(
                        instance, result.certificate
                    )
                )

    def test_node_limit_is_inconclusive_and_never_carries_a_certificate(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
        zero = search_graceful_spider(instance, node_limit=0)
        one = search_graceful_spider(instance, node_limit=1)

        self.assertIs(zero.status, SpiderSearchStatus.NODE_LIMIT)
        self.assertEqual(zero.nodes_visited, 0)
        self.assertIsNone(zero.certificate)
        self.assertIs(one.status, SpiderSearchStatus.NODE_LIMIT)
        self.assertEqual(one.nodes_visited, 1)
        self.assertIsNone(one.certificate)

    def test_result_type_enforces_status_certificate_exclusivity(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
        found = search_graceful_spider(instance, node_limit=1_000)
        assert found.certificate is not None

        with self.assertRaises(GraphCertificateError):
            SpiderSearchResult(
                instance=instance,
                status=SpiderSearchStatus.FOUND,
                nodes_visited=0,
                node_limit=0,
            )
        with self.assertRaises(GraphCertificateError):
            SpiderSearchResult(
                instance=instance,
                status=SpiderSearchStatus.NODE_LIMIT,
                nodes_visited=0,
                node_limit=0,
                certificate=found.certificate,
            )
        with self.assertRaises(GraphSchemaError):
            SpiderSearchResult(
                instance=instance,
                status="found",  # type: ignore[arg-type]
                nodes_visited=0,
                node_limit=0,
            )
        rejected_certificate = replace(
            found.certificate,
            vertex_labels=(0,) * instance.vertex_count,
        )
        with self.assertRaises(GraphCertificateError):
            SpiderSearchResult(
                instance=instance,
                status=SpiderSearchStatus.FOUND,
                nodes_visited=found.nodes_visited,
                node_limit=found.node_limit,
                certificate=rejected_certificate,
            )

    def test_search_refuses_to_promote_a_singly_checked_candidate(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
        with mock.patch(
            "proofgraph_spiders.search.verify_graceful_labeling",
            return_value=False,
        ):
            with self.assertRaises(GraphCertificateError):
                search_graceful_spider(instance, node_limit=1_000)
        with mock.patch(
            "proofgraph_spiders.search.verify_graceful_labeling_independent",
            return_value=False,
        ):
            with self.assertRaises(GraphCertificateError):
                search_graceful_spider(instance, node_limit=1_000)

    def test_limits_and_instance_types_are_fail_closed(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 2))
        for malformed in (-1, True, 1.5, "12"):
            with self.subTest(operation="enumerate", malformed=malformed):
                with self.assertRaises(GraphLimitError):
                    enumerate_six_arm_profiles(malformed)  # type: ignore[arg-type]
            with self.subTest(operation="search", malformed=malformed):
                with self.assertRaises(GraphLimitError):
                    search_graceful_spider(
                        instance, node_limit=malformed  # type: ignore[arg-type]
                    )
        with self.assertRaises(GraphSchemaError):
            search_graceful_spider(
                (2, 2, 2, 2, 2, 2),  # type: ignore[arg-type]
                node_limit=10,
            )

    def test_phase_two_materialization_and_recursion_limits_are_explicit(self) -> None:
        at_enumeration_limit = enumerate_six_arm_profiles(
            MAX_ENUMERATED_SPIDER_EDGE_COUNT
        )
        self.assertTrue(at_enumeration_limit)
        self.assertEqual(
            at_enumeration_limit[-1].edge_count,
            MAX_ENUMERATED_SPIDER_EDGE_COUNT,
        )
        with self.assertRaises(GraphLimitError):
            enumerate_six_arm_profiles(MAX_ENUMERATED_SPIDER_EDGE_COUNT + 1)

        at_search_limit = SixArmSpiderInstance(
            arm_lengths=(
                2,
                2,
                2,
                2,
                2,
                MAX_SEARCHED_SPIDER_EDGE_COUNT - 10,
            )
        )
        result = search_graceful_spider(at_search_limit, node_limit=0)
        self.assertIs(result.status, SpiderSearchStatus.NODE_LIMIT)

        above_search_limit = SixArmSpiderInstance(
            arm_lengths=(
                2,
                2,
                2,
                2,
                2,
                MAX_SEARCHED_SPIDER_EDGE_COUNT - 9,
            )
        )
        with self.assertRaises(GraphLimitError):
            search_graceful_spider(above_search_limit, node_limit=0)


if __name__ == "__main__":
    unittest.main()
