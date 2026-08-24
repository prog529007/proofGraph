from __future__ import annotations

import unittest

from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_spider_exact_batch.guided_search import (
    search_graceful_spider_guided,
)
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.search import (
    SpiderSearchStatus,
    search_graceful_spider,
)


class ExactSpiderGuidedSearchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.instance = SixArmSpiderInstance(
            arm_lengths=(2, 2, 2, 2, 2, 2)
        )
        self.expected = (0, 12, 5, 11, 6, 10, 7, 9, 3, 8, 4, 2, 1)

    def test_absent_hint_delegates_to_the_frozen_legacy_search(self) -> None:
        for node_limit in (0, 1, 1_000):
            with self.subTest(node_limit=node_limit):
                self.assertEqual(
                    search_graceful_spider_guided(
                        self.instance,
                        node_limit=node_limit,
                    ),
                    search_graceful_spider(
                        self.instance,
                        node_limit=node_limit,
                    ),
                )

    def test_complemented_exact_permutation_finds_in_vertex_count_nodes(
        self,
    ) -> None:
        complemented = tuple(
            self.instance.edge_count - label for label in self.expected
        )
        result = search_graceful_spider_guided(
            self.instance,
            node_limit=self.instance.vertex_count,
            preferred_vertex_labels=complemented,
        )

        self.assertIs(result.status, SpiderSearchStatus.FOUND)
        self.assertEqual(result.nodes_visited, self.instance.vertex_count)
        assert result.certificate is not None
        self.assertEqual(result.certificate.vertex_labels, self.expected)

    def test_infeasible_preference_does_not_prune_alternative_branches(self) -> None:
        result = search_graceful_spider_guided(
            self.instance,
            node_limit=10_000,
            preferred_vertex_labels=tuple(range(self.instance.vertex_count)),
        )

        self.assertIs(result.status, SpiderSearchStatus.FOUND)
        self.assertGreater(result.nodes_visited, self.instance.vertex_count)

    def test_preferred_permutation_is_strictly_validated(self) -> None:
        malformed_values = (
            list(range(self.instance.vertex_count)),
            tuple(range(self.instance.vertex_count - 1)),
            (0,) * self.instance.vertex_count,
            (False, *range(1, self.instance.vertex_count)),
        )
        for malformed in malformed_values:
            with self.subTest(malformed=malformed):
                with self.assertRaises(GraphSchemaError):
                    search_graceful_spider_guided(
                        self.instance,
                        node_limit=self.instance.vertex_count,
                        preferred_vertex_labels=malformed,  # type: ignore[arg-type]
                    )


if __name__ == "__main__":
    unittest.main()
