from __future__ import annotations

import json
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_MAX_NODE_LIMIT,
    SPIDER_SEARCH_NODE_LIMIT,
)
from proofgraph_spider_research.single_wire import (
    IN_PROCESS_SPIDER_SEARCH_MAX_OBSERVATION_BYTES,
    InProcessSpiderSearchObservation,
    InProcessSpiderSearchObservationError,
)


def _digest(character: str) -> str:
    return "sha256:" + character * 64


def _observation_kwargs(**changes: object) -> dict[str, object]:
    result: dict[str, object] = {
        "instance_payload_digest": _digest("1"),
        "node_limit": 16,
        "nodes_visited": 16,
        "status": SPIDER_SEARCH_NODE_LIMIT,
    }
    result.update(changes)
    return result


class InProcessSpiderSearchObservationTests(unittest.TestCase):
    def test_all_three_statuses_round_trip_canonically(self) -> None:
        observations = (
            InProcessSpiderSearchObservation(**_observation_kwargs()),
            InProcessSpiderSearchObservation(
                **_observation_kwargs(
                    status=SPIDER_SEARCH_EXHAUSTED,
                    nodes_visited=11,
                )
            ),
            InProcessSpiderSearchObservation(
                **_observation_kwargs(
                    status=SPIDER_SEARCH_FOUND,
                    nodes_visited=7,
                    certificate_payload_digest=_digest("2"),
                )
            ),
        )
        for observation in observations:
            with self.subTest(status=observation.status):
                payload = observation.to_bytes()
                self.assertEqual(payload, canonical_json_bytes(observation.to_dict()))
                self.assertEqual(
                    InProcessSpiderSearchObservation.from_bytes(payload),
                    observation,
                )
                self.assertEqual(observation.payload_digest, sha256_digest(payload))

    def test_wire_records_only_direct_search_facts(self) -> None:
        observation = InProcessSpiderSearchObservation(**_observation_kwargs())
        self.assertEqual(
            set(observation.to_dict()),
            {
                "instance_payload_digest",
                "node_limit",
                "nodes_visited",
                "schema_version",
                "status",
            },
        )
        forbidden_claims = {
            "ambient_runtime_content_frozen",
            "authority_effect",
            "execution_policy_digest",
            "executor_authority_digest",
            "isolation_backend",
            "negative_evidence_created",
            "production_isolation_receipt_created",
            "repository_contents_withheld",
        }
        self.assertTrue(forbidden_claims.isdisjoint(observation.to_dict()))

    def test_certificate_digest_has_one_conditional_wire_shape(self) -> None:
        unsuccessful = InProcessSpiderSearchObservation(**_observation_kwargs())
        found = InProcessSpiderSearchObservation(
            **_observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=7,
                certificate_payload_digest=_digest("2"),
            )
        )
        self.assertNotIn(
            "certificate_payload_digest",
            json.loads(unsuccessful.to_bytes()),
        )
        self.assertEqual(
            json.loads(found.to_bytes())["certificate_payload_digest"],
            _digest("2"),
        )

        explicit_null = unsuccessful.to_dict()
        explicit_null["certificate_payload_digest"] = None
        with self.assertRaisesRegex(
            InProcessSpiderSearchObservationError,
            "inexact fields",
        ):
            InProcessSpiderSearchObservation.from_bytes(
                canonical_json_bytes(explicit_null)
            )

    def test_status_count_and_certificate_invariants_are_closed(self) -> None:
        invalid = (
            _observation_kwargs(nodes_visited=15),
            _observation_kwargs(certificate_payload_digest=_digest("2")),
            _observation_kwargs(
                status=SPIDER_SEARCH_EXHAUSTED,
                nodes_visited=0,
            ),
            _observation_kwargs(
                status=SPIDER_SEARCH_EXHAUSTED,
                nodes_visited=17,
            ),
            _observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=7,
            ),
            _observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=0,
                certificate_payload_digest=_digest("2"),
            ),
            _observation_kwargs(status="timeout"),
        )
        for index, kwargs in enumerate(invalid):
            with self.subTest(index=index):
                with self.assertRaises(InProcessSpiderSearchObservationError):
                    InProcessSpiderSearchObservation(**kwargs)

        zero_budget = InProcessSpiderSearchObservation(
            **_observation_kwargs(node_limit=0, nodes_visited=0)
        )
        self.assertEqual(zero_budget.status, SPIDER_SEARCH_NODE_LIMIT)

    def test_counts_and_digests_are_exact_and_bounded(self) -> None:
        invalid = (
            _observation_kwargs(instance_payload_digest="1" * 64),
            _observation_kwargs(instance_payload_digest=_digest("A")),
            _observation_kwargs(node_limit=-1, nodes_visited=0),
            _observation_kwargs(
                node_limit=SPIDER_SEARCH_MAX_NODE_LIMIT + 1,
                nodes_visited=16,
            ),
            _observation_kwargs(node_limit=True, nodes_visited=1),
            _observation_kwargs(nodes_visited=-1),
            _observation_kwargs(nodes_visited=True),
            _observation_kwargs(schema_version=True),
            _observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=7,
                certificate_payload_digest="2" * 64,
            ),
        )
        for index, kwargs in enumerate(invalid):
            with self.subTest(index=index):
                with self.assertRaises(InProcessSpiderSearchObservationError):
                    InProcessSpiderSearchObservation(**kwargs)

    def test_wire_rejects_noncanonical_duplicate_float_and_inexact_fields(self) -> None:
        valid = InProcessSpiderSearchObservation(**_observation_kwargs())
        payload = valid.to_bytes()
        decoded = valid.to_dict()
        mutations = (
            payload + b"\n",
            b" " + payload,
            payload.replace(
                b'"schema_version":1',
                b'"schema_version":1,"schema_version":1',
            ),
            payload.replace(b'"node_limit":16', b'"node_limit":16.0'),
            canonical_json_bytes({**decoded, "unexpected": "field"}),
            canonical_json_bytes(
                {key: value for key, value in decoded.items() if key != "status"}
            ),
            b"[]",
            b"\xff",
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(InProcessSpiderSearchObservationError):
                    InProcessSpiderSearchObservation.from_bytes(mutation)

    def test_wire_rejects_unsafe_depth_size_and_integer_width(self) -> None:
        attacks = (
            b'{"unexpected":[[[]]]}',
            b"{" + b" " * IN_PROCESS_SPIDER_SEARCH_MAX_OBSERVATION_BYTES + b"}",
            b'{"node_limit":10000000}',
        )
        for attack in attacks:
            with self.subTest(attack=attack[:30]):
                with self.assertRaises(InProcessSpiderSearchObservationError):
                    InProcessSpiderSearchObservation.from_bytes(attack)


if __name__ == "__main__":
    unittest.main()
