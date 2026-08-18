from __future__ import annotations

import json
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_ISOLATION_BACKEND,
    SPIDER_SEARCH_MAX_NODE_LIMIT,
    SPIDER_SEARCH_MAX_OBSERVATION_BYTES,
    SPIDER_SEARCH_NODE_LIMIT,
    SpiderSearchObservation,
    SpiderSearchObservationError,
)


def _digest(character: str) -> str:
    return "sha256:" + character * 64


def _observation_kwargs(**changes: object) -> dict[str, object]:
    result: dict[str, object] = {
        "instance_payload_digest": _digest("1"),
        "node_limit": 16,
        "nodes_visited": 16,
        "status": SPIDER_SEARCH_NODE_LIMIT,
        "producer_source_digest": _digest("2"),
        "python_executable_digest": _digest("3"),
        "executor_authority_digest": _digest("4"),
        "execution_policy_digest": _digest("5"),
        "worker_identity_digest": _digest("6"),
        "raw_exit_status": "failed",
        "raw_exit_code": 2,
    }
    result.update(changes)
    return result


class SpiderAdaptiveWireTests(unittest.TestCase):
    def test_all_three_statuses_round_trip_canonically(self) -> None:
        observations = (
            SpiderSearchObservation(**_observation_kwargs()),
            SpiderSearchObservation(
                **_observation_kwargs(
                    status=SPIDER_SEARCH_EXHAUSTED,
                    nodes_visited=11,
                )
            ),
            SpiderSearchObservation(
                **_observation_kwargs(
                    status=SPIDER_SEARCH_FOUND,
                    nodes_visited=7,
                    certificate_payload_digest=_digest("7"),
                    raw_exit_status="succeeded",
                    raw_exit_code=0,
                )
            ),
        )
        for observation in observations:
            with self.subTest(status=observation.status):
                payload = observation.to_bytes()
                self.assertEqual(payload, canonical_json_bytes(observation.to_dict()))
                self.assertEqual(
                    SpiderSearchObservation.from_bytes(payload), observation
                )
                self.assertEqual(observation.payload_digest, sha256_digest(payload))

    def test_certificate_field_has_one_canonical_conditional_shape(self) -> None:
        unsuccessful = SpiderSearchObservation(**_observation_kwargs())
        found = SpiderSearchObservation(
            **_observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=7,
                certificate_payload_digest=_digest("7"),
                raw_exit_status="succeeded",
                raw_exit_code=0,
            )
        )
        unsuccessful_dict = json.loads(unsuccessful.to_bytes())
        found_dict = json.loads(found.to_bytes())
        self.assertNotIn("certificate_payload_digest", unsuccessful_dict)
        self.assertEqual(
            found_dict["certificate_payload_digest"],
            found.certificate_payload_digest,
        )

        explicit_null = unsuccessful.to_dict()
        explicit_null["certificate_payload_digest"] = None
        with self.assertRaisesRegex(
            SpiderSearchObservationError, "inexact fields"
        ):
            SpiderSearchObservation.from_bytes(canonical_json_bytes(explicit_null))

    def test_result_status_exit_and_certificate_invariants_are_closed(self) -> None:
        invalid = (
            _observation_kwargs(nodes_visited=15),
            _observation_kwargs(raw_exit_status="succeeded"),
            _observation_kwargs(raw_exit_code=0),
            _observation_kwargs(certificate_payload_digest=_digest("7")),
            _observation_kwargs(
                status=SPIDER_SEARCH_EXHAUSTED,
                nodes_visited=17,
            ),
            _observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=7,
                raw_exit_status="succeeded",
                raw_exit_code=0,
            ),
            _observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=7,
                certificate_payload_digest=_digest("7"),
                raw_exit_status="failed",
                raw_exit_code=0,
            ),
            _observation_kwargs(
                status=SPIDER_SEARCH_FOUND,
                nodes_visited=7,
                certificate_payload_digest=_digest("7"),
                raw_exit_status="succeeded",
                raw_exit_code=2,
            ),
            _observation_kwargs(status="timeout"),
        )
        for index, kwargs in enumerate(invalid):
            with self.subTest(index=index):
                with self.assertRaises(SpiderSearchObservationError):
                    SpiderSearchObservation(**kwargs)

    def test_node_counts_are_exact_bounded_integers(self) -> None:
        invalid = (
            _observation_kwargs(node_limit=0, nodes_visited=0),
            _observation_kwargs(
                node_limit=SPIDER_SEARCH_MAX_NODE_LIMIT + 1,
                nodes_visited=16,
            ),
            _observation_kwargs(node_limit=True, nodes_visited=1),
            _observation_kwargs(nodes_visited=-1),
            _observation_kwargs(nodes_visited=True),
            _observation_kwargs(
                status=SPIDER_SEARCH_EXHAUSTED,
                nodes_visited=17,
            ),
        )
        for index, kwargs in enumerate(invalid):
            with self.subTest(index=index):
                with self.assertRaises(SpiderSearchObservationError):
                    SpiderSearchObservation(**kwargs)

    def test_identity_isolation_and_authority_fields_are_exact(self) -> None:
        invalid = (
            _observation_kwargs(instance_payload_digest="1" * 64),
            _observation_kwargs(worker_identity_digest=_digest("A")),
            _observation_kwargs(
                isolation_backend="linux-landlock-seccomp/2"
            ),
            _observation_kwargs(authority_effect="checked"),
            _observation_kwargs(negative_evidence_created=True),
            _observation_kwargs(repository_contents_withheld=False),
            _observation_kwargs(ambient_runtime_content_frozen=True),
            _observation_kwargs(production_isolation_receipt_created=True),
            _observation_kwargs(repository_contents_withheld=1),
            _observation_kwargs(schema_version=True),
        )
        for index, kwargs in enumerate(invalid):
            with self.subTest(index=index):
                with self.assertRaises(SpiderSearchObservationError):
                    SpiderSearchObservation(**kwargs)

        valid = SpiderSearchObservation(**_observation_kwargs())
        self.assertEqual(valid.isolation_backend, SPIDER_SEARCH_ISOLATION_BACKEND)
        self.assertEqual(valid.authority_effect, "none")
        self.assertFalse(valid.negative_evidence_created)
        self.assertTrue(valid.repository_contents_withheld)
        self.assertFalse(valid.ambient_runtime_content_frozen)
        self.assertFalse(valid.production_isolation_receipt_created)

    def test_wire_rejects_noncanonical_duplicate_float_and_inexact_fields(self) -> None:
        valid = SpiderSearchObservation(**_observation_kwargs())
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
                with self.assertRaises(SpiderSearchObservationError):
                    SpiderSearchObservation.from_bytes(mutation)

    def test_wire_rejects_unsafe_depth_size_and_integer_width_before_modeling(self) -> None:
        attacks = (
            b'{"unexpected":[[[]]]}',
            b"{" + b" " * SPIDER_SEARCH_MAX_OBSERVATION_BYTES + b"}",
            b'{"node_limit":10000000}',
        )
        for attack in attacks:
            with self.subTest(attack=attack[:30]):
                with self.assertRaises(SpiderSearchObservationError):
                    SpiderSearchObservation.from_bytes(attack)


if __name__ == "__main__":
    unittest.main()
