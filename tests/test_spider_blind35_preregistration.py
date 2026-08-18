from __future__ import annotations

import ast
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import (
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph_spider_research.single_experiment import (
    SingleSpiderExperimentConfig,
)
from proofgraph_spiders.models import SixArmSpiderInstance


ROOT = Path(__file__).resolve().parents[1]
PREREGISTRATION = (
    ROOT
    / "benchmarks"
    / "prospective"
    / "spider_blind_35"
    / "preregistration.json"
)
PREREGISTRATION_DIGEST = (
    "sha256:5c0e177561474ce12a4b535452c52a2aca2e7525863ee42265027f0e37899122"
)
PREREGISTRATION_PAYLOAD_DIGEST = (
    "sha256:bc7592144d69ec1528f714ba20be76ddd006c22324867884398ab0b1763f00bc"
)
TARGET_INSTANCE_DIGEST = (
    "sha256:f39741f8c8b0c644c8628ba50a142b29d3c0915ef0c9904b09e8fd2340e74fd9"
)
BASE_COMMIT = "d7e91f34c2aaee3e36fc04837cd4f1fdcc41c802"
BASE_TREE = "49648673d2499f54d06bfbfd37f6449aed2700d1"


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_preregistration() -> tuple[bytes, dict[str, object]]:
    payload = PREREGISTRATION.read_bytes()
    value = json.loads(payload, object_pairs_hook=_reject_duplicate_pairs)
    if type(value) is not dict:
        raise AssertionError("preregistration must be exactly an object")
    return payload, value


def _all_keys(value: object) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {
            key
            for item in value.values()
            for key in _all_keys(item)
        }
    if isinstance(value, list):
        return {key for item in value for key in _all_keys(item)}
    return set()


class SpiderBlind35PreregistrationTests(unittest.TestCase):
    def test_document_is_canonical_self_digested_and_lf_terminated(self) -> None:
        payload, value = _load_preregistration()
        self.assertEqual(payload, canonical_json_bytes(value) + b"\n")
        self.assertEqual(sha256_digest(payload), PREREGISTRATION_PAYLOAD_DIGEST)
        self.assertEqual(
            value["preregistration_digest"],
            PREREGISTRATION_DIGEST,
        )
        self.assertEqual(
            record_digest(value, "preregistration_digest"),
            PREREGISTRATION_DIGEST,
        )

    def test_target_and_generic_config_are_exact_without_running_search(self) -> None:
        _, value = _load_preregistration()
        target = value["target"]
        self.assertIs(type(target), dict)
        instance = SixArmSpiderInstance(tuple(target["arm_lengths"]))
        self.assertEqual(instance.arm_lengths, (2, 2, 5, 8, 9, 9))
        self.assertEqual(instance.edge_count, 35)
        self.assertEqual(instance.vertex_count, 36)
        self.assertEqual(instance.payload_digest, TARGET_INSTANCE_DIGEST)
        self.assertEqual(target["instance_payload_digest"], TARGET_INSTANCE_DIGEST)
        self.assertFalse(target["target_search_executed_during_preregistration"])

        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("preregistration must not search its target"),
        ) as search:
            config = SingleSpiderExperimentConfig.from_dict(value["config"])
            self.assertEqual(config.instance, instance)
            self.assertEqual(config.node_limit, 100_000)
            self.assertEqual(
                config.classification,
                "precommitted-outcome-hidden",
            )
            search.assert_not_called()

    def test_source_snapshot_and_reused_implementations_are_exact(self) -> None:
        _, value = _load_preregistration()
        snapshot = value["source_snapshot"]
        self.assertIs(type(snapshot), dict)
        self.assertEqual(snapshot["base_commit"], BASE_COMMIT)
        self.assertEqual(snapshot["base_tree"], BASE_TREE)
        self.assertEqual(snapshot["target_identity_occurrences_at_base"], 0)
        source_digests = snapshot["implementation_source_digests"]
        self.assertIs(type(source_digests), dict)
        self.assertEqual(
            set(source_digests),
            {
                "proofgraph_spider_research/single_experiment.py",
                "proofgraph_spider_research/single_wire.py",
                "proofgraph_spiders/graceful.py",
                "proofgraph_spiders/independent.py",
                "proofgraph_spiders/search.py",
            },
        )
        for relative_path, expected_digest in source_digests.items():
            with self.subTest(path=relative_path):
                self.assertEqual(
                    sha256_digest((ROOT / "src" / relative_path).read_bytes()),
                    expected_digest,
                )

    def test_campaign_has_one_fixed_action_and_no_budget_escape(self) -> None:
        _, value = _load_preregistration()
        campaign = value["campaign"]
        self.assertEqual(
            campaign,
            {
                "adaptive": False,
                "fallback_algorithms": [],
                "max_failures": 2,
                "max_steps": 2,
                "max_total_output_bytes": 32_768,
                "max_wall_time_ms": 10_000,
                "network_requests_allowed": 0,
                "proposal_count": 1,
                "retry_count": 0,
                "target_substitution_allowed": False,
                "tool_calls_allowed": 0,
            },
        )
        self.assertTrue(value["larger_budget_requires_new_preregistration"])
        self.assertTrue(value["registered_before_target_execution"])

    def test_outcome_policy_and_nonclaims_are_fail_closed(self) -> None:
        _, value = _load_preregistration()
        acceptance = value["acceptance"]
        self.assertEqual(
            acceptance["found"],
            "dual_checked_singleton_research_evidence",
        )
        self.assertEqual(
            acceptance["node_limit"],
            "unresolved_non_authorizing",
        )
        self.assertEqual(
            acceptance["exhausted"],
            "unresolved_non_authorizing",
        )
        self.assertFalse(acceptance["negative_evidence_from_search"])
        self.assertTrue(
            all(
                acceptance[key] == "failed_inconclusive_non_authorizing"
                for key in (
                    "checker_disagreement",
                    "execution_error",
                    "malformed_output",
                    "wall_time_overrun_or_external_timeout",
                )
            )
        )
        self.assertEqual(value["authority_effect"], "none")
        self.assertTrue(all(item is False for item in value["nonclaims"].values()))
        self.assertEqual(
            value["execution_boundary"],
            {
                "ambient_runtime_content_frozen": False,
                "hard_timeout_enforced": False,
                "mode": "in_process_poc",
                "python_runtime_binding": "ambient_unfrozen",
                "repository_contents_withheld": False,
                "wall_time_enforcement": (
                    "post_execution_metered_no_preemption"
                ),
            },
        )

    def test_preregistration_contains_no_result_or_expected_answer(self) -> None:
        _, value = _load_preregistration()
        forbidden_keys = {
            "certificate_payload_digest",
            "expected_certificate_payload_digest",
            "expected_nodes_visited",
            "expected_status",
            "labeling",
            "nodes_visited",
            "outcome",
            "report",
            "result",
            "search_status",
            "vertex_labels",
        }
        self.assertTrue(forbidden_keys.isdisjoint(_all_keys(value)))

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        self.assertFalse(
            any(
                isinstance(node, ast.ImportFrom)
                and node.module == "proofgraph_spiders.search"
                for node in ast.walk(tree)
            )
        )
        self.assertFalse(
            any(
                isinstance(node, ast.Call)
                and (
                    (
                        isinstance(node.func, ast.Name)
                        and node.func.id == "search_graceful_spider"
                    )
                    or (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr == "search_graceful_spider"
                    )
                )
                for node in ast.walk(tree)
            )
        )


if __name__ == "__main__":
    unittest.main()
