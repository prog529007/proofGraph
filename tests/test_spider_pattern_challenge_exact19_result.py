from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.patterns import (
    CHALLENGE_NEXT_LAYER,
    SpiderPatternSynthesis,
    build_spider_pattern_challenge_plan,
    synthesize_spider_patterns,
)
from proofgraph_spider_research.sweep import SpiderSweepCorpus, SpiderSweepSource
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate


ROOT = Path(__file__).resolve().parents[1]
RESULT_ROOT = ROOT / "benchmarks" / "poc" / "spider_pattern_challenge_exact19"
EXACT18_ROOT = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"

CORPUS_DIGEST = (
    "sha256:8b461a0ebe73e483b3e86317e18df3643b0e3ef7d517ed6c622dd4a734926218"
)
SYNTHESIS_DIGEST = (
    "sha256:58b64f434154e9dc5c8f52d9d5c0431292b842f7a04fb8c2096c6bd6ed45adf3"
)
PLAN_DIGEST = (
    "sha256:975b66c389c416785ad3768e4c5de68d5299f4dd08ca8af12042266c54f1bb89"
)
RESULT_DIGEST = (
    "sha256:56dbe77e385077accf869b0fd71391e7db2023356d1c500aff74de69e19faf78"
)
BUNDLE_DIGEST = (
    "sha256:3830a9109e4bdc1920963f539ff2d3716a7c312a1ea2cf921b0bb603447a03ad"
)
SOURCE_DIGESTS = {
    16: (
        "sha256:2f4ddebe1309de95f9e76a2da08a2b41e934e47e86b5b991c653ccd623ae12f6",
        "sha256:b968e155e65ab0c6171955666ab3fe61caaabed3bacbf3e27f5242ceb1b0e77a",
    ),
    17: (
        "sha256:4bb167d54dd788cd24ce2b3d58d3cf83ba47402f7536e588f31ec19176741643",
        "sha256:ef2426ae51e543dae35b0d0128f5986738a2d2722d147f9be59b93e327c49380",
    ),
    18: (
        "sha256:7bfcad20b45dc3a54a83e152c35bdf771b31a36217202919792cfdeea1fbeca6",
        "sha256:d98db141dfdff44e2bdb7693acc34df089bc786aa2583c69310458c83ec2b51a",
    ),
}

EXACT_PROFILES = (
    (2, 2, 2, 2, 2, 9),
    (2, 2, 2, 2, 3, 8),
    (2, 2, 2, 2, 4, 7),
    (2, 2, 2, 2, 5, 6),
    (2, 2, 2, 3, 3, 7),
    (2, 2, 2, 3, 4, 6),
    (2, 2, 2, 3, 5, 5),
    (2, 2, 2, 4, 4, 5),
    (2, 2, 3, 3, 3, 6),
    (2, 2, 3, 3, 4, 5),
    (2, 2, 3, 4, 4, 4),
    (2, 3, 3, 3, 3, 5),
    (2, 3, 3, 3, 4, 4),
    (3, 3, 3, 3, 3, 4),
)
SELECTION_PROFILES = (
    (2, 2, 2, 2, 2, 9),
    (2, 2, 2, 2, 3, 8),
    (2, 2, 2, 2, 4, 7),
    (2, 2, 2, 3, 3, 7),
    (2, 2, 2, 2, 5, 6),
    (2, 2, 2, 3, 4, 6),
    (2, 2, 3, 3, 3, 6),
    (2, 2, 2, 3, 5, 5),
    (2, 2, 2, 4, 4, 5),
    (2, 2, 3, 3, 4, 5),
    (2, 3, 3, 3, 3, 5),
    (2, 2, 3, 4, 4, 4),
    (2, 3, 3, 3, 4, 4),
    (3, 3, 3, 3, 3, 4),
)
NODES_VISITED = (
    779,
    917,
    1133,
    345,
    968,
    263,
    124,
    64,
    246,
    157,
    20,
    20,
    128,
    296,
)


def _canonical_lf(path: Path) -> tuple[bytes, dict[str, object]]:
    payload = path.read_bytes()
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise AssertionError(f"{path} must have exactly one final LF")
    value = json.loads(payload)
    if type(value) is not dict or payload != canonical_json_bytes(value) + b"\n":
        raise AssertionError(f"{path} must be one canonical JSON object plus LF")
    return payload[:-1], value


class SpiderPatternChallengeExact19ResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        source_root = RESULT_ROOT / "sources"
        cls.source_plans: dict[int, SpiderFrontierPlan] = {}
        cls.sources: dict[int, SpiderSweepSource] = {}
        for edge_count in (16, 17):
            plan_body, _ = _canonical_lf(
                source_root / f"exact{edge_count}-plan.json"
            )
            plan = SpiderFrontierPlan.from_bytes(plan_body)
            source = SpiderSweepSource.from_report_bytes(
                plan, (source_root / f"exact{edge_count}-result.json").read_bytes()
            )
            cls.source_plans[edge_count] = plan
            cls.sources[edge_count] = source

        exact18_body, _ = _canonical_lf(EXACT18_ROOT / "plan.json")
        exact18_plan = SpiderFrontierPlan.from_bytes(exact18_body)
        cls.source_plans[18] = exact18_plan
        cls.sources[18] = SpiderSweepSource.from_report_bytes(
            exact18_plan, (EXACT18_ROOT / "result.json").read_bytes()
        )

        corpus_body, cls.corpus_object = _canonical_lf(RESULT_ROOT / "corpus.json")
        cls.corpus = SpiderSweepCorpus.from_report_bytes(corpus_body + b"\n")
        synthesis_body, cls.synthesis_object = _canonical_lf(
            RESULT_ROOT / "synthesis.json"
        )
        cls.synthesis = SpiderPatternSynthesis.from_bytes(synthesis_body)
        plan_body, cls.plan_object = _canonical_lf(RESULT_ROOT / "plan.json")
        cls.plan = SpiderFrontierPlan.from_bytes(plan_body)
        cls.result_body, cls.report = _canonical_lf(RESULT_ROOT / "result.json")
        cls.result_source = SpiderSweepSource.from_report_bytes(
            cls.plan, cls.result_body + b"\n"
        )
        cls.bundle_body, cls.bundle = _canonical_lf(
            RESULT_ROOT / "certificates.json"
        )

    def test_retained_sources_reconstruct_the_exact_strict_corpus(self) -> None:
        for edge_count in (16, 17, 18):
            plan = self.source_plans[edge_count]
            source = self.sources[edge_count]
            expected_plan, expected_report = SOURCE_DIGESTS[edge_count]
            self.assertEqual(plan.payload_digest, expected_plan)
            self.assertEqual(source.report_payload_digest, expected_report)
            self.assertEqual(
                tuple(target.edge_count for target in plan.targets),
                (edge_count,) * len(plan.targets),
            )
            report = source.report()
            self.assertTrue(report["protocol_completed"])
            self.assertEqual(report["checked_instance_count"], len(plan.targets))
            self.assertEqual(report["inconclusive_count"], 0)
            for profile in report["profiles"]:
                self.assertEqual(profile["outcome"], "found")
                self.assertEqual(
                    profile["evidence"]["verification_paths"],
                    ["independent", "primary"],
                )

        rebuilt = SpiderSweepCorpus.from_sources(
            tuple(self.sources[edge_count] for edge_count in (16, 17, 18))
        )
        self.assertEqual(rebuilt.payload, self.corpus.payload)
        self.assertEqual(rebuilt.payload_digest, CORPUS_DIGEST)
        self.assertEqual(self.corpus.payload_digest, CORPUS_DIGEST)
        self.assertEqual(
            tuple(layer["edge_count"] for layer in self.corpus_object["layers"]),
            (16, 17, 18),
        )
        self.assertEqual(self.corpus_object["checked_positive_attempt_count"], 23)
        self.assertEqual(self.corpus_object["total_attempt_count"], 23)

    def test_synthesis_and_challenge_plan_recompute_without_search(self) -> None:
        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError(
                "offline retention test must not execute search"
            ),
        ) as search:
            synthesis = synthesize_spider_patterns(self.corpus)
            plan = build_spider_pattern_challenge_plan(
                synthesis,
                node_limit=2_000,
                experiment_id=(
                    "proofgraph.spiders.research.pattern-challenge-exact19/1"
                ),
                classification="known-non-blind-pattern-guided-challenge",
            )
            search.assert_not_called()

        self.assertEqual(synthesis, self.synthesis)
        self.assertEqual(synthesis.payload_digest, SYNTHESIS_DIGEST)
        self.assertEqual(synthesis.challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(synthesis.next_complete_layer_edge_count, 19)
        self.assertEqual(len(synthesis.candidates), 6)
        self.assertEqual(len(synthesis.targets), 14)
        self.assertEqual(plan, self.plan)
        self.assertEqual(plan.payload_digest, PLAN_DIGEST)
        self.assertEqual(
            tuple(target.arm_lengths for target in plan.targets), EXACT_PROFILES
        )
        self.assertEqual(
            tuple(target.arm_lengths for target in plan.ordered_targets),
            SELECTION_PROFILES,
        )

    def test_result_has_the_exact_profiles_order_and_plan_bindings(self) -> None:
        self.assertEqual(sha256_digest(self.result_body), RESULT_DIGEST)
        self.assertEqual(self.result_source.report(), self.report)
        self.assertEqual(self.report["plan_payload_digest"], PLAN_DIGEST)
        self.assertEqual(self.report["experiment_id"], self.plan.experiment_id)
        self.assertEqual(self.report["classification"], self.plan.classification)
        self.assertEqual(self.report["node_limit"], self.plan.node_limit)
        self.assertEqual(
            self.report["selection_profile"],
            self.plan.to_dict()["selection_profile"],
        )
        self.assertEqual(
            self.report["single_experiment_helper_profile"],
            self.plan.to_dict()["single_experiment_helper_profile"],
        )
        self.assertEqual(
            self.report["single_experiment_source_digest"],
            self.plan.to_dict()["single_experiment_source_digest"],
        )
        self.assertEqual(self.report["target_count"], 14)
        self.assertEqual(self.report["completed_steps"], 14)
        self.assertEqual(self.report["checked_instance_count"], 14)
        self.assertEqual(self.report["failed_steps"], 0)
        self.assertEqual(self.report["inconclusive_count"], 0)
        self.assertEqual(self.report["stop_reason"], "no_actions")
        self.assertTrue(self.report["protocol_completed"])
        profiles = self.report["profiles"]
        self.assertEqual(
            tuple(tuple(profile["arm_lengths"]) for profile in profiles),
            SELECTION_PROFILES,
        )
        self.assertEqual(
            tuple(profile["selection_ordinal"] for profile in profiles),
            tuple(range(14)),
        )
        self.assertEqual(
            tuple(profile["instance_payload_digest"] for profile in profiles),
            tuple(target.payload_digest for target in self.plan.ordered_targets),
        )
        self.assertEqual(
            tuple(profile["nodes_visited"] for profile in profiles), NODES_VISITED
        )
        for profile in profiles:
            self.assertTrue(profile["was_attempted"])
            self.assertEqual(profile["outcome"], "found")
            self.assertLessEqual(profile["nodes_visited"], self.plan.node_limit)
            self.assertEqual(
                profile["evidence"]["verification_paths"],
                ["independent", "primary"],
            )

    def test_all_exact19_certificates_replay_through_both_verifiers(self) -> None:
        self.assertEqual(sha256_digest(self.bundle_body), BUNDLE_DIGEST)
        self.assertEqual(
            set(self.bundle),
            {
                "authority_effect",
                "certificates",
                "closure_created",
                "experiment_id",
                "plan_payload_digest",
                "schema_version",
                "type",
                "universal_claim_created",
            },
        )
        self.assertEqual(self.bundle["experiment_id"], self.plan.experiment_id)
        self.assertEqual(self.bundle["plan_payload_digest"], PLAN_DIGEST)
        self.assertEqual(
            self.bundle["type"],
            "proofgraph.spider-research.frontier-certificate-bundle/1",
        )
        profiles = {
            profile["instance_payload_digest"]: profile
            for profile in self.report["profiles"]
        }
        instances = {target.payload_digest: target for target in self.plan.targets}
        rows = self.bundle["certificates"]
        self.assertEqual(len(rows), 14)
        self.assertEqual(
            tuple(row["instance_payload_digest"] for row in rows),
            tuple(sorted(instances)),
        )
        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("offline certificate replay must not search"),
        ) as search:
            for row in rows:
                self.assertEqual(
                    set(row),
                    {
                        "artifact_digest",
                        "certificate_payload_base64",
                        "certificate_payload_digest",
                        "instance_payload_digest",
                    },
                )
                payload = base64.b64decode(
                    row["certificate_payload_base64"], validate=True
                )
                self.assertEqual(
                    sha256_digest(payload), row["certificate_payload_digest"]
                )
                certificate = GracefulLabelingCertificate.from_bytes(payload)
                instance = instances[row["instance_payload_digest"]]
                profile = profiles[instance.payload_digest]
                self.assertEqual(
                    certificate.instance_payload_digest, instance.payload_digest
                )
                self.assertEqual(
                    profile["evidence"]["artifact_digest"], row["artifact_digest"]
                )
                self.assertEqual(
                    profile["evidence"]["certificate_payload_digest"],
                    row["certificate_payload_digest"],
                )
                self.assertTrue(verify_graceful_labeling(instance, certificate))
                self.assertTrue(
                    verify_graceful_labeling_independent(instance, certificate)
                )
            search.assert_not_called()

    def test_every_retained_layer_remains_explicitly_nonclaiming(self) -> None:
        objects_and_false_keys = (
            (
                self.corpus_object,
                (
                    "authoritative_status_created",
                    "closure_created",
                    "mathematical_novelty_claimed",
                    "negative_evidence_created",
                    "originality_claimed",
                    "universal_claim_created",
                ),
            ),
            (
                self.synthesis_object,
                (
                    "authoritative_status_created",
                    "mathematical_novelty_claimed",
                    "negative_evidence_created",
                    "refutation_created",
                    "universal_claim_created",
                ),
            ),
            (
                self.plan_object,
                (
                    "ambient_runtime_content_frozen",
                    "authoritative_status_created",
                    "closure_created",
                    "mathematical_novelty_claimed",
                    "originality_claimed",
                    "repository_contents_withheld",
                    "universal_claim_created",
                ),
            ),
            (
                self.report,
                (
                    "authoritative_status_created",
                    "closure_created",
                    "mathematical_novelty_claimed",
                    "measured_solver_hardness_used",
                    "negative_evidence_created",
                    "originality_claimed",
                    "repository_contents_withheld",
                    "universal_claim_created",
                ),
            ),
            (self.bundle, ("closure_created", "universal_claim_created")),
        )
        for value, keys in objects_and_false_keys:
            self.assertEqual(value["authority_effect"], "none")
            for key in keys:
                self.assertIs(value[key], False, key)
        for source in self.sources.values():
            report = source.report()
            self.assertEqual(report["authority_effect"], "none")
            for key in (
                "authoritative_status_created",
                "closure_created",
                "mathematical_novelty_claimed",
                "negative_evidence_created",
                "originality_claimed",
                "repository_contents_withheld",
                "universal_claim_created",
            ):
                self.assertIs(report[key], False, key)
        for plan in self.source_plans.values():
            value = plan.to_dict()
            self.assertEqual(value["authority_effect"], "none")
            for key in (
                "ambient_runtime_content_frozen",
                "authoritative_status_created",
                "closure_created",
                "mathematical_novelty_claimed",
                "originality_claimed",
                "repository_contents_withheld",
                "universal_claim_created",
            ):
                self.assertIs(value[key], False, key)
        for candidate in self.synthesis_object["candidates"]:
            self.assertEqual(
                candidate["classification"], "empirically_supported_candidate"
            )
            self.assertEqual(candidate["authority_effect"], "none")
            for key in (
                "authoritative_status_created",
                "negative_evidence_created",
                "refutation_created",
                "universal_claim_created",
            ):
                self.assertIs(candidate[key], False, key)

    def test_offline_test_cannot_import_search_or_campaign_execution(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        self.assertNotIn("search_graceful_spider", imported_names)
        self.assertNotIn("run_spider_frontier_workbench", imported_names)


if __name__ == "__main__":
    unittest.main()
