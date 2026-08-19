from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.discovery_iteration import (
    SpiderDiscoveryIterationTrace,
    rebuild_spider_discovery_iteration_trace,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.patterns import (
    CHALLENGE_NEXT_LAYER,
    build_spider_pattern_challenge_plan,
    synthesize_spider_patterns,
)
from proofgraph_spider_research.sweep import (
    SPIDER_SWEEP_CHECKED_POSITIVE,
    SpiderSweepCorpus,
    SpiderSweepSource,
    exact_six_arm_edge_layer,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate


ROOT = Path(__file__).resolve().parents[1]
RESULT_ROOT = ROOT / "benchmarks" / "poc" / "spider_discovery_retry_exact20"
EXACT20_ROOT = ROOT / "benchmarks" / "poc" / "spider_discovery_iteration_exact20"
EXACT19_ROOT = ROOT / "benchmarks" / "poc" / "spider_pattern_challenge_exact19"
EXACT18_ROOT = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"

INPUT_CORPUS_DIGEST = (
    "sha256:64f06c8e46d508150bf778ab6815ce5216744cfa8ac54848ad53815483454dc5"
)
BEFORE_SYNTHESIS_DIGEST = (
    "sha256:6603f47779b6126322b166ba7fbe15364d68b626b31bfda361b2c38b47482f0f"
)
PLAN_DIGEST = (
    "sha256:fdc64221b8db5077633ffd56ee7ec969419afedea7796fc0173d42fea68bd192"
)
NEW_REPORT_DIGEST = (
    "sha256:73b4c23be176938edc30418e67f1806f7c05227978af4466978880a750f71710"
)
OUTPUT_CORPUS_DIGEST = (
    "sha256:ee7f659790bedc89a0462b9bc6c417aa71b698cb32428cf7492f56d4fba34887"
)
AFTER_SYNTHESIS_DIGEST = (
    "sha256:8ff995c83ed3e70575f827851b1aa50329096c7d7fbbb90be451e2aa5cc3e879"
)
TRACE_DIGEST = (
    "sha256:1dbf5296e21b3538a5452b98765bb55c1947b310a91d33a9c676e6e1550c8e47"
)
BUNDLE_DIGEST = (
    "sha256:53b6c8768808db3f9ad3b432e78aeb09458202312504ed702d182b0a0ade2e91"
)
RETRIED_PROFILES = {
    (2, 2, 2, 2, 2, 10): (3_339, "sha256:1f1ace1a0c7c24d50a4c86ba1b06e0ad9e0a9d2a7d77bef415d8b6909e20793a"),
    (2, 2, 2, 2, 4, 8): (2_018, "sha256:a9889d1ddbf4f54b5320006580db46431bb1f30ebc5f51fea27e8e21a1faee17"),
}


def _canonical_lf(path: Path) -> tuple[bytes, dict[str, object]]:
    payload = path.read_bytes()
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise AssertionError(f"{path} must have exactly one final LF")
    value = json.loads(payload)
    if type(value) is not dict or payload != canonical_json_bytes(value) + b"\n":
        raise AssertionError(f"{path} must be one canonical JSON object plus LF")
    return payload[:-1], value


def _source(plan_path: Path, result_path: Path) -> SpiderSweepSource:
    plan_body, _ = _canonical_lf(plan_path)
    plan = SpiderFrontierPlan.from_bytes(plan_body)
    return SpiderSweepSource.from_report_bytes(plan, result_path.read_bytes())


class SpiderDiscoveryRetryExact20ResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.input_sources = tuple(
            sorted(
                (
                    _source(
                        EXACT19_ROOT / "sources" / "exact16-plan.json",
                        EXACT19_ROOT / "sources" / "exact16-result.json",
                    ),
                    _source(
                        EXACT19_ROOT / "sources" / "exact17-plan.json",
                        EXACT19_ROOT / "sources" / "exact17-result.json",
                    ),
                    _source(EXACT18_ROOT / "plan.json", EXACT18_ROOT / "result.json"),
                    _source(EXACT19_ROOT / "plan.json", EXACT19_ROOT / "result.json"),
                    _source(EXACT20_ROOT / "plan.json", EXACT20_ROOT / "result.json"),
                ),
                key=lambda source: (
                    source.plan.payload_digest,
                    source.report_payload_digest,
                ),
            )
        )
        plan_body, cls.plan_object = _canonical_lf(RESULT_ROOT / "plan.json")
        cls.plan = SpiderFrontierPlan.from_bytes(plan_body)
        cls.result_body, cls.report = _canonical_lf(RESULT_ROOT / "result.json")
        cls.new_source = SpiderSweepSource.from_report_bytes(
            cls.plan, cls.result_body + b"\n"
        )
        trace_body, cls.trace_object = _canonical_lf(RESULT_ROOT / "trace.json")
        cls.trace = SpiderDiscoveryIterationTrace.from_bytes(trace_body)
        cls.bundle_body, cls.bundle = _canonical_lf(
            RESULT_ROOT / "certificates.json"
        )

        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("offline retry rebuild must not search"),
        ) as search:
            cls.input_corpus = SpiderSweepCorpus.from_sources(cls.input_sources)
            cls.before = synthesize_spider_patterns(cls.input_corpus)
            cls.rebuilt_plan = build_spider_pattern_challenge_plan(
                cls.before,
                node_limit=cls.plan.node_limit,
                experiment_id=cls.plan.experiment_id,
                classification=cls.plan.classification,
            )
            cls.output_corpus = SpiderSweepCorpus.from_sources(
                (*cls.input_sources, cls.new_source)
            )
            cls.after = synthesize_spider_patterns(cls.output_corpus)
            cls.rebuilt_trace = rebuild_spider_discovery_iteration_trace(
                cls.input_sources, cls.new_source
            )
            search.assert_not_called()

    def test_iteration_identities_rebuild_from_retained_sources(self) -> None:
        self.assertEqual(len(self.input_sources), 5)
        self.assertEqual(self.input_corpus.payload_digest, INPUT_CORPUS_DIGEST)
        self.assertEqual(self.before.payload_digest, BEFORE_SYNTHESIS_DIGEST)
        self.assertEqual(self.rebuilt_plan, self.plan)
        self.assertEqual(self.plan.payload_digest, PLAN_DIGEST)
        self.assertEqual(self.new_source.report_payload_digest, NEW_REPORT_DIGEST)
        self.assertEqual(self.output_corpus.payload_digest, OUTPUT_CORPUS_DIGEST)
        self.assertEqual(self.after.payload_digest, AFTER_SYNTHESIS_DIGEST)
        self.assertEqual(self.rebuilt_trace, self.trace)
        self.assertEqual(self.trace.payload_digest, TRACE_DIGEST)
        self.assertEqual(self.trace.target_count, 2)
        self.assertEqual(self.trace.completed_steps, 2)
        self.assertEqual(self.trace.checked_instance_count, 2)
        self.assertEqual(self.trace.inconclusive_count, 0)
        self.assertEqual(self.trace.failed_steps, 0)
        self.assertEqual(self.trace.stop_reason, "no_actions")
        self.assertTrue(self.trace.protocol_completed)

    def test_retry_contains_only_the_two_prior_open_profiles(self) -> None:
        self.assertEqual(self.plan.node_limit, 20_000)
        self.assertEqual(
            self.plan.experiment_id,
            "proofgraph.spiders.research.discovery-retry-exact20/1",
        )
        self.assertEqual(
            self.plan.classification,
            "known-non-blind-fixed-budget-escalation-retry",
        )
        self.assertEqual(
            {target.arm_lengths for target in self.plan.targets},
            set(RETRIED_PROFILES),
        )
        self.assertEqual(sha256_digest(self.result_body), NEW_REPORT_DIGEST)
        self.assertEqual(self.report["plan_payload_digest"], PLAN_DIGEST)
        self.assertEqual(self.report["target_count"], 2)
        self.assertEqual(self.report["checked_instance_count"], 2)
        self.assertEqual(self.report["inconclusive_count"], 0)
        self.assertEqual(self.report["failed_steps"], 0)
        self.assertEqual(self.report["stop_reason"], "no_actions")
        self.assertTrue(self.report["protocol_completed"])
        profiles = self.report["profiles"]
        self.assertEqual(
            tuple(profile["selection_ordinal"] for profile in profiles), (0, 1)
        )
        for profile in profiles:
            arms = tuple(profile["arm_lengths"])
            nodes, certificate_digest = RETRIED_PROFILES[arms]
            self.assertEqual(profile["outcome"], "found")
            self.assertEqual(profile["nodes_visited"], nodes)
            self.assertEqual(
                profile["evidence"]["certificate_payload_digest"],
                certificate_digest,
            )
            self.assertEqual(
                profile["evidence"]["verification_paths"],
                ["independent", "primary"],
            )

    def test_corpus_preserves_inconclusive_and_checked_retry_attempts(self) -> None:
        layer20 = next(
            layer
            for layer in self.output_corpus.report()["layers"]
            if layer["edge_count"] == 20
        )
        self.assertEqual(layer20["checked_positive_profile_count"], 20)
        self.assertEqual(layer20["coverage"], "complete")
        self.assertEqual(layer20["resolution"], SPIDER_SWEEP_CHECKED_POSITIVE)
        profiles = {
            tuple(profile["arm_lengths"]): profile
            for profile in layer20["profiles"]
        }
        for arms in RETRIED_PROFILES:
            profile = profiles[arms]
            self.assertEqual(profile["status"], SPIDER_SWEEP_CHECKED_POSITIVE)
            self.assertEqual(profile["attempt_count"], 2)
            attempts = {attempt["source_outcome"]: attempt for attempt in profile["attempts"]}
            self.assertEqual(set(attempts), {"found", "node_limit"})
            self.assertIsNone(attempts["node_limit"]["evidence"])
            self.assertEqual(
                attempts["node_limit"]["status"], "unresolved"
            )
            self.assertIsNotNone(attempts["found"]["evidence"])
            self.assertEqual(
                attempts["found"]["status"], SPIDER_SWEEP_CHECKED_POSITIVE
            )

        self.assertEqual(self.after.challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(self.after.next_complete_layer_edge_count, 21)
        self.assertEqual(
            tuple(target.instance for target in self.after.targets),
            exact_six_arm_edge_layer(21),
        )
        self.assertEqual(len(self.after.targets), 26)
        self.assertEqual(len(self.after.candidates), 12)
        self.assertEqual(self.trace.next_challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(self.trace.next_complete_layer_edge_count, 21)

    def test_both_certificates_replay_through_both_verifiers(self) -> None:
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
        self.assertEqual(self.bundle["authority_effect"], "none")
        self.assertIs(self.bundle["closure_created"], False)
        self.assertIs(self.bundle["universal_claim_created"], False)
        instances = {target.payload_digest: target for target in self.plan.targets}
        profiles = {
            profile["instance_payload_digest"]: profile
            for profile in self.report["profiles"]
        }
        rows = self.bundle["certificates"]
        self.assertEqual(len(rows), 2)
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
                self.assertTrue(verify_graceful_labeling(instance, certificate))
                self.assertTrue(
                    verify_graceful_labeling_independent(instance, certificate)
                )
            search.assert_not_called()

    def test_retained_objects_are_nonclaiming_and_offline(self) -> None:
        for value, false_keys in (
            (
                self.trace_object,
                (
                    "authoritative_status_created",
                    "closure_created",
                    "mathematical_novelty_claimed",
                    "negative_evidence_created",
                    "refutation_created",
                    "universal_claim_created",
                ),
            ),
            (
                self.plan_object,
                (
                    "authoritative_status_created",
                    "closure_created",
                    "mathematical_novelty_claimed",
                    "originality_claimed",
                    "universal_claim_created",
                ),
            ),
            (
                self.report,
                (
                    "authoritative_status_created",
                    "closure_created",
                    "mathematical_novelty_claimed",
                    "negative_evidence_created",
                    "originality_claimed",
                    "universal_claim_created",
                ),
            ),
        ):
            self.assertEqual(value["authority_effect"], "none")
            for key in false_keys:
                self.assertIs(value[key], False, key)

        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        self.assertNotIn("search_graceful_spider", imported_names)
        self.assertNotIn("run_spider_frontier_workbench", imported_names)
        self.assertNotIn("run_spider_discovery_iteration", imported_names)


if __name__ == "__main__":
    unittest.main()
