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
    CHALLENGE_COMPLETE_CURRENT,
    build_spider_pattern_challenge_plan,
    synthesize_spider_patterns,
)
from proofgraph_spider_research.sweep import (
    SPIDER_SWEEP_UNRESOLVED,
    SpiderSweepCorpus,
    SpiderSweepSource,
    exact_six_arm_edge_layer,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate


ROOT = Path(__file__).resolve().parents[1]
RESULT_ROOT = ROOT / "benchmarks" / "poc" / "spider_discovery_iteration_exact20"
EXACT19_ROOT = ROOT / "benchmarks" / "poc" / "spider_pattern_challenge_exact19"
EXACT18_ROOT = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"

INPUT_CORPUS_DIGEST = (
    "sha256:8bb9a84f908f8f1339a34dd370709653324933fe688205e9cc6c29e1259b0df8"
)
BEFORE_SYNTHESIS_DIGEST = (
    "sha256:b707d89f2334d09a897c20378a08aed2a045860ea8c7005b5689f9a3812acd3d"
)
PLAN_DIGEST = (
    "sha256:5fa8b4140b631d023105f9ea13e4465fdd6e8438b78a591e95c4e3977ecd8eb4"
)
NEW_REPORT_DIGEST = (
    "sha256:f455584b20f5cc37ae2bb61bbf0592279f98c2866053ea5271f7c240a3631e94"
)
OUTPUT_CORPUS_DIGEST = (
    "sha256:64f06c8e46d508150bf778ab6815ce5216744cfa8ac54848ad53815483454dc5"
)
AFTER_SYNTHESIS_DIGEST = (
    "sha256:6603f47779b6126322b166ba7fbe15364d68b626b31bfda361b2c38b47482f0f"
)
TRACE_DIGEST = (
    "sha256:b770c234b6066e097c9ab483ae9fd55440cef0b307376ce22f1b6488501e8fba"
)
BUNDLE_DIGEST = (
    "sha256:3ffa2fece616f5ea518a878207a615e5f6aa113c66b89d7856503ede0c31ee75"
)
INPUT_SOURCE_IDENTITIES = (
    (
        "sha256:2f4ddebe1309de95f9e76a2da08a2b41e934e47e86b5b991c653ccd623ae12f6",
        "sha256:b968e155e65ab0c6171955666ab3fe61caaabed3bacbf3e27f5242ceb1b0e77a",
    ),
    (
        "sha256:4bb167d54dd788cd24ce2b3d58d3cf83ba47402f7536e588f31ec19176741643",
        "sha256:ef2426ae51e543dae35b0d0128f5986738a2d2722d147f9be59b93e327c49380",
    ),
    (
        "sha256:7bfcad20b45dc3a54a83e152c35bdf771b31a36217202919792cfdeea1fbeca6",
        "sha256:d98db141dfdff44e2bdb7693acc34df089bc786aa2583c69310458c83ec2b51a",
    ),
    (
        "sha256:975b66c389c416785ad3768e4c5de68d5299f4dd08ca8af12042266c54f1bb89",
        "sha256:56dbe77e385077accf869b0fd71391e7db2023356d1c500aff74de69e19faf78",
    ),
)
NODE_LIMIT_PROFILES = {
    (2, 2, 2, 2, 2, 10),
    (2, 2, 2, 2, 4, 8),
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


class SpiderDiscoveryIterationExact20ResultTests(unittest.TestCase):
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
                    _source(
                        EXACT18_ROOT / "plan.json", EXACT18_ROOT / "result.json"
                    ),
                    _source(
                        EXACT19_ROOT / "plan.json", EXACT19_ROOT / "result.json"
                    ),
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
            side_effect=AssertionError("offline iteration rebuild must not search"),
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

    def test_all_iteration_identities_rebuild_exactly_offline(self) -> None:
        self.assertEqual(
            tuple(
                (source.plan.payload_digest, source.report_payload_digest)
                for source in self.input_sources
            ),
            INPUT_SOURCE_IDENTITIES,
        )
        self.assertEqual(self.input_corpus.payload_digest, INPUT_CORPUS_DIGEST)
        self.assertEqual(self.before.payload_digest, BEFORE_SYNTHESIS_DIGEST)
        self.assertEqual(self.rebuilt_plan, self.plan)
        self.assertEqual(self.plan.payload_digest, PLAN_DIGEST)
        self.assertEqual(self.new_source.report_payload_digest, NEW_REPORT_DIGEST)
        self.assertEqual(self.output_corpus.payload_digest, OUTPUT_CORPUS_DIGEST)
        self.assertEqual(self.after.payload_digest, AFTER_SYNTHESIS_DIGEST)
        self.assertEqual(self.rebuilt_trace, self.trace)
        self.assertEqual(self.trace.payload_digest, TRACE_DIGEST)
        self.assertEqual(self.trace.target_count, 20)
        self.assertEqual(self.trace.completed_steps, 20)
        self.assertEqual(self.trace.checked_instance_count, 18)
        self.assertEqual(self.trace.inconclusive_count, 2)
        self.assertEqual(self.trace.failed_steps, 2)
        self.assertEqual(self.trace.stop_reason, "no_actions")
        self.assertTrue(self.trace.protocol_completed)

    def test_plan_and_result_bind_the_exact_complete_layer_order(self) -> None:
        exact_layer = exact_six_arm_edge_layer(20)
        self.assertEqual(self.plan.targets, exact_layer)
        self.assertEqual(self.plan.node_limit, 2_000)
        self.assertEqual(
            self.plan.experiment_id,
            "proofgraph.spiders.research.discovery-iteration-exact20/1",
        )
        self.assertEqual(
            self.plan.classification,
            "known-non-blind-pattern-feedback-iteration",
        )
        self.assertEqual(sha256_digest(self.result_body), NEW_REPORT_DIGEST)
        self.assertEqual(self.report["plan_payload_digest"], PLAN_DIGEST)
        self.assertEqual(self.report["target_count"], 20)
        self.assertEqual(self.report["completed_steps"], 20)
        self.assertEqual(self.report["checked_instance_count"], 18)
        self.assertEqual(self.report["inconclusive_count"], 2)
        self.assertEqual(self.report["failed_steps"], 2)
        self.assertEqual(self.report["stop_reason"], "no_actions")
        self.assertTrue(self.report["protocol_completed"])
        profiles = self.report["profiles"]
        self.assertEqual(
            tuple(profile["selection_ordinal"] for profile in profiles),
            tuple(range(20)),
        )
        self.assertEqual(
            tuple(profile["instance_payload_digest"] for profile in profiles),
            tuple(target.payload_digest for target in self.plan.ordered_targets),
        )
        self.assertEqual(
            {tuple(profile["arm_lengths"]) for profile in profiles},
            {target.arm_lengths for target in exact_layer},
        )
        unresolved = {
            tuple(profile["arm_lengths"])
            for profile in profiles
            if profile["outcome"] == "node_limit"
        }
        self.assertEqual(unresolved, NODE_LIMIT_PROFILES)
        for profile in profiles:
            self.assertTrue(profile["was_attempted"])
            if tuple(profile["arm_lengths"]) in NODE_LIMIT_PROFILES:
                self.assertEqual(profile["outcome"], "node_limit")
                self.assertEqual(profile["nodes_visited"], self.plan.node_limit)
                self.assertIsNone(profile["evidence"])
            else:
                self.assertEqual(profile["outcome"], "found")
                self.assertLessEqual(profile["nodes_visited"], self.plan.node_limit)
                self.assertEqual(
                    profile["evidence"]["verification_paths"],
                    ["independent", "primary"],
                )

    def test_node_limits_remain_unresolved_and_are_the_next_challenge(self) -> None:
        self.assertEqual(self.after.challenge_kind, CHALLENGE_COMPLETE_CURRENT)
        self.assertEqual(self.after.next_complete_layer_edge_count, 20)
        self.assertEqual(
            {target.instance.arm_lengths for target in self.after.targets},
            NODE_LIMIT_PROFILES,
        )
        self.assertEqual(self.trace.next_challenge_kind, CHALLENGE_COMPLETE_CURRENT)
        self.assertEqual(self.trace.next_complete_layer_edge_count, 20)
        self.assertEqual(
            set(self.trace.next_target_instance_payload_digests),
            {target.instance.payload_digest for target in self.after.targets},
        )
        layer20 = next(
            layer
            for layer in self.output_corpus.report()["layers"]
            if layer["edge_count"] == 20
        )
        unresolved = {
            tuple(profile["arm_lengths"]): profile
            for profile in layer20["profiles"]
            if profile["status"] == SPIDER_SWEEP_UNRESOLVED
        }
        self.assertEqual(set(unresolved), NODE_LIMIT_PROFILES)
        for profile in unresolved.values():
            self.assertEqual(profile["attempt_count"], 1)
            attempt = profile["attempts"][0]
            self.assertEqual(attempt["source_outcome"], "node_limit")
            self.assertEqual(attempt["status"], SPIDER_SWEEP_UNRESOLVED)
            self.assertIsNone(attempt["evidence"])

    def test_all_18_found_certificates_replay_through_both_verifiers(self) -> None:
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
        self.assertIs(type(self.bundle["schema_version"]), int)
        self.assertEqual(self.bundle["schema_version"], 1)
        self.assertEqual(
            self.bundle["type"],
            "proofgraph.spider-research.frontier-certificate-bundle/1",
        )
        profiles = {
            profile["instance_payload_digest"]: profile
            for profile in self.report["profiles"]
        }
        instances = {target.payload_digest: target for target in self.plan.targets}
        found_ids = {
            digest
            for digest, profile in profiles.items()
            if profile["outcome"] == "found"
        }
        rows = self.bundle["certificates"]
        self.assertEqual(len(rows), 18)
        self.assertEqual(
            tuple(row["instance_payload_digest"] for row in rows),
            tuple(sorted(found_ids)),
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

    def test_retained_and_rebuilt_objects_are_explicitly_nonclaiming(self) -> None:
        objects_and_false_keys = (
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
            (
                self.input_corpus.report(),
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
                self.output_corpus.report(),
                (
                    "authoritative_status_created",
                    "closure_created",
                    "mathematical_novelty_claimed",
                    "negative_evidence_created",
                    "originality_claimed",
                    "universal_claim_created",
                ),
            ),
        )
        for value, keys in objects_and_false_keys:
            self.assertEqual(value["authority_effect"], "none")
            for key in keys:
                self.assertIs(value[key], False, key)
        for synthesis in (self.before, self.after):
            value = synthesis.to_dict()
            self.assertEqual(value["authority_effect"], "none")
            for key in (
                "authoritative_status_created",
                "mathematical_novelty_claimed",
                "negative_evidence_created",
                "refutation_created",
                "universal_claim_created",
            ):
                self.assertIs(value[key], False, key)
            for candidate in value["candidates"]:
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
        self.assertNotIn("run_spider_discovery_iteration", imported_names)


if __name__ == "__main__":
    unittest.main()
