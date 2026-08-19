from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph_spider_research.frontier_workbench import (
    SpiderFrontierPlan,
    run_spider_frontier_workbench,
)
from proofgraph_spider_research.sweep import (
    SPIDER_SWEEP_CHECKED_POSITIVE,
    SPIDER_SWEEP_COMPLETE,
    SPIDER_SWEEP_PARTIAL,
    SPIDER_SWEEP_UNRESOLVED,
    SpiderSweepCorpus,
    SpiderSweepError,
    SpiderSweepSource,
    build_spider_edge_layer_plan,
    build_spider_sweep_report,
    exact_six_arm_edge_layer,
    render_spider_sweep_report,
)


ROOT = Path(__file__).resolve().parents[1]
EXACT18_ROOT = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"


def _canonical_file_body(path: Path) -> bytes:
    payload = path.read_bytes()
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise AssertionError(f"{path} must have exactly one final LF")
    body = payload[:-1]
    if canonical_json_bytes(json.loads(body)) != body:
        raise AssertionError(f"{path} must contain canonical JSON")
    return body


class SpiderSweepTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.exact18_plan = SpiderFrontierPlan.from_bytes(
            _canonical_file_body(EXACT18_ROOT / "plan.json")
        )
        cls.exact18_source = SpiderSweepSource.from_report_bytes(
            cls.exact18_plan,
            (EXACT18_ROOT / "result.json").read_bytes(),
        )
        cls._temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-sweep-"
        )
        cls.runtime_parent = Path(cls._temporary.name)
        exact17 = exact_six_arm_edge_layer(17)
        cls.partial_a_plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.sweep-partial-a/1",
            classification="known-non-blind-sweep-test",
            targets=exact17[:2],
            node_limit=1,
        )
        cls.partial_b_plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.sweep-partial-b/1",
            classification="known-non-blind-sweep-test",
            targets=exact17[1:3],
            node_limit=1,
        )
        cls.partial_a_run = run_spider_frontier_workbench(
            cls.runtime_parent / "partial-a",
            cls.partial_a_plan,
        )
        cls.partial_b_run = run_spider_frontier_workbench(
            cls.runtime_parent / "partial-b",
            cls.partial_b_plan,
        )
        cls.partial_a_source = SpiderSweepSource.from_run(
            cls.partial_a_run,
            cls.runtime_parent / "partial-a",
        )
        cls.partial_b_source = SpiderSweepSource.from_run(
            cls.partial_b_run,
            cls.runtime_parent / "partial-b",
        )
        cls.mixed_plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.sweep-mixed/1",
            classification="known-non-blind-sweep-test",
            targets=exact17,
            node_limit=50,
        )
        cls.mixed_run = run_spider_frontier_workbench(
            cls.runtime_parent / "mixed",
            cls.mixed_plan,
        )
        cls.mixed_source = SpiderSweepSource.from_run(
            cls.mixed_run,
            cls.runtime_parent / "mixed",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def test_exact_layer_builder_reuses_the_existing_enumerator(self) -> None:
        exact17 = exact_six_arm_edge_layer(17)
        exact18 = exact_six_arm_edge_layer(18)
        self.assertEqual(len(exact17), 7)
        self.assertEqual(len(exact18), 11)
        self.assertTrue(all(target.edge_count == 17 for target in exact17))
        self.assertEqual(
            tuple(target.arm_lengths for target in exact18),
            tuple(sorted(target.arm_lengths for target in exact18)),
        )
        plan = build_spider_edge_layer_plan(
            edge_count=17,
            node_limit=2_000,
            experiment_id="proofgraph.spiders.research.sweep-exact17/1",
            classification="known-non-blind-layer-builder-test",
        )
        self.assertEqual(plan.targets, exact17)
        with self.assertRaises(SpiderSweepError):
            exact_six_arm_edge_layer(11)
        with self.assertRaises(SpiderSweepError):
            exact_six_arm_edge_layer(33)
        with self.assertRaises(SpiderSweepError):
            exact_six_arm_edge_layer(True)

    def test_retained_exact18_is_a_complete_checked_positive_layer(self) -> None:
        report = build_spider_sweep_report((self.exact18_source,))
        self.assertEqual(report["source_count"], 1)
        self.assertEqual(report["layer_count"], 1)
        self.assertEqual(report["total_attempt_count"], 11)
        self.assertEqual(report["checked_positive_attempt_count"], 11)
        layer = report["layers"][0]
        self.assertEqual(layer["edge_count"], 18)
        self.assertEqual(layer["coverage"], SPIDER_SWEEP_COMPLETE)
        self.assertEqual(layer["attempt_coverage"], SPIDER_SWEEP_COMPLETE)
        self.assertEqual(layer["resolution"], SPIDER_SWEEP_CHECKED_POSITIVE)
        self.assertEqual(layer["expected_profile_count"], 11)
        self.assertEqual(layer["checked_positive_profile_count"], 11)
        for profile in layer["profiles"]:
            self.assertEqual(profile["status"], SPIDER_SWEEP_CHECKED_POSITIVE)
            self.assertEqual(profile["attempt_count"], 1)
            attempt = profile["attempts"][0]
            self.assertEqual(attempt["source_outcome"], "found")
            self.assertEqual(attempt["status"], SPIDER_SWEEP_CHECKED_POSITIVE)
            self.assertEqual(
                attempt["source_plan_payload_digest"],
                self.exact18_plan.payload_digest,
            )
            self.assertEqual(
                attempt["source_report_payload_digest"],
                self.exact18_source.report_payload_digest,
            )
            self.assertIn("artifact_digest", attempt["evidence"])
            self.assertIn("certificate_payload_digest", attempt["evidence"])
            self.assertIn("edge_digest", attempt["evidence"])
        for key in (
            "authoritative_status_created",
            "closure_created",
            "mathematical_novelty_claimed",
            "negative_evidence_created",
            "originality_claimed",
            "universal_claim_created",
        ):
            self.assertIs(report[key], False, key)

    def test_partial_sources_preserve_overlapping_unresolved_attempts(self) -> None:
        report = build_spider_sweep_report(
            (self.partial_b_source, self.partial_a_source)
        )
        layer = report["layers"][0]
        self.assertEqual(layer["edge_count"], 17)
        self.assertEqual(layer["coverage"], SPIDER_SWEEP_PARTIAL)
        self.assertEqual(layer["attempt_coverage"], SPIDER_SWEEP_PARTIAL)
        self.assertEqual(layer["resolution"], SPIDER_SWEEP_UNRESOLVED)
        self.assertEqual(layer["planned_profile_count"], 3)
        self.assertEqual(layer["attempted_profile_count"], 3)
        self.assertEqual(report["total_attempt_count"], 4)
        overlap = next(
            profile
            for profile in layer["profiles"]
            if tuple(profile["arm_lengths"])
            == self.partial_a_plan.targets[1].arm_lengths
        )
        self.assertEqual(overlap["attempt_count"], 2)
        self.assertEqual(
            [attempt["source_outcome"] for attempt in overlap["attempts"]],
            ["node_limit", "node_limit"],
        )
        self.assertTrue(
            all(
                attempt["status"] == SPIDER_SWEEP_UNRESOLVED
                and attempt["evidence"] is None
                for attempt in overlap["attempts"]
            )
        )
        self.assertFalse(report["negative_evidence_created"])

    def test_source_order_does_not_change_the_canonical_aggregate(self) -> None:
        forward = render_spider_sweep_report(
            (self.partial_a_source, self.partial_b_source)
        )
        reverse = render_spider_sweep_report(
            (self.partial_b_source, self.partial_a_source)
        )
        self.assertEqual(forward, reverse)
        self.assertEqual(forward, canonical_json_bytes(json.loads(forward)) + b"\n")

    def test_run_convenience_reuses_the_workbench_report_boundary(self) -> None:
        from_sources = build_spider_sweep_report((self.partial_a_source,))
        rebuilt = SpiderSweepSource.from_run(
            self.partial_a_run,
            self.runtime_parent / "partial-a",
        )
        self.assertEqual(build_spider_sweep_report((rebuilt,)), from_sources)

    def test_corpus_is_a_strict_canonical_consumer_boundary(self) -> None:
        corpus = SpiderSweepCorpus.from_sources((self.exact18_source,))
        self.assertEqual(
            SpiderSweepCorpus.from_report_bytes(corpus.payload + b"\n"),
            corpus,
        )
        self.assertEqual(
            SpiderSweepCorpus.from_report(corpus.report()).payload_digest,
            corpus.payload_digest,
        )
        mutation = json.loads(corpus.payload)
        mutation["layers"][0]["profiles"][0]["status"] = SPIDER_SWEEP_UNRESOLVED
        with self.assertRaisesRegex(SpiderSweepError, "profile status"):
            SpiderSweepCorpus.from_report(mutation)
        mutation = json.loads(corpus.payload)
        mutation["layers"][0]["profiles"][0]["attempts"][0]["evidence"][
            "certificate_payload_digest"
        ] = "not-a-digest"
        with self.assertRaises(SpiderSweepError):
            SpiderSweepCorpus.from_report(mutation)
        with self.assertRaises(SpiderSweepError):
            SpiderSweepCorpus.from_report_bytes(b'{"z":1, "a":2}')

        mutation = json.loads(corpus.payload)
        mutation["layers"][0]["profiles"][0]["planned"] = 1
        with self.assertRaisesRegex(SpiderSweepError, "planned sources"):
            SpiderSweepCorpus.from_report(mutation)
        mutation = json.loads(corpus.payload)
        mutation["layers"][0]["profiles"][0]["attempt_count"] = True
        with self.assertRaisesRegex(SpiderSweepError, "attempt count"):
            SpiderSweepCorpus.from_report(mutation)

    def test_checked_attempt_cannot_move_to_a_different_profile(self) -> None:
        corpus = SpiderSweepCorpus.from_sources((self.mixed_source,))
        mutation = json.loads(corpus.payload)
        profiles = mutation["layers"][0]["profiles"]
        unresolved = profiles[0]
        checked = profiles[5]
        self.assertEqual(unresolved["status"], SPIDER_SWEEP_UNRESOLVED)
        self.assertEqual(checked["status"], SPIDER_SWEEP_CHECKED_POSITIVE)
        unresolved["attempts"], checked["attempts"] = (
            checked["attempts"],
            unresolved["attempts"],
        )
        unresolved["status"], checked["status"] = (
            checked["status"],
            unresolved["status"],
        )
        with self.assertRaisesRegex(SpiderSweepError, "wrong profile"):
            SpiderSweepCorpus.from_report(mutation)

    def test_source_wire_rejects_noncanonical_or_spliced_checked_results(self) -> None:
        source_report = self.exact18_source.report()
        mutation = json.loads(canonical_json_bytes(source_report))
        mutation["profiles"][0]["evidence"] = None
        with self.assertRaisesRegex(SpiderSweepError, "workbench evidence"):
            SpiderSweepSource.from_report(self.exact18_plan, mutation)

        wrong_plan = replace(
            self.exact18_plan,
            experiment_id="proofgraph.spiders.research.sweep-wrong-plan/1",
        )
        with self.assertRaisesRegex(SpiderSweepError, "source plan"):
            SpiderSweepSource.from_report(wrong_plan, source_report)
        mutation = json.loads(canonical_json_bytes(source_report))
        mutation["profiles"][0]["nodes_visited"] = self.exact18_plan.node_limit + 1
        with self.assertRaisesRegex(SpiderSweepError, "node count"):
            SpiderSweepSource.from_report(self.exact18_plan, mutation)
        mutation = self.partial_a_source.report()
        mutation["profiles"][0]["nodes_visited"] = 0
        with self.assertRaisesRegex(SpiderSweepError, "exact cap"):
            SpiderSweepSource.from_report(self.partial_a_plan, mutation)
        mutation = self.partial_a_source.report()
        mutation["protocol_completed"] = False
        with self.assertRaisesRegex(SpiderSweepError, "protocol completion"):
            SpiderSweepSource.from_report(self.partial_a_plan, mutation)
        with self.assertRaises(SpiderSweepError):
            SpiderSweepSource.from_report_bytes(
                self.exact18_plan,
                b'{"not":"canonical", "spacing":true}',
            )

    def test_sweep_is_only_an_aggregator_over_existing_components(self) -> None:
        module = ROOT / "src" / "proofgraph_spider_research" / "sweep.py"
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        imported_modules = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module is not None
        }
        self.assertTrue(
            {
                "proofgraph.ledger",
                "proofgraph.manifest",
                "proofgraph.observation",
                "proofgraph.onboarding",
                "proofgraph.runtime",
                "proofgraph_spider_research.blind35",
                "proofgraph_spiders.graceful",
                "proofgraph_spiders.independent",
            }.isdisjoint(imported_modules)
        )
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        self.assertIn("enumerate_six_arm_profiles", imported_names)
        self.assertIn("SpiderFrontierPlan", imported_names)
        self.assertIn("build_spider_frontier_workbench_report", imported_names)
        self.assertTrue(
            {
                "ResearchCampaignRunner",
                "SQLiteLedger",
                "search_graceful_spider",
                "verify_graceful_labeling",
                "verify_graceful_labeling_independent",
            }.isdisjoint(imported_names)
        )


if __name__ == "__main__":
    unittest.main()
