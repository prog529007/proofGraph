from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes
from proofgraph_spider_research.discovery_iteration import (
    SpiderDiscoveryIterationError,
    SpiderDiscoveryIterationTrace,
    build_spider_discovery_iteration_report,
    rebuild_spider_discovery_iteration_trace,
    render_spider_discovery_iteration_report,
    run_spider_discovery_iteration,
)
from proofgraph_spider_research.frontier_workbench import (
    run_spider_frontier_workbench,
)
from proofgraph_spider_research.patterns import (
    CHALLENGE_COMPLETE_CURRENT,
    CHALLENGE_NEXT_LAYER,
    EdgeCountSuffixPattern,
    FixedFiveArmTailRayPattern,
)
from proofgraph_spider_research.sweep import (
    SPIDER_SWEEP_CHECKED_POSITIVE,
    SPIDER_SWEEP_UNRESOLVED,
    SpiderSweepCorpus,
    SpiderSweepSource,
    build_spider_edge_layer_plan,
    exact_six_arm_edge_layer,
)


ROOT = Path(__file__).resolve().parents[1]


class SpiderDiscoveryIterationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-discovery-iteration-"
        )
        cls.root = Path(cls._temporary.name)
        sources = []
        for edge_count in (12, 13, 14):
            plan = build_spider_edge_layer_plan(
                edge_count=edge_count,
                node_limit=2_000,
                experiment_id=(
                    f"proofgraph.spiders.research.iteration-input-{edge_count}/1"
                ),
                classification="known-non-blind-small-iteration-input",
            )
            runtime = cls.root / f"input-{edge_count}"
            run = run_spider_frontier_workbench(runtime, plan)
            sources.append(SpiderSweepSource.from_run(run, runtime))
        cls.sources = tuple(sources)
        cls.positive_root = cls.root / "positive-exact15"
        cls.positive = run_spider_discovery_iteration(
            cls.sources,
            cls.positive_root,
            node_limit=2_000,
            experiment_id="proofgraph.spiders.research.iteration-exact15/1",
            classification="known-non-blind-small-closed-loop",
        )
        cls.low_root = cls.root / "inconclusive-exact15"
        cls.low = run_spider_discovery_iteration(
            cls.sources,
            cls.low_root,
            node_limit=1,
            experiment_id="proofgraph.spiders.research.iteration-exact15-low/1",
            classification="known-non-blind-small-inconclusive-loop",
        )
        cls.retry_sources = (*cls.sources, cls.low.new_source)
        cls.retry_root = cls.root / "retry-exact15"
        cls.retry = run_spider_discovery_iteration(
            cls.retry_sources,
            cls.retry_root,
            node_limit=2_000,
            experiment_id="proofgraph.spiders.research.iteration-exact15-retry/1",
            classification="known-non-blind-evidence-driven-retry",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def test_actual_exact12_through_14_sources_seed_the_next_layer(self) -> None:
        corpus = SpiderSweepCorpus.from_sources(self.sources)
        report = corpus.report()
        self.assertEqual(
            tuple(layer["edge_count"] for layer in report["layers"]),
            (12, 13, 14),
        )
        self.assertTrue(
            all(layer["resolution"] == SPIDER_SWEEP_CHECKED_POSITIVE
                for layer in report["layers"])
        )
        before = self.positive.before_synthesis
        self.assertEqual(before.challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(before.next_complete_layer_edge_count, 15)
        self.assertEqual(len(before.candidates), 2)
        self.assertIs(type(before.candidates[0].pattern), EdgeCountSuffixPattern)
        self.assertIs(
            type(before.candidates[1].pattern), FixedFiveArmTailRayPattern
        )

    def test_successful_iteration_executes_exact15_and_advances_to_16(self) -> None:
        result = self.positive
        self.assertEqual(result.generated_plan.targets, exact_six_arm_edge_layer(15))
        self.assertEqual(result.workbench_run.worker_call_count, 3)
        self.assertEqual(result.trace.target_count, 3)
        self.assertEqual(result.trace.completed_steps, 3)
        self.assertEqual(result.trace.checked_instance_count, 3)
        self.assertEqual(result.trace.inconclusive_count, 0)
        self.assertEqual(result.trace.failed_steps, 0)
        self.assertTrue(result.trace.protocol_completed)
        self.assertEqual(result.after_synthesis.challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(result.after_synthesis.next_complete_layer_edge_count, 16)
        self.assertEqual(len(result.after_synthesis.targets), 5)

        deltas = {
            item.pattern_payload_digest: item
            for item in result.trace.candidate_support_deltas
        }
        suffix = result.before_synthesis.candidates[0].pattern.payload_digest
        ray = result.before_synthesis.candidates[1].pattern.payload_digest
        self.assertEqual(deltas[suffix].supporting_instance_delta, 3)
        self.assertEqual(deltas[suffix].support_parameter_delta, 1)
        self.assertEqual(deltas[ray].supporting_instance_delta, 1)
        self.assertEqual(deltas[ray].support_parameter_delta, 1)

        expected_sources = tuple(sorted(
            (source.plan.payload_digest, source.report_payload_digest)
            for source in self.sources
        ))
        self.assertEqual(result.trace.input_source_identities, expected_sources)
        self.assertEqual(
            result.trace.generated_plan_payload_digest,
            result.generated_plan.payload_digest,
        )
        self.assertEqual(
            result.trace.new_source_report_payload_digest,
            result.new_source.report_payload_digest,
        )
        report = build_spider_discovery_iteration_report(result, self.positive_root)
        for key in (
            "authoritative_status_created", "closure_created",
            "mathematical_novelty_claimed", "negative_evidence_created",
            "refutation_created", "universal_claim_created",
        ):
            self.assertIs(report[key], False, key)
        rendered = render_spider_discovery_iteration_report(
            result, self.positive_root
        )
        self.assertEqual(rendered, canonical_json_bytes(report) + b"\n")

    def test_resume_uses_zero_workers_and_has_an_identical_trace(self) -> None:
        resumed = run_spider_discovery_iteration(
            self.sources,
            self.positive_root,
            node_limit=2_000,
            experiment_id="proofgraph.spiders.research.iteration-exact15/1",
            classification="known-non-blind-small-closed-loop",
        )
        self.assertEqual(resumed.workbench_run.worker_call_count, 0)
        self.assertEqual(resumed.trace, self.positive.trace)
        self.assertEqual(resumed.new_source, self.positive.new_source)
        self.assertEqual(resumed.output_corpus, self.positive.output_corpus)
        self.assertEqual(
            render_spider_discovery_iteration_report(resumed, self.positive_root),
            render_spider_discovery_iteration_report(
                self.positive, self.positive_root
            ),
        )

    def test_inconclusive_layer_preserves_candidates_and_open_challenge(self) -> None:
        result = self.low
        self.assertEqual(result.workbench_run.worker_call_count, 3)
        self.assertEqual(result.trace.checked_instance_count, 0)
        self.assertEqual(result.trace.inconclusive_count, 3)
        self.assertEqual(result.trace.failed_steps, 3)
        self.assertEqual(result.after_synthesis.challenge_kind, CHALLENGE_COMPLETE_CURRENT)
        self.assertEqual(result.after_synthesis.next_complete_layer_edge_count, 15)
        self.assertEqual(
            tuple(item.instance for item in result.after_synthesis.targets),
            exact_six_arm_edge_layer(15),
        )
        layer15 = result.output_corpus.report()["layers"][-1]
        self.assertEqual(layer15["resolution"], SPIDER_SWEEP_UNRESOLVED)
        self.assertTrue(
            all(item.supporting_instance_delta == 0
                and item.support_parameter_delta == 0
                for item in result.trace.candidate_support_deltas)
        )
        report = build_spider_discovery_iteration_report(result, self.low_root)
        self.assertFalse(report["negative_evidence_created"])
        self.assertFalse(report["refutation_created"])

    def test_evidence_driven_retry_resolves_only_the_open_exact15_layer(self) -> None:
        result = self.retry
        self.assertEqual(
            result.before_synthesis.challenge_kind, CHALLENGE_COMPLETE_CURRENT
        )
        unresolved = tuple(
            profile["instance_payload_digest"]
            for profile in result.input_corpus.report()["layers"][-1]["profiles"]
            if profile["status"] == SPIDER_SWEEP_UNRESOLVED
        )
        self.assertEqual(
            tuple(target.payload_digest for target in result.generated_plan.targets),
            unresolved,
        )
        self.assertEqual(result.generated_plan.targets, exact_six_arm_edge_layer(15))
        self.assertEqual(result.workbench_run.worker_call_count, 3)
        self.assertEqual(result.trace.checked_instance_count, 3)
        self.assertEqual(result.trace.inconclusive_count, 0)

        layer15 = result.output_corpus.report()["layers"][-1]
        self.assertEqual(layer15["resolution"], SPIDER_SWEEP_CHECKED_POSITIVE)
        for profile in layer15["profiles"]:
            self.assertEqual(profile["attempt_count"], 2)
            self.assertEqual(
                {attempt["status"] for attempt in profile["attempts"]},
                {SPIDER_SWEEP_CHECKED_POSITIVE, SPIDER_SWEEP_UNRESOLVED},
            )
            self.assertEqual(
                {attempt["source_report_payload_digest"]
                 for attempt in profile["attempts"]},
                {
                    self.low.new_source.report_payload_digest,
                    result.new_source.report_payload_digest,
                },
            )
        self.assertEqual(result.after_synthesis.challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(result.after_synthesis.next_complete_layer_edge_count, 16)
        report = build_spider_discovery_iteration_report(result, self.retry_root)
        self.assertFalse(report["negative_evidence_created"])
        self.assertFalse(report["refutation_created"])

        resumed = run_spider_discovery_iteration(
            self.retry_sources,
            self.retry_root,
            node_limit=2_000,
            experiment_id="proofgraph.spiders.research.iteration-exact15-retry/1",
            classification="known-non-blind-evidence-driven-retry",
        )
        self.assertEqual(resumed.workbench_run.worker_call_count, 0)
        self.assertEqual(resumed.trace, result.trace)

    def test_precondition_and_trace_splice_fail_before_misreporting(self) -> None:
        with patch(
            "proofgraph_spider_research.discovery_iteration."
            "run_spider_frontier_workbench",
            side_effect=AssertionError("invalid frontier must not run"),
        ) as runner:
            with self.assertRaisesRegex(
                SpiderDiscoveryIterationError, "executable nonterminal"
            ):
                run_spider_discovery_iteration(
                    (self.sources[-1],),
                    self.root / "must-not-run",
                    node_limit=2_000,
                    experiment_id="proofgraph.spiders.research.invalid-iteration/1",
                    classification="known-non-blind-invalid-input",
                )
        runner.assert_not_called()

        forged_trace = replace(
            self.positive.trace,
            checked_instance_count=self.positive.trace.checked_instance_count - 1,
        )
        with self.assertRaisesRegex(
            SpiderDiscoveryIterationError, "cross-bindings"
        ):
            replace(self.positive, trace=forged_trace)

    def test_offline_rebuild_and_strict_trace_wire(self) -> None:
        result = self.positive
        rebuilt = rebuild_spider_discovery_iteration_trace(
            result.input_sources, result.new_source
        )
        self.assertEqual(rebuilt, result.trace)
        self.assertEqual(
            SpiderDiscoveryIterationTrace.from_bytes(result.trace.to_bytes()),
            result.trace,
        )
        with self.assertRaises(SpiderDiscoveryIterationError):
            SpiderDiscoveryIterationTrace.from_bytes(result.trace.to_bytes() + b"\n")

        def extra_field(value: dict[str, object]) -> None:
            value["unexpected"] = False

        def source_field(value: dict[str, object]) -> None:
            value["input_sources"][0]["unexpected"] = False

        def delta_arithmetic(value: dict[str, object]) -> None:
            value["candidate_support_deltas"][0]["support_parameter_delta"] += 1

        def authority(value: dict[str, object]) -> None:
            value["authority_effect"] = "write"

        for label, mutate in (
            ("trace field", extra_field), ("source field", source_field),
            ("delta arithmetic", delta_arithmetic), ("authority", authority),
        ):
            with self.subTest(label=label):
                value = json.loads(result.trace.to_bytes())
                mutate(value)
                with self.assertRaises(SpiderDiscoveryIterationError):
                    SpiderDiscoveryIterationTrace.from_bytes(
                        canonical_json_bytes(value)
                    )

    def test_synthesis_source_and_runtime_splices_are_rejected(self) -> None:
        with self.assertRaisesRegex(
            SpiderDiscoveryIterationError, "cross-bindings"
        ):
            replace(self.positive, before_synthesis=self.low.after_synthesis)
        with self.assertRaisesRegex(
            SpiderDiscoveryIterationError, "cross-bindings"
        ):
            replace(self.positive, after_synthesis=self.low.after_synthesis)
        with self.assertRaisesRegex(
            SpiderDiscoveryIterationError, "generated challenge plan"
        ):
            rebuild_spider_discovery_iteration_trace(
                self.positive.input_sources, self.positive.input_sources[-1]
            )
        scrambled = (
            self.positive.input_sources[1], self.positive.input_sources[0],
            *self.positive.input_sources[2:],
        )
        with self.assertRaisesRegex(
            SpiderDiscoveryIterationError, "canonically ordered"
        ):
            rebuild_spider_discovery_iteration_trace(
                scrambled, self.positive.new_source
            )
        with self.assertRaisesRegex(
            SpiderDiscoveryIterationError, "runtime cannot reproduce"
        ):
            build_spider_discovery_iteration_report(self.positive, self.low_root)

    def test_module_only_composes_public_research_components(self) -> None:
        path = (
            ROOT / "src" / "proofgraph_spider_research"
            / "discovery_iteration.py"
        )
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        for forbidden in (
            "search_graceful_spider", "verify_graceful_labeling",
            "verify_graceful_labeling_independent", "ResearchCampaignRunner",
            "InProcessSingleSpiderWorker", "SingleSpiderChecker", "ClaimStatus",
        ):
            self.assertNotIn(forbidden, imported)


if __name__ == "__main__":
    unittest.main()
