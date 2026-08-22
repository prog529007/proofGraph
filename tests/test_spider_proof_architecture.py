from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.graph import ClaimGraph
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.patterns import (
    CHALLENGE_ENUMERATION_LIMIT,
    EdgeCountSuffixPattern,
    FixedFiveArmTailRayPattern,
    SpiderPatternSynthesis,
    synthesize_spider_patterns,
)
from proofgraph_spider_research.proof_architecture import (
    EDGE_SUFFIX_TASK_ID,
    EMPIRICAL_PREFIX_TASK_ID_PREFIX,
    EMPIRICAL_ROUTE,
    FOUR_TWOS_TASK_ID,
    LEAN_ROUTE,
    NEAR_UNIFORM_TASK_ID,
    PAPER_ROUTE,
    SAFE_ZONE_TASK_ID,
    SpiderProofArchitectureError,
    build_spider_proof_architecture,
)
from proofgraph_spider_research.sweep import SpiderSweepCorpus, SpiderSweepSource


ROOT = Path(__file__).resolve().parents[1]
EXACT18 = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"
EXACT19 = ROOT / "benchmarks" / "poc" / "spider_pattern_challenge_exact19"
EXACT20 = ROOT / "benchmarks" / "poc" / "spider_discovery_iteration_exact20"
RETRY20 = ROOT / "benchmarks" / "poc" / "spider_discovery_retry_exact20"

LEAN_PREFIXES = {
    (2, 2, 2, 2, 2),
    (2, 2, 2, 3, 3),
    (2, 2, 2, 3, 4),
    (2, 3, 3, 3, 3),
    (2, 2, 2, 4, 4),
    (2, 2, 3, 3, 4),
    (3, 3, 3, 3, 3),
}
PAPER_PREFIXES = {
    (2, 2, 2, 2, 3),
    (2, 2, 2, 2, 4),
    (2, 2, 2, 2, 5),
    (2, 2, 3, 3, 3),
}


def _source(plan_path: Path, report_path: Path) -> SpiderSweepSource:
    plan_payload = plan_path.read_bytes()
    if not plan_payload.endswith(b"\n"):
        raise AssertionError("retained plan lacks its final LF")
    plan = SpiderFrontierPlan.from_bytes(plan_payload[:-1])
    return SpiderSweepSource.from_report_bytes(plan, report_path.read_bytes())


def _post_retry_synthesis():
    sources = (
        _source(
            EXACT19 / "sources" / "exact16-plan.json",
            EXACT19 / "sources" / "exact16-result.json",
        ),
        _source(
            EXACT19 / "sources" / "exact17-plan.json",
            EXACT19 / "sources" / "exact17-result.json",
        ),
        _source(EXACT18 / "plan.json", EXACT18 / "result.json"),
        _source(EXACT19 / "plan.json", EXACT19 / "result.json"),
        _source(EXACT20 / "plan.json", EXACT20 / "result.json"),
        _source(RETRY20 / "plan.json", RETRY20 / "result.json"),
    )
    return synthesize_spider_patterns(SpiderSweepCorpus.from_sources(sources))


class SpiderProofArchitectureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.synthesis = _post_retry_synthesis()
        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("proof architecture must not search"),
        ) as search:
            cls.architecture = build_spider_proof_architecture(cls.synthesis)
            search.assert_not_called()

    def test_exact_candidates_are_deduplicated_against_retained_routes(self) -> None:
        self.assertEqual(len(self.architecture.routes), 13)
        routes: dict[tuple[int, ...], list] = {}
        for route in self.architecture.routes:
            if route.fixed_prefix is not None:
                routes.setdefault(route.fixed_prefix, []).append(route)
        self.assertEqual(set(routes), LEAN_PREFIXES | PAPER_PREFIXES)
        self.assertEqual(
            {
                prefix
                for prefix, choices in routes.items()
                if any(route.catalog_status == LEAN_ROUTE for route in choices)
            },
            LEAN_PREFIXES,
        )
        self.assertEqual(
            {
                prefix
                for prefix, choices in routes.items()
                if any(route.catalog_status == PAPER_ROUTE for route in choices)
            },
            PAPER_PREFIXES,
        )
        self.assertEqual(
            {route.task_id for route in routes[(2, 2, 2, 2, 3)]},
            {FOUR_TWOS_TASK_ID, NEAR_UNIFORM_TASK_ID},
        )
        suffix = [
            route for route in self.architecture.routes if route.fixed_prefix is None
        ]
        self.assertEqual(len(suffix), 1)
        self.assertEqual(suffix[0].catalog_status, EMPIRICAL_ROUTE)
        self.assertEqual(suffix[0].task_id, EDGE_SUFFIX_TASK_ID)
        self.assertIsNone(suffix[0].safe_zone_claim_digest)

    def test_grouped_open_tasks_rank_by_reuse_leverage(self) -> None:
        self.assertEqual(
            self.architecture.ranked_open_task_ids,
            (FOUR_TWOS_TASK_ID, NEAR_UNIFORM_TASK_ID, EDGE_SUFFIX_TASK_ID),
        )
        self.assertEqual(self.architecture.selected_task_id, FOUR_TWOS_TASK_ID)
        tasks = {task.task_id: task for task in self.architecture.tasks}
        self.assertEqual(tasks[FOUR_TWOS_TASK_ID].leverage, 3)
        self.assertEqual(tasks[NEAR_UNIFORM_TASK_ID].leverage, 2)
        self.assertEqual(tasks[EDGE_SUFFIX_TASK_ID].leverage, 1)
        self.assertEqual(tasks[FOUR_TWOS_TASK_ID].status, PAPER_ROUTE)
        self.assertEqual(tasks[NEAR_UNIFORM_TASK_ID].status, PAPER_ROUTE)
        self.assertTrue(tasks[FOUR_TWOS_TASK_ID].selection_eligible)
        self.assertFalse(tasks[SAFE_ZONE_TASK_ID].selection_eligible)

        by_prefix: dict[tuple[int, ...], list] = {}
        for route in self.architecture.routes:
            if route.fixed_prefix is not None:
                by_prefix.setdefault(route.fixed_prefix, []).append(route)
        for prefix in {(2, 2, 2, 2, 3), (2, 2, 2, 2, 4), (2, 2, 2, 2, 5)}:
            self.assertIn(
                FOUR_TWOS_TASK_ID,
                {route.task_id for route in by_prefix[prefix]},
            )
        self.assertIn(
            NEAR_UNIFORM_TASK_ID,
            {route.task_id for route in by_prefix[(2, 2, 3, 3, 3)]},
        )

    def test_graph_reuses_one_safe_zone_claim_and_never_closes(self) -> None:
        graph = self.architecture.initial_graph
        ClaimGraph(graph.claims, graph.edges)
        self.assertEqual(len(graph.claims), 23)
        self.assertEqual(len(graph.artifacts), 23)
        self.assertEqual(len(graph.edges), 13)
        self.assertEqual(graph.assessments, ())
        self.assertEqual(graph.authority_effect, "none")
        self.assertIs(graph.closure_created, False)
        self.assertIs(graph.authoritative_status_created, False)
        safe_zone = next(
            task for task in self.architecture.tasks if task.task_id == SAFE_ZONE_TASK_ID
        )
        shared_count = sum(
            safe_zone.claim_digest in edge.child_claim_digests for edge in graph.edges
        )
        self.assertEqual(shared_count, 12)
        for edge in graph.edges:
            self.assertEqual(edge.kind, "depends_on")
            self.assertEqual(edge.evidence_artifact_digests, ())
            self.assertIsNone(edge.assembly_artifact_digest)
            self.assertIsNone(edge.coverage_obligation_digest)

        report = self.architecture.to_dict()
        self.assertEqual(report["authority_effect"], "none")
        self.assertIs(report["authoritative_status_created"], False)
        self.assertIs(report["closure_created"], False)
        self.assertIs(report["mathematical_result_created"], False)
        self.assertIs(report["universal_claim_created"], False)

    def test_round8_annotation_is_not_mistaken_for_theorem_status(self) -> None:
        route = next(
            route
            for route in self.architecture.routes
            if route.fixed_prefix == (2, 2, 3, 3, 4)
        )
        self.assertEqual(route.round8_classification, "unresolved-relative-to-successor")
        self.assertEqual(route.catalog_status, LEAN_ROUTE)
        self.assertIn(
            "ProofGraphSpiderUniversal.terminalBoundaryLongTail_hubZero",
            route.theorem_refs,
        )

    def test_sources_and_theorem_names_are_real_without_becoming_evidence(self) -> None:
        for task in self.architecture.tasks:
            for source_ref in task.source_refs:
                self.assertTrue((ROOT / source_ref).is_file(), source_ref)
            if task.status == LEAN_ROUTE or task.task_id == SAFE_ZONE_TASK_ID:
                source_text = "\n".join(
                    (ROOT / source_ref).read_text(encoding="utf-8")
                    for source_ref in task.source_refs
                )
                for theorem_ref in task.theorem_refs:
                    self.assertIn(theorem_ref.rsplit(".", 1)[-1], source_text)
        self.assertEqual(
            self.architecture.payload_digest,
            build_spider_proof_architecture(self.synthesis).payload_digest,
        )

    def test_only_covered_open_tasks_are_ranked(self) -> None:
        suffix = next(
            candidate
            for candidate in self.synthesis.candidates
            if type(candidate.pattern) is EdgeCountSuffixPattern
        )
        synthesis = SpiderPatternSynthesis(
            self.synthesis.corpus_payload_digest,
            (suffix,),
            CHALLENGE_ENUMERATION_LIMIT,
            (),
        )
        architecture = build_spider_proof_architecture(synthesis)
        self.assertEqual(
            architecture.ranked_open_task_ids,
            (EDGE_SUFFIX_TASK_ID,),
        )
        self.assertEqual(architecture.selected_task_id, EDGE_SUFFIX_TASK_ID)
        tasks = {task.task_id: task for task in architecture.tasks}
        self.assertFalse(tasks[FOUR_TWOS_TASK_ID].selection_eligible)
        self.assertFalse(tasks[NEAR_UNIFORM_TASK_ID].selection_eligible)

        lean_candidate = next(
            candidate
            for candidate in self.synthesis.candidates
            if type(candidate.pattern) is FixedFiveArmTailRayPattern
            and candidate.pattern.fixed_prefix == (2, 2, 2, 2, 2)
        )
        lean_only = build_spider_proof_architecture(
            SpiderPatternSynthesis(
                self.synthesis.corpus_payload_digest,
                (lean_candidate,),
                CHALLENGE_ENUMERATION_LIMIT,
                (),
            )
        )
        self.assertEqual(lean_only.ranked_open_task_ids, ())
        self.assertIsNone(lean_only.selected_task_id)

    def test_new_prefix_becomes_an_honest_empirical_obligation(self) -> None:
        retained = next(
            candidate
            for candidate in self.synthesis.candidates
            if type(candidate.pattern) is FixedFiveArmTailRayPattern
        )
        prefix = (2, 2, 2, 3, 5)
        candidate = replace(
            retained,
            pattern=FixedFiveArmTailRayPattern(prefix, 5),
        )
        synthesis = SpiderPatternSynthesis(
            self.synthesis.corpus_payload_digest,
            (candidate,),
            CHALLENGE_ENUMERATION_LIMIT,
            (),
        )
        architecture = build_spider_proof_architecture(synthesis)
        task_id = f"{EMPIRICAL_PREFIX_TASK_ID_PREFIX}-2-2-2-3-5"
        self.assertEqual(architecture.ranked_open_task_ids, (task_id,))
        self.assertEqual(architecture.selected_task_id, task_id)
        route = architecture.routes[0]
        self.assertEqual(route.task_id, task_id)
        self.assertEqual(route.catalog_status, EMPIRICAL_ROUTE)
        self.assertEqual(route.fixed_prefix, prefix)
        self.assertIsNotNone(route.safe_zone_claim_digest)
        task = next(item for item in architecture.tasks if item.task_id == task_id)
        self.assertEqual(
            task.covered_candidate_payload_digests,
            (candidate.payload_digest,),
        )
        self.assertTrue(task.selection_eligible)

    def test_architecture_is_exactly_rebuilt_from_its_synthesis_blob(self) -> None:
        with self.assertRaises(SpiderProofArchitectureError):
            replace(self.architecture, routes=self.architecture.routes[:-1])
        with self.assertRaises(SpiderProofArchitectureError):
            replace(self.architecture, routes=tuple(reversed(self.architecture.routes)))

        tasks = list(self.architecture.tasks)
        index = next(
            index
            for index, task in enumerate(tasks)
            if task.task_id == NEAR_UNIFORM_TASK_ID
        )
        task = tasks[index]
        with self.assertRaises(SpiderProofArchitectureError):
            replace(
                task,
                covered_candidate_payload_digests=(
                    *task.covered_candidate_payload_digests,
                    task.covered_candidate_payload_digests[0],
                ),
            )
        tasks[index] = replace(task, source_refs=("invented-source",))
        with self.assertRaises(SpiderProofArchitectureError):
            replace(self.architecture, tasks=tuple(tasks))

    def test_mapper_does_not_reimplement_search_solver_or_lifecycle(self) -> None:
        source_path = (
            ROOT / "src" / "proofgraph_spider_research" / "proof_architecture.py"
        )
        tree = ast.parse(source_path.read_text(encoding="utf-8"))
        imported_modules = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module is not None
        }
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        for forbidden in (
            "proofgraph.campaign",
            "proofgraph.runtime",
            "proofgraph.activation",
            "proofgraph.closure",
            "proofgraph_sat",
        ):
            self.assertNotIn(forbidden, imported_modules)
        for forbidden in (
            "search_graceful_spider",
            "ClaimStatus",
            "ClosureRecord",
            "ValidationRecord",
        ):
            self.assertNotIn(forbidden, imported_names)


if __name__ == "__main__":
    unittest.main()
