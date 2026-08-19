from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.models import SimpleGraph
from proofgraph_spider_research.four_twos import (
    RECONSTRUCTION_LENGTHS,
    SHAN_ZHONG_SOURCE_REF,
    FourTwosResearchError,
    build_four_twos_reconstruction,
    construct_four_twos_certificate,
    five_arm_contiguous_graph,
    four_twos_profile,
    shan_zhong_four_twos_labels,
    verify_hub_zero_five_arm_labeling,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.patterns import (
    CHALLENGE_ENUMERATION_LIMIT,
    EdgeCountSuffixPattern,
    SpiderPatternSynthesis,
    synthesize_spider_patterns,
)
from proofgraph_spider_research.proof_architecture import (
    FOUR_TWOS_TASK_ID,
    build_spider_proof_architecture,
)
from proofgraph_spider_research.sweep import SpiderSweepCorpus, SpiderSweepSource
from proofgraph_spider_universal_round8 import FiveArmProfile
from proofgraph_spiders.graphs import MATERIALIZED_SPIDER_EDGE_LIMIT
from proofgraph_spiders.models import GracefulLabelingCertificate


ROOT = Path(__file__).resolve().parents[1]
EXACT18 = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"
EXACT19 = ROOT / "benchmarks" / "poc" / "spider_pattern_challenge_exact19"
EXACT20 = ROOT / "benchmarks" / "poc" / "spider_discovery_iteration_exact20"
RETRY20 = ROOT / "benchmarks" / "poc" / "spider_discovery_retry_exact20"

EXPECTED_LABELS = {
    2: (0, 10, 1, 8, 3, 6, 5, 4, 7, 2, 9),
    3: (0, 10, 1, 8, 3, 6, 5, 4, 7, 11, 9, 2),
    4: (0, 12, 1, 10, 3, 8, 5, 6, 7, 4, 9, 11, 2),
    5: (0, 12, 1, 10, 3, 8, 5, 6, 7, 13, 9, 4, 2, 11),
}


def _source(plan_path: Path, report_path: Path) -> SpiderSweepSource:
    plan_payload = plan_path.read_bytes()
    if not plan_payload.endswith(b"\n"):
        raise AssertionError("retained plan lacks its final LF")
    plan = SpiderFrontierPlan.from_bytes(plan_payload[:-1])
    return SpiderSweepSource.from_report_bytes(plan, report_path.read_bytes())


def _post_retry_synthesis() -> SpiderPatternSynthesis:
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


class SpiderFourTwosTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.synthesis = _post_retry_synthesis()
        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("FourTwos action must not search"),
        ) as search:
            cls.architecture = build_spider_proof_architecture(cls.synthesis)
            cls.report = build_four_twos_reconstruction(cls.architecture)
            search.assert_not_called()

    def test_literal_formula_vectors_and_existing_certificate_codec(self) -> None:
        for length, labels in EXPECTED_LABELS.items():
            with self.subTest(length=length):
                profile = four_twos_profile(length)
                certificate = construct_four_twos_certificate(length)
                self.assertEqual(profile.arms, (2, 2, 2, 2, length))
                self.assertEqual(shan_zhong_four_twos_labels(length), labels)
                self.assertEqual(certificate.vertex_labels, labels)
                self.assertEqual(
                    GracefulLabelingCertificate.from_bytes(certificate.to_bytes()),
                    certificate,
                )
                self.assertTrue(
                    verify_hub_zero_five_arm_labeling(profile, certificate)
                )

    def test_generic_contiguous_graph_uses_the_canonical_graph_model(self) -> None:
        profile = FiveArmProfile((2, 3, 4, 5, 6))
        graph = five_arm_contiguous_graph(profile)
        self.assertIs(type(graph), SimpleGraph)
        self.assertEqual(graph.vertex_count, 21)
        self.assertEqual(len(graph.edges), 20)
        self.assertEqual(
            graph.edges[:7],
            ((0, 1), (0, 3), (0, 6), (0, 10), (0, 15), (1, 2), (3, 4)),
        )
        self.assertEqual(SimpleGraph.from_bytes(graph.to_bytes()), graph)

    def test_formula_passes_exact_semantics_across_parities_and_large_values(self) -> None:
        for length in (*range(2, 129), 1_000, 1_001):
            with self.subTest(length=length):
                profile = four_twos_profile(length)
                certificate = construct_four_twos_certificate(length)
                self.assertEqual(
                    tuple(sorted(certificate.vertex_labels)),
                    tuple(range(profile.total + 1)),
                )
                self.assertTrue(
                    verify_hub_zero_five_arm_labeling(profile, certificate)
                )

    def test_checker_rejects_mutated_labels_and_identity_bindings(self) -> None:
        profile = four_twos_profile(5)
        certificate = construct_four_twos_certificate(5)
        labels = certificate.vertex_labels
        mutations = (
            replace(certificate, instance_payload_digest=sha256_digest(b"other")),
            replace(certificate, graph_payload_digest=sha256_digest(b"other")),
            replace(certificate, vertex_labels=(labels[1], labels[0], *labels[2:])),
            replace(certificate, vertex_labels=labels[:-1]),
            replace(certificate, vertex_labels=(0,) * len(labels)),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.assertFalse(
                    verify_hub_zero_five_arm_labeling(profile, mutation)
                )
        self.assertFalse(
            verify_hub_zero_five_arm_labeling(
                four_twos_profile(6), certificate
            )
        )
        with self.assertRaises(FourTwosResearchError):
            verify_hub_zero_five_arm_labeling(profile, object())
        with self.assertRaises(FourTwosResearchError):
            verify_hub_zero_five_arm_labeling(object(), certificate)

    def test_constructors_enforce_exact_types_and_materialization_bound(self) -> None:
        for bad in (True, 1, 65_529, 2.0, "2"):
            with self.subTest(value=bad):
                with self.assertRaises(FourTwosResearchError):
                    four_twos_profile(bad)
        too_large = FiveArmProfile((2, 2, 2, 2, MATERIALIZED_SPIDER_EDGE_LIMIT))
        with self.assertRaises(FourTwosResearchError):
            five_arm_contiguous_graph(too_large)
        with self.assertRaises(FourTwosResearchError):
            five_arm_contiguous_graph(object())

    def test_report_is_bound_to_selected_task_claim_and_three_candidates(self) -> None:
        report = self.report
        self.assertEqual(self.architecture.selected_task_id, FOUR_TWOS_TASK_ID)
        selected = next(
            task
            for task in self.architecture.tasks
            if task.task_id == FOUR_TWOS_TASK_ID
        )
        self.assertEqual(report.task_claim_digest, selected.claim_digest)
        self.assertEqual(
            report.covered_candidate_payload_digests,
            selected.covered_candidate_payload_digests,
        )
        self.assertEqual(
            tuple(row.long_arm_length for row in report.rows),
            RECONSTRUCTION_LENGTHS,
        )
        self.assertIsNone(report.rows[0].candidate_payload_digest)
        self.assertEqual(
            tuple(
                sorted(
                    row.candidate_payload_digest
                    for row in report.rows[1:]
                    if row.candidate_payload_digest is not None
                )
            ),
            selected.covered_candidate_payload_digests,
        )
        for row in report.rows:
            self.assertTrue(
                verify_hub_zero_five_arm_labeling(row.profile, row.certificate)
            )

    def test_report_truthfully_records_finite_checks_without_claiming_theorem(self) -> None:
        value = self.report.to_dict()
        self.assertEqual(value["authority_effect"], "none")
        self.assertIs(value["checked_instance_results_created"], True)
        self.assertIs(value["quantified_family_theorem_created"], False)
        self.assertIs(value["originality_claimed"], False)
        self.assertIs(value["authoritative_status_created"], False)
        self.assertIs(value["closure_created"], False)
        self.assertIs(value["negative_evidence_created"], False)
        self.assertIs(value["universal_claim_created"], False)
        self.assertEqual(value["selected_task_id"], FOUR_TWOS_TASK_ID)
        self.assertEqual(len(value["rows"]), 4)

    def test_report_is_deterministic_and_rejects_row_mutations(self) -> None:
        rebuilt = build_four_twos_reconstruction(self.architecture)
        self.assertEqual(rebuilt, self.report)
        self.assertEqual(rebuilt.to_bytes(), canonical_json_bytes(rebuilt.to_dict()))
        self.assertEqual(rebuilt.payload_digest, self.report.payload_digest)
        with self.assertRaises(FourTwosResearchError):
            replace(self.report, rows=tuple(reversed(self.report.rows)))
        changed = replace(
            self.report.rows[0],
            candidate_payload_digest=self.report.rows[1].candidate_payload_digest,
        )
        with self.assertRaises(FourTwosResearchError):
            replace(self.report, rows=(changed, *self.report.rows[1:]))

        class EvilRow:
            def __eq__(self, _other: object) -> bool:
                return True

            def __post_init__(self) -> None:
                return None

            def to_dict(self) -> dict[str, object]:
                return {"authority_effect": "proved", "injected": True}

        with self.assertRaises(FourTwosResearchError):
            replace(self.report, rows=tuple(EvilRow() for _ in self.report.rows))

    def test_action_refuses_an_architecture_that_selected_another_task(self) -> None:
        suffix = next(
            candidate
            for candidate in self.synthesis.candidates
            if type(candidate.pattern) is EdgeCountSuffixPattern
        )
        suffix_architecture = build_spider_proof_architecture(
            SpiderPatternSynthesis(
                self.synthesis.corpus_payload_digest,
                (suffix,),
                CHALLENGE_ENUMERATION_LIMIT,
                (),
            )
        )
        self.assertNotEqual(suffix_architecture.selected_task_id, FOUR_TWOS_TASK_ID)
        with self.assertRaises(FourTwosResearchError):
            build_four_twos_reconstruction(suffix_architecture)

    def test_retained_formula_source_exists_and_names_the_selected_theorem(self) -> None:
        source_path = ROOT / SHAN_ZHONG_SOURCE_REF
        self.assertTrue(source_path.is_file())
        source = source_path.read_text(encoding="utf-8")
        self.assertIn("Shan--Zhong Theorem 4", source)
        self.assertIn("(2,2,2,2,L),  L >= 2", source)
        selected = next(
            task
            for task in self.architecture.tasks
            if task.task_id == FOUR_TWOS_TASK_ID
        )
        self.assertEqual(selected.source_refs, (SHAN_ZHONG_SOURCE_REF,))
        for theorem_ref in selected.theorem_refs:
            self.assertIn(theorem_ref.replace("Shan-Zhong", "Shan--Zhong"), source)

    def test_slice_reuses_models_without_solver_or_lifecycle_duplication(self) -> None:
        source_path = ROOT / "src" / "proofgraph_spider_research" / "four_twos.py"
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
        class_names = {
            node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
        }
        for required in (
            "FiveArmProfile",
            "SimpleGraph",
            "GracefulLabelingCertificate",
            "FOUR_TWOS_TASK_ID",
            "SpiderProofArchitecture",
        ):
            self.assertIn(required, imported_names)
        for forbidden in (
            "proofgraph.campaign",
            "proofgraph.runtime",
            "proofgraph.activation",
            "proofgraph.closure",
            "proofgraph.scheduler",
            "proofgraph_sat",
        ):
            self.assertNotIn(forbidden, imported_modules)
        for forbidden in (
            "SixArmSpiderInstance",
            "search_graceful_spider",
            "ClaimStatus",
            "ClosureRecord",
            "ValidationRecord",
            "Artifact",
            "Claim",
            "EvidenceEdge",
            "ResearchCampaign",
        ):
            self.assertNotIn(forbidden, imported_names)
        for core_model in (
            "FiveArmProfile",
            "SimpleGraph",
            "GracefulLabelingCertificate",
            "SpiderProofArchitecture",
        ):
            self.assertNotIn(core_model, class_names)


if __name__ == "__main__":
    unittest.main()
