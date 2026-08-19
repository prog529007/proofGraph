from __future__ import annotations

import ast
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.patterns import (
    CHALLENGE_COMPLETE_CURRENT,
    CHALLENGE_ENUMERATION_LIMIT,
    CHALLENGE_INSUFFICIENT_SUPPORT,
    CHALLENGE_NEXT_LAYER,
    EdgeCountSuffixPattern,
    FixedFiveArmTailRayPattern,
    SpiderPatternCandidate,
    SpiderPatternError,
    SpiderPatternSynthesis,
    build_spider_pattern_challenge_plan,
    synthesize_spider_patterns,
)
from proofgraph_spider_research.sweep import (
    SPIDER_SWEEP_CHECKED_POSITIVE,
    SPIDER_SWEEP_COMPLETE,
    SPIDER_SWEEP_UNRESOLVED,
    SpiderSweepCorpus,
    SpiderSweepSource,
    exact_six_arm_edge_layer,
)


ROOT = Path(__file__).resolve().parents[1]
EXACT18_ROOT = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"
RAY_SIGNATURES = (
    ((2, 2, 2, 2, 2), 6),
    ((2, 2, 2, 2, 3), 5),
    ((2, 2, 2, 2, 4), 4),
    ((2, 2, 2, 3, 3), 4),
    ((2, 2, 3, 3, 3), 3),
)
RAY_NEXT19 = {
    (2, 2, 2, 2, 2, 9),
    (2, 2, 2, 2, 3, 8),
    (2, 2, 2, 2, 4, 7),
    (2, 2, 2, 3, 3, 7),
    (2, 2, 3, 3, 3, 6),
}


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


def _canonical_body(path: Path) -> bytes:
    payload = path.read_bytes()
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise AssertionError(f"{path} must have one final LF")
    return payload[:-1]


def _synthetic_corpus(
    edge_counts: tuple[int, ...],
    *,
    unresolved: dict[tuple[int, ...], str] | None = None,
    nodes_offset: int = 0,
) -> SpiderSweepCorpus:
    """Build schema-valid, explicitly synthetic rows without running DFS."""

    unresolved = {} if unresolved is None else unresolved
    layers_and_targets = tuple(
        (edge_count, exact_six_arm_edge_layer(edge_count))
        for edge_count in edge_counts
    )
    target_count = sum(len(targets) for _, targets in layers_and_targets)
    plan_digest = _digest(f"synthetic-plan-{edge_counts}-{nodes_offset}")
    report_digest = _digest(f"synthetic-report-{edge_counts}-{nodes_offset}")
    source = {
        "classification": "synthetic-pattern-unit-fixture",
        "experiment_id": "proofgraph.spiders.research.synthetic-pattern-fixture/1",
        "node_limit": 2_000,
        "plan_payload_digest": plan_digest,
        "protocol_completed": True,
        "report_payload_digest": report_digest,
        "source_ordinal": 0,
        "target_count": target_count,
    }
    ordinal = 0
    checked_total = 0
    layers = []
    for edge_count, targets in layers_and_targets:
        profiles = []
        checked_layer = 0
        for layer_ordinal, target in enumerate(targets):
            outcome = unresolved.get(target.arm_lengths, "found")
            checked = outcome == "found"
            nodes = (
                2_000
                if outcome == "node_limit"
                else 1 + ((ordinal + nodes_offset) % 1_000)
            )
            evidence = None
            if checked:
                evidence = {
                    "artifact_digest": _digest(f"artifact-{target.payload_digest}"),
                    "certificate_payload_digest": _digest(
                        f"certificate-{target.payload_digest}"
                    ),
                    "edge_digest": _digest(f"edge-{target.payload_digest}"),
                    "verification_paths": ["independent", "primary"],
                }
                checked_layer += 1
                checked_total += 1
            attempt = {
                "claim_digest": _digest(f"claim-{target.payload_digest}"),
                "evidence": evidence,
                "instance_payload_digest": target.payload_digest,
                "nodes_visited": nodes,
                "source_outcome": outcome,
                "source_plan_payload_digest": plan_digest,
                "source_report_payload_digest": report_digest,
                "source_selection_ordinal": ordinal,
                "source_ordinal": 0,
                "status": (
                    SPIDER_SWEEP_CHECKED_POSITIVE
                    if checked
                    else SPIDER_SWEEP_UNRESOLVED
                ),
            }
            profiles.append(
                {
                    "arm_lengths": list(target.arm_lengths),
                    "attempt_count": 1,
                    "attempts": [attempt],
                    "edge_count": edge_count,
                    "instance_payload_digest": target.payload_digest,
                    "layer_ordinal": layer_ordinal,
                    "planned": True,
                    "planned_source_ordinals": [0],
                    "status": attempt["status"],
                }
            )
            ordinal += 1
        resolved = checked_layer == len(targets)
        layers.append(
            {
                "attempt_coverage": SPIDER_SWEEP_COMPLETE,
                "attempted_profile_count": len(targets),
                "checked_positive_attempt_count": checked_layer,
                "checked_positive_profile_count": checked_layer,
                "coverage": SPIDER_SWEEP_COMPLETE,
                "edge_count": edge_count,
                "expected_profile_count": len(targets),
                "planned_profile_count": len(targets),
                "profiles": profiles,
                "resolution": (
                    SPIDER_SWEEP_CHECKED_POSITIVE
                    if resolved
                    else SPIDER_SWEEP_UNRESOLVED
                ),
            }
        )
    report = {
        "aggregation_profile": "exact-edge-layer-preserve-every-workbench-attempt-v1",
        "all_sources_protocol_completed": True,
        "authoritative_status_created": False,
        "authority_effect": "none",
        "checked_positive_attempt_count": checked_total,
        "closure_created": False,
        "layer_count": len(layers),
        "layers": layers,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "originality_claimed": False,
        "schema_version": 1,
        "source_count": 1,
        "sources": [source],
        "total_attempt_count": target_count,
        "type": "proofgraph.spider-research.edge-layer-sweep-report/1",
        "universal_claim_created": False,
    }
    return SpiderSweepCorpus.from_report(report)


def _signature(candidate: SpiderPatternCandidate) -> object:
    if type(candidate.pattern) is EdgeCountSuffixPattern:
        return ("suffix", candidate.pattern.minimum_edge_count)
    return (
        "ray",
        candidate.pattern.fixed_prefix,
        candidate.pattern.minimum_tail_length,
    )


class SpiderPatternTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = _synthetic_corpus((16, 17, 18))
        cls.synthesis = synthesize_spider_patterns(cls.corpus)

    def test_complete_16_through_18_yields_six_ranked_candidates(self) -> None:
        self.assertEqual(
            tuple(_signature(item) for item in self.synthesis.candidates),
            (("suffix", 16),)
            + tuple(("ray", prefix, lower) for prefix, lower in RAY_SIGNATURES),
        )
        suffix = self.synthesis.candidates[0]
        self.assertEqual(suffix.support_parameter_values, (16, 17, 18))
        self.assertEqual(len(suffix.supporting_instance_payload_digests), 23)
        for candidate in self.synthesis.candidates[1:]:
            self.assertEqual(len(candidate.support_parameter_values), 3)
            self.assertEqual(len(candidate.supporting_instance_payload_digests), 3)
        self.assertTrue(
            all(not item.unresolved_instance_payload_digests
                for item in self.synthesis.candidates)
        )

    def test_next_challenge_is_the_complete_exact_19_layer(self) -> None:
        self.assertEqual(self.synthesis.challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(self.synthesis.next_complete_layer_edge_count, 19)
        self.assertEqual(
            tuple(item.instance for item in self.synthesis.targets),
            exact_six_arm_edge_layer(19),
        )
        self.assertEqual(len(self.synthesis.targets), 14)
        for target in self.synthesis.targets:
            expected = 2 if target.instance.arm_lengths in RAY_NEXT19 else 1
            self.assertEqual(
                len(target.motivating_candidate_payload_digests), expected
            )

    def test_retained_exact18_alone_is_offline_and_insufficient(self) -> None:
        plan = SpiderFrontierPlan.from_bytes(_canonical_body(EXACT18_ROOT / "plan.json"))
        source = SpiderSweepSource.from_report_bytes(
            plan, (EXACT18_ROOT / "result.json").read_bytes()
        )
        corpus = SpiderSweepCorpus.from_sources((source,))
        with patch(
            "proofgraph_spiders.search.search_graceful_spider",
            side_effect=AssertionError("pattern synthesis must not execute DFS"),
        ) as search:
            synthesis = synthesize_spider_patterns(corpus)
        search.assert_not_called()
        self.assertEqual(synthesis.candidates, ())
        self.assertEqual(synthesis.targets, ())
        self.assertEqual(
            synthesis.challenge_kind, CHALLENGE_INSUFFICIENT_SUPPORT
        )

    def test_exhausted_row_is_an_open_challenge_never_a_refutation(self) -> None:
        profile = (2, 2, 2, 2, 2, 9)
        corpus = _synthetic_corpus(
            (16, 17, 18, 19), unresolved={profile: "exhausted"}
        )
        synthesis = synthesize_spider_patterns(corpus)
        target = next(
            item for item in exact_six_arm_edge_layer(19)
            if item.arm_lengths == profile
        )
        self.assertEqual(synthesis.challenge_kind, CHALLENGE_COMPLETE_CURRENT)
        self.assertEqual(synthesis.next_complete_layer_edge_count, 19)
        self.assertEqual(tuple(item.instance for item in synthesis.targets), (target,))
        suffix = next(
            item for item in synthesis.candidates
            if type(item.pattern) is EdgeCountSuffixPattern
        )
        ray = next(
            item for item in synthesis.candidates
            if type(item.pattern) is FixedFiveArmTailRayPattern
            and item.pattern.fixed_prefix == profile[:5]
        )
        self.assertIn(target.payload_digest, suffix.unresolved_instance_payload_digests)
        self.assertIn(target.payload_digest, ray.unresolved_instance_payload_digests)
        wire = synthesis.to_dict()
        self.assertFalse(wire["negative_evidence_created"])
        self.assertFalse(wire["refutation_created"])
        self.assertFalse(wire["authoritative_status_created"])

    def test_support_cannot_start_after_a_layer_or_tail_gap(self) -> None:
        """V1 conservatively creates neither post-hole ranges nor exceptions."""
        gap = synthesize_spider_patterns(_synthetic_corpus((16, 18)))
        self.assertEqual(gap.candidates, ())
        self.assertEqual(gap.challenge_kind, CHALLENGE_COMPLETE_CURRENT)
        self.assertEqual(gap.next_complete_layer_edge_count, 17)
        self.assertEqual(len(gap.targets), 7)
        two_layers = synthesize_spider_patterns(_synthetic_corpus((17, 18)))
        self.assertEqual(two_layers.candidates, ())
        self.assertEqual(
            two_layers.challenge_kind, CHALLENGE_INSUFFICIENT_SUPPORT
        )

    def test_node_telemetry_does_not_affect_patterns_or_targets(self) -> None:
        changed = synthesize_spider_patterns(
            _synthetic_corpus((16, 17, 18), nodes_offset=517)
        )
        self.assertNotEqual(changed.corpus_payload_digest, self.synthesis.corpus_payload_digest)
        self.assertEqual(
            tuple(_signature(item) for item in changed.candidates),
            tuple(_signature(item) for item in self.synthesis.candidates),
        )
        self.assertEqual(
            tuple(item.supporting_instance_payload_digests for item in changed.candidates),
            tuple(item.supporting_instance_payload_digests for item in self.synthesis.candidates),
        )
        self.assertEqual(
            tuple(item.instance for item in changed.targets),
            tuple(item.instance for item in self.synthesis.targets),
        )

    def test_wire_is_strict_and_plan_reuses_the_existing_workbench(self) -> None:
        payload = self.synthesis.to_bytes()
        self.assertEqual(SpiderPatternSynthesis.from_bytes(payload), self.synthesis)
        decoded = json.loads(payload)
        mutations = (
            {**decoded, "authority_effect": "activate"},
            {**decoded, "unexpected": False},
            {**decoded, "candidates": list(reversed(decoded["candidates"]))},
            {
                **decoded,
                "candidates": [
                    {
                        **decoded["candidates"][0],
                        "pattern": {
                            **decoded["candidates"][0]["pattern"],
                            "minimum_edge_count": True,
                        },
                    },
                    *decoded["candidates"][1:],
                ],
            },
        )
        for mutation in mutations:
            with self.assertRaises(SpiderPatternError):
                SpiderPatternSynthesis.from_bytes(canonical_json_bytes(mutation))

        duplicate = json.loads(payload)
        duplicate["candidates"].insert(1, duplicate["candidates"][0])
        with self.assertRaisesRegex(SpiderPatternError, "duplicate"):
            SpiderPatternSynthesis.from_bytes(canonical_json_bytes(duplicate))
        duplicate = json.loads(payload)
        semantic_copy = dict(duplicate["candidates"][0])
        semantic_copy["supporting_instance_payload_digests"] = semantic_copy[
            "supporting_instance_payload_digests"
        ][1:]
        duplicate["candidates"].insert(1, semantic_copy)
        with self.assertRaisesRegex(SpiderPatternError, "duplicate"):
            SpiderPatternSynthesis.from_bytes(canonical_json_bytes(duplicate))

        omitted = json.loads(payload)
        omitted["targets"][0]["motivating_candidate_payload_digests"] = omitted[
            "targets"
        ][0]["motivating_candidate_payload_digests"][1:]
        with self.assertRaisesRegex(SpiderPatternError, "motivations"):
            SpiderPatternSynthesis.from_bytes(canonical_json_bytes(omitted))
        partial = json.loads(payload)
        partial["targets"] = partial["targets"][:-1]
        with self.assertRaisesRegex(SpiderPatternError, "complete exact layer"):
            SpiderPatternSynthesis.from_bytes(canonical_json_bytes(partial))
        with self.assertRaises(SpiderPatternError):
            FixedFiveArmTailRayPattern((2, 3, 2, 3, 4), 4)

        plan = build_spider_pattern_challenge_plan(
            self.synthesis,
            node_limit=321,
            experiment_id="proofgraph.spiders.research.pattern-exact19/1",
            classification="known-non-blind-pattern-challenge",
        )
        self.assertEqual(plan.targets, exact_six_arm_edge_layer(19))
        self.assertEqual(plan.node_limit, 321)

    def test_complete_30_through_32_stops_at_the_enumeration_limit(self) -> None:
        synthesis = synthesize_spider_patterns(_synthetic_corpus((30, 31, 32)))
        self.assertTrue(synthesis.candidates)
        self.assertEqual(synthesis.challenge_kind, CHALLENGE_ENUMERATION_LIMIT)
        self.assertEqual(synthesis.targets, ())
        self.assertIsNone(synthesis.next_complete_layer_edge_count)
        self.assertEqual(SpiderPatternSynthesis.from_bytes(synthesis.to_bytes()), synthesis)
        with self.assertRaises(SpiderPatternError):
            build_spider_pattern_challenge_plan(
                synthesis, node_limit=10,
                experiment_id="proofgraph.spiders.research.pattern-after-32/1",
                classification="known-non-blind-enumeration-limit-test",
            )

    def test_module_contains_no_solver_campaign_or_authority_implementation(self) -> None:
        path = ROOT / "src" / "proofgraph_spider_research" / "patterns.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imported = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        for forbidden in (
            "search_graceful_spider",
            "run_spider_frontier_workbench",
            "verify_graceful_labeling",
            "verify_graceful_labeling_independent",
            "ClaimStatus",
            "EvidenceEdge",
        ):
            self.assertNotIn(forbidden, imported)


if __name__ == "__main__":
    unittest.main()
