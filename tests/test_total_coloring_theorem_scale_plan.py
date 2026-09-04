from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_target_pilots.theorem_scale_plan import (
    EXTERNAL_WAVE,
    WAVE_A,
    WAVE_B,
    WAVE_C,
    TotalColoringPromotionDecision,
    TotalColoringTheoremScalePlan,
    TotalColoringTheoremScalePlanError,
    TotalColoringWavePlan,
    TotalColoringWaveResolution,
    build_total_coloring_theorem_scale_plan,
    evaluate_total_coloring_promotion,
    materialize_total_coloring_wave_runner_payload,
    resolve_total_coloring_wave,
    verify_total_coloring_wave_runner_payload,
)


REPOSITORY = Path(__file__).resolve().parent.parent


class TotalColoringTheoremScalePlanTests(unittest.TestCase):
    def setUp(self) -> None:
        target = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        self.plan = build_total_coloring_theorem_scale_plan(target)

    def _bindings(self, wave_id: str):  # type: ignore[no-untyped-def]
        rows = []
        for source_wave, campaign, role, media in self.plan.wave(
            wave_id
        ).required_artifacts:
            digest = (
                self.plan.target_snapshot_digest
                if source_wave == EXTERNAL_WAVE and role == "target-snapshot"
                else sha256_digest(f"{source_wave}/{campaign}/{role}".encode())
            )
            rows.append((source_wave, campaign, role, media, digest))
        return tuple(rows)

    def _passing_observations(self, wave_id: str) -> dict[str, int]:
        result = {}
        for metric_id, comparator, threshold, _stop in self.plan.gate(wave_id)[2]:
            result[metric_id] = threshold if comparator in {"equal", "at-least"} else 0
        return result

    def test_manifest_freezes_exact_campaign_shape_and_budget(self) -> None:
        self.assertEqual([len(wave.campaigns) for wave in self.plan.waves], [12, 3, 1])
        self.assertEqual(
            [wave.maximum_model_actions for wave in self.plan.waves], [48, 12, 4]
        )
        self.assertEqual(sum(wave.maximum_model_actions for wave in self.plan.waves), 64)
        self.assertTrue(
            all(
                wave.worker_count == 4 and wave.maximum_active_leases == 4
                for wave in self.plan.waves
            )
        )
        self.assertEqual(
            [wave.wall_time_ms for wave in self.plan.waves],
            [6 * 60 * 60 * 1000, 3 * 60 * 60 * 1000, 2 * 60 * 60 * 1000],
        )
        self.assertFalse(self.plan.mathematical_authority)
        self.assertFalse(self.plan.closure_created)
        self.assertFalse(self.plan.universal_coverage_claimed)

    def test_downstream_dependencies_are_exact_and_grouped(self) -> None:
        self.assertEqual(len(self.plan.wave(WAVE_A).required_artifacts), 48)
        wave_b = self.plan.wave(WAVE_B)
        self.assertEqual(len(wave_b.required_artifacts), 36)
        for campaign in wave_b.campaigns:
            self.assertEqual(len(campaign.source_campaign_ids), 4)
            self.assertEqual(len(campaign.required_artifacts), 12)
            self.assertEqual(
                {item[2] for item in campaign.required_artifacts},
                {"lemma-candidate", "rich-local-handoff", "skeptic-report"},
            )
            self.assertEqual({item[0] for item in campaign.required_artifacts}, {WAVE_A})
        wave_c = self.plan.wave(WAVE_C)
        self.assertEqual(len(wave_c.required_artifacts), 6)
        self.assertEqual(
            {item[2] for item in wave_c.required_artifacts},
            {"critic-two-report", "revised-synthesis"},
        )
        self.assertEqual({item[0] for item in wave_c.required_artifacts}, {WAVE_B})

    def test_plan_wave_resolution_and_decision_round_trip_canonically(self) -> None:
        self.assertEqual(
            TotalColoringTheoremScalePlan.from_bytes(self.plan.to_bytes()), self.plan
        )
        for wave_id in (WAVE_A, WAVE_B, WAVE_C):
            wave = self.plan.wave(wave_id)
            self.assertEqual(TotalColoringWavePlan.from_bytes(wave.to_bytes(), self.plan), wave)
            resolution = resolve_total_coloring_wave(
                self.plan, wave_id, self._bindings(wave_id)
            )
            self.assertEqual(
                TotalColoringWaveResolution.from_bytes(
                    resolution.to_bytes(), self.plan
                ),
                resolution,
            )
            decision = evaluate_total_coloring_promotion(
                self.plan, wave_id, self._passing_observations(wave_id)
            )
            self.assertTrue(decision.promotion_passed)
            self.assertEqual(
                TotalColoringPromotionDecision.from_bytes(
                    decision.to_bytes(), self.plan
                ),
                decision,
            )

    def test_runner_handoff_contains_exact_inputs_stages_and_prompts(self) -> None:
        resolution = resolve_total_coloring_wave(
            self.plan, WAVE_B, self._bindings(WAVE_B)
        )
        payload = materialize_total_coloring_wave_runner_payload(self.plan, resolution)
        verify_total_coloring_wave_runner_payload(self.plan, resolution, payload)
        raw = json.loads(payload)
        self.assertEqual(raw["worker_count"], 4)
        self.assertEqual(raw["maximum_active_leases"], 4)
        self.assertEqual(raw["maximum_model_actions"], 12)
        self.assertEqual(len(raw["campaigns"]), 3)
        self.assertEqual(len(raw["campaigns"][0]["inputs"]), 12)
        self.assertEqual(
            [stage["stage_id"] for stage in raw["campaigns"][0]["stages"]],
            ["synthesis-proposal", "critic-one", "revision", "critic-two"],
        )
        self.assertTrue(
            all(stage["instruction"] for stage in raw["campaigns"][0]["stages"])
        )
        self.assertFalse(raw["mathematical_authority"])

        raw["campaigns"][0]["stages"][0]["instruction"] += " changed"
        with self.assertRaisesRegex(
            TotalColoringTheoremScalePlanError, "differs from the exact plan"
        ):
            verify_total_coloring_wave_runner_payload(
                self.plan, resolution, canonical_json_bytes(raw)
            )

    def test_resolution_rejects_missing_extra_wrong_type_and_cross_wired_target(self) -> None:
        bindings = self._bindings(WAVE_A)
        with self.assertRaisesRegex(TotalColoringTheoremScalePlanError, "inventory"):
            resolve_total_coloring_wave(self.plan, WAVE_A, bindings[:-1])
        with self.assertRaisesRegex(TotalColoringTheoremScalePlanError, "inventory"):
            resolve_total_coloring_wave(self.plan, WAVE_A, bindings + (bindings[-1],))
        wrong_media = list(bindings)
        wrong_media[0] = wrong_media[0][:3] + ("text/plain", wrong_media[0][4])
        with self.assertRaisesRegex(TotalColoringTheoremScalePlanError, "inventory"):
            resolve_total_coloring_wave(self.plan, WAVE_A, tuple(wrong_media))
        target_index = next(
            index for index, row in enumerate(bindings) if row[2] == "target-snapshot"
        )
        wrong_target = list(bindings)
        wrong_target[target_index] = wrong_target[target_index][:-1] + (
            sha256_digest(b"other target"),
        )
        with self.assertRaisesRegex(TotalColoringTheoremScalePlanError, "target snapshot"):
            resolve_total_coloring_wave(self.plan, WAVE_A, tuple(wrong_target))

    def test_serialized_plan_tampering_and_authority_escalation_fail_closed(self) -> None:
        raw = json.loads(self.plan.to_bytes())
        raw["maximum_model_actions"] = 65
        with self.assertRaisesRegex(TotalColoringTheoremScalePlanError, "differs"):
            TotalColoringTheoremScalePlan.from_bytes(canonical_json_bytes(raw))
        with self.assertRaisesRegex(TotalColoringTheoremScalePlanError, "authority"):
            replace(self.plan, mathematical_authority=True)

    def test_promotion_gates_have_operational_and_research_stop_rules(self) -> None:
        observations = self._passing_observations(WAVE_B)
        observations["exact-cross-campaign-artifact-reuses"] = 1
        decision = evaluate_total_coloring_promotion(self.plan, WAVE_B, observations)
        self.assertFalse(decision.promotion_passed)
        self.assertEqual(
            decision.failed_metric_ids, ("exact-cross-campaign-artifact-reuses",)
        )
        self.assertEqual(
            decision.stop_rules, ("stop-insufficient-cross-campaign-reuse",)
        )
        del observations["archive-replay-failures"]
        with self.assertRaisesRegex(TotalColoringTheoremScalePlanError, "inventory"):
            evaluate_total_coloring_promotion(self.plan, WAVE_B, observations)


if __name__ == "__main__":
    unittest.main()
