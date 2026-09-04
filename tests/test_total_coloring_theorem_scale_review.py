from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_target_pilots.synthesis import (
    TotalColoringSynthesisCritique,
    TotalColoringSynthesisRevision,
)
from proofgraph_target_pilots.theorem_scale_plan import (
    WAVE_B,
    WAVE_C,
    build_total_coloring_theorem_scale_plan,
    evaluate_total_coloring_promotion,
)
from proofgraph_target_pilots.theorem_scale_review import (
    TOTAL_COLORING_WAVE_C_REVIEW_SCOPE,
    TotalColoringWaveCHumanReview,
    TotalColoringWaveCReviewError,
    create_total_coloring_wave_c_human_review,
    retain_total_coloring_wave_c_human_review,
    verify_total_coloring_wave_c_human_review,
)
from proofgraph_target_pilots.theorem_scale_runner import (
    TotalColoringTheoremScaleWaveReport,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _target() -> bytes:
    return (
        REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
    ).read_bytes().removesuffix(b"\n")


def _fixture(store):  # type: ignore[no-untyped-def]
    plan = build_total_coloring_theorem_scale_plan(_target())
    campaign = plan.wave(WAVE_C).campaigns[0]
    revision = TotalColoringSynthesisRevision(
        task_payload_digest=sha256_digest(b"revision-task"),
        proposal_payload_digest=sha256_digest(b"proposal"),
        critic1_payload_digest=sha256_digest(b"critic-one"),
        revision_id="reviewed-reduction-architecture",
        revised_statement="A reduction architecture is proposed for follow-up.",
        hypotheses=("Every listed local source is available.",),
        revised_mechanism="Reduce through the exact grouped source inventory.",
        addressed_objections=("The first critic's scope objection is addressed.",),
        remaining_obligations=("Prove descent and exhaustive coverage.",),
        falsification_tests=("Search for one uncovered degree-six boundary.",),
    )
    critic_two = TotalColoringSynthesisCritique(
        task_payload_digest=sha256_digest(b"critic-two-task"),
        subject_payload_digest=revision.payload_digest,
        critic_round=2,
        disposition="promising",
        objections=("Exhaustive coverage remains unproved.",),
        counterexample_searches=("Test dense and sparse boundary collisions.",),
        required_changes=(),
        surviving_strengths=("The proposed descent is explicit and falsifiable.",),
    )
    payload_by_role = {
        "critic-one-report": b"retained critic one fixture",
        "critic-two-report": critic_two.to_bytes(),
        "reduction-architecture": b"retained proposal fixture",
        "revised-reduction-architecture": revision.to_bytes(),
    }
    output_index = tuple(
        sorted(
            (
                campaign.campaign_id,
                role,
                media,
                store.put(payload_by_role[role]),
            )
            for role, media in campaign.outputs
        )
    )
    metrics = {
        "archive-replay-failures": 0,
        "human-reviewed-credible-architectures": 0,
        "infrastructure-integrity-failures": 0,
        "revised-architectures-with-two-critic-chain": 1,
    }
    decision = evaluate_total_coloring_promotion(plan, WAVE_C, metrics)
    report = TotalColoringTheoremScaleWaveReport(
        theorem_scale_plan_digest=plan.payload_digest,
        wave_resolution_digest=sha256_digest(b"wave-c-resolution"),
        bootstrap_manifest_digest=sha256_digest(b"wave-c-bootstrap"),
        live_launch_permit_digest=sha256_digest(b"permit"),
        live_readiness_report_digest=sha256_digest(b"readiness"),
        wave_id=WAVE_C,
        outcome="success",
        elapsed_wall_time_ms=1000,
        model_actions=4,
        aggregate_model_actions=40,
        campaign_rows=(
            (
                campaign.campaign_id,
                sha256_digest(b"wave-c-campaign"),
                "no_actions",
                4,
                0,
            ),
        ),
        output_index=output_index,
        promotion_metrics=decision.observed_metrics,
        promotion_passed=decision.promotion_passed,
        stop_rules=decision.stop_rules,
        failure_reasons=(),
    )
    store.put(report.to_bytes(), expected_id=report.payload_digest)
    return plan, report, revision


class TotalColoringTheoremScaleReviewTests(unittest.TestCase):
    def test_exact_post_run_review_replays_without_rewriting_report(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            store = FilesystemContentAddressedStore(root / "objects")
            plan, report, revision = _fixture(store)
            report_bytes = report.to_bytes()
            review = create_total_coloring_wave_c_human_review(
                plan,
                report,
                store,
                expected_terminal_report_digest=report.payload_digest,
                expected_revised_architecture_digest=revision.payload_digest,
                reviewer_id="reviewer-one",
                review_notes=(
                    "I inspected the exact revised architecture and round-two "
                    "critique; it is credible for another proof-development pass."
                ),
                credible_for_followup=True,
            )
            self.assertFalse(report.promotion_passed)
            self.assertTrue(review.promotion_passed)
            self.assertTrue(review.credible_for_followup)
            self.assertEqual(review.review_scope, TOTAL_COLORING_WAVE_C_REVIEW_SCOPE)
            self.assertFalse(review.mathematical_authority)
            self.assertFalse(review.proof_claimed)
            self.assertEqual(report.to_bytes(), report_bytes)
            self.assertEqual(
                verify_total_coloring_wave_c_human_review(
                    plan, report, store, review.to_bytes()
                ),
                review,
            )
            self.assertEqual(
                TotalColoringWaveCHumanReview.from_bytes(review.to_bytes()), review
            )

            owner = (root / "wave-c-review.json").resolve()
            self.assertEqual(
                retain_total_coloring_wave_c_human_review(review, store, owner),
                review.payload_digest,
            )
            self.assertEqual(
                retain_total_coloring_wave_c_human_review(review, store, owner),
                review.payload_digest,
            )
            rejected = create_total_coloring_wave_c_human_review(
                plan,
                report,
                store,
                expected_terminal_report_digest=report.payload_digest,
                expected_revised_architecture_digest=revision.payload_digest,
                reviewer_id="reviewer-one",
                review_notes="The exact architecture is not yet credible for follow-up.",
                credible_for_followup=False,
            )
            self.assertFalse(rejected.promotion_passed)
            with self.assertRaisesRegex(
                TotalColoringWaveCReviewError, "cannot be overwritten"
            ):
                retain_total_coloring_wave_c_human_review(rejected, store, owner)

    def test_review_rejects_predecessor_partial_and_digest_crosswire(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            store = FilesystemContentAddressedStore(Path(raw) / "objects")
            plan, report, revision = _fixture(store)
            common = {
                "expected_terminal_report_digest": report.payload_digest,
                "expected_revised_architecture_digest": revision.payload_digest,
                "reviewer_id": "reviewer-two",
                "review_notes": "Exact output reviewed for research follow-up only.",
                "credible_for_followup": True,
            }
            with self.assertRaisesRegex(TotalColoringWaveCReviewError, "expectations"):
                create_total_coloring_wave_c_human_review(
                    plan,
                    report,
                    store,
                    **{
                        **common,
                        "expected_terminal_report_digest": sha256_digest(
                            b"other-report"
                        ),
                    },
                )
            with self.assertRaisesRegex(TotalColoringWaveCReviewError, "expectations"):
                create_total_coloring_wave_c_human_review(
                    plan,
                    report,
                    store,
                    **{
                        **common,
                        "expected_revised_architecture_digest": sha256_digest(
                            b"other-output"
                        ),
                    },
                )
            partial = replace(
                report, outcome="partial", failure_reasons=("operator-stop",)
            )
            with self.assertRaisesRegex(TotalColoringWaveCReviewError, "successful"):
                create_total_coloring_wave_c_human_review(
                    plan, partial, store, **common
                )
            predecessor = replace(report, wave_id=WAVE_B)
            with self.assertRaisesRegex(TotalColoringWaveCReviewError, "successful"):
                create_total_coloring_wave_c_human_review(
                    plan, predecessor, store, **common
                )

    def test_review_tampering_and_authority_escalation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            store = FilesystemContentAddressedStore(Path(raw) / "objects")
            plan, report, revision = _fixture(store)
            review = create_total_coloring_wave_c_human_review(
                plan,
                report,
                store,
                expected_terminal_report_digest=report.payload_digest,
                expected_revised_architecture_digest=revision.payload_digest,
                reviewer_id="reviewer-three",
                review_notes="Reviewed exact bytes; credible only for follow-up.",
                credible_for_followup=True,
            )
            raw_review = json.loads(review.to_bytes())
            raw_review["mathematical_authority"] = True
            with self.assertRaisesRegex(TotalColoringWaveCReviewError, "authority"):
                TotalColoringWaveCHumanReview.from_bytes(
                    canonical_json_bytes(raw_review)
                )
            raw_review = json.loads(review.to_bytes())
            raw_review["promotion_passed"] = False
            tampered = canonical_json_bytes(raw_review)
            parsed = TotalColoringWaveCHumanReview.from_bytes(tampered)
            self.assertFalse(parsed.promotion_passed)
            with self.assertRaisesRegex(TotalColoringWaveCReviewError, "replay"):
                verify_total_coloring_wave_c_human_review(
                    plan, report, store, tampered
                )


if __name__ == "__main__":
    unittest.main()
