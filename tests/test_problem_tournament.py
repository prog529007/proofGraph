from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import NO_AUTHORITY
from proofgraph_research.problem_tournament import (
    CriterionAssessment,
    CriterionPreference,
    EligibilityGateAssessment,
    EligibilityGateOutcome,
    FeasibilityCriterion,
    FeasibilityEligibilityGate,
    ProblemCandidateDossier,
    ProblemFeasibilityBallot,
    ProblemTournamentError,
    ProblemTournamentReport,
    ProblemTournamentRun,
    ProblemTournamentRubric,
    ProblemTournamentSpec,
    TournamentEvaluationTask,
    TournamentEvaluatorKind,
    TournamentEvaluatorSlot,
    TournamentEntryClass,
    TournamentEvidenceItem,
    TournamentMatchResult,
    TournamentMatchStatus,
    TournamentPairing,
    build_round_robin_pairings,
    build_tournament_tasks,
    make_problem_tournament_spec,
    persist_problem_tournament_run,
    run_problem_tournament,
    score_problem_tournament,
    tournament_report_observation_blob,
    validate_problem_feasibility_ballot,
    verify_problem_tournament_run,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode())


FIXTURE_GATE_IDS = (
    "clean-prospective-control-separation",
    "frozen-semantics",
    "independent-checker-path",
    "primary-source-open-status",
)


def evidence(candidate_id: str, index: int = 0) -> TournamentEvidenceItem:
    return TournamentEvidenceItem(
        evidence_kind="primary-source",
        source_url=f"https://example.test/{candidate_id}/{index}",
        source_title=f"Fixture source for {candidate_id}",
        source_date="2026-08-01",
        retrieved_date="2026-08-29",
        evidence_claim=f"Fixture-only evidence claim for {candidate_id}.",
        claim_is_verbatim=False,
        source_payload_digest=digest(f"{candidate_id}:source:{index}"),
        summary_payload_digest=digest(f"{candidate_id}:summary:{index}"),
    ).with_digest()


def dossier(candidate_id: str) -> ProblemCandidateDossier:
    item = evidence(candidate_id)
    return ProblemCandidateDossier(
        candidate_id=candidate_id,
        title=f"Fixture candidate {candidate_id}",
        entry_class=TournamentEntryClass.PROSPECTIVE,
        statement_payload_digest=digest(f"{candidate_id}:statement"),
        domain_tags=("finite", "graph-theory"),
        evidence_items=(item,),
        eligibility_assessments=tuple(
            EligibilityGateAssessment(
                gate_id=gate_id,
                outcome=EligibilityGateOutcome.SATISFIED,
                evidence_digests=(item.evidence_digest,),
                rationale_payload_digest=digest(
                    f"{candidate_id}:{gate_id}:eligibility-rationale"
                ),
                uncertainty_codes=(),
            )
            for gate_id in FIXTURE_GATE_IDS
        ),
        declared_uncertainty_codes=("fixture-only",),
    ).with_digest()


def rubric(
    *,
    required_ballots: int = 3,
    minimum_resolved: int = 2,
    tie_margin: int = 100,
) -> ProblemTournamentRubric:
    gates = tuple(
        FeasibilityEligibilityGate(
            gate_id=gate_id,
            title=gate_id.replace("-", " ").title(),
            question=f"Does this fixture satisfy the {gate_id} admission gate?",
            entry_classes=(
                TournamentEntryClass.CONTROL,
                TournamentEntryClass.PROSPECTIVE,
            ),
        )
        for gate_id in FIXTURE_GATE_IDS
    )
    criteria = (
        FeasibilityCriterion(
            criterion_id="bounded-computation",
            title="Bounded computation",
            question="How well can decisive finite subcases be isolated?",
            score_zero_anchor="No useful finite computational boundary is known.",
            score_hundred_anchor="Decisive subcases have exact bounded validators.",
            weight_basis_points=5000,
        ),
        FeasibilityCriterion(
            criterion_id="formalization-fit",
            title="Formalization fit",
            question="How directly can discoveries be checked in a proof assistant?",
            score_zero_anchor="The relevant semantics have no practical formalization path.",
            score_hundred_anchor="A small existing library checks the target artifacts.",
            weight_basis_points=3000,
        ),
        FeasibilityCriterion(
            criterion_id="research-leverage",
            title="Research leverage",
            question="Would partial progress produce reusable mathematical information?",
            score_zero_anchor="Only complete resolution would be informative.",
            score_hundred_anchor="Intermediate lemmas and exclusions are independently useful.",
            weight_basis_points=2000,
        ),
    )
    return ProblemTournamentRubric(
        rubric_id="fixture-feasibility-v1",
        eligibility_gates=gates,
        criteria=criteria,
        tie_break_criterion_ids=(
            "research-leverage",
            "formalization-fit",
            "bounded-computation",
        ),
        required_ballots_per_match=required_ballots,
        minimum_resolved_ballots_per_criterion=minimum_resolved,
        tie_margin_basis_points=tie_margin,
    ).with_digest()


def slots(count: int = 3) -> tuple[TournamentEvaluatorSlot, ...]:
    return tuple(
        TournamentEvaluatorSlot(
            slot_id=f"reviewer-{index}",
            evaluator_kind=TournamentEvaluatorKind.MODEL,
            evaluator_identity_digest=digest(f"reviewer:{index}:identity"),
            evaluator_profile_digest=digest(f"reviewer:{index}:profile"),
            independence_group=f"group-{index}",
        ).with_digest()
        for index in range(count)
    )


class ScriptedEvaluator:
    strengths = {"alpha": 90, "beta": 75, "gamma": 60, "delta": 45}

    def evaluate(self, task, pairing, left, right, selected_rubric, slot):
        slot_index = int(slot.slot_id.rsplit("-", 1)[1])
        left_base = self.strengths[left.candidate_id]
        right_base = self.strengths[right.candidate_id]
        assessments = []
        for criterion_index, criterion in enumerate(selected_rubric.criteria):
            left_score = left_base - criterion_index + slot_index
            right_score = right_base - criterion_index + (2 - slot_index)
            # Preserve one genuine dissenting cell without changing the broad
            # fixture ordering.
            if (
                left.candidate_id == "alpha"
                and right.candidate_id == "beta"
                and criterion.criterion_id == "research-leverage"
                and slot_index == 2
            ):
                left_score, right_score = 68, 72
            preference = (
                CriterionPreference.LEFT
                if left_score > right_score
                else CriterionPreference.RIGHT
                if right_score > left_score
                else CriterionPreference.TIE
            )
            assessments.append(
                CriterionAssessment(
                    criterion_id=criterion.criterion_id,
                    preference=preference,
                    left_score=left_score,
                    right_score=right_score,
                    confidence_basis_points=8000,
                    left_evidence_digests=left.evidence_digests,
                    right_evidence_digests=right.evidence_digests,
                    uncertainty_codes=("fixture-only",),
                    rationale_payload_digest=digest(
                        f"{task.task_digest}:{criterion.criterion_id}:rationale"
                    ),
                )
            )
        return ProblemFeasibilityBallot(
            tournament_digest=task.tournament_digest,
            task_digest=task.task_digest,
            pairing_digest=task.pairing_digest,
            rubric_digest=task.rubric_digest,
            left_dossier_digest=task.left_dossier_digest,
            right_dossier_digest=task.right_dossier_digest,
            evaluator_slot_digest=task.evaluator_slot_digest,
            evaluator_identity_digest=slot.evaluator_identity_digest,
            evaluator_kind=slot.evaluator_kind,
            assessments=tuple(assessments),
            declared_limitation_codes=("fixture-only",),
        ).with_digest()


def configured_fixture(candidate_ids=("delta", "alpha", "gamma", "beta")):
    selected_rubric = rubric()
    dossiers = tuple(dossier(item) for item in candidate_ids)
    evaluator_slots = slots()
    spec = make_problem_tournament_spec(
        tournament_id="fixture-round-robin-v1",
        rubric=selected_rubric,
        dossiers=dossiers,
        evaluator_slots=evaluator_slots,
    )
    return selected_rubric, dossiers, evaluator_slots, spec


class ProblemTournamentTests(unittest.TestCase):
    def test_round_robin_run_is_bounded_deterministic_and_authority_inert(self) -> None:
        selected_rubric, dossiers, _, spec = configured_fixture()
        run = run_problem_tournament(
            spec,
            selected_rubric,
            dossiers,
            ScriptedEvaluator(),
        )

        self.assertEqual(len(run.pairings), 6)
        self.assertEqual(len(run.tasks), 18)
        self.assertEqual(len(run.ballots), 18)
        self.assertEqual(spec.expected_evaluations, 18)
        self.assertEqual(
            [item.candidate_id for item in run.report.standings],
            ["alpha", "beta", "gamma", "delta"],
        )
        self.assertGreater(run.report.dissenting_match_count, 0)
        self.assertEqual(run.report.unresolved_match_count, 0)
        self.assertEqual(run.report.authority_effect, NO_AUTHORITY)
        self.assertFalse(run.report.mathematical_authority)
        self.assertFalse(run.report.votes_are_mathematical_evidence)
        verify_problem_tournament_run(run)

        observed_pairs = {
            frozenset((item.left_dossier_digest, item.right_dossier_digest))
            for item in run.pairings
        }
        self.assertEqual(len(observed_pairs), 6)
        self.assertEqual(
            {item.presentation_order.value for item in run.tasks},
            {"left_first", "right_first"},
        )

    def test_input_and_ballot_order_do_not_change_schedule_or_report(self) -> None:
        selected_rubric, dossiers, _, spec = configured_fixture()
        first = run_problem_tournament(spec, selected_rubric, dossiers, ScriptedEvaluator())
        second = score_problem_tournament(
            spec,
            selected_rubric,
            tuple(reversed(dossiers)),
            tuple(reversed(first.ballots)),
        )
        self.assertEqual(first.pairings, second.pairings)
        self.assertEqual(first.tasks, second.tasks)
        self.assertEqual(first.match_results, second.match_results)
        self.assertEqual(first.report, second.report)

    def test_report_round_trips_and_uses_existing_observation_blob_path(self) -> None:
        selected_rubric, dossiers, _, spec = configured_fixture()
        run = run_problem_tournament(spec, selected_rubric, dossiers, ScriptedEvaluator())
        encoded = run.report.to_bytes()
        parsed = ProblemTournamentReport.from_dict(json.loads(encoded))
        self.assertEqual(parsed, run.report)

        blob = tournament_report_observation_blob(run.report)
        self.assertEqual(blob.payload, encoded)
        self.assertEqual(blob.payload_digest, sha256_digest(encoded))
        self.assertIn(b'"ranking_semantics":"research-priority-only"', blob.payload)
        self.assertIn(b'"votes_are_mathematical_evidence":false', blob.payload)

    def test_complete_run_persists_idempotently_in_generic_ledger(self) -> None:
        selected_rubric, dossiers, _, spec = configured_fixture()
        run = run_problem_tournament(spec, selected_rubric, dossiers, ScriptedEvaluator())
        with tempfile.TemporaryDirectory() as temporary:
            ledger = SQLiteLedger(Path(temporary) / "ledger.sqlite3")
            try:
                first = persist_problem_tournament_run(ledger, run)
                second = persist_problem_tournament_run(ledger, run)
                self.assertEqual(first, second)
                self.assertEqual(len(ledger.records()), len(set(first)))
                report_record = ledger.get_record(run.report.report_digest)
                self.assertEqual(report_record.kind, "ProblemTournamentReport")
                self.assertEqual(report_record.canonical_bytes, run.report.to_bytes())
            finally:
                ledger.close()

    def test_ballot_cannot_cite_evidence_outside_its_dossier(self) -> None:
        selected_rubric, dossiers, _, spec = configured_fixture(("alpha", "beta"))
        pairing = build_round_robin_pairings(spec, dossiers)[0]
        task = build_tournament_tasks(spec, selected_rubric, (pairing,))[0]
        by_digest = {item.dossier_digest: item for item in dossiers}
        slot = next(item for item in spec.evaluator_slots if item.slot_digest == task.evaluator_slot_digest)
        valid = ScriptedEvaluator().evaluate(
            task,
            pairing,
            by_digest[task.left_dossier_digest],
            by_digest[task.right_dossier_digest],
            selected_rubric,
            slot,
        )
        attacked_assessment = replace(
            valid.assessments[0],
            left_evidence_digests=(digest("not-in-dossier"),),
        )
        attacked = replace(
            valid,
            ballot_digest="",
            assessments=(attacked_assessment, *valid.assessments[1:]),
        ).with_digest()
        with self.assertRaisesRegex(ProblemTournamentError, "outside the left dossier"):
            validate_problem_feasibility_ballot(
                attacked,
                task=task,
                pairing=pairing,
                rubric=selected_rubric,
                left=by_digest[task.left_dossier_digest],
                right=by_digest[task.right_dossier_digest],
                slot=slot,
            )

    def test_abstentions_and_insufficient_coverage_remain_visible(self) -> None:
        selected_rubric = rubric(required_ballots=3, minimum_resolved=2)
        dossiers = (dossier("alpha"), dossier("beta"))
        spec = make_problem_tournament_spec(
            tournament_id="abstention-fixture-v1",
            rubric=selected_rubric,
            dossiers=dossiers,
            evaluator_slots=slots(),
        )
        pairings = build_round_robin_pairings(spec, dossiers)
        tasks = build_tournament_tasks(spec, selected_rubric, pairings)
        by_digest = {item.dossier_digest: item for item in dossiers}
        slot_by_digest = {item.slot_digest: item for item in spec.evaluator_slots}
        evaluator = ScriptedEvaluator()
        ballots = []
        for index, task in enumerate(tasks):
            pairing = pairings[0]
            slot = slot_by_digest[task.evaluator_slot_digest]
            ballot = evaluator.evaluate(
                task,
                pairing,
                by_digest[task.left_dossier_digest],
                by_digest[task.right_dossier_digest],
                selected_rubric,
                slot,
            )
            if index > 0:
                abstentions = tuple(
                    CriterionAssessment(
                        criterion_id=item.criterion_id,
                        preference=CriterionPreference.ABSTAIN,
                        left_score=0,
                        right_score=0,
                        confidence_basis_points=0,
                        left_evidence_digests=(),
                        right_evidence_digests=(),
                        uncertainty_codes=("evidence-insufficient",),
                        rationale_payload_digest=digest(
                            f"{task.task_digest}:{item.criterion_id}:abstain"
                        ),
                    )
                    for item in selected_rubric.criteria
                )
                ballot = replace(
                    ballot,
                    ballot_digest="",
                    assessments=abstentions,
                    declared_limitation_codes=("evidence-insufficient",),
                ).with_digest()
            ballots.append(ballot)

        run = score_problem_tournament(
            spec, selected_rubric, dossiers, tuple(ballots)
        )
        result = run.match_results[0]
        self.assertIs(result.status, TournamentMatchStatus.INSUFFICIENT_EVIDENCE)
        self.assertIsNone(result.winner_dossier_digest)
        self.assertEqual(result.left_match_points, 0)
        self.assertEqual(result.right_match_points, 0)
        self.assertEqual(run.report.abstained_assessment_count, 6)
        self.assertEqual(run.report.unresolved_match_count, 1)
        self.assertTrue(all(item.unresolved == 1 for item in run.report.standings))

    def test_dissent_and_substantive_ties_survive_deterministic_lexical_tiebreak(self) -> None:
        selected_rubric = rubric(required_ballots=3, minimum_resolved=3, tie_margin=0)
        dossiers = (dossier("alpha"), dossier("beta"))
        spec = make_problem_tournament_spec(
            tournament_id="dissent-fixture-v1",
            rubric=selected_rubric,
            dossiers=dossiers,
            evaluator_slots=slots(),
        )
        pairing = build_round_robin_pairings(spec, dossiers)[0]
        tasks = build_tournament_tasks(spec, selected_rubric, (pairing,))
        by_digest = {item.dossier_digest: item for item in dossiers}
        slot_by_digest = {item.slot_digest: item for item in spec.evaluator_slots}
        ballots = []
        score_pairs = ((80, 60), (60, 80), (70, 70))
        for task, (left_score, right_score) in zip(tasks, score_pairs, strict=True):
            slot = slot_by_digest[task.evaluator_slot_digest]
            preference = (
                CriterionPreference.LEFT
                if left_score > right_score
                else CriterionPreference.RIGHT
                if right_score > left_score
                else CriterionPreference.TIE
            )
            assessments = tuple(
                CriterionAssessment(
                    criterion_id=criterion.criterion_id,
                    preference=preference,
                    left_score=left_score,
                    right_score=right_score,
                    confidence_basis_points=7000,
                    left_evidence_digests=by_digest[task.left_dossier_digest].evidence_digests,
                    right_evidence_digests=by_digest[task.right_dossier_digest].evidence_digests,
                    uncertainty_codes=("reviewer-disagreement",),
                    rationale_payload_digest=digest(
                        f"{task.task_digest}:{criterion.criterion_id}:split"
                    ),
                )
                for criterion in selected_rubric.criteria
            )
            ballots.append(
                ProblemFeasibilityBallot(
                    tournament_digest=task.tournament_digest,
                    task_digest=task.task_digest,
                    pairing_digest=task.pairing_digest,
                    rubric_digest=task.rubric_digest,
                    left_dossier_digest=task.left_dossier_digest,
                    right_dossier_digest=task.right_dossier_digest,
                    evaluator_slot_digest=task.evaluator_slot_digest,
                    evaluator_identity_digest=slot.evaluator_identity_digest,
                    evaluator_kind=slot.evaluator_kind,
                    assessments=assessments,
                    declared_limitation_codes=("reviewer-disagreement",),
                ).with_digest()
            )
        run = score_problem_tournament(spec, selected_rubric, dossiers, tuple(ballots))
        self.assertTrue(run.match_results[0].dissent_present)
        self.assertIsNone(run.match_results[0].winner_dossier_digest)
        self.assertEqual(
            type(run.match_results[0]).from_dict(run.match_results[0].to_dict()),
            run.match_results[0],
        )
        self.assertEqual(
            [item.candidate_id for item in run.report.standings],
            ["alpha", "beta"],
        )
        self.assertTrue(all(item.substantive_tie for item in run.report.standings))

    def test_authority_forgery_and_inexact_populations_fail_closed(self) -> None:
        item = evidence("alpha")
        with self.assertRaisesRegex(SchemaValidationError, "mathematical authority"):
            ProblemCandidateDossier(
                candidate_id="alpha",
                title="Fixture candidate alpha",
                entry_class=TournamentEntryClass.PROSPECTIVE,
                statement_payload_digest=digest("alpha:statement"),
                domain_tags=("finite",),
                evidence_items=(item,),
                eligibility_assessments=(),
                declared_uncertainty_codes=(),
                mathematical_authority=True,
            )
        selected_rubric = rubric()
        alpha = dossier("alpha")
        with self.assertRaisesRegex(ProblemTournamentError, "identities must be unique"):
            make_problem_tournament_spec(
                tournament_id="duplicate-v1",
                rubric=selected_rubric,
                dossiers=(alpha, alpha),
                evaluator_slots=slots(),
            )

    def test_hard_gate_quarantine_and_control_separation_happen_before_pairing(self) -> None:
        selected_rubric = rubric()
        alpha = dossier("alpha")
        beta = dossier("beta")
        first_gate = replace(
            alpha.eligibility_assessments[0],
            outcome=EligibilityGateOutcome.UNCERTAIN,
            uncertainty_codes=("status-disputed",),
        )
        quarantined = replace(
            alpha,
            dossier_digest="",
            eligibility_assessments=(
                first_gate,
                *alpha.eligibility_assessments[1:],
            ),
        ).with_digest()
        with self.assertRaisesRegex(ProblemTournamentError, "quarantined"):
            make_problem_tournament_spec(
                tournament_id="quarantine-v1",
                rubric=selected_rubric,
                dossiers=(quarantined, beta),
                evaluator_slots=slots(),
            )

        control = replace(
            beta,
            dossier_digest="",
            entry_class=TournamentEntryClass.CONTROL,
        ).with_digest()
        with self.assertRaisesRegex(
            ProblemTournamentError,
            "separate tournament brackets",
        ):
            make_problem_tournament_spec(
                tournament_id="mixed-bracket-v1",
                rubric=selected_rubric,
                dossiers=(alpha, control),
                evaluator_slots=slots(),
            )

    def test_tampered_derived_records_fail_replay(self) -> None:
        selected_rubric, dossiers, _, spec = configured_fixture()
        run = run_problem_tournament(spec, selected_rubric, dossiers, ScriptedEvaluator())
        attacked_report = replace(
            run.report,
            report_digest="",
            dissenting_match_count=0,
        ).with_digest()
        with self.assertRaises(ProblemTournamentError):
            verify_problem_tournament_run(replace(run, report=attacked_report))

    def test_frozen_v1_artifacts_are_canonical_bound_and_replayable(self) -> None:
        root = (
            Path(__file__).resolve().parents[1]
            / "problems"
            / "proofgraph_target_tournament_2026_08_29"
        )

        def load_canonical(path: Path):
            payload = path.read_bytes()
            decoded = json.loads(payload)
            self.assertEqual(canonical_json_bytes(decoded), payload, path.name)
            return decoded, payload

        manifest, _ = load_canonical(root / "result-manifest.json")
        selected_rubric_raw, _ = load_canonical(root / "rubric.json")
        selected_rubric = ProblemTournamentRubric.from_dict(selected_rubric_raw)
        selected_rubric.require_valid_digest()
        self.assertEqual(selected_rubric.rubric_digest, manifest["rubric_digest"])

        for filename, manifest_field in (
            ("evidence-ledger.json", "evidence_ledger_payload_digest"),
            ("exclusions.json", "exclusions_payload_digest"),
            (
                "source-retrieval-ledger.json",
                "source_retrieval_ledger_payload_digest",
            ),
        ):
            _, payload = load_canonical(root / filename)
            self.assertEqual(sha256_digest(payload), manifest[manifest_field])
        for path, manifest_field in (
            (
                root / "prepared" / "evaluator-packet.json",
                "evaluator_packet_payload_digest",
            ),
            (root / "scorecard.schema.json", "scorecard_schema_payload_digest"),
        ):
            self.assertEqual(sha256_digest(path.read_bytes()), manifest[manifest_field])

        retrievals, _ = load_canonical(root / "source-retrieval-ledger.json")
        self.assertEqual(len(retrievals["receipts"]), 36)
        self.assertEqual(
            sum(item["state"] == "retrieved" for item in retrievals["receipts"]),
            32,
        )

        for path in sorted((root / "payloads" / "sha256").glob("*.json")):
            _, payload = load_canonical(path)
            self.assertEqual(sha256_digest(payload).split(":", 1)[1], path.stem)

        dossier_by_digest = {}
        for path in sorted((root / "dossiers").glob("*.json")):
            raw, _ = load_canonical(path)
            item = ProblemCandidateDossier.from_dict(raw)
            item.require_valid_digest()
            dossier_by_digest[item.dossier_digest] = item
        self.assertEqual(len(dossier_by_digest), 20)

        retrieved_by_candidate: dict[str, int] = {}
        for receipt in retrievals["receipts"]:
            if receipt["state"] == "retrieved":
                candidate_id = receipt["candidate_id"]
                retrieved_by_candidate[candidate_id] = (
                    retrieved_by_candidate.get(candidate_id, 0) + 1
                )
        self.assertTrue(
            all(
                retrieved_by_candidate.get(item.candidate_id, 0) >= 1
                for item in dossier_by_digest.values()
                if item.entry_class is TournamentEntryClass.PROSPECTIVE
            )
        )

        candidate_ids = {
            item.candidate_id for item in dossier_by_digest.values()
        }
        criterion_ids = {
            item.criterion_id for item in selected_rubric.criteria
        }
        for slot_id, expected_digest in manifest[
            "scorecard_payload_digests"
        ].items():
            scorecard, payload = load_canonical(
                root / "scorecards" / f"{slot_id}.json"
            )
            self.assertEqual(sha256_digest(payload), expected_digest)
            self.assertEqual(scorecard["slot_id"], slot_id)
            self.assertEqual(
                {item["candidate_id"] for item in scorecard["candidates"]},
                candidate_ids,
            )
            self.assertTrue(
                all(
                    {item["criterion_id"] for item in candidate["criteria"]}
                    == criterion_ids
                    for candidate in scorecard["candidates"]
                )
            )

        expected_sizes = {
            "prospective": (18, 153, 459),
            "control": (2, 1, 3),
        }
        for entry_class, (candidate_count, pairing_count, ballot_count) in expected_sizes.items():
            raw, payload = load_canonical(
                root / "results" / f"{entry_class}-run.json"
            )
            manifest_bracket = manifest["brackets"][entry_class]
            self.assertEqual(
                sha256_digest(payload),
                manifest_bracket["bracket_run_payload_digest"],
            )
            standings_raw, standings_payload = load_canonical(
                root / "results" / f"{entry_class}-standings.json"
            )
            self.assertEqual(
                sha256_digest(standings_payload),
                manifest_bracket["standings_payload_digest"],
            )

            spec = ProblemTournamentSpec.from_dict(raw["spec"])
            run = ProblemTournamentRun(
                spec=spec,
                rubric=selected_rubric,
                dossiers=tuple(
                    sorted(
                        (dossier_by_digest[digest] for digest in spec.dossier_digests),
                        key=lambda item: item.candidate_id,
                    )
                ),
                pairings=tuple(
                    TournamentPairing.from_dict(item) for item in raw["pairings"]
                ),
                tasks=tuple(
                    TournamentEvaluationTask.from_dict(item) for item in raw["tasks"]
                ),
                ballots=tuple(
                    ProblemFeasibilityBallot.from_dict(item) for item in raw["ballots"]
                ),
                match_results=tuple(
                    TournamentMatchResult.from_dict(item)
                    for item in raw["match_results"]
                ),
                report=ProblemTournamentReport.from_dict(raw["report"]),
            )
            verify_problem_tournament_run(run)
            self.assertEqual(len(run.dossiers), candidate_count)
            self.assertEqual(len(run.pairings), pairing_count)
            self.assertEqual(len(run.ballots), ballot_count)
            self.assertEqual(run.report.report_digest, manifest_bracket["report_digest"])
            self.assertEqual(
                standings_raw["standings"],
                [item.to_dict() for item in run.report.standings],
            )
            self.assertFalse(run.report.mathematical_authority)
            self.assertFalse(run.report.votes_are_mathematical_evidence)


if __name__ == "__main__":
    unittest.main()
