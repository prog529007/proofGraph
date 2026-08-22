from __future__ import annotations

from dataclasses import replace
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.end_to_end_wire import (
    CAMPAIGN_PHASE_ARCHITECTURE,
    CAMPAIGN_PHASE_AUDIT,
    CAMPAIGN_PHASE_BOUNDED_SEARCH,
    CAMPAIGN_PHASE_COMPLETE,
    CAMPAIGN_PHASE_EXPLORATION,
    CAMPAIGN_PHASE_FALSIFICATION,
    CAMPAIGN_PHASE_FORMALIZATION,
    CAMPAIGN_PHASE_LEAN_CHECK,
    CAMPAIGN_PHASE_RECONSTRUCTION,
    CAMPAIGN_PHASE_REPAIR,
    CAMPAIGN_PHASE_STOPPED,
    CAMPAIGN_PHASE_SYNTHESIS,
    CAMPAIGN_STATE_MAX_DIGESTS,
    EndToEndResearchWireError,
    LEAN_MAX_AXIOMS,
    LEAN_MAX_COMMAND_ARGUMENTS,
    LEAN_MAX_STREAM_BYTES,
    LEAN_MAX_TYPE_BYTES,
    LeanCheckObservation,
    LeanGoal,
    SpiderCampaignState,
    lean_command_digest,
)


def _digest(character: str) -> str:
    return "sha256:" + character * 64


def _goal(**changes: object) -> LeanGoal:
    command = (
        "lake",
        "env",
        "lean",
        "ProofGraphSpiderUniversal/FourTwosCandidateAudit.lean",
    )
    values: dict[str, object] = {
        "task_claim_digest": _digest("1"),
        "module_name": "ProofGraphSpiderUniversal.FourTwosCandidate",
        "audit_module_name": (
            "ProofGraphSpiderUniversal.FourTwosCandidateAudit"
        ),
        "theorem_name": "ProofGraphSpiderUniversal.fourTwos_all",
        "expected_rendered_type": "(L : Nat) → 2 ≤ L → True",
        "source_path": (
            "ProofGraphSpiderUniversal/FourTwosCandidate.lean"
        ),
        "audit_path": (
            "ProofGraphSpiderUniversal/FourTwosCandidateAudit.lean"
        ),
        "base_project_payload_digest": _digest("2"),
        "source_payload_digest": _digest("3"),
        "toolchain_digest": _digest("4"),
        "command": command,
        "command_digest": lean_command_digest(command),
        "allowed_axioms": ("Classical.choice", "Quot.sound", "propext"),
    }
    values.update(changes)
    return LeanGoal(**values)  # type: ignore[arg-type]


def _observation(goal: LeanGoal, **changes: object) -> LeanCheckObservation:
    values: dict[str, object] = {
        "goal_payload_digest": goal.payload_digest,
        "module_name": goal.module_name,
        "theorem_name": goal.theorem_name,
        "base_project_payload_digest": goal.base_project_payload_digest,
        "source_payload_digest": goal.source_payload_digest,
        "toolchain_digest": goal.toolchain_digest,
        "command_digest": goal.command_digest,
        "result": "pass",
        "raw_exit_status": "succeeded",
        "raw_exit_code": 0,
        "wall_time_ms": 731,
        "stdout_digest": _digest("5"),
        "stdout_size_bytes": 123,
        "stderr_digest": _digest("6"),
        "stderr_size_bytes": 0,
        "diagnostic_digest": _digest("7"),
        "diagnostic_size_bytes": 81,
        "reported_theorem_types": (goal.expected_rendered_type,),
        "reported_axiom_surfaces": (("Classical.choice",),),
        "escape_hatches_absent": True,
        "escape_hatch_tokens": (),
    }
    values.update(changes)
    return LeanCheckObservation(**values)  # type: ignore[arg-type]


def _child_state(phase: str, **phase_fields: object) -> SpiderCampaignState:
    values: dict[str, object] = {
        "campaign_descriptor_digest": _digest("0"),
        "parent_state_digest": _digest("1"),
        "transition_action_digest": _digest("2"),
        "ordinal": 1,
        "phase": phase,
        "round": 0,
        "outcome": "pending",
        "blocker": None,
    }
    values.update(phase_fields)
    return SpiderCampaignState(**values)  # type: ignore[arg-type]


class SpiderCampaignStateWireTests(unittest.TestCase):
    def test_genesis_and_search_progress_round_trip_canonically(self) -> None:
        ordered = (_digest("3"), _digest("4"), _digest("5"))
        initial = SpiderCampaignState(
            campaign_descriptor_digest=_digest("0"),
            ordinal=0,
            phase=CAMPAIGN_PHASE_BOUNDED_SEARCH,
            round=0,
            outcome="pending",
            blocker=None,
            plan_payload_digest=_digest("6"),
            ordered_target_payload_digests=ordered,
        )
        progress = SpiderCampaignState(
            campaign_descriptor_digest=initial.campaign_descriptor_digest,
            parent_state_digest=initial.payload_digest,
            transition_action_digest=_digest("7"),
            ordinal=1,
            phase=CAMPAIGN_PHASE_BOUNDED_SEARCH,
            round=0,
            outcome="advanced",
            blocker=None,
            plan_payload_digest=initial.plan_payload_digest,
            ordered_target_payload_digests=ordered,
            completed_target_payload_digests=ordered[:1],
            observation_payload_digests=(_digest("8"),),
        )
        for state in (initial, progress):
            with self.subTest(ordinal=state.ordinal):
                payload = state.to_bytes()
                self.assertEqual(payload, canonical_json_bytes(state.to_dict()))
                self.assertEqual(SpiderCampaignState.from_bytes(payload), state)
                self.assertEqual(state.payload_digest, sha256_digest(payload))

    def test_every_discriminated_phase_has_one_canonical_shape(self) -> None:
        states = (
            _child_state(
                CAMPAIGN_PHASE_SYNTHESIS,
                source_payload_digests=(_digest("3"), _digest("4")),
            ),
            _child_state(
                CAMPAIGN_PHASE_ARCHITECTURE,
                corpus_payload_digest=_digest("3"),
                synthesis_payload_digest=_digest("4"),
            ),
            _child_state(
                CAMPAIGN_PHASE_RECONSTRUCTION,
                architecture_payload_digest=_digest("3"),
                selected_task_claim_digest=_digest("4"),
            ),
            _child_state(
                CAMPAIGN_PHASE_FALSIFICATION,
                architecture_payload_digest=_digest("3"),
                selected_task_claim_digest=_digest("4"),
                reconstruction_payload_digest=_digest("5"),
            ),
            _child_state(
                CAMPAIGN_PHASE_EXPLORATION,
                architecture_payload_digest=_digest("3"),
                selected_task_claim_digest=_digest("4"),
                reconstruction_payload_digest=_digest("5"),
                falsification_payload_digest=_digest("6"),
                role="constructor",
                role_payload_digests=(),
            ),
            _child_state(
                CAMPAIGN_PHASE_FORMALIZATION,
                selected_task_claim_digest=_digest("3"),
                lean_goal_payload_digest=_digest("4"),
                lean_source_payload_digest=_digest("6"),
                role_payload_digests=(_digest("5"),),
            ),
            _child_state(
                CAMPAIGN_PHASE_LEAN_CHECK,
                selected_task_claim_digest=_digest("3"),
                lean_goal_payload_digest=_digest("4"),
                lean_source_payload_digest=_digest("5"),
                lean_check_payload_digest=_digest("6"),
                role_payload_digests=(_digest("7"),),
            ),
            _child_state(
                CAMPAIGN_PHASE_REPAIR,
                selected_task_claim_digest=_digest("3"),
                lean_goal_payload_digest=_digest("4"),
                lean_source_payload_digest=_digest("5"),
                lean_check_payload_digest=_digest("6"),
                role_payload_digests=(_digest("7"),),
                round=1,
            ),
            _child_state(
                CAMPAIGN_PHASE_AUDIT,
                selected_task_claim_digest=_digest("3"),
                lean_goal_payload_digest=_digest("4"),
                lean_source_payload_digest=_digest("5"),
                lean_check_payload_digest=_digest("6"),
                review_payload_digest=_digest("7"),
                role_payload_digests=(_digest("8"),),
            ),
            _child_state(
                CAMPAIGN_PHASE_COMPLETE,
                selected_task_claim_digest=_digest("3"),
                lean_goal_payload_digest=_digest("4"),
                lean_source_payload_digest=_digest("5"),
                audit_payload_digest=_digest("6"),
                outcome="succeeded",
            ),
            _child_state(
                CAMPAIGN_PHASE_STOPPED,
                subject_payload_digests=(_digest("3"),),
                outcome="stopped",
                blocker="budget.exhausted",
            ),
        )
        for state in states:
            with self.subTest(phase=state.phase):
                payload = state.to_bytes()
                self.assertEqual(SpiderCampaignState.from_bytes(payload), state)
                self.assertEqual(
                    frozenset(state.to_dict()),
                    SpiderCampaignState._COMMON_FIELDS
                    | SpiderCampaignState._PHASE_FIELDS[state.phase],
                )

    def test_lineage_phase_search_and_terminal_invariants_are_closed(self) -> None:
        ordered = (_digest("3"), _digest("4"))
        invalid_constructors = (
            lambda: SpiderCampaignState(
                campaign_descriptor_digest=_digest("0"),
                ordinal=0,
                phase=CAMPAIGN_PHASE_BOUNDED_SEARCH,
                round=0,
                outcome="advanced",
                blocker=None,
                plan_payload_digest=_digest("5"),
                ordered_target_payload_digests=ordered,
            ),
            lambda: SpiderCampaignState(
                campaign_descriptor_digest=_digest("0"),
                ordinal=0,
                phase=CAMPAIGN_PHASE_BOUNDED_SEARCH,
                round=0,
                outcome="pending",
                blocker=None,
                plan_payload_digest=_digest("5"),
                ordered_target_payload_digests=ordered,
                completed_target_payload_digests=ordered[:1],
                observation_payload_digests=(_digest("6"),),
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_SYNTHESIS,
                parent_state_digest=None,
                source_payload_digests=(_digest("3"),),
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_BOUNDED_SEARCH,
                plan_payload_digest=_digest("5"),
                ordered_target_payload_digests=ordered,
                completed_target_payload_digests=(_digest("4"),),
                observation_payload_digests=(_digest("6"),),
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_BOUNDED_SEARCH,
                plan_payload_digest=_digest("5"),
                ordered_target_payload_digests=ordered,
                completed_target_payload_digests=ordered,
                observation_payload_digests=(_digest("6"),),
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_EXPLORATION,
                architecture_payload_digest=_digest("3"),
                selected_task_claim_digest=_digest("4"),
                reconstruction_payload_digest=_digest("5"),
                falsification_payload_digest=_digest("6"),
                role="formalizer",
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_FORMALIZATION,
                selected_task_claim_digest=_digest("3"),
                lean_goal_payload_digest=_digest("4"),
                lean_source_payload_digest=_digest("6"),
                role_payload_digests=(),
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_SYNTHESIS,
                source_payload_digests=(_digest("3"),),
                outcome="succeeded",
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_COMPLETE,
                selected_task_claim_digest=_digest("3"),
                lean_goal_payload_digest=_digest("4"),
                lean_source_payload_digest=_digest("5"),
                audit_payload_digest=_digest("6"),
                outcome="pending",
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_STOPPED,
                subject_payload_digests=(),
                outcome="stopped",
                blocker=None,
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_SYNTHESIS,
                source_payload_digests=(_digest("3"),),
                outcome="failed",
                blocker=None,
            ),
            lambda: _child_state(
                CAMPAIGN_PHASE_SYNTHESIS,
                source_payload_digests=tuple(
                    _digest("3") for _ in range(CAMPAIGN_STATE_MAX_DIGESTS + 1)
                ),
            ),
        )
        for index, construct in enumerate(invalid_constructors):
            with self.subTest(index=index):
                with self.assertRaises(EndToEndResearchWireError):
                    construct()

    def test_campaign_wire_rejects_noncanonical_and_phase_spliced_payloads(
        self,
    ) -> None:
        state = _child_state(
            CAMPAIGN_PHASE_SYNTHESIS,
            source_payload_digests=(_digest("3"),),
        )
        payload = state.to_bytes()
        decoded = state.to_dict()
        mutations = (
            payload + b"\n",
            b" " + payload,
            payload.replace(
                b'"schema_version":1',
                b'"schema_version":1,"schema_version":1',
            ),
            payload.replace(b'"ordinal":1', b'"ordinal":1.0'),
            canonical_json_bytes({**decoded, "unexpected": "field"}),
            canonical_json_bytes(
                {key: value for key, value in decoded.items() if key != "outcome"}
            ),
            canonical_json_bytes(
                {
                    **decoded,
                    "phase": CAMPAIGN_PHASE_ARCHITECTURE,
                }
            ),
            canonical_json_bytes(
                {**decoded, "authoritative_status_created": True}
            ),
            b"[]",
            b"\xff",
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(EndToEndResearchWireError):
                    SpiderCampaignState.from_bytes(mutation)


class LeanGoalWireTests(unittest.TestCase):
    def test_goal_round_trips_and_binds_exact_command_identity(self) -> None:
        goal = _goal()
        payload = goal.to_bytes()
        self.assertEqual(payload, canonical_json_bytes(goal.to_dict()))
        self.assertEqual(LeanGoal.from_bytes(payload), goal)
        self.assertEqual(goal.payload_digest, sha256_digest(payload))
        self.assertEqual(goal.command_digest, lean_command_digest(goal.command))

    def test_goal_identity_policy_and_bounds_are_closed(self) -> None:
        command = _goal().command
        invalid_constructors = (
            lambda: _goal(command_digest=_digest("9")),
            lambda: _goal(source_path="/tmp/FourTwosCandidate.lean"),
            lambda: _goal(source_path="../FourTwosCandidate.lean"),
            lambda: _goal(source_path="ProofGraphSpiderUniversal\\Bad.lean"),
            lambda: _goal(source_path="Other/FourTwosCandidate.lean"),
            lambda: _goal(module_name="proofGraph.bad"),
            lambda: _goal(theorem_name="fourTwos-all"),
            lambda: _goal(allowed_axioms=("propext", "propext")),
            lambda: _goal(forbidden_tokens=("sorry", "admit")),
            lambda: _goal(command=list(command)),
            lambda: _goal(
                command=tuple(
                    "x" for _ in range(LEAN_MAX_COMMAND_ARGUMENTS + 1)
                )
            ),
            lambda: _goal(
                allowed_axioms=tuple(
                    "A" for _ in range(LEAN_MAX_AXIOMS + 1)
                )
            ),
            lambda: _goal(expected_rendered_type="x" * (LEAN_MAX_TYPE_BYTES + 1)),
            lambda: _goal(schema_version=True),
            lambda: _goal(authority_effect="checked"),
            lambda: _goal(closure_created=True),
            lambda: _goal(universal_claim_created=True),
        )
        for index, construct in enumerate(invalid_constructors):
            with self.subTest(index=index):
                with self.assertRaises(EndToEndResearchWireError):
                    construct()

    def test_goal_wire_rejects_duplicates_floats_and_inexact_fields(self) -> None:
        goal = _goal()
        payload = goal.to_bytes()
        decoded = goal.to_dict()
        mutations = (
            payload + b"\n",
            payload.replace(
                b'"schema_version":1',
                b'"schema_version":1,"schema_version":1',
            ),
            payload.replace(b'"schema_version":1', b'"schema_version":1.0'),
            canonical_json_bytes({**decoded, "unexpected": "field"}),
            canonical_json_bytes(
                {key: value for key, value in decoded.items() if key != "theorem_name"}
            ),
            canonical_json_bytes({**decoded, "command": "lake build"}),
            canonical_json_bytes({**decoded, "authority_effect": "checked"}),
            b"[]",
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(EndToEndResearchWireError):
                    LeanGoal.from_bytes(mutation)


class LeanCheckObservationWireTests(unittest.TestCase):
    def test_all_process_results_round_trip_canonically(self) -> None:
        goal = _goal()
        observations = (
            _observation(goal),
            _observation(
                goal,
                result="partial",
                reported_theorem_types=("True",),
                reported_axiom_surfaces=((),),
            ),
            _observation(
                goal,
                result="compile_error",
                raw_exit_status="failed",
                raw_exit_code=1,
                reported_theorem_types=(),
                reported_axiom_surfaces=(),
            ),
            _observation(
                goal,
                result="timeout",
                raw_exit_status="timed_out",
                raw_exit_code=None,
                reported_theorem_types=(),
                reported_axiom_surfaces=(),
            ),
        )
        for observation in observations:
            with self.subTest(result=observation.result):
                payload = observation.to_bytes()
                self.assertEqual(payload, canonical_json_bytes(observation.to_dict()))
                self.assertEqual(
                    LeanCheckObservation.from_bytes(payload), observation
                )
                self.assertEqual(observation.payload_digest, sha256_digest(payload))

    def test_exact_goal_binding_distinguishes_pass_from_partial(self) -> None:
        goal = _goal()
        passing = _observation(goal)
        passing.require_for(goal)

        genuinely_partial = _observation(
            goal,
            result="partial",
            reported_theorem_types=("True",),
            reported_axiom_surfaces=((),),
        )
        genuinely_partial.require_for(goal)

        wrong_pass = _observation(
            goal,
            reported_theorem_types=("True",),
        )
        with self.assertRaisesRegex(EndToEndResearchWireError, "exact goal audit"):
            wrong_pass.require_for(goal)

        falsely_partial = replace(passing, result="partial")
        with self.assertRaisesRegex(EndToEndResearchWireError, "actually satisfies"):
            falsely_partial.require_for(goal)

        changed_goal = _goal(source_payload_digest=_digest("9"))
        with self.assertRaisesRegex(EndToEndResearchWireError, "exact LeanGoal"):
            passing.require_for(changed_goal)

        foreign_escape = _observation(
            goal,
            result="partial",
            reported_theorem_types=("True",),
            reported_axiom_surfaces=((),),
            escape_hatches_absent=False,
            escape_hatch_tokens=("custom_escape",),
        )
        with self.assertRaisesRegex(EndToEndResearchWireError, "outside its goal"):
            foreign_escape.require_for(goal)

    def test_result_exit_surfaces_escape_hatches_and_bounds_are_closed(self) -> None:
        goal = _goal()
        invalid_constructors = (
            lambda: _observation(goal, raw_exit_status="failed"),
            lambda: _observation(goal, raw_exit_code=True),
            lambda: _observation(
                goal,
                result="compile_error",
                raw_exit_status="failed",
                raw_exit_code=0,
                reported_theorem_types=(),
                reported_axiom_surfaces=(),
            ),
            lambda: _observation(
                goal,
                result="compile_error",
                raw_exit_status="failed",
                raw_exit_code=True,
                reported_theorem_types=(),
                reported_axiom_surfaces=(),
            ),
            lambda: _observation(
                goal,
                result="timeout",
                raw_exit_status="timed_out",
                raw_exit_code=1,
                reported_theorem_types=(),
                reported_axiom_surfaces=(),
            ),
            lambda: _observation(goal, stdout_size_bytes=LEAN_MAX_STREAM_BYTES + 1),
            lambda: _observation(goal, wall_time_ms=True),
            lambda: _observation(goal, reported_theorem_types=[]),
            lambda: _observation(goal, reported_axiom_surfaces=()),
            lambda: _observation(
                goal,
                reported_axiom_surfaces=(("propext", "propext"),),
            ),
            lambda: _observation(
                goal,
                escape_hatches_absent=True,
                escape_hatch_tokens=("sorry",),
            ),
            lambda: _observation(goal, escape_hatches_absent=1),
            lambda: _observation(goal, authoritative_status_created=True),
            lambda: _observation(goal, universal_claim_created=True),
        )
        for index, construct in enumerate(invalid_constructors):
            with self.subTest(index=index):
                with self.assertRaises(EndToEndResearchWireError):
                    construct()

    def test_observation_wire_rejects_noncanonical_and_inexact_payloads(self) -> None:
        observation = _observation(_goal())
        payload = observation.to_bytes()
        decoded = observation.to_dict()
        mutations = (
            payload + b"\n",
            payload.replace(
                b'"schema_version":1',
                b'"schema_version":1,"schema_version":1',
            ),
            payload.replace(b'"wall_time_ms":731', b'"wall_time_ms":731.0'),
            canonical_json_bytes({**decoded, "unexpected": "field"}),
            canonical_json_bytes(
                {key: value for key, value in decoded.items() if key != "result"}
            ),
            canonical_json_bytes(
                {**decoded, "reported_axiom_surfaces": ["propext"]}
            ),
            canonical_json_bytes({**decoded, "closure_created": True}),
            b"[]",
            b"\xff",
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                with self.assertRaises(EndToEndResearchWireError):
                    LeanCheckObservation.from_bytes(mutation)


if __name__ == "__main__":
    unittest.main()
