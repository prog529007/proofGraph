from __future__ import annotations

from dataclasses import replace
import json
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.end_to_end_v5_wire import (
    FOUR_TWOS_V5_ASSEMBLY_SPEC,
    FOUR_TWOS_V5_EVEN_LABELS_SPEC,
    FOUR_TWOS_V5_FINITE_HANDOFF_SPEC,
    FOUR_TWOS_V5_LEAF_SPECS,
    FOUR_TWOS_V5_OBLIGATION_MANIFEST,
    FOUR_TWOS_V5_OBLIGATION_SPECS,
    FOUR_TWOS_V5_PREASSEMBLY_SPECS,
    V5_OBLIGATION_ASSEMBLY,
    V5_OBLIGATION_EVEN_LABELS,
    V5_OBLIGATION_FINITE_HANDOFF,
    V5_STAGE_AUDIT,
    V5_STAGE_CHECK_ASSEMBLY,
    V5_STAGE_CHECK_OBLIGATION,
    V5_STAGE_COMPLETE,
    V5_STAGE_EXPLORE_DIFFERENCES,
    V5_STAGE_EXPLORE_LABELS,
    V5_STAGE_FINITE_HANDOFF,
    V5_STAGE_FORMALIZE_ASSEMBLY,
    V5_STAGE_FORMALIZE_OBLIGATION,
    V5_STAGE_REPAIR_ASSEMBLY,
    V5_STAGE_REPAIR_OBLIGATION,
    V5_STAGE_SKEPTIC,
    V5_STAGE_STOPPED,
    CheckedLeanModuleManifest,
    EndToEndV5WireError,
    FourTwosV5ObligationManifest,
    FourTwosV5ObligationSpec,
    V5CampaignState,
)
from proofgraph_spider_research.end_to_end_lean import (
    build_deterministic_lean_audit_source,
)
from proofgraph_spider_research.end_to_end_v5_lean import (
    V5_LEAN_LEAF_KIND,
    V5_LEAN_ROOT_SOURCE_PATH,
    V5LeanGoal,
    build_v5_lean_root_source,
)
from proofgraph_spider_research.end_to_end_wire import (
    LeanCheckObservation,
    LeanGoal,
    lean_command_digest,
)


def _digest(character: str) -> str:
    return "sha256:" + character * 64


def _goal(
    *,
    spec: FourTwosV5ObligationSpec = FOUR_TWOS_V5_EVEN_LABELS_SPEC,
    archive_digest: str = _digest("4"),
    **changes: object,
) -> LeanGoal:
    audit_module = spec.module_name + "Audit"
    command = ("lake", "env", "lean", audit_module.replace(".", "/") + ".lean")
    values: dict[str, object] = {
        "task_claim_digest": _digest("1"),
        "module_name": spec.module_name,
        "audit_module_name": audit_module,
        "theorem_name": spec.theorem_name,
        "expected_rendered_type": spec.expected_rendered_type,
        "source_path": spec.source_path,
        "audit_path": audit_module.replace(".", "/") + ".lean",
        "base_project_payload_digest": _digest("2"),
        "source_payload_digest": archive_digest,
        "toolchain_digest": _digest("3"),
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
        "wall_time_ms": 127,
        "stdout_digest": _digest("5"),
        "stdout_size_bytes": 12,
        "stderr_digest": _digest("6"),
        "stderr_size_bytes": 0,
        "diagnostic_digest": _digest("7"),
        "diagnostic_size_bytes": 44,
        "reported_theorem_types": (goal.expected_rendered_type,),
        "reported_axiom_surfaces": (("Classical.choice",),),
        "escape_hatches_absent": True,
        "escape_hatch_tokens": (),
    }
    values.update(changes)
    return LeanCheckObservation(**values)  # type: ignore[arg-type]


def _v5_goal(
    goal: LeanGoal,
    *,
    source_digest: str = _digest("8"),
) -> V5LeanGoal:
    return V5LeanGoal(
        goal_kind=V5_LEAN_LEAF_KIND,
        lean_goal=goal,
        candidate_source_payload_digest=source_digest,
        audit_source_payload_digest=sha256_digest(
            build_deterministic_lean_audit_source(
                module_name=goal.module_name,
                theorem_name=goal.theorem_name,
                expected_rendered_type=goal.expected_rendered_type,
            )
        ),
        root_source_path=V5_LEAN_ROOT_SOURCE_PATH,
        root_source_payload_digest=sha256_digest(build_v5_lean_root_source(goal)),
    )


def _child_state(stage: str, **changes: object) -> V5CampaignState:
    values: dict[str, object] = {
        "campaign_descriptor_digest": _digest("0"),
        "obligation_manifest_digest": FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest,
        "parent_state_digest": _digest("1"),
        "transition_action_digest": _digest("2"),
        "ordinal": 1,
        "stage": stage,
        "outcome": "advanced",
        "blocker": None,
    }
    values.update(changes)
    return V5CampaignState(**values)  # type: ignore[arg-type]


def _receipt(spec: FourTwosV5ObligationSpec, character: str) -> CheckedLeanModuleManifest:
    return CheckedLeanModuleManifest(
        obligation_spec_digest=spec.payload_digest,
        source_payload_digest=_digest(character),
        source_archive_payload_digest=_digest("1"),
        v5_goal_payload_digest=_digest("2"),
        lean_observation_payload_digest=_digest("3"),
        lean_check_result_digest=_digest("4"),
        toolchain_digest=_digest("5"),
        base_project_payload_digest=_digest("6"),
    )


class FourTwosV5ObligationWireTests(unittest.TestCase):
    def test_fixed_manifest_has_exact_order_targets_and_human_summaries(self) -> None:
        self.assertEqual(
            tuple(item.obligation_id for item in FOUR_TWOS_V5_OBLIGATION_SPECS),
            (
                "finite-handoff",
                "even-labels",
                "odd-labels",
                "even-differences",
                "odd-differences",
                "assembly",
            ),
        )
        self.assertEqual(
            tuple(item.ordinal for item in FOUR_TWOS_V5_OBLIGATION_SPECS),
            tuple(range(6)),
        )
        self.assertTrue(all(item.summary for item in FOUR_TWOS_V5_OBLIGATION_SPECS))
        self.assertEqual(
            tuple(item.branch for item in FOUR_TWOS_V5_LEAF_SPECS),
            ("labels", "labels", "differences", "differences"),
        )
        self.assertEqual(
            FOUR_TWOS_V5_FINITE_HANDOFF_SPEC.expected_rendered_type,
            "ProofGraphSpiderUniversal.FourTwosV5Goals.FiniteStatement",
        )
        self.assertEqual(
            FOUR_TWOS_V5_ASSEMBLY_SPEC.expected_rendered_type,
            "ProofGraphSpiderUniversal.EndToEndFourTwosGoal.Statement",
        )
        self.assertEqual(
            FOUR_TWOS_V5_EVEN_LABELS_SPEC.module_name,
            "ProofGraphSpiderUniversal.GeneratedFourTwosV5EvenLabels",
        )
        self.assertEqual(
            FOUR_TWOS_V5_EVEN_LABELS_SPEC.theorem_name,
            "ProofGraphSpiderUniversal.GeneratedFourTwosV5EvenLabels.fourTwos_v5_even_labels",
        )

    def test_specs_and_manifest_round_trip_as_canonical_bytes(self) -> None:
        records = (*FOUR_TWOS_V5_OBLIGATION_SPECS, FOUR_TWOS_V5_OBLIGATION_MANIFEST)
        for record in records:
            with self.subTest(record=type(record).__name__):
                payload = record.to_bytes()
                self.assertEqual(payload, canonical_json_bytes(record.to_dict()))
                decoder = type(record).from_bytes
                self.assertEqual(decoder(payload), record)
                self.assertEqual(record.payload_digest, sha256_digest(payload))

    def test_manifest_rejects_reordering_restatement_and_extra_fields(self) -> None:
        with self.assertRaises(EndToEndV5WireError):
            FourTwosV5ObligationManifest(
                ordered_leaves=tuple(reversed(FOUR_TWOS_V5_LEAF_SPECS))
            )
        with self.assertRaises(EndToEndV5WireError):
            FourTwosV5ObligationManifest(
                assembly=replace(
                    FOUR_TWOS_V5_ASSEMBLY_SPEC,
                    expected_rendered_type="True",
                )
            )
        value = FOUR_TWOS_V5_OBLIGATION_MANIFEST.to_dict()
        value["extension"] = "forbidden"
        with self.assertRaises(EndToEndV5WireError):
            FourTwosV5ObligationManifest.from_dict(value)

    def test_specs_reject_path_namespace_and_kind_drift(self) -> None:
        mutations = (
            {"source_path": "ProofGraphSpiderUniversal/Wrong.lean"},
            {"theorem_name": "ProofGraphSpiderUniversal.Other.theorem"},
            {"kind": "leaf", "branch": "finite"},
            {"ordinal": True},
        )
        for changes in mutations:
            with self.subTest(changes=changes), self.assertRaises(EndToEndV5WireError):
                replace(FOUR_TWOS_V5_EVEN_LABELS_SPEC, **changes)

    def test_noncanonical_manifest_bytes_fail_closed(self) -> None:
        pretty = json.dumps(
            FOUR_TWOS_V5_OBLIGATION_MANIFEST.to_dict(), indent=2, sort_keys=True
        ).encode()
        with self.assertRaises(EndToEndV5WireError):
            FourTwosV5ObligationManifest.from_bytes(pretty)


class CheckedLeanModuleManifestWireTests(unittest.TestCase):
    def test_receipt_binds_all_exact_replay_surfaces(self) -> None:
        source_digest = _digest("8")
        archive_digest = _digest("4")
        check_digest = _digest("9")
        goal = _goal(archive_digest=archive_digest)
        v5_goal = _v5_goal(goal, source_digest=source_digest)
        observation = _observation(goal)
        receipt = CheckedLeanModuleManifest(
            obligation_spec_digest=FOUR_TWOS_V5_EVEN_LABELS_SPEC.payload_digest,
            source_payload_digest=source_digest,
            source_archive_payload_digest=archive_digest,
            v5_goal_payload_digest=v5_goal.payload_digest,
            lean_observation_payload_digest=observation.payload_digest,
            lean_check_result_digest=check_digest,
            toolchain_digest=goal.toolchain_digest,
            base_project_payload_digest=goal.base_project_payload_digest,
        )
        receipt.require_for(
            spec=FOUR_TWOS_V5_EVEN_LABELS_SPEC,
            source_payload_digest=source_digest,
            source_archive_payload_digest=archive_digest,
            v5_goal=v5_goal,
            observation=observation,
            lean_check_result_digest=check_digest,
        )
        payload = receipt.to_bytes()
        self.assertEqual(CheckedLeanModuleManifest.from_bytes(payload), receipt)
        self.assertEqual(payload, canonical_json_bytes(receipt.to_dict()))

    def test_receipt_rejects_unknown_spec_and_cross_obligation_substitution(self) -> None:
        goal = _goal()
        v5_goal = _v5_goal(goal)
        observation = _observation(goal)
        with self.assertRaises(EndToEndV5WireError):
            CheckedLeanModuleManifest(
                obligation_spec_digest=_digest("a"),
                source_payload_digest=_digest("8"),
                source_archive_payload_digest=_digest("4"),
                v5_goal_payload_digest=v5_goal.payload_digest,
                lean_observation_payload_digest=observation.payload_digest,
                lean_check_result_digest=_digest("9"),
                toolchain_digest=goal.toolchain_digest,
                base_project_payload_digest=goal.base_project_payload_digest,
            )

        receipt = CheckedLeanModuleManifest(
            obligation_spec_digest=FOUR_TWOS_V5_EVEN_LABELS_SPEC.payload_digest,
            source_payload_digest=_digest("8"),
            source_archive_payload_digest=_digest("4"),
            v5_goal_payload_digest=v5_goal.payload_digest,
            lean_observation_payload_digest=observation.payload_digest,
            lean_check_result_digest=_digest("9"),
            toolchain_digest=goal.toolchain_digest,
            base_project_payload_digest=goal.base_project_payload_digest,
        )
        with self.assertRaises(EndToEndV5WireError):
            receipt.require_for(
                spec=FOUR_TWOS_V5_FINITE_HANDOFF_SPEC,
                source_payload_digest=_digest("8"),
                source_archive_payload_digest=_digest("4"),
                v5_goal=v5_goal,
                observation=observation,
                lean_check_result_digest=_digest("9"),
            )

    def test_receipt_rejects_wrong_archive_check_and_nonpassing_observation(self) -> None:
        goal = _goal()
        v5_goal = _v5_goal(goal)
        observation = _observation(goal)
        receipt = CheckedLeanModuleManifest(
            obligation_spec_digest=FOUR_TWOS_V5_EVEN_LABELS_SPEC.payload_digest,
            source_payload_digest=_digest("8"),
            source_archive_payload_digest=_digest("4"),
            v5_goal_payload_digest=v5_goal.payload_digest,
            lean_observation_payload_digest=observation.payload_digest,
            lean_check_result_digest=_digest("9"),
            toolchain_digest=goal.toolchain_digest,
            base_project_payload_digest=goal.base_project_payload_digest,
        )
        for changes in (
            {"source_archive_payload_digest": _digest("a")},
            {"lean_check_result_digest": _digest("b")},
        ):
            with self.subTest(changes=changes), self.assertRaises(EndToEndV5WireError):
                replace(receipt, **changes).require_for(
                    spec=FOUR_TWOS_V5_EVEN_LABELS_SPEC,
                    source_payload_digest=_digest("8"),
                    source_archive_payload_digest=_digest("4"),
                    v5_goal=v5_goal,
                    observation=observation,
                    lean_check_result_digest=_digest("9"),
                )

        failed = _observation(
            goal,
            result="compile_error",
            raw_exit_status="failed",
            raw_exit_code=1,
            reported_theorem_types=(),
            reported_axiom_surfaces=(),
        )
        failed_receipt = replace(
            receipt,
            lean_observation_payload_digest=failed.payload_digest,
        )
        with self.assertRaises(EndToEndV5WireError):
            failed_receipt.require_for(
                spec=FOUR_TWOS_V5_EVEN_LABELS_SPEC,
                source_payload_digest=_digest("8"),
                source_archive_payload_digest=_digest("4"),
                v5_goal=v5_goal,
                observation=failed,
                lean_check_result_digest=_digest("9"),
            )


class V5CampaignStateWireTests(unittest.TestCase):
    def test_genesis_is_exact_and_round_trips_canonically(self) -> None:
        state = V5CampaignState(
            campaign_descriptor_digest=_digest("0"),
            obligation_manifest_digest=FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest,
            ordinal=0,
            stage=V5_STAGE_FINITE_HANDOFF,
            outcome="pending",
            blocker=None,
            active_obligation_id=V5_OBLIGATION_FINITE_HANDOFF,
        )
        payload = state.to_bytes()
        self.assertEqual(V5CampaignState.from_bytes(payload), state)
        self.assertEqual(payload, canonical_json_bytes(state.to_dict()))
        self.assertEqual(state.payload_digest, sha256_digest(payload))

    def test_every_nonterminal_stage_has_a_closed_shape(self) -> None:
        receipts = tuple(_digest(character) for character in "abcde")
        label_roles = (_digest("3"), _digest("4"))
        difference_roles = (_digest("5"), _digest("6"))
        active_common = {
            "completed_receipt_digests": receipts[:1],
            "label_role_payload_digests": label_roles,
            "difference_role_payload_digests": difference_roles,
            "active_obligation_id": V5_OBLIGATION_EVEN_LABELS,
        }
        assembly_common = {
            "completed_receipt_digests": receipts,
            "label_role_payload_digests": label_roles,
            "difference_role_payload_digests": difference_roles,
            "active_obligation_id": V5_OBLIGATION_ASSEMBLY,
        }
        checked_assembly = {
            **assembly_common,
            "assembly_goal_payload_digest": _digest("7"),
            "assembly_source_payload_digest": _digest("8"),
            "assembly_source_archive_payload_digest": _digest("9"),
            "assembly_observation_payload_digest": _digest("a"),
            "assembly_check_result_digest": _digest("b"),
        }
        states = (
            _child_state(
                V5_STAGE_EXPLORE_LABELS,
                completed_receipt_digests=receipts[:1],
                label_role_payload_digests=label_roles[:1],
            ),
            _child_state(
                V5_STAGE_EXPLORE_DIFFERENCES,
                completed_receipt_digests=receipts[:1],
                label_role_payload_digests=label_roles,
                difference_role_payload_digests=difference_roles[:1],
            ),
            _child_state(V5_STAGE_FORMALIZE_OBLIGATION, **active_common),
            _child_state(
                V5_STAGE_CHECK_OBLIGATION,
                **active_common,
                active_goal_payload_digest=_digest("7"),
                active_source_payload_digest=_digest("8"),
                active_source_archive_payload_digest=_digest("9"),
            ),
            _child_state(
                V5_STAGE_REPAIR_OBLIGATION,
                **active_common,
                active_repair_round=1,
                active_goal_payload_digest=_digest("7"),
                active_source_payload_digest=_digest("8"),
                active_source_archive_payload_digest=_digest("9"),
                active_observation_payload_digest=_digest("a"),
                active_check_result_digest=_digest("b"),
                outcome="inconclusive",
                blocker="lean-compile-error",
            ),
            _child_state(V5_STAGE_FORMALIZE_ASSEMBLY, **assembly_common),
            _child_state(
                V5_STAGE_CHECK_ASSEMBLY,
                **assembly_common,
                assembly_goal_payload_digest=_digest("7"),
                assembly_source_payload_digest=_digest("8"),
                assembly_source_archive_payload_digest=_digest("9"),
            ),
            _child_state(
                V5_STAGE_REPAIR_ASSEMBLY,
                **checked_assembly,
                assembly_repair_round=1,
                outcome="inconclusive",
                blocker="lean-compile-error",
            ),
            _child_state(
                V5_STAGE_SKEPTIC,
                **checked_assembly,
                assembly_receipt_digest=_digest("c"),
            ),
            _child_state(
                V5_STAGE_AUDIT,
                **checked_assembly,
                assembly_receipt_digest=_digest("c"),
                skeptic_payload_digest=_digest("d"),
            ),
            _child_state(
                V5_STAGE_COMPLETE,
                **checked_assembly,
                assembly_receipt_digest=_digest("c"),
                skeptic_payload_digest=_digest("d"),
                audit_payload_digest=_digest("e"),
                outcome="succeeded",
            ),
            _child_state(
                V5_STAGE_STOPPED,
                completed_receipt_digests=receipts[:2],
                label_role_payload_digests=label_roles,
                difference_role_payload_digests=difference_roles,
                active_obligation_id="odd-labels",
                stop_subject_payload_digests=(_digest("f"),),
                outcome="stopped",
                blocker="budget-exhausted",
            ),
        )
        for state in states:
            with self.subTest(stage=state.stage):
                payload = state.to_bytes()
                self.assertEqual(V5CampaignState.from_bytes(payload), state)
                self.assertEqual(frozenset(state.to_dict()), V5CampaignState._FIELDS)

    def test_lineage_manifest_prefix_role_and_replay_invariants_fail_closed(self) -> None:
        receipts = tuple(_digest(character) for character in "abcde")
        roles = (_digest("3"), _digest("4"))
        invalid = (
            lambda: V5CampaignState(
                campaign_descriptor_digest=_digest("0"),
                obligation_manifest_digest=FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest,
                ordinal=0,
                stage=V5_STAGE_FINITE_HANDOFF,
                outcome="pending",
                blocker=None,
                parent_state_digest=_digest("1"),
                active_obligation_id=V5_OBLIGATION_FINITE_HANDOFF,
            ),
            lambda: _child_state(
                V5_STAGE_EXPLORE_LABELS,
                obligation_manifest_digest=_digest("f"),
                completed_receipt_digests=receipts[:1],
            ),
            lambda: _child_state(
                V5_STAGE_FORMALIZE_OBLIGATION,
                completed_receipt_digests=receipts[:1],
                label_role_payload_digests=roles,
                difference_role_payload_digests=roles,
                active_obligation_id="odd-labels",
            ),
            lambda: _child_state(
                V5_STAGE_FORMALIZE_OBLIGATION,
                completed_receipt_digests=receipts[:1],
                label_role_payload_digests=roles[:1],
                difference_role_payload_digests=roles,
                active_obligation_id=V5_OBLIGATION_EVEN_LABELS,
            ),
            lambda: _child_state(
                V5_STAGE_CHECK_OBLIGATION,
                completed_receipt_digests=receipts[:1],
                label_role_payload_digests=roles,
                difference_role_payload_digests=roles,
                active_obligation_id=V5_OBLIGATION_EVEN_LABELS,
                active_goal_payload_digest=_digest("7"),
                active_source_payload_digest=_digest("8"),
            ),
            lambda: _child_state(
                V5_STAGE_COMPLETE,
                completed_receipt_digests=receipts,
                label_role_payload_digests=roles,
                difference_role_payload_digests=roles,
                active_obligation_id=V5_OBLIGATION_ASSEMBLY,
                outcome="succeeded",
            ),
            lambda: _child_state(
                V5_STAGE_STOPPED,
                outcome="stopped",
                blocker="budget-exhausted",
            ),
        )
        for constructor in invalid:
            with self.subTest(constructor=constructor), self.assertRaises(EndToEndV5WireError):
                constructor()

    def test_state_rejects_duplicate_receipts_and_noncanonical_wire_shape(self) -> None:
        roles = (_digest("3"), _digest("4"))
        with self.assertRaises(EndToEndV5WireError):
            _child_state(
                V5_STAGE_FORMALIZE_OBLIGATION,
                completed_receipt_digests=(_digest("a"), _digest("a")),
                label_role_payload_digests=roles,
                difference_role_payload_digests=roles,
                active_obligation_id="odd-labels",
            )

        valid = _child_state(
            V5_STAGE_EXPLORE_LABELS,
            completed_receipt_digests=(_digest("a"),),
        )
        value = valid.to_dict()
        value["ordinal"] = True
        with self.assertRaises(EndToEndV5WireError):
            V5CampaignState.from_dict(value)
        value = valid.to_dict()
        value["extra"] = None
        with self.assertRaises(EndToEndV5WireError):
            V5CampaignState.from_dict(value)

    def test_resolved_receipts_must_match_every_position_in_the_prefix(self) -> None:
        receipts = tuple(
            _receipt(spec, character)
            for spec, character in zip(
                FOUR_TWOS_V5_PREASSEMBLY_SPECS, "abcde", strict=True
            )
        )
        roles = (_digest("7"), _digest("8"))
        state = _child_state(
            V5_STAGE_FORMALIZE_ASSEMBLY,
            completed_receipt_digests=tuple(item.payload_digest for item in receipts),
            label_role_payload_digests=roles,
            difference_role_payload_digests=roles,
            active_obligation_id=V5_OBLIGATION_ASSEMBLY,
        )
        state.require_receipt_prefix(receipts)
        with self.assertRaises(EndToEndV5WireError):
            state.require_receipt_prefix(
                (receipts[0], receipts[2], receipts[1], receipts[3], receipts[4])
            )

        assembly = _receipt(FOUR_TWOS_V5_ASSEMBLY_SPEC, "f")
        post_assembly = _child_state(
            V5_STAGE_SKEPTIC,
            completed_receipt_digests=tuple(item.payload_digest for item in receipts),
            label_role_payload_digests=roles,
            difference_role_payload_digests=roles,
            active_obligation_id=V5_OBLIGATION_ASSEMBLY,
            assembly_goal_payload_digest=_digest("9"),
            assembly_source_payload_digest=_digest("a"),
            assembly_source_archive_payload_digest=_digest("b"),
            assembly_observation_payload_digest=_digest("c"),
            assembly_check_result_digest=_digest("d"),
            assembly_receipt_digest=assembly.payload_digest,
        )
        post_assembly.require_receipt_prefix(receipts, assembly_receipt=assembly)
        with self.assertRaises(EndToEndV5WireError):
            post_assembly.require_receipt_prefix(receipts)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
