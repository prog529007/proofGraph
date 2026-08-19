from __future__ import annotations

import ast
from dataclasses import fields, is_dataclass, replace
import json
from pathlib import Path
import sqlite3
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_universal_round7 import (
    FAMILY_E,
    FAMILY_F,
    FAMILY_G,
    derive_alpha_zipper_witness,
    derive_complement_refresh_witness,
)
from proofgraph_spider_universal_round8 import (
    CHOSEN_SUCCESSOR_EXPRESSION,
    CHOSEN_SUCCESSOR_NAME,
    FAMILY_H,
    H_WITNESS_PROFILE,
    REMOVAL_FAMILY_ORDER,
    UNRESOLVED_SUCCESSOR_EXPLANATION,
    FiveArmProfile,
    FrontierObservation,
    RefreshHWitness,
    RoundEightFrontierSchemaError,
    TopFiveFrontierScope,
    classify_profile,
    default_topfive_frontier_scope,
    derive_refresh_h_witness,
    family_witness_from_bytes,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "proofgraph_spider_universal_round8" / "frontier.py"
RETAINED = (
    ROOT / "runtime" / "spider_universal_round8" / "topfive_frontier.scope.json"
)
ROUND7 = ROOT / "runtime" / "spider_universal_seventh_campaign"


def _walk(value: object):
    yield value
    if is_dataclass(value) and not isinstance(value, type):
        for field in fields(value):
            yield from _walk(getattr(value, field.name))
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from _walk(item)


def _tuple_item(
    values: tuple[object, ...], index: int, replacement: object
) -> tuple[object, ...]:
    changed = list(values)
    changed[index] = replacement
    return tuple(changed)


def _integer_paths(value: object, prefix: tuple[object, ...] = ()):
    if type(value) is int:
        yield prefix, value
    elif type(value) is dict:
        for key, item in value.items():
            yield from _integer_paths(item, prefix + (key,))
    elif type(value) is list:
        for index, item in enumerate(value):
            yield from _integer_paths(item, prefix + (index,))


def _set_path(value: object, path: tuple[object, ...], replacement: object) -> None:
    target = value
    for component in path[:-1]:
        target = target[component]  # type: ignore[index]
    target[path[-1]] = replacement  # type: ignore[index]


class RoundEightCanonicalScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = default_topfive_frontier_scope()

    def test_retained_output_is_exact_canonical_default(self) -> None:
        payload = RETAINED.read_bytes()
        self.assertEqual(payload, self.scope.to_bytes())
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        self.assertEqual(TopFiveFrontierScope.from_bytes(payload), self.scope)
        self.assertEqual(self.scope.payload_digest, sha256_digest(payload))

    def test_scope_is_hard_inert_and_contains_no_pending_source(self) -> None:
        self.assertFalse(self.scope.authority)
        self.assertIsNone(self.scope.claim_status)
        self.assertFalse(self.scope.core_records_created)
        self.assertFalse(self.scope.eligible_for_execution)
        self.assertFalse(self.scope.constrains_worker_output)
        self.assertTrue(self.scope.source_only_preapproval)
        self.assertEqual(self.scope.proofgraph_records(), ())
        self.assertEqual(self.scope.successor.name, CHOSEN_SUCCESSOR_NAME)
        self.assertEqual(
            self.scope.successor.set_expression, CHOSEN_SUCCESSOR_EXPRESSION
        )
        self.assertEqual(
            self.scope.successor.membership_decision_profile,
            "positive-removal-witnesses-only",
        )
        self.assertFalse(self.scope.successor.full_hub_zero_complement)
        self.assertTrue(self.scope.successor.not_universal_root)
        payload = self.scope.to_bytes().lower()
        self.assertNotIn(b"pending", payload)
        self.assertNotIn(b"anticipated", payload)
        self.assertNotIn(b"unhashed", payload)

    def test_scope_embeds_exact_reviewed_round7_scope(self) -> None:
        binding = self.scope.round7_frontier_binding
        retained = (ROOT / binding.frontier_sources[0].path).read_bytes()
        self.assertEqual(
            self.scope.inherited_round7_scope.to_bytes(),
            retained,
        )
        self.assertEqual(
            self.scope.inherited_round7_scope.payload_digest,
            binding.scope_payload_digest,
        )
        self.assertFalse(self.scope.inherited_round7_scope.authority)
        self.assertFalse(self.scope.inherited_round7_scope.eligible_for_execution)
        self.assertFalse(
            self.scope.inherited_round7_scope.constrains_worker_output
        )

    def test_scope_rejects_authority_status_and_semantic_mutations(self) -> None:
        mutations = (
            lambda wire: wire.__setitem__("authority", True),
            lambda wire: wire.__setitem__("claim_status", "proved"),
            lambda wire: wire.__setitem__("core_records_created", True),
            lambda wire: wire.__setitem__("eligible_for_execution", True),
            lambda wire: wire.__setitem__("constrains_worker_output", True),
            lambda wire: wire.__setitem__("source_only_preapproval", False),
            lambda wire: wire["successor"].__setitem__(
                "set_expression", "R"
            ),
            lambda wire: wire["successor"].__setitem__(
                "full_hub_zero_complement", True
            ),
            lambda wire: wire["successor"].__setitem__(
                "not_universal_root", False
            ),
            lambda wire: wire["h_family"]["base_arms"].__setitem__(0, 3),
            lambda wire: wire["h_family"].__setitem__(
                "new_contribution", "t >= 0"
            ),
            lambda wire: wire["round7_campaign_binding"].__setitem__(
                "ledger_record_set_digest", "sha256:" + "0" * 64
            ),
            lambda wire: wire["round7_frontier_binding"].__setitem__(
                "scope_payload_digest", "sha256:" + "0" * 64
            ),
            lambda wire: wire["inherited_round7_scope"].__setitem__(
                "authority", True
            ),
            lambda wire: wire["frozen_sources"][0].__setitem__(
                "size_bytes", 1
            ),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                wire = json.loads(self.scope.to_bytes())
                mutation(wire)
                with self.assertRaises(RoundEightFrontierSchemaError):
                    TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

    def test_scope_rejects_noncanonical_json_inexact_fields_and_order(self) -> None:
        payload = self.scope.to_bytes()
        for malformed in (
            payload + b"\n",
            payload[:-1] + b',"authority":false}',
            b'{"x":' + b"[" * 33 + b"0" + b"]" * 33 + b"}",
            b"[]",
            b"\xff",
        ):
            with self.subTest(length=len(malformed)):
                with self.assertRaises(RoundEightFrontierSchemaError):
                    TopFiveFrontierScope.from_bytes(malformed)

        wire = json.loads(payload)
        wire["unexpected"] = False
        with self.assertRaises(RoundEightFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

        for key in ("frozen_sources",):
            wire = json.loads(payload)
            wire[key].reverse()
            with self.assertRaises(RoundEightFrontierSchemaError):
                TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

        wire = json.loads(payload)
        wire["round7_frontier_binding"]["frontier_sources"].reverse()
        with self.assertRaises(RoundEightFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

    def test_recursive_int_vs_bool_and_post_init_mutations_fail(self) -> None:
        for field_name, index, invalid in (
            ("base_arms", 0, False),
            ("designated_path_indexes", 0, False),
            ("per_step_increments", 1, True),
        ):
            definition = self.scope.h_family
            changed = _tuple_item(getattr(definition, field_name), index, invalid)
            with self.subTest(field=field_name, path="constructor"):
                with self.assertRaises(RoundEightFrontierSchemaError):
                    replace(definition, **{field_name: changed})
            with self.subTest(field=field_name, path="nested-mutation"):
                scope = default_topfive_frontier_scope()
                object.__setattr__(scope.h_family, field_name, changed)
                with self.assertRaises(RoundEightFrontierSchemaError):
                    scope.to_bytes()

        for field_name, invalid in (
            ("snapshot_size_bytes", True),
            ("ledger_record_count", False),
            ("cas_object_count", True),
            ("route_index", False),
        ):
            binding = self.scope.round7_campaign_binding
            with self.subTest(field=field_name):
                with self.assertRaises(RoundEightFrontierSchemaError):
                    replace(binding, **{field_name: invalid})

        scope = default_topfive_frontier_scope()
        object.__setattr__(scope.inherited_round7_scope, "authority", True)
        with self.assertRaises(RoundEightFrontierSchemaError):
            scope.to_bytes()

    def test_every_scope_integer_rejects_equality_coercible_bool(self) -> None:
        wire = json.loads(self.scope.to_bytes())
        paths = tuple(_integer_paths(wire))
        self.assertGreater(len(paths), 80)
        for path, integer in paths:
            with self.subTest(path=path, integer=integer):
                changed = json.loads(self.scope.to_bytes())
                _set_path(changed, path, bool(integer))
                with self.assertRaises(RoundEightFrontierSchemaError):
                    TopFiveFrontierScope.from_bytes(canonical_json_bytes(changed))


class RoundEightSourceBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = default_topfive_frontier_scope()

    def test_round7_snapshot_replay_record_set_cas_and_routing_are_exact(self) -> None:
        binding = self.scope.round7_campaign_binding
        snapshot_bytes = (ROOT / binding.snapshot_path).read_bytes()
        self.assertEqual(len(snapshot_bytes), binding.snapshot_size_bytes)
        self.assertEqual(sha256_digest(snapshot_bytes), binding.snapshot_digest)
        self.assertEqual(
            snapshot_bytes, canonical_json_bytes(json.loads(snapshot_bytes))
        )
        snapshot = json.loads(snapshot_bytes)
        self.assertEqual(snapshot["campaign_id"], binding.campaign_id)
        self.assertEqual(snapshot["snapshot_profile"], binding.snapshot_profile)
        self.assertEqual(snapshot["replay_input_digest"], binding.replay_input_digest)
        self.assertEqual(
            snapshot["expected_cumulative_ledger_record_count"],
            binding.ledger_record_count,
        )
        self.assertEqual(
            snapshot["expected_cumulative_cas_object_count"],
            binding.cas_object_count,
        )
        self.assertEqual(
            snapshot["parent_routing_plan_digest"], binding.routing_plan_digest
        )
        self.assertEqual(
            snapshot["parent_routing_plan_artifact_digest"],
            binding.routing_plan_artifact_digest,
        )
        self.assertEqual(
            snapshot["research_transcript_digest"],
            binding.research_transcript_digest,
        )
        self.assertEqual(snapshot["root_observational_status"], "unresolved")
        self.assertFalse(snapshot["authority"])
        self.assertFalse(snapshot["routing_selection_authority"])
        self.assertEqual(snapshot["selected_route_indexes"], [4, 4, 4, 4])
        self.assertEqual(
            snapshot["selected_route_payload_digests"],
            [binding.route_payload_digest] * 4,
        )
        self.assertEqual(
            {row["route_selection_digest"] for row in snapshot["research_nodes"]},
            {binding.route_selection_digest},
        )

        connection = sqlite3.connect(
            f"file:{(ROUND7 / 'research.sqlite3').resolve()}?mode=ro", uri=True
        )
        try:
            rows = connection.execute(
                "SELECT record_kind, record_id FROM canonical_records "
                "ORDER BY record_kind, record_id"
            ).fetchall()
            retained = {
                record_id: bytes(payload)
                for record_id, payload in connection.execute(
                    "SELECT record_id, canonical_bytes FROM canonical_records "
                    "WHERE record_id IN (?, ?)",
                    (
                        binding.routing_plan_digest,
                        binding.routing_plan_artifact_digest,
                    ),
                ).fetchall()
            }
        finally:
            connection.close()
        self.assertEqual(len(rows), binding.ledger_record_count)
        record_set = canonical_json_bytes(
            {
                "records": [
                    {"kind": kind, "record_id": record_id}
                    for kind, record_id in rows
                ],
                "schema_version": 1,
                "set_profile": "proofgraph.research.parent-ledger-record-set/1",
            }
        )
        self.assertEqual(
            sha256_digest(record_set), binding.ledger_record_set_digest
        )
        objects = tuple(
            path
            for path in (
                ROUND7 / "content" / "v1" / "objects" / "sha256"
            ).glob("*/*")
            if path.is_file()
        )
        self.assertEqual(len(objects), binding.cas_object_count)
        self.assertEqual(
            set(retained),
            {binding.routing_plan_digest, binding.routing_plan_artifact_digest},
        )
        routing = json.loads(retained[binding.routing_plan_digest])
        route = routing["routes"][binding.route_index]
        self.assertEqual(route["route_type"], binding.route_type)
        self.assertEqual(
            sha256_digest(canonical_json_bytes(route)),
            binding.route_payload_digest,
        )
        self.assertEqual(
            route["source_binding_digest"], binding.source_binding_digest
        )
        source = next(
            item
            for item in routing["source_bindings"]
            if item["source_role"] == "five-arm-literature-verification"
        )
        self.assertEqual(
            sha256_digest(canonical_json_bytes(source)),
            binding.source_binding_digest,
        )
        self.assertEqual(
            source["research_submission_digest"],
            binding.source_submission_digest,
        )

    def test_round7_frontier_and_all_round8_sources_match_live_bytes(self) -> None:
        expected_round7_roles = (
            "round7-frontier-retained-scope",
            "round7-frontier-model-source",
            "round7-frontier-public-api-source",
            "round7-frontier-hostile-test-source",
        )
        self.assertEqual(
            tuple(
                item.role
                for item in self.scope.round7_frontier_binding.frontier_sources
            ),
            expected_round7_roles,
        )
        expected_round8_roles = (
            "H-paper-refresh-family",
            "alpha-word-sorting-formalization-report",
            "alpha-word-sorting-Lean-source",
            "alpha-word-sorting-Lean-audit",
            "G-complement-refresh-formalization-report",
            "G-complement-refresh-Lean-source",
            "G-complement-refresh-Lean-audit",
        )
        self.assertEqual(
            tuple(item.role for item in self.scope.frozen_sources),
            expected_round8_roles,
        )
        sources = (
            self.scope.round7_frontier_binding.frontier_sources
            + self.scope.frozen_sources
        )
        for item in sources:
            with self.subTest(role=item.role):
                payload = (ROOT / item.path).read_bytes()
                self.assertEqual(len(payload), item.size_bytes)
                self.assertEqual(sha256_digest(payload), item.payload_digest)

    def test_import_boundary_is_additive_and_authority_free(self) -> None:
        tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
        self.assertEqual(
            imported,
            {
                "__future__",
                "dataclasses",
                "json",
                "typing",
                "proofgraph.canonical",
                "proofgraph_spider_universal_round7",
            },
        )
        source = SOURCE.read_text(encoding="utf-8")
        for forbidden in (
            "proofgraph.models",
            "proofgraph.ledger",
            "proofgraph.runtime",
            "proofgraph.research",
            "AttemptEvent",
            "ClosureRecord",
            "ClaimStatus.PROVED",
            "worker_output_kind",
            "pending",
            "anticipated",
            "unhashed",
        ):
            self.assertNotIn(forbidden, source)


class RefreshHPositiveWitnessTests(unittest.TestCase):
    def test_exact_formula_boundaries_total_and_positive_r_scope(self) -> None:
        exact = {
            0: ((2, 4, 6, 8, 10), (2, 4, 6, 8, 10), 30, FAMILY_E),
            1: ((4, 5, 8, 10, 12), (4, 5, 8, 10, 12), 39, FAMILY_H),
            2: ((6, 6, 10, 12, 14), (6, 6, 10, 12, 14), 48, FAMILY_H),
            1000: (
                (2002, 1004, 2006, 2008, 2010),
                (1004, 2002, 2006, 2008, 2010),
                9030,
                FAMILY_H,
            ),
        }
        for t, (ordered, sorted_arms, total, canonical_family) in exact.items():
            with self.subTest(t=t):
                witness = derive_refresh_h_witness(t)
                self.assertEqual(witness.ordered_arms, ordered)
                self.assertEqual(witness.sorted_profile.arms, sorted_arms)
                self.assertEqual(witness.total, total)
                self.assertEqual(
                    witness.canonical_removal_family, canonical_family
                )
                self.assertTrue(witness.sorted_profile.in_r())
                self.assertFalse(witness.authority)
                self.assertIsNone(witness.claim_status)
                self.assertFalse(witness.core_records_created)
                self.assertFalse(witness.eligible_for_execution)
                self.assertFalse(witness.constrains_worker_output)
                self.assertEqual(witness.proofgraph_records(), ())

        for t in range(1001):
            witness = derive_refresh_h_witness(t)
            self.assertEqual(witness.total, 30 + 9 * t)
            self.assertTrue(witness.sorted_profile.in_r())

    def test_exact_wire_roundtrip_and_dispatch(self) -> None:
        witnesses = (
            derive_alpha_zipper_witness(FAMILY_F, (0, 4, 2)),
            derive_alpha_zipper_witness(FAMILY_E, (1, 3)),
            derive_complement_refresh_witness(7),
            derive_refresh_h_witness(0),
            derive_refresh_h_witness(17),
        )
        for witness in witnesses:
            with self.subTest(kind=type(witness).__name__):
                self.assertEqual(
                    family_witness_from_bytes(witness.to_bytes()), witness
                )

        unknown = json.loads(derive_refresh_h_witness(1).to_bytes())
        unknown["profile"] = "unknown-positive-witness/1"
        with self.assertRaises(RoundEightFrontierSchemaError):
            family_witness_from_bytes(canonical_json_bytes(unknown))
        with self.assertRaises(RoundEightFrontierSchemaError):
            family_witness_from_bytes(
                derive_refresh_h_witness(1).to_bytes() + b"\n"
            )

    def test_constructor_and_wire_reject_derived_field_mutations(self) -> None:
        witness = derive_refresh_h_witness(2)
        invalid_by_field = {
            "t": 3,
            "ordered_arms": (7, 6, 10, 12, 14),
            "total": 49,
            "sorted_profile": FiveArmProfile((2, 2, 3, 3, 4)),
            "canonical_removal_family": FAMILY_E,
            "family_id": FAMILY_G,
            "authority": True,
            "claim_status": "proved",
            "core_records_created": True,
            "eligible_for_execution": True,
            "constrains_worker_output": True,
            "profile": "wrong-profile/1",
        }
        for field_name, invalid in invalid_by_field.items():
            with self.subTest(field=field_name, boundary="constructor"):
                with self.assertRaises(RoundEightFrontierSchemaError):
                    replace(witness, **{field_name: invalid})
            with self.subTest(field=field_name, boundary="post-init-mutation"):
                mutated = replace(witness)
                object.__setattr__(mutated, field_name, invalid)
                with self.assertRaises(RoundEightFrontierSchemaError):
                    mutated.to_bytes()
                with self.assertRaises(RoundEightFrontierSchemaError):
                    classify_profile(witness.sorted_profile, (mutated,))

        wire_mutations = (
            lambda wire: wire.__setitem__("t", 3),
            lambda wire: wire["ordered_arms"].__setitem__(0, 7),
            lambda wire: wire.__setitem__("total", 49),
            lambda wire: wire["sorted_profile"]["arms"].__setitem__(0, 5),
            lambda wire: wire.__setitem__("canonical_removal_family", FAMILY_E),
            lambda wire: wire.__setitem__("authority", True),
            lambda wire: wire.__setitem__("eligible_for_execution", True),
        )
        for mutation in wire_mutations:
            wire = json.loads(witness.to_bytes())
            mutation(wire)
            with self.assertRaises(RoundEightFrontierSchemaError):
                family_witness_from_bytes(canonical_json_bytes(wire))

    def test_bool_int_subclasses_lists_and_incomplete_objects_fail(self) -> None:
        class IntSubclass(int):
            pass

        for malformed in (-1, True, False, 1.0, IntSubclass(1)):
            with self.subTest(value=repr(malformed)):
                with self.assertRaises(RoundEightFrontierSchemaError):
                    derive_refresh_h_witness(malformed)  # type: ignore[arg-type]

        witness = derive_refresh_h_witness(2)
        invalid_arms = _tuple_item(witness.ordered_arms, 0, False)
        with self.assertRaises(RoundEightFrontierSchemaError):
            replace(witness, ordered_arms=invalid_arms)
        with self.assertRaises(RoundEightFrontierSchemaError):
            replace(witness, ordered_arms=list(witness.ordered_arms))  # type: ignore[arg-type]

        forged = object.__new__(RefreshHWitness)
        for field in fields(witness):
            object.__setattr__(forged, field.name, getattr(witness, field.name))
        object.__setattr__(forged, "total", True)
        with self.assertRaises(RoundEightFrontierSchemaError):
            forged.to_bytes()
        with self.assertRaises(RoundEightFrontierSchemaError):
            classify_profile(witness.sorted_profile, (forged,))

        incomplete = object.__new__(RefreshHWitness)
        with self.assertRaises(RoundEightFrontierSchemaError):
            incomplete.to_bytes()
        with self.assertRaises(RoundEightFrontierSchemaError):
            classify_profile(witness.sorted_profile, (incomplete,))

        wire = json.loads(witness.to_bytes())
        wire["ordered_arms"][0] = False
        with self.assertRaises(RoundEightFrontierSchemaError):
            family_witness_from_bytes(canonical_json_bytes(wire))

    def test_every_h_witness_integer_rejects_equality_coercible_bool(self) -> None:
        witness = derive_refresh_h_witness(2)
        wire = json.loads(witness.to_bytes())
        paths = tuple(_integer_paths(wire))
        self.assertEqual(len(paths), 12)
        for path, integer in paths:
            with self.subTest(path=path, integer=integer):
                changed = json.loads(witness.to_bytes())
                _set_path(changed, path, bool(integer))
                with self.assertRaises(RoundEightFrontierSchemaError):
                    family_witness_from_bytes(canonical_json_bytes(changed))


class RoundEightSuccessorSemanticsTests(unittest.TestCase):
    def test_h0_is_exactly_normalized_to_e0_in_all_input_forms(self) -> None:
        h0 = derive_refresh_h_witness(0)
        e0 = derive_alpha_zipper_witness(FAMILY_E, ())
        self.assertEqual(h0.sorted_profile, e0.sorted_profile)
        from_h = classify_profile(h0.sorted_profile, (h0,))
        from_e = classify_profile(e0.sorted_profile, (e0,))
        from_both = classify_profile(e0.sorted_profile, (h0, e0, h0, e0))
        self.assertEqual(from_h.to_bytes(), from_e.to_bytes())
        self.assertEqual(from_h.to_bytes(), from_both.to_bytes())
        self.assertEqual(
            from_h.supplied_positive_removal_families, (FAMILY_E,)
        )
        self.assertEqual(
            from_h.supplied_positive_removal_witnesses, (e0,)
        )
        self.assertFalse(from_h.successor_membership)
        self.assertTrue(from_h.excluded_from_chosen_successor)

    def test_h_positive_witness_removes_but_formula_alone_is_not_inferred(self) -> None:
        for t in (1, 2, 17, 1000):
            witness = derive_refresh_h_witness(t)
            unresolved = classify_profile(witness.sorted_profile)
            self.assertEqual(
                unresolved.classification, "unresolved-relative-to-successor"
            )
            self.assertIsNone(unresolved.successor_membership)
            removed = classify_profile(witness.sorted_profile, (witness,))
            self.assertEqual(
                removed.supplied_positive_removal_families, (FAMILY_H,)
            )
            self.assertEqual(
                removed.supplied_positive_removal_witnesses, (witness,)
            )
            self.assertFalse(removed.successor_membership)
            self.assertEqual(
                FrontierObservation.from_bytes(removed.to_bytes()), removed
            )

    def test_no_positive_witness_is_unresolved_never_true(self) -> None:
        profile = FiveArmProfile((2, 2, 3, 3, 4))
        observation = classify_profile(profile)
        self.assertTrue(observation.in_r)
        self.assertEqual(
            observation.classification, "unresolved-relative-to-successor"
        )
        self.assertIsNone(observation.successor_membership)
        self.assertFalse(observation.excluded_from_chosen_successor)
        self.assertEqual(
            observation.interpretation, UNRESOLVED_SUCCESSOR_EXPLANATION
        )
        self.assertIn("not a proof", observation.interpretation)
        self.assertFalse(observation.authority)
        self.assertIsNone(observation.claim_status)
        self.assertFalse(observation.core_records_created)
        self.assertFalse(observation.eligible_for_execution)
        self.assertFalse(observation.constrains_worker_output)
        self.assertEqual(observation.proofgraph_records(), ())

    def test_round7_f_g_overlap_and_family_order_remain_canonical(self) -> None:
        f0 = derive_alpha_zipper_witness(FAMILY_F, ())
        g0 = derive_complement_refresh_witness(0)
        self.assertEqual(f0.sorted_profile, g0.sorted_profile)
        observation = classify_profile(f0.sorted_profile, (g0, f0, g0, f0))
        self.assertEqual(
            observation.supplied_positive_removal_families,
            (FAMILY_F, FAMILY_G),
        )
        self.assertEqual(
            tuple(
                witness.family_id
                for witness in observation.supplied_positive_removal_witnesses
            ),
            (FAMILY_F, FAMILY_G),
        )
        self.assertEqual(REMOVAL_FAMILY_ORDER, ("F", "E", "G", "H"))

    def test_outside_r_and_mismatched_inputs_fail_safely(self) -> None:
        outside = classify_profile(FiveArmProfile((2, 2, 2, 3, 5)))
        self.assertFalse(outside.in_r)
        self.assertFalse(outside.successor_membership)
        self.assertTrue(outside.excluded_from_chosen_successor)
        profile = FiveArmProfile((2, 2, 3, 3, 4))
        with self.assertRaises(RoundEightFrontierSchemaError):
            classify_profile(profile, (derive_refresh_h_witness(1),))
        with self.assertRaises(RoundEightFrontierSchemaError):
            classify_profile(profile, [])  # type: ignore[arg-type]
        with self.assertRaises(RoundEightFrontierSchemaError):
            classify_profile(profile, (object(),))  # type: ignore[arg-type]

    def test_observation_rederives_nested_witnesses_and_every_field(self) -> None:
        witness = derive_refresh_h_witness(2)
        observation = classify_profile(witness.sorted_profile, (witness,))
        invalid_by_field = {
            "profile": FiveArmProfile((2, 2, 3, 3, 4)),
            "in_r0": 1,
            "walecki_family": "A",
            "in_r": "yes",
            "supplied_positive_removal_families": [FAMILY_H],
            "supplied_positive_removal_witnesses": [witness],
            "classification": object(),
            "excluded_from_chosen_successor": 0,
            "successor_membership": True,
            "interpretation": object(),
        }
        for construction in ("post-init-mutation", "object-new"):
            for field_name, invalid in invalid_by_field.items():
                with self.subTest(construction=construction, field=field_name):
                    if construction == "post-init-mutation":
                        candidate = replace(observation)
                    else:
                        candidate = object.__new__(FrontierObservation)
                        for field in fields(observation):
                            object.__setattr__(
                                candidate,
                                field.name,
                                getattr(observation, field.name),
                            )
                    object.__setattr__(candidate, field_name, invalid)
                    with self.assertRaises(RoundEightFrontierSchemaError):
                        candidate.to_dict()
                    with self.assertRaises(RoundEightFrontierSchemaError):
                        candidate.to_bytes()

        nested = replace(observation)
        object.__setattr__(
            nested.supplied_positive_removal_witnesses[0], "total", 49
        )
        with self.assertRaises(RoundEightFrontierSchemaError):
            nested.to_bytes()

        incomplete = object.__new__(FrontierObservation)
        with self.assertRaises(RoundEightFrontierSchemaError):
            incomplete.to_bytes()

        for inherited in (
            derive_alpha_zipper_witness(FAMILY_F, (0, 4)),
            derive_complement_refresh_witness(3),
        ):
            target = inherited.sorted_profile
            mutated = replace(inherited)
            object.__setattr__(mutated, "sorted_profile", witness.sorted_profile)
            with self.subTest(inherited=type(inherited).__name__):
                with self.assertRaises(RoundEightFrontierSchemaError):
                    classify_profile(target, (mutated,))

    def test_removed_wire_requires_full_exact_positive_witness(self) -> None:
        witness = derive_refresh_h_witness(2)
        observation = classify_profile(witness.sorted_profile, (witness,))
        mutations = (
            lambda wire: wire.__setitem__(
                "supplied_positive_removal_witnesses", []
            ),
            lambda wire: wire.__setitem__(
                "supplied_positive_removal_families", [FAMILY_E]
            ),
            lambda wire: wire["supplied_positive_removal_witnesses"][0][
                "sorted_profile"
            ].__setitem__("arms", [2, 2, 3, 3, 4]),
            lambda wire: wire.__setitem__("successor_membership", None),
            lambda wire: wire.__setitem__(
                "classification", "unresolved-relative-to-successor"
            ),
        )
        for mutation in mutations:
            wire = json.loads(observation.to_bytes())
            mutation(wire)
            with self.assertRaises(RoundEightFrontierSchemaError):
                FrontierObservation.from_bytes(canonical_json_bytes(wire))

    def test_no_embedded_core_record_or_promotable_authority(self) -> None:
        values = (
            default_topfive_frontier_scope(),
            derive_refresh_h_witness(0),
            derive_refresh_h_witness(9),
            classify_profile(FiveArmProfile((2, 2, 3, 3, 4))),
            classify_profile(
                derive_refresh_h_witness(3).sorted_profile,
                (derive_refresh_h_witness(3),),
            ),
        )
        forbidden_type_names = {
            "Claim",
            "ClaimStatus",
            "ClosureRecord",
            "EvidenceEdge",
            "Attempt",
            "AttemptEvent",
        }
        for value in values:
            self.assertFalse(
                any(
                    type(item).__name__ in forbidden_type_names
                    for item in _walk(value)
                )
            )
            self.assertFalse(value.authority)
            self.assertIsNone(value.claim_status)
            self.assertFalse(value.core_records_created)
            self.assertFalse(value.eligible_for_execution)
            self.assertFalse(value.constrains_worker_output)
            self.assertEqual(value.proofgraph_records(), ())


if __name__ == "__main__":
    unittest.main()
