from __future__ import annotations

import ast
from dataclasses import fields, is_dataclass, replace
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_universal_round7 import (
    ALPHA_WITNESS_PROFILE,
    CHOSEN_SUCCESSOR_EXPRESSION,
    CHOSEN_SUCCESSOR_NAME,
    FAMILY_E,
    FAMILY_F,
    FAMILY_G,
    REFRESH_WITNESS_PROFILE,
    UNRESOLVED_SUCCESSOR_EXPLANATION,
    AlphaZipperWitness,
    ComplementRefreshWitness,
    FiveArmProfile,
    FrontierObservation,
    RoundSevenFrontierSchemaError,
    TopFiveFrontierScope,
    classify_profile,
    default_topfive_frontier_scope,
    derive_alpha_zipper_witness,
    derive_complement_refresh_witness,
    family_witness_from_bytes,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "proofgraph_spider_universal_round7" / "frontier.py"
RETAINED = ROOT / "runtime" / "spider_universal_round7" / "topfive_frontier.scope.json"
ROUND6 = ROOT / "runtime" / "spider_universal_sixth_campaign"


def _walk(value: object):
    yield value
    if is_dataclass(value) and not isinstance(value, type):
        for field in fields(value):
            yield from _walk(getattr(value, field.name))
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from _walk(item)


def _cas_path(digest: str) -> Path:
    value = digest.removeprefix("sha256:")
    return ROUND6 / "content" / "v1" / "objects" / "sha256" / value[:2] / value[2:]


def _tuple_item(values: tuple[object, ...], index: int, replacement: object) -> tuple[object, ...]:
    changed = list(values)
    changed[index] = replacement
    return tuple(changed)


class RoundSevenCanonicalScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = default_topfive_frontier_scope()

    def test_retained_output_is_exact_canonical_default(self) -> None:
        payload = RETAINED.read_bytes()
        self.assertEqual(payload, self.scope.to_bytes())
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        self.assertEqual(TopFiveFrontierScope.from_bytes(payload), self.scope)
        self.assertEqual(self.scope.payload_digest, sha256_digest(payload))

    def test_scope_is_hard_inert_and_is_not_a_worker_contract(self) -> None:
        self.assertFalse(self.scope.authority)
        self.assertIsNone(self.scope.claim_status)
        self.assertFalse(self.scope.core_records_created)
        self.assertFalse(self.scope.eligible_for_execution)
        self.assertFalse(self.scope.constrains_worker_output)
        self.assertTrue(self.scope.source_only_preapproval)
        self.assertEqual(self.scope.proofgraph_records(), ())
        self.assertEqual(self.scope.successor.name, CHOSEN_SUCCESSOR_NAME)
        self.assertEqual(self.scope.successor.set_expression, CHOSEN_SUCCESSOR_EXPRESSION)
        self.assertIn("sufficient route", self.scope.successor.route_strength)
        self.assertFalse(self.scope.successor.full_hub_zero_complement)
        self.assertTrue(self.scope.successor.not_universal_root)
        self.assertEqual(
            self.scope.successor.membership_decision_profile,
            "positive-removal-witnesses-only",
        )
        self.assertEqual(
            self.scope.successor.unresolved_without_positive_witness,
            UNRESOLVED_SUCCESSOR_EXPLANATION,
        )

    def test_scope_rejects_authority_execution_status_and_semantic_mutations(self) -> None:
        mutations = (
            lambda wire: wire.__setitem__("authority", True),
            lambda wire: wire.__setitem__("claim_status", "proved"),
            lambda wire: wire.__setitem__("core_records_created", True),
            lambda wire: wire.__setitem__("eligible_for_execution", True),
            lambda wire: wire.__setitem__("constrains_worker_output", True),
            lambda wire: wire.__setitem__("source_only_preapproval", False),
            lambda wire: wire["successor"].__setitem__("full_hub_zero_complement", True),
            lambda wire: wire["successor"].__setitem__("not_universal_root", False),
            lambda wire: wire["successor"].__setitem__("set_expression", "R"),
            lambda wire: wire["residual"]["r0_predicates"].__setitem__(0, "a2 >= 2"),
            lambda wire: wire["residual"]["walecki_families"].pop(),
            lambda wire: wire["alpha_families"][0]["base_delta"].__setitem__(0, 1),
            lambda wire: wire["alpha_families"][1]["base_seams"].__setitem__(0, 12),
            lambda wire: wire["complement_refresh_family"].__setitem__(
                "formula", "G_t = every profile"
            ),
            lambda wire: wire["round6_binding"].__setitem__(
                "ledger_record_set_digest", "sha256:" + "0" * 64
            ),
            lambda wire: wire["frozen_sources"][0].__setitem__("size_bytes", 1),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                wire = json.loads(self.scope.to_bytes())
                mutation(wire)
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

    def test_scope_rejects_order_changes_extra_fields_and_noncanonical_json(self) -> None:
        payload = self.scope.to_bytes()
        with self.assertRaises(RoundSevenFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(payload + b"\n")

        wire = json.loads(payload)
        wire["unexpected"] = False
        with self.assertRaises(RoundSevenFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

        wire = json.loads(payload)
        wire["alpha_families"].reverse()
        with self.assertRaises(RoundSevenFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

        wire = json.loads(payload)
        wire["frozen_sources"].reverse()
        with self.assertRaises(RoundSevenFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

        duplicate = payload[:-1] + b',"authority":false}'
        with self.assertRaises(RoundSevenFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(duplicate)

        too_deep = b'{"x":' + b"[" * 33 + b"0" + b"]" * 33 + b"}"
        with self.assertRaisesRegex(RoundSevenFrontierSchemaError, "nesting-depth"):
            TopFiveFrontierScope.from_bytes(too_deep)

        with self.assertRaises(RoundSevenFrontierSchemaError):
            replace(self.scope, frozen_sources=list(self.scope.frozen_sources))  # type: ignore[arg-type]

    def test_recursive_exact_types_reject_bool_for_every_nested_integer_tuple(self) -> None:
        definition_cases = (
            (0, "base_arms", 0, False),
            (0, "base_seams", 0, True),
            (0, "base_delta", 1, False),
            (0, "generator_domain", 0, False),
            (1, "base_arms", 0, False),
            (1, "base_seams", 0, True),
            (1, "base_delta", 0, False),
            (1, "generator_domain", 1, True),
        )
        for family_index, field_name, item_index, replacement in definition_cases:
            with self.subTest(kind="alpha", field=field_name, family=family_index):
                definition = self.scope.alpha_families[family_index]
                invalid = _tuple_item(
                    getattr(definition, field_name), item_index, replacement
                )
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    replace(definition, **{field_name: invalid})

                scope = default_topfive_frontier_scope()
                nested = scope.alpha_families[family_index]
                object.__setattr__(nested, field_name, invalid)
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    scope.to_bytes()

        refresh_cases = (
            ("base_arms", 0, False),
            ("designated_path_indexes", 0, False),
            ("per_step_increments", 4, True),
        )
        for field_name, item_index, replacement in refresh_cases:
            with self.subTest(kind="refresh", field=field_name):
                definition = self.scope.complement_refresh_family
                invalid = _tuple_item(
                    getattr(definition, field_name), item_index, replacement
                )
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    replace(definition, **{field_name: invalid})

                scope = default_topfive_frontier_scope()
                nested = scope.complement_refresh_family
                object.__setattr__(nested, field_name, invalid)
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    scope.to_bytes()

        wire = json.loads(self.scope.to_bytes())
        wire["alpha_families"][0]["base_delta"][1] = False
        with self.assertRaises(RoundSevenFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

        wire = json.loads(self.scope.to_bytes())
        wire["complement_refresh_family"]["per_step_increments"][4] = True
        with self.assertRaises(RoundSevenFrontierSchemaError):
            TopFiveFrontierScope.from_bytes(canonical_json_bytes(wire))

    def test_every_public_canonical_value_decodes_its_own_emitted_bytes(self) -> None:
        f = derive_alpha_zipper_witness(FAMILY_F, (0, 4))
        e = derive_alpha_zipper_witness(FAMILY_E, (1, 3))
        g = derive_complement_refresh_witness(2)
        values_and_decoders = (
            (FiveArmProfile((2, 2, 3, 3, 4)), FiveArmProfile.from_bytes),
            (self.scope, TopFiveFrontierScope.from_bytes),
            (f, family_witness_from_bytes),
            (e, family_witness_from_bytes),
            (g, family_witness_from_bytes),
            (
                classify_profile(FiveArmProfile((2, 2, 3, 3, 4))),
                FrontierObservation.from_bytes,
            ),
            (classify_profile(f.sorted_profile, (f,)), FrontierObservation.from_bytes),
            (classify_profile(e.sorted_profile, (e,)), FrontierObservation.from_bytes),
            (classify_profile(g.sorted_profile, (g,)), FrontierObservation.from_bytes),
        )
        for value, decoder in values_and_decoders:
            with self.subTest(kind=type(value).__name__):
                self.assertEqual(decoder(value.to_bytes()), value)


class RoundSevenSourceBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = default_topfive_frontier_scope()

    def test_round6_snapshot_replay_record_set_and_routing_are_exact(self) -> None:
        binding = self.scope.round6_binding
        snapshot_bytes = (ROOT / binding.snapshot_path).read_bytes()
        self.assertEqual(len(snapshot_bytes), binding.snapshot_size_bytes)
        self.assertEqual(sha256_digest(snapshot_bytes), binding.snapshot_digest)
        self.assertEqual(snapshot_bytes, canonical_json_bytes(json.loads(snapshot_bytes)))
        snapshot = json.loads(snapshot_bytes)
        self.assertEqual(snapshot["replay_input_digest"], binding.replay_input_digest)
        self.assertEqual(snapshot["expected_cumulative_ledger_record_count"], 224)
        self.assertEqual(snapshot["expected_cumulative_cas_object_count"], 92)
        self.assertEqual(snapshot["parent_routing_plan_digest"], binding.routing_plan_digest)
        self.assertEqual(snapshot["selected_route_indexes"][:4], [4, 4, 4, 4])
        self.assertEqual(snapshot["selected_route_payload_digests"][:4], [binding.route_payload_digest] * 4)
        self.assertFalse(snapshot["authority"])
        self.assertFalse(snapshot["routing_selection_authority"])

        connection = sqlite3.connect(f"file:{ROUND6 / 'research.sqlite3'}?mode=ro", uri=True)
        try:
            rows = connection.execute(
                "SELECT record_kind, record_id FROM canonical_records ORDER BY record_kind, record_id"
            ).fetchall()
            retained_records = {
                record_id: bytes(payload)
                for record_id, payload in connection.execute(
                    "SELECT record_id, canonical_bytes FROM canonical_records "
                    "WHERE record_id IN (?, ?)",
                    (binding.replay_input_digest, binding.routing_plan_digest),
                ).fetchall()
            }
        finally:
            connection.close()
        self.assertEqual(len(rows), binding.ledger_record_count)
        record_set = canonical_json_bytes(
            {
                "records": [
                    {"kind": kind, "record_id": record_id} for kind, record_id in rows
                ],
                "schema_version": 1,
                "set_profile": "proofgraph.research.parent-ledger-record-set/1",
            }
        )
        self.assertEqual(sha256_digest(record_set), binding.ledger_record_set_digest)

        objects = tuple(
            path
            for path in (ROUND6 / "content" / "v1" / "objects" / "sha256").glob("*/*")
            if path.is_file()
        )
        self.assertEqual(len(objects), binding.cas_object_count)
        self.assertEqual(set(retained_records), {binding.replay_input_digest, binding.routing_plan_digest})
        for digest, payload in retained_records.items():
            self.assertEqual(sha256_digest(payload), digest)
            self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        self.assertEqual(
            _cas_path(binding.routing_plan_digest).read_bytes(),
            retained_records[binding.routing_plan_digest],
        )

        routing = json.loads(retained_records[binding.routing_plan_digest])
        route = routing["routes"][binding.route_index]
        self.assertEqual(route["route_type"], binding.route_type)
        self.assertEqual(sha256_digest(canonical_json_bytes(route)), binding.route_payload_digest)
        self.assertEqual(route["source_binding_digest"], binding.source_binding_digest)
        source_binding = next(
            item
            for item in routing["source_bindings"]
            if item["source_role"] == "five-arm-literature-verification"
        )
        self.assertEqual(
            sha256_digest(canonical_json_bytes(source_binding)), binding.source_binding_digest
        )
        self.assertEqual(
            source_binding["research_submission_digest"], binding.source_submission_digest
        )
        route_selection = {
            "authority": False,
            "parent_routing_plan_digest": binding.routing_plan_digest,
            "parent_snapshot_digest": snapshot["parent_snapshot_digest"],
            "route_index": binding.route_index,
            "route_payload_digest": binding.route_payload_digest,
            "route_selection_profile": "proofgraph.spiders.universal.round6.exact-route-selection/1",
            "route_type": binding.route_type,
            "routing_parent_snapshot_digest": binding.routing_parent_snapshot_digest,
            "schema_version": 1,
            "source_binding_digest": binding.source_binding_digest,
        }
        self.assertEqual(
            sha256_digest(canonical_json_bytes(route_selection)),
            binding.route_selection_digest,
        )

    def test_every_frozen_report_and_lean_source_matches_live_bytes(self) -> None:
        expected_roles = (
            "F-paper-recurrence",
            "E-paper-family",
            "G-paper-complement-refresh",
            "TopFive-soundness-Lean-source",
            "TopFive-soundness-Lean-audit",
            "F-zipper-Lean-source",
            "F-zipper-Lean-audit",
            "all-low-alpha-generators-formalization-report",
            "all-low-alpha-generators-Lean-source",
            "all-low-alpha-generators-Lean-audit",
        )
        self.assertEqual(tuple(item.role for item in self.scope.frozen_sources), expected_roles)
        for item in self.scope.frozen_sources:
            with self.subTest(role=item.role):
                payload = (ROOT / item.path).read_bytes()
                self.assertEqual(len(payload), item.size_bytes)
                self.assertEqual(sha256_digest(payload), item.payload_digest)

    def test_model_import_boundary_has_no_core_records_runtime_or_research(self) -> None:
        tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
        self.assertEqual(
            imported,
            {"__future__", "dataclasses", "json", "typing", "proofgraph.canonical"},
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
        ):
            self.assertNotIn(forbidden, source)


class ResidualPredicateTests(unittest.TestCase):
    def test_profile_wire_and_sorted_minimum_two_scope_are_strict(self) -> None:
        profile = FiveArmProfile((2, 2, 3, 3, 4))
        self.assertEqual(FiveArmProfile.from_bytes(profile.to_bytes()), profile)
        for malformed in (
            (1, 2, 3, 4, 5),
            (2, 3, 2, 4, 5),
            (2, 3, 4, 5),
            (True, 2, 3, 4, 5),
            [2, 2, 3, 3, 4],
        ):
            with self.subTest(malformed=malformed):
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    FiveArmProfile(malformed)  # type: ignore[arg-type]

    def test_r0_boundaries_and_all_five_walecki_families_are_exact(self) -> None:
        self.assertTrue(FiveArmProfile((2, 2, 3, 3, 4)).in_r())
        self.assertFalse(FiveArmProfile((2, 2, 2, 4, 5)).in_r0())
        self.assertFalse(FiveArmProfile((2, 3, 3, 3, 3)).in_r0())
        self.assertEqual(FiveArmProfile((3, 5, 5, 5, 5)).walecki_family(), "A")
        self.assertEqual(FiveArmProfile((2, 3, 3, 6, 9)).walecki_family(), "B")
        self.assertEqual(FiveArmProfile((3, 3, 5, 6, 9)).walecki_family(), "C")
        self.assertEqual(FiveArmProfile((2, 3, 3, 6, 12)).walecki_family(), "D")
        self.assertEqual(FiveArmProfile((3, 5, 6, 9, 9)).walecki_family(), "E")
        self.assertIsNone(FiveArmProfile((2, 3, 3, 3, 3)).walecki_family())
        for arms in (
            (3, 5, 5, 5, 5),
            (2, 3, 3, 6, 9),
            (3, 3, 5, 6, 9),
            (2, 3, 3, 6, 12),
            (3, 5, 6, 9, 9),
        ):
            self.assertFalse(FiveArmProfile(arms).in_r())


class PositiveFamilyWitnessTests(unittest.TestCase):
    def test_f_and_e_exact_bases_updates_and_delta_invariants(self) -> None:
        f = derive_alpha_zipper_witness(FAMILY_F, ())
        e = derive_alpha_zipper_witness(FAMILY_E, ())
        self.assertEqual(
            (f.ordered_arms, f.seams, f.delta, f.cut),
            ((2, 4, 6, 8, 11), (15, 13, 12, 14, 11), (2, 0, 0, 6, 3), 15),
        )
        self.assertEqual(
            (e.ordered_arms, e.seams, e.delta, e.cut),
            ((2, 4, 6, 8, 10), (13, 11, 15, 14, 12), (-2, -4, 6, 6, 4), 15),
        )
        self.assertEqual(
            derive_alpha_zipper_witness(FAMILY_F, (4,)).ordered_arms,
            (2, 4, 6, 8, 33),
        )
        self.assertEqual(
            derive_alpha_zipper_witness(FAMILY_E, (1,)).ordered_arms,
            (2, 26, 6, 8, 10),
        )
        forward = derive_alpha_zipper_witness(FAMILY_F, (0, 4))
        reverse = derive_alpha_zipper_witness(FAMILY_F, (4, 0))
        self.assertEqual(
            (forward.ordered_arms, forward.cut, forward.seams),
            ((32, 4, 6, 8, 63), 56, (41, 54, 53, 55, 26)),
        )
        self.assertEqual(reverse.ordered_arms, (54, 4, 6, 8, 33))
        self.assertNotEqual(forward.ordered_arms, reverse.ordered_arms)

        for family, expected_delta in ((FAMILY_F, (2, 0, 0, 6, 3)), (FAMILY_E, (-2, -4, 6, 6, 4))):
            for depth in range(5):
                for word in itertools.product(range(5), repeat=depth):
                    witness = derive_alpha_zipper_witness(family, word)
                    self.assertEqual(witness.delta, expected_delta)
                    self.assertTrue(witness.sorted_profile.in_r())
                    self.assertFalse(witness.authority)
                    self.assertIsNone(witness.claim_status)
                    self.assertFalse(witness.core_records_created)
                    self.assertFalse(witness.eligible_for_execution)
                    self.assertFalse(witness.constrains_worker_output)
                    self.assertEqual(witness.proofgraph_records(), ())

        for malformed in ((5,), (-1,), (True,), [0], (0,) * 4097):
            with self.subTest(malformed_type=type(malformed), malformed_length=len(malformed)):
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    derive_alpha_zipper_witness(FAMILY_F, malformed)  # type: ignore[arg-type]

    def test_g_formula_boundaries_and_positive_scope(self) -> None:
        exact = {
            0: ((2, 4, 6, 8, 11), 31),
            1: ((4, 6, 8, 10, 12), 40),
            2: ((6, 8, 10, 12, 13), 49),
            100: ((202, 204, 206, 208, 111), 931),
        }
        for t, (ordered, total) in exact.items():
            witness = derive_complement_refresh_witness(t)
            self.assertEqual(witness.ordered_arms, ordered)
            self.assertEqual(witness.total, total)
            self.assertEqual(witness.sorted_profile.arms, tuple(sorted(ordered)))
            self.assertTrue(witness.sorted_profile.in_r())
            self.assertEqual(witness.proofgraph_records(), ())
        for malformed in (-1, True, 1.0):
            with self.assertRaises(RoundSevenFrontierSchemaError):
                derive_complement_refresh_witness(malformed)  # type: ignore[arg-type]

    def test_witness_roundtrip_dispatch_and_derived_field_mutations_fail(self) -> None:
        witnesses = (
            derive_alpha_zipper_witness(FAMILY_F, (0, 4, 2)),
            derive_alpha_zipper_witness(FAMILY_E, (4, 1, 3)),
            derive_complement_refresh_witness(17),
        )
        for witness in witnesses:
            with self.subTest(profile=witness.profile):
                self.assertEqual(family_witness_from_bytes(witness.to_bytes()), witness)

        alpha = json.loads(witnesses[0].to_bytes())
        alpha_mutations = (
            lambda wire: wire["ordered_arms"].__setitem__(0, wire["ordered_arms"][0] + 1),
            lambda wire: wire["seams"].__setitem__(1, wire["seams"][1] + 1),
            lambda wire: wire["delta"].__setitem__(2, wire["delta"][2] + 1),
            lambda wire: wire.__setitem__("cut", wire["cut"] + 1),
            lambda wire: wire.__setitem__("family_id", FAMILY_E),
            lambda wire: wire.__setitem__("authority", True),
            lambda wire: wire.__setitem__("claim_status", "proved"),
            lambda wire: wire.__setitem__("eligible_for_execution", True),
            lambda wire: wire.__setitem__("constrains_worker_output", True),
        )
        for mutation in alpha_mutations:
            wire = json.loads(witnesses[0].to_bytes())
            mutation(wire)
            with self.assertRaises(RoundSevenFrontierSchemaError):
                family_witness_from_bytes(canonical_json_bytes(wire))

        refresh = json.loads(witnesses[2].to_bytes())
        for key, value in (
            ("total", refresh["total"] + 1),
            ("t", refresh["t"] + 1),
            ("family_id", FAMILY_F),
            ("profile", ALPHA_WITNESS_PROFILE),
            ("eligible_for_execution", True),
            ("constrains_worker_output", True),
        ):
            wire = dict(refresh)
            wire[key] = value
            with self.assertRaises(RoundSevenFrontierSchemaError):
                family_witness_from_bytes(canonical_json_bytes(wire))

        unknown = dict(refresh)
        unknown["profile"] = "attacker-positive-witness/1"
        with self.assertRaises(RoundSevenFrontierSchemaError):
            family_witness_from_bytes(canonical_json_bytes(unknown))
        with self.assertRaises(RoundSevenFrontierSchemaError):
            family_witness_from_bytes(witnesses[2].to_bytes() + b"\n")

    def test_witness_constructors_and_classification_rederive_every_invariant(self) -> None:
        class StringSubclass(str):
            pass

        with self.assertRaises(RoundSevenFrontierSchemaError):
            derive_alpha_zipper_witness(StringSubclass(FAMILY_F), ())  # type: ignore[arg-type]

        target = FiveArmProfile((2, 2, 3, 3, 4))
        originals = (
            derive_alpha_zipper_witness(FAMILY_F, (0, 4)),
            derive_complement_refresh_witness(3),
        )
        for original in originals:
            with self.subTest(kind=type(original).__name__, path="constructor"):
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    replace(original, authority=True)

            with self.subTest(kind=type(original).__name__, path="post-init-mutation"):
                mutated = replace(original)
                object.__setattr__(mutated, "sorted_profile", target)
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    mutated.__post_init__()
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    mutated.to_bytes()
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    classify_profile(target, (mutated,))

            with self.subTest(kind=type(original).__name__, path="object-new-forgery"):
                forged = object.__new__(type(original))
                for field in fields(original):
                    object.__setattr__(forged, field.name, getattr(original, field.name))
                object.__setattr__(forged, "sorted_profile", target)
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    forged.__post_init__()
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    classify_profile(target, (forged,))

            with self.subTest(kind=type(original).__name__, path="incomplete-object-new"):
                incomplete = object.__new__(type(original))
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    classify_profile(target, (incomplete,))

    def test_witness_nested_integer_tuples_are_exact_at_all_boundaries(self) -> None:
        alpha = derive_alpha_zipper_witness(FAMILY_F, (0, 4))
        alpha_cases = (
            ("generator_word", 0, False),
            ("ordered_arms", 0, False),
            ("seams", 0, True),
            ("delta", 1, False),
        )
        for field_name, index, replacement in alpha_cases:
            with self.subTest(kind="alpha", field=field_name):
                invalid = _tuple_item(
                    getattr(alpha, field_name), index, replacement
                )
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    replace(alpha, **{field_name: invalid})

                mutated = replace(alpha)
                object.__setattr__(mutated, field_name, invalid)
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    mutated.to_bytes()
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    classify_profile(alpha.sorted_profile, (mutated,))

        refresh = derive_complement_refresh_witness(2)
        invalid_arms = _tuple_item(refresh.ordered_arms, 0, False)
        with self.assertRaises(RoundSevenFrontierSchemaError):
            replace(refresh, ordered_arms=invalid_arms)
        object.__setattr__(refresh, "ordered_arms", invalid_arms)
        with self.assertRaises(RoundSevenFrontierSchemaError):
            refresh.to_bytes()
        with self.assertRaises(RoundSevenFrontierSchemaError):
            classify_profile(refresh.sorted_profile, (refresh,))

        profile = FiveArmProfile((2, 2, 3, 3, 4))
        object.__setattr__(profile, "arms", (False, 2, 3, 3, 4))
        with self.assertRaises(RoundSevenFrontierSchemaError):
            profile.to_bytes()
        with self.assertRaises(RoundSevenFrontierSchemaError):
            classify_profile(profile)

        alpha_wire = json.loads(alpha.to_bytes())
        alpha_wire["delta"][1] = False
        with self.assertRaises(RoundSevenFrontierSchemaError):
            family_witness_from_bytes(canonical_json_bytes(alpha_wire))

        valid_refresh = derive_complement_refresh_witness(2)
        refresh_wire = json.loads(valid_refresh.to_bytes())
        refresh_wire["ordered_arms"][0] = False
        with self.assertRaises(RoundSevenFrontierSchemaError):
            family_witness_from_bytes(canonical_json_bytes(refresh_wire))


class ChosenSuccessorSemanticsTests(unittest.TestCase):
    def test_f_g_overlap_is_a_deduplicated_union_not_double_subtraction(self) -> None:
        f0 = derive_alpha_zipper_witness(FAMILY_F, ())
        g0 = derive_complement_refresh_witness(0)
        self.assertEqual(f0.sorted_profile, g0.sorted_profile)
        observation = classify_profile(f0.sorted_profile, (g0, f0, g0))
        self.assertEqual(observation.supplied_positive_removal_families, (FAMILY_F, FAMILY_G))
        self.assertEqual(
            tuple(
                witness.family_id
                for witness in observation.supplied_positive_removal_witnesses
            ),
            (FAMILY_F, FAMILY_G),
        )
        canonical = classify_profile(f0.sorted_profile, (f0, g0))
        self.assertEqual(observation.to_bytes(), canonical.to_bytes())
        self.assertEqual(
            FrontierObservation.from_bytes(observation.to_bytes()), observation
        )
        self.assertEqual(observation.classification, "removed-by-supplied-positive-family-witness")
        self.assertFalse(observation.successor_membership)
        self.assertTrue(observation.excluded_from_chosen_successor)

    def test_no_positive_witness_means_unresolved_not_successor_membership(self) -> None:
        profile = FiveArmProfile((2, 2, 3, 3, 4))
        observation = classify_profile(profile)
        self.assertTrue(observation.in_r)
        self.assertEqual(observation.classification, "unresolved-relative-to-successor")
        self.assertIsNone(observation.successor_membership)
        self.assertFalse(observation.excluded_from_chosen_successor)
        self.assertEqual(observation.interpretation, UNRESOLVED_SUCCESSOR_EXPLANATION)
        self.assertIn("not a proof", observation.interpretation)
        self.assertFalse(observation.authority)
        self.assertIsNone(observation.claim_status)
        self.assertFalse(observation.core_records_created)
        self.assertFalse(observation.eligible_for_execution)
        self.assertFalse(observation.constrains_worker_output)
        self.assertEqual(observation.proofgraph_records(), ())
        self.assertEqual(
            FrontierObservation.from_bytes(observation.to_bytes()), observation
        )

    def test_observation_constructor_and_serialization_reject_every_field_mutation(self) -> None:
        observation = classify_profile(FiveArmProfile((2, 2, 3, 3, 4)))
        invalid_by_field = {
            "profile": object(),
            "in_r0": 1,
            "walecki_family": "A",
            "in_r": "yes",
            "supplied_positive_removal_families": [FAMILY_F],
            "supplied_positive_removal_witnesses": [
                derive_complement_refresh_witness(0)
            ],
            "classification": object(),
            "excluded_from_chosen_successor": 0,
            "successor_membership": True,
            "interpretation": object(),
        }
        for construction in ("post-init-object-setattr", "object-new"):
            for name, invalid in invalid_by_field.items():
                with self.subTest(construction=construction, field=name):
                    if construction == "post-init-object-setattr":
                        candidate = replace(observation)
                    else:
                        candidate = object.__new__(FrontierObservation)
                        for field in fields(observation):
                            object.__setattr__(
                                candidate,
                                field.name,
                                getattr(observation, field.name),
                            )
                    object.__setattr__(candidate, name, invalid)
                    with self.assertRaises(RoundSevenFrontierSchemaError):
                        candidate.to_dict()
                    with self.assertRaises(RoundSevenFrontierSchemaError):
                        candidate.to_bytes()

        incomplete = object.__new__(FrontierObservation)
        with self.assertRaises(RoundSevenFrontierSchemaError):
            incomplete.__post_init__()
        with self.assertRaises(RoundSevenFrontierSchemaError):
            incomplete.to_bytes()

        for invalid_membership in (True, 1, "yes", object()):
            with self.subTest(invalid_membership=type(invalid_membership).__name__):
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    replace(observation, successor_membership=invalid_membership)

    def test_removed_observation_wire_requires_full_exact_f_e_g_witnesses(self) -> None:
        witnesses = (
            derive_alpha_zipper_witness(FAMILY_F, (0,)),
            derive_alpha_zipper_witness(FAMILY_E, (1,)),
            derive_complement_refresh_witness(2),
        )
        for witness in witnesses:
            with self.subTest(family=witness.family_id):
                observation = classify_profile(witness.sorted_profile, (witness,))
                self.assertEqual(
                    observation.supplied_positive_removal_witnesses, (witness,)
                )
                self.assertEqual(
                    FrontierObservation.from_bytes(observation.to_bytes()),
                    observation,
                )

                missing = json.loads(observation.to_bytes())
                missing["supplied_positive_removal_witnesses"] = []
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    FrontierObservation.from_bytes(canonical_json_bytes(missing))

                wrong_name = json.loads(observation.to_bytes())
                wrong_name["supplied_positive_removal_families"] = [
                    FAMILY_G if witness.family_id != FAMILY_G else FAMILY_E
                ]
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    FrontierObservation.from_bytes(canonical_json_bytes(wrong_name))

                forged_witness = json.loads(observation.to_bytes())
                forged_witness["supplied_positive_removal_witnesses"][0][
                    "sorted_profile"
                ]["arms"] = [2, 2, 3, 3, 4]
                with self.assertRaises(RoundSevenFrontierSchemaError):
                    FrontierObservation.from_bytes(
                        canonical_json_bytes(forged_witness)
                    )

        unresolved = classify_profile(FiveArmProfile((2, 2, 3, 3, 4)))
        forged_removal = json.loads(unresolved.to_bytes())
        forged_removal.update(
            {
                "classification": "removed-by-supplied-positive-family-witness",
                "excluded_from_chosen_successor": True,
                "interpretation": (
                    "a supplied exact positive witness places the profile in "
                    "F union E union G"
                ),
                "successor_membership": False,
                "supplied_positive_removal_families": [FAMILY_F],
                "supplied_positive_removal_witnesses": [],
            }
        )
        with self.assertRaises(RoundSevenFrontierSchemaError):
            FrontierObservation.from_bytes(canonical_json_bytes(forged_removal))

    def test_outside_r_and_witnessed_e_are_safely_excluded(self) -> None:
        outside = classify_profile(FiveArmProfile((2, 2, 2, 3, 5)))
        self.assertFalse(outside.in_r)
        self.assertFalse(outside.successor_membership)
        self.assertTrue(outside.excluded_from_chosen_successor)

        e0 = derive_alpha_zipper_witness(FAMILY_E, ())
        removed = classify_profile(e0.sorted_profile, (e0,))
        self.assertEqual(removed.supplied_positive_removal_families, (FAMILY_E,))
        self.assertFalse(removed.successor_membership)

    def test_mismatched_or_non_tuple_witness_inputs_fail_closed(self) -> None:
        profile = FiveArmProfile((2, 2, 3, 3, 4))
        with self.assertRaises(RoundSevenFrontierSchemaError):
            classify_profile(profile, (derive_complement_refresh_witness(0),))
        with self.assertRaises(RoundSevenFrontierSchemaError):
            classify_profile(profile, [])  # type: ignore[arg-type]
        with self.assertRaises(RoundSevenFrontierSchemaError):
            classify_profile(profile, (object(),))  # type: ignore[arg-type]

    def test_no_embedded_core_record_or_promotable_authority_value(self) -> None:
        values = (
            default_topfive_frontier_scope(),
            derive_alpha_zipper_witness(FAMILY_F, (1, 2)),
            derive_alpha_zipper_witness(FAMILY_E, (3, 4)),
            derive_complement_refresh_witness(9),
            classify_profile(FiveArmProfile((2, 2, 3, 3, 4))),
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
            self.assertFalse(any(type(item).__name__ in forbidden_type_names for item in _walk(value)))
            self.assertFalse(value.authority)
            self.assertIsNone(value.claim_status)
            self.assertFalse(value.core_records_created)
            self.assertFalse(value.eligible_for_execution)
            self.assertFalse(value.constrains_worker_output)
            self.assertEqual(value.proofgraph_records(), ())


if __name__ == "__main__":
    unittest.main()
