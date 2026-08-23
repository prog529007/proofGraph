from __future__ import annotations

from dataclasses import replace
import json
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.strategy import (
    CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION,
    CUBIC3DC_STRATEGY_RECIPE_IDS,
    RESEARCH_STRATEGY_CAPSULE_TYPE,
    RESEARCH_STRATEGY_SELECTION_TYPE,
    ResearchStrategyCapsule,
    ResearchStrategyError,
    ResearchStrategySelection,
    closed_strategy_capsule_payloads,
    research_strategy_catalog_text,
)


class ResearchStrategyTests(unittest.TestCase):
    def selection(self) -> ResearchStrategySelection:
        return ResearchStrategySelection(
            recipe_id=CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION
        )

    def test_closed_selection_and_capsule_round_trip_and_applicability(self) -> None:
        selection = self.selection()
        self.assertEqual(
            ResearchStrategySelection.from_bytes(selection.to_bytes()), selection
        )
        self.assertEqual(selection.to_dict()["type"], RESEARCH_STRATEGY_SELECTION_TYPE)

        capsule = ResearchStrategyCapsule.from_selection(selection)
        self.assertEqual(
            ResearchStrategyCapsule.from_bytes(capsule.to_bytes()), capsule
        )
        self.assertEqual(capsule.to_dict()["type"], RESEARCH_STRATEGY_CAPSULE_TYPE)
        self.assertTrue(
            capsule.accepts(
                domain_pack_and_version="proofgraph.cubic3dc@1",
                problem_family="cubic-3-decomposition",
                tags=("connected", "cubic", "finite", "simple"),
                size=44,
            )
        )
        self.assertFalse(
            capsule.accepts(
                domain_pack_and_version="proofgraph.cubic3dc@1",
                problem_family="cubic-3-decomposition",
                tags=("connected", "cubic", "finite", "multigraph", "simple"),
                size=44,
            )
        )

    def test_consumable_payload_universe_is_exactly_four_fixed_recipes(self) -> None:
        payloads = closed_strategy_capsule_payloads()
        self.assertEqual(len(payloads), 4)
        self.assertEqual(len(set(payloads)), 4)
        self.assertEqual(len(CUBIC3DC_STRATEGY_RECIPE_IDS), 4)

        expected_keys = {
            "arbitrary_parameters_included",
            "authoritative_status_created",
            "authority_effect",
            "closure_created",
            "coordinator_owned",
            "recipe_id",
            "schema_version",
            "type",
            "witness_material_included",
        }
        observed_ids = set()
        for payload in payloads:
            value = json.loads(payload)
            self.assertEqual(set(value), expected_keys)
            self.assertIs(value["coordinator_owned"], True)
            self.assertIs(value["arbitrary_parameters_included"], False)
            self.assertIs(value["witness_material_included"], False)
            self.assertNotIn("sha256:", payload.decode())
            self.assertNotIn("edge_colors", payload.decode())
            observed_ids.add(value["recipe_id"])
        self.assertEqual(observed_ids, set(CUBIC3DC_STRATEGY_RECIPE_IDS))

    def test_capsule_bytes_depend_only_on_closed_recipe_id(self) -> None:
        first = ResearchStrategyCapsule.from_selection(self.selection())
        second = ResearchStrategyCapsule.from_selection(self.selection())
        self.assertEqual(first.to_bytes(), second.to_bytes())
        self.assertEqual(first.payload_digest, second.payload_digest)
        self.assertIn(first.to_bytes(), closed_strategy_capsule_payloads())

        # Source/candidate/result provenance cannot be supplied to this API; it
        # lives only on the enclosing Artifact and cannot change consumed bytes.
        self.assertEqual(
            set(ResearchStrategySelection.__dataclass_fields__),
            {
                "schema_version",
                "type",
                "recipe_id",
                "arbitrary_parameters_included",
                "witness_material_included",
                "authority_effect",
                "closure_created",
                "authoritative_status_created",
            },
        )

    def test_witness_prose_parameters_and_unknown_recipe_are_rejected(self) -> None:
        base = json.loads(self.selection().to_bytes())
        attacks = {
            "prose": "Assign G,R,B,G,R,B in canonical edge order",
            "parameters": {"branch_order": [4, 9, 2, 1]},
            "certificate": "GRBGRBGRBGRBGRBGRB",
            "edge_colors": ["G", "R", "B"],
            "source_result_digest": "sha256:" + "a" * 64,
        }
        for field, value in attacks.items():
            with self.subTest(field=field):
                attacked = dict(base)
                attacked[field] = value
                with self.assertRaises(ResearchStrategyError):
                    ResearchStrategySelection.from_bytes(
                        canonical_json_bytes(attacked)
                    )

        unknown = dict(base)
        unknown["recipe_id"] = "grbgrbgrbgrbgrbgrb-witness"
        with self.assertRaisesRegex(ResearchStrategyError, "closed catalog"):
            ResearchStrategySelection.from_bytes(canonical_json_bytes(unknown))

        with self.assertRaisesRegex(ResearchStrategyError, "witness material"):
            replace(self.selection(), witness_material_included=True)
        with self.assertRaisesRegex(ResearchStrategyError, "parameters"):
            replace(self.selection(), arbitrary_parameters_included=True)

    def test_duplicate_noncanonical_and_extra_capsule_bytes_fail(self) -> None:
        payload = ResearchStrategyCapsule.from_selection(self.selection()).to_bytes()
        duplicate = payload[:-1] + (
            b',"recipe_id":"cubic3dc-incident-pattern-propagation"}'
        )
        with self.assertRaisesRegex(ResearchStrategyError, "strict JSON"):
            ResearchStrategyCapsule.from_bytes(duplicate)
        with self.assertRaisesRegex(ResearchStrategyError, "canonical"):
            ResearchStrategyCapsule.from_bytes(payload + b"\n")

        extra = json.loads(payload)
        extra["excluded_result_payload"] = "GRBGRB"
        with self.assertRaises(ResearchStrategyError):
            ResearchStrategyCapsule.from_bytes(canonical_json_bytes(extra))

    def test_catalog_text_is_coordinator_owned_not_serialized_in_capsule(self) -> None:
        catalog = research_strategy_catalog_text()
        for recipe_id in CUBIC3DC_STRATEGY_RECIPE_IDS:
            self.assertIn(recipe_id, catalog)
        self.assertIn("rollback union-find", catalog)

        for payload in closed_strategy_capsule_payloads():
            self.assertNotIn("rollback union-find", payload.decode())
            self.assertNotIn("Branch on", payload.decode())


if __name__ == "__main__":
    unittest.main()
