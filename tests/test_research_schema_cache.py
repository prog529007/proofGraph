from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import get_type_hints
import unittest

from proofgraph.canonical import SCHEMA_VERSION
from proofgraph.models import StrictModel
import proofgraph_research.journal as journal_models
import proofgraph_research.models as research_models
import proofgraph_research.observer as observer_models
import proofgraph_research.distributed_contract as distributed_models
import proofgraph_research.verification_environment as environment_models
from proofgraph_research._schema_cache import resolve_strict_model_annotations


def _research_strict_models() -> tuple[type[StrictModel], ...]:
    result = {
        value
        for module in (
            research_models,
            journal_models,
            observer_models,
            distributed_models,
            environment_models,
        )
        for value in vars(module).values()
        if isinstance(value, type)
        and issubclass(value, StrictModel)
        and value.__module__ == module.__name__
    }
    return tuple(sorted(result, key=lambda value: (value.__module__, value.__name__)))


@dataclass(frozen=True, slots=True, kw_only=True)
class _SchemaFixture(StrictModel):
    schema_version: int = SCHEMA_VERSION
    required: int
    optional: str | None = None


class ResearchSchemaPreparationTests(unittest.TestCase):
    def test_all_research_model_annotations_are_concrete(self) -> None:
        models = _research_strict_models()
        self.assertGreaterEqual(len(models), 20)
        for model_type in models:
            with self.subTest(model=model_type.__name__):
                self.assertTrue(model_type.__annotations__)
                self.assertFalse(
                    any(
                        isinstance(annotation, str)
                        for annotation in model_type.__annotations__.values()
                    )
                )

    def test_preparation_preserves_resolved_schema_and_strict_decoding(self) -> None:
        before = get_type_hints(_SchemaFixture)
        self.assertTrue(
            any(
                isinstance(annotation, str)
                for annotation in _SchemaFixture.__annotations__.values()
            )
        )

        resolve_strict_model_annotations(_SchemaFixture)

        self.assertEqual(get_type_hints(_SchemaFixture), before)
        self.assertFalse(
            any(
                isinstance(annotation, str)
                for annotation in _SchemaFixture.__annotations__.values()
            )
        )
        expected = _SchemaFixture(required=7)
        self.assertEqual(
            _SchemaFixture.from_dict(
                {"schema_version": SCHEMA_VERSION, "required": 7}
            ),
            expected,
        )
        with self.assertRaises(ValueError):
            _SchemaFixture.from_dict(
                {"schema_version": SCHEMA_VERSION, "required": True}
            )

    def test_concurrent_decoding_uses_only_per_call_model_values(self) -> None:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "max_steps": 20,
            "max_failures": 4,
            "max_wall_time_ms": 60_000,
            "max_total_output_bytes": 1_000_000,
        }
        expected = research_models.ResearchCampaignLimits.from_dict(payload)
        with ThreadPoolExecutor(max_workers=8) as executor:
            decoded = tuple(
                executor.map(
                    research_models.ResearchCampaignLimits.from_dict,
                    (payload for _ in range(256)),
                )
            )
        self.assertEqual(decoded, (expected,) * 256)
        self.assertEqual(payload["max_steps"], 20)

    def test_core_strict_model_cannot_be_prepared_as_a_research_subclass(self) -> None:
        with self.assertRaises(TypeError):
            resolve_strict_model_annotations(StrictModel)


if __name__ == "__main__":
    unittest.main()
