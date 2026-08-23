"""Closed, authority-inert strategy recipes for research-node reuse.

Workers may select one recipe identifier from a small coordinator-owned
catalog. They cannot publish consumable prose, parameters, provenance
digests, or instance data through this channel. The coordinator turns the
selection into a canonical capsule whose bytes are determined *only* by the
recipe identifier and fixed authority flags. Consequently the complete set
of possible consumable payloads is finite and can be enumerated before any
research run.

Free-form mathematical discussion belongs in ordinary quarantined worker
outputs. It is deliberately not copied into a strategy capsule.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import re
from types import MappingProxyType
from typing import Any, Final

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY


RESEARCH_STRATEGY_SELECTION_TYPE: Final[str] = (
    "proofgraph.research/StrategyRecipeSelection@1"
)
RESEARCH_STRATEGY_CAPSULE_TYPE: Final[str] = (
    "proofgraph.research/StrategyRecipeCapsule@1"
)
RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.research-strategy-recipe-selection+json"
)
RESEARCH_STRATEGY_CAPSULE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.research-strategy-recipe+json"
)

MAX_STRATEGY_WIRE_BYTES: Final[int] = 4096
MAX_STRATEGY_SIZE: Final[int] = 1_000_000_000

CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION: Final[str] = (
    "cubic3dc-incident-pattern-propagation"
)
CUBIC3DC_RECIPE_CYCLE_FIRST_RESIDUAL_SEARCH: Final[str] = (
    "cubic3dc-cycle-first-residual-search"
)
CUBIC3DC_RECIPE_MATCHING_FIRST_TREE_COMPLETION: Final[str] = (
    "cubic3dc-matching-first-tree-completion"
)
CUBIC3DC_RECIPE_ROLLBACK_CONNECTIVITY_CSP: Final[str] = (
    "cubic3dc-rollback-connectivity-csp"
)
CUBIC3DC_STRATEGY_RECIPE_IDS: Final[tuple[str, ...]] = tuple(
    sorted(
        (
            CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION,
            CUBIC3DC_RECIPE_CYCLE_FIRST_RESIDUAL_SEARCH,
            CUBIC3DC_RECIPE_MATCHING_FIRST_TREE_COMPLETION,
            CUBIC3DC_RECIPE_ROLLBACK_CONNECTIVITY_CSP,
        )
    )
)

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")


class ResearchStrategyError(ValueError):
    """A strategy selection or capsule violates the closed recipe contract."""


def _fail(message: str) -> None:
    raise ResearchStrategyError(message)


def _token(value: object, *, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a lowercase research token")
    return value


def _text(value: object, *, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
    ):
        _fail(f"{label} must be nonempty trimmed NUL-free text")
    return value


def _tokens(value: object, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be a tuple")
    result = tuple(
        _token(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if result != tuple(sorted(set(result))):
        _fail(f"{label} must be sorted and duplicate-free")
    return result


def _decode(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_STRATEGY_WIRE_BYTES:
        _fail(f"{label} bytes are outside their bound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def reject_number(value: str) -> Any:
        raise ValueError(f"non-integer number {value!r}")

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise ResearchStrategyError(f"{label} is not strict JSON") from exc
    if type(value) is not dict:
        _fail(f"{label} top level must be an object")
    if canonical_json_bytes(value) != payload:
        _fail(f"{label} is not canonical JSON")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchStrategyRecipe:
    """Coordinator-owned recipe definition; never serialized from a worker."""

    recipe_id: str
    domain_pack_and_version: str
    problem_family: str
    required_tags: tuple[str, ...]
    excluded_tags: tuple[str, ...]
    minimum_size: int
    maximum_size: int
    title: str
    procedure_steps: tuple[str, ...]

    def __post_init__(self) -> None:
        _token(self.recipe_id, label="strategy recipe id")
        _token(self.domain_pack_and_version, label="strategy recipe domain")
        _token(self.problem_family, label="strategy recipe problem family")
        required = _tokens(
            self.required_tags, label="strategy recipe required tags"
        )
        excluded = _tokens(
            self.excluded_tags, label="strategy recipe excluded tags"
        )
        if set(required) & set(excluded):
            _fail("strategy recipe required and excluded tags overlap")
        if (
            type(self.minimum_size) is not int
            or type(self.maximum_size) is not int
            or not 0 <= self.minimum_size <= self.maximum_size <= MAX_STRATEGY_SIZE
        ):
            _fail("strategy recipe size interval is invalid")
        _text(self.title, label="strategy recipe title")
        if type(self.procedure_steps) is not tuple or not self.procedure_steps:
            _fail("strategy recipe requires coordinator-owned procedure steps")
        for index, step in enumerate(self.procedure_steps):
            _text(step, label=f"strategy recipe procedure step[{index}]")

    def accepts(
        self,
        *,
        domain_pack_and_version: str,
        problem_family: str,
        tags: tuple[str, ...],
        size: int,
    ) -> bool:
        self.__post_init__()
        selected_tags = set(_tokens(tags, label="target strategy tags"))
        return (
            domain_pack_and_version == self.domain_pack_and_version
            and problem_family == self.problem_family
            and set(self.required_tags).issubset(selected_tags)
            and not set(self.excluded_tags) & selected_tags
            and type(size) is int
            and self.minimum_size <= size <= self.maximum_size
        )


def _cubic_recipe(
    recipe_id: str,
    title: str,
    *procedure_steps: str,
) -> ResearchStrategyRecipe:
    return ResearchStrategyRecipe(
        recipe_id=recipe_id,
        domain_pack_and_version="proofgraph.cubic3dc@1",
        problem_family="cubic-3-decomposition",
        required_tags=("connected", "cubic", "finite", "simple"),
        excluded_tags=("multigraph",),
        minimum_size=4,
        maximum_size=MAX_STRATEGY_SIZE,
        title=title,
        procedure_steps=tuple(procedure_steps),
    )


_CUBIC3DC_RECIPES: Final[tuple[ResearchStrategyRecipe, ...]] = (
    _cubic_recipe(
        CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION,
        "Propagate incident patterns before global checks",
        "Represent each vertex by one allowed local G/R/B incidence pattern.",
        "Propagate incompatible patterns across shared edges before branching.",
        "Check the global green tree only after local constraints stabilize.",
    ),
    _cubic_recipe(
        CUBIC3DC_RECIPE_CYCLE_FIRST_RESIDUAL_SEARCH,
        "Choose red cycles before the residual matching and tree",
        "Enumerate vertex-disjoint red cycle systems compatible with cubic incidence.",
        "Solve blue matching roles on the residual undecided edges.",
        "Accept only when the remaining green edges form a spanning tree.",
    ),
    _cubic_recipe(
        CUBIC3DC_RECIPE_MATCHING_FIRST_TREE_COMPLETION,
        "Choose the matching before cycle and tree completion",
        "Branch on a bounded blue matching using local degree consequences.",
        "Complete compatible red degree-zero-or-two choices on remaining vertices.",
        "Test whether every unassigned edge completes one connected green tree.",
    ),
    _cubic_recipe(
        CUBIC3DC_RECIPE_ROLLBACK_CONNECTIVITY_CSP,
        "Combine local CSP propagation with rollback connectivity",
        "Branch on locally permitted incidence patterns in a constrained order.",
        "Maintain green acyclicity with rollback union-find during search.",
        "At complete assignments require one green component and exact red/blue roles.",
    ),
)
_RECIPE_CATALOG: Final[Mapping[str, ResearchStrategyRecipe]] = MappingProxyType(
    {item.recipe_id: item for item in _CUBIC3DC_RECIPES}
)

if tuple(sorted(_RECIPE_CATALOG)) != CUBIC3DC_STRATEGY_RECIPE_IDS:
    raise RuntimeError("closed cubic strategy recipe catalog is inconsistent")


def research_strategy_recipe(recipe_id: str) -> ResearchStrategyRecipe:
    """Resolve one identifier to immutable coordinator-owned recipe text."""

    selected = _token(recipe_id, label="strategy recipe id")
    try:
        return _RECIPE_CATALOG[selected]
    except KeyError as exc:
        raise ResearchStrategyError(
            "strategy recipe id is outside the closed catalog"
        ) from exc


def research_strategy_catalog_text(
    recipe_ids: tuple[str, ...] = CUBIC3DC_STRATEGY_RECIPE_IDS,
) -> str:
    """Render coordinator-owned prompt text for a closed recipe inventory."""

    selected = _tokens(recipe_ids, label="strategy recipe catalog ids")
    if not selected:
        _fail("strategy recipe catalog cannot be empty")
    lines = [
        "Closed coordinator-owned strategy recipes; select exactly one "
        "recipe_id and no parameters:"
    ]
    for recipe_id in selected:
        recipe = research_strategy_recipe(recipe_id)
        lines.append(f"- {recipe.recipe_id}: {recipe.title}")
        lines.extend(
            f"  {index}. {step}"
            for index, step in enumerate(recipe.procedure_steps, 1)
        )
    return "\n".join(lines)


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchStrategySelection(StrictModel):
    """Worker-selected recipe id with no prose, parameters, or provenance."""

    schema_version: int = SCHEMA_VERSION
    type: str = RESEARCH_STRATEGY_SELECTION_TYPE
    recipe_id: str
    arbitrary_parameters_included: bool = False
    witness_material_included: bool = False
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.type != RESEARCH_STRATEGY_SELECTION_TYPE:
            _fail("strategy selection type changed")
        research_strategy_recipe(self.recipe_id)
        if (
            type(self.arbitrary_parameters_included) is not bool
            or self.arbitrary_parameters_included
            or type(self.witness_material_included) is not bool
            or self.witness_material_included
        ):
            _fail("strategy selection cannot contain parameters or witness material")
        if (
            self.authority_effect != NO_AUTHORITY
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
        ):
            _fail("strategy selection authority constants changed")

    def to_bytes(self) -> bytes:
        self.__post_init__()
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_STRATEGY_WIRE_BYTES:
            _fail("strategy selection exceeds its wire bound")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchStrategySelection":
        try:
            result = cls.from_dict(_decode(payload, label="strategy selection"))
        except (SchemaValidationError, TypeError, ValueError) as exc:
            raise ResearchStrategyError(str(exc)) from exc
        assert type(result) is cls
        result.__post_init__()
        if result.to_bytes() != payload:
            _fail("strategy selection is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchStrategyCapsule(StrictModel):
    """One fixed coordinator recipe, safe for later model consumption.

    The payload intentionally contains no source action, artifact, result, or
    worker-output digest. Causal provenance belongs to the enclosing graph
    artifact. For a given ``recipe_id`` these bytes are globally constant.
    """

    schema_version: int = SCHEMA_VERSION
    type: str = RESEARCH_STRATEGY_CAPSULE_TYPE
    recipe_id: str
    coordinator_owned: bool = True
    arbitrary_parameters_included: bool = False
    witness_material_included: bool = False
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.type != RESEARCH_STRATEGY_CAPSULE_TYPE:
            _fail("strategy capsule type changed")
        research_strategy_recipe(self.recipe_id)
        if type(self.coordinator_owned) is not bool or not self.coordinator_owned:
            _fail("strategy capsule must be coordinator-owned")
        if (
            type(self.arbitrary_parameters_included) is not bool
            or self.arbitrary_parameters_included
            or type(self.witness_material_included) is not bool
            or self.witness_material_included
        ):
            _fail("strategy capsule cannot contain parameters or witness material")
        if (
            self.authority_effect != NO_AUTHORITY
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
        ):
            _fail("strategy capsule authority constants changed")

    @classmethod
    def from_selection(
        cls, selection: ResearchStrategySelection
    ) -> "ResearchStrategyCapsule":
        if type(selection) is not ResearchStrategySelection:
            _fail("strategy capsule requires an exact closed recipe selection")
        selection.__post_init__()
        return cls(recipe_id=selection.recipe_id)

    def to_bytes(self) -> bytes:
        self.__post_init__()
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_STRATEGY_WIRE_BYTES:
            _fail("strategy capsule exceeds its wire bound")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchStrategyCapsule":
        try:
            result = cls.from_dict(_decode(payload, label="strategy capsule"))
        except (SchemaValidationError, TypeError, ValueError) as exc:
            raise ResearchStrategyError(str(exc)) from exc
        assert type(result) is cls
        result.__post_init__()
        if result.to_bytes() != payload:
            _fail("strategy capsule is not canonical")
        return result

    def accepts(
        self,
        *,
        domain_pack_and_version: str,
        problem_family: str,
        tags: tuple[str, ...],
        size: int,
    ) -> bool:
        return research_strategy_recipe(self.recipe_id).accepts(
            domain_pack_and_version=domain_pack_and_version,
            problem_family=problem_family,
            tags=tags,
            size=size,
        )


def closed_strategy_capsule_payloads() -> tuple[bytes, ...]:
    """Enumerate the complete finite set of currently consumable payloads."""

    return tuple(
        ResearchStrategyCapsule(recipe_id=recipe_id).to_bytes()
        for recipe_id in sorted(_RECIPE_CATALOG)
    )


__all__ = [
    "CUBIC3DC_RECIPE_CYCLE_FIRST_RESIDUAL_SEARCH",
    "CUBIC3DC_RECIPE_INCIDENT_PATTERN_PROPAGATION",
    "CUBIC3DC_RECIPE_MATCHING_FIRST_TREE_COMPLETION",
    "CUBIC3DC_RECIPE_ROLLBACK_CONNECTIVITY_CSP",
    "CUBIC3DC_STRATEGY_RECIPE_IDS",
    "RESEARCH_STRATEGY_CAPSULE_MEDIA_TYPE",
    "RESEARCH_STRATEGY_CAPSULE_TYPE",
    "RESEARCH_STRATEGY_SELECTION_MEDIA_TYPE",
    "RESEARCH_STRATEGY_SELECTION_TYPE",
    "ResearchStrategyCapsule",
    "ResearchStrategyError",
    "ResearchStrategyRecipe",
    "ResearchStrategySelection",
    "closed_strategy_capsule_payloads",
    "research_strategy_catalog_text",
    "research_strategy_recipe",
]
