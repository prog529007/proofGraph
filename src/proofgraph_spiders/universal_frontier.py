"""Canonical, authority-inert seed for six-arm spider proof discovery.

This module is a research-planning wire format, not a ProofGraph domain pack.
It deliberately cannot create a core ``Claim``, ``EvidenceEdge``,
``ClosureRecord``, or ``ClaimStatus``.  In particular, literature reports,
LLM proposals, bounded searches, and conditional reductions are retained as
different planning objects instead of being flattened into proof evidence.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph.canonical import sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_canonical_digest,
    require_exact_keys,
    require_int,
    require_schema_version,
    require_string,
)

from .models import (
    MINIMUM_NONTRIVIAL_ARM_LENGTH,
    SIX_ARM_COUNT,
    SIX_ARM_SPIDER_VERTEX_ENCODING,
    SixArmSpiderInstance,
)


FRONTIER_PROFILE: Final[str] = "proofgraph.spiders.universal.frontier/1"
SEED_STATE: Final[str] = "source-only-preapproval"
NO_AUTHORITY_EFFECT: Final[str] = "none-until-validated-under-future-policy"
UNTRUSTED_LLM_PRODUCER: Final[str] = "untrusted-candidate-generator"
MAX_FRONTIER_BYTES: Final[int] = 256 * 1024

ROOT_SCOPE_PROFILE: Final[str] = "all-sorted-six-nontrivial-arm-spiders-v1"
EXACT_COUNTEREXAMPLE_SCOPE_PROFILE: Final[str] = (
    "exact-singleton-counterexample-candidate-scope-v1"
)

LITERATURE_SELECTOR_PROFILES: Final[frozenset[str]] = frozenset(
    {"all-six-arm-lengths-equal-v1"}
)
REDUCTION_RELATION_PROFILES: Final[frozenset[str]] = frozenset(
    {"conditional-sufficient-route-to-universal-root-v1"}
)
OBSERVATION_RESULT_PROFILES: Final[frozenset[str]] = frozenset(
    {"locally-double-checked-all-found-v1", "literature-reported-all-positive-v1"}
)
ACTION_KINDS: Final[frozenset[str]] = frozenset(
    {
        "bounded-computation",
        "constructive-family-synthesis",
        "exact-singleton-counterexample-search",
        "literature-boundary-extraction",
        "reduction-proof-search",
    }
)

NEGATIVE_COMPONENT_ROLES: Final[tuple[str, ...]] = (
    "instance",
    "graph",
    "encoding_manifest",
    "formula",
    "normalized_lrat",
)
NEGATIVE_VALIDATION_ROUTES: Final[tuple[str, ...]] = (
    "exact-encoding-regeneration-primary-v1",
    "exact-encoding-regeneration-independent-v1",
    "strict-lrat-replay-primary-v1",
    "strict-lrat-replay-independent-v1",
    "lean-kernel-exact-unsat-composition-v1",
)


def _exact(value: object, expected: object, *, label: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise GraphSchemaError(f"{label} must be exactly {expected!r}")


def _false(value: object, *, label: str) -> None:
    if type(value) is not bool or value:
        raise GraphSchemaError(f"{label} must be false")


def _optional_none(value: object, *, label: str) -> None:
    if value is not None:
        raise GraphSchemaError(f"{label} must be null in the preapproval frontier")


def _closed_string(value: object, allowed: frozenset[str], *, label: str) -> str:
    result = require_string(value, label=label)
    if result not in allowed:
        raise GraphSchemaError(f"{label} is unsupported")
    return result


def _string_tuple(value: object, *, label: str, nonempty: bool = True) -> tuple[str, ...]:
    if type(value) not in (list, tuple):
        raise GraphSchemaError(f"{label} must be an array")
    result = tuple(require_string(item, label=f"{label}[{index}]") for index, item in enumerate(value))
    if nonempty and not result:
        raise GraphSchemaError(f"{label} must not be empty")
    if len(result) != len(set(result)):
        raise GraphSchemaError(f"{label} must not contain duplicates")
    return result


@dataclass(frozen=True, slots=True)
class UniversalSixArmScope:
    """The unresolved root: sorted integers ``2 <= a1 <= ... <= a6``."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "arm_order",
            "minimum_arm_length",
            "quantifier",
            "scope_profile",
            "vertex_encoding",
        }
    )

    scope_profile: str = ROOT_SCOPE_PROFILE
    quantifier: str = "forall"
    arm_count: int = SIX_ARM_COUNT
    minimum_arm_length: int = MINIMUM_NONTRIVIAL_ARM_LENGTH
    arm_order: str = "nondecreasing"
    vertex_encoding: str = SIX_ARM_SPIDER_VERTEX_ENCODING

    def __post_init__(self) -> None:
        _exact(self.scope_profile, ROOT_SCOPE_PROFILE, label="UniversalSixArmScope.scope_profile")
        _exact(self.quantifier, "forall", label="UniversalSixArmScope.quantifier")
        _exact(self.arm_count, 6, label="UniversalSixArmScope.arm_count")
        _exact(self.minimum_arm_length, 2, label="UniversalSixArmScope.minimum_arm_length")
        _exact(self.arm_order, "nondecreasing", label="UniversalSixArmScope.arm_order")
        _exact(
            self.vertex_encoding,
            SIX_ARM_SPIDER_VERTEX_ENCODING,
            label="UniversalSixArmScope.vertex_encoding",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "UniversalSixArmScope":
        require_exact_keys(value, cls._FIELDS, label="UniversalSixArmScope")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_count": self.arm_count,
            "arm_order": self.arm_order,
            "minimum_arm_length": self.minimum_arm_length,
            "quantifier": self.quantifier,
            "scope_profile": self.scope_profile,
            "vertex_encoding": self.vertex_encoding,
        }


@dataclass(frozen=True, slots=True)
class ExactCounterexampleScope:
    """One candidate singleton scope; its name does not assert a counterexample."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_lengths",
            "authority",
            "cardinality",
            "counterexample_established",
            "instance_payload_digest",
            "scope_profile",
        }
    )

    arm_lengths: tuple[int, ...]
    instance_payload_digest: str
    scope_profile: str = EXACT_COUNTEREXAMPLE_SCOPE_PROFILE
    cardinality: int = 1
    counterexample_established: bool = False
    authority: bool = False

    def __post_init__(self) -> None:
        instance = SixArmSpiderInstance(arm_lengths=self.arm_lengths)
        require_canonical_digest(
            self.instance_payload_digest,
            label="ExactCounterexampleScope.instance_payload_digest",
        )
        if self.instance_payload_digest != instance.payload_digest:
            raise GraphSchemaError("ExactCounterexampleScope instance digest does not match its arms")
        _exact(self.scope_profile, EXACT_COUNTEREXAMPLE_SCOPE_PROFILE, label="ExactCounterexampleScope.scope_profile")
        _exact(self.cardinality, 1, label="ExactCounterexampleScope.cardinality")
        _false(self.counterexample_established, label="ExactCounterexampleScope.counterexample_established")
        _false(self.authority, label="ExactCounterexampleScope.authority")

    @classmethod
    def for_instance(cls, instance: SixArmSpiderInstance) -> "ExactCounterexampleScope":
        if type(instance) is not SixArmSpiderInstance:
            raise GraphSchemaError("counterexample scope requires an exact SixArmSpiderInstance")
        instance.__post_init__()
        return cls(instance.arm_lengths, instance.payload_digest)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExactCounterexampleScope":
        require_exact_keys(value, cls._FIELDS, label="ExactCounterexampleScope")
        raw = value["arm_lengths"]
        if type(raw) is not list:
            raise GraphSchemaError("ExactCounterexampleScope.arm_lengths must be an array")
        return cls(
            arm_lengths=tuple(raw),
            instance_payload_digest=value["instance_payload_digest"],
            scope_profile=value["scope_profile"],
            cardinality=value["cardinality"],
            counterexample_established=value["counterexample_established"],
            authority=value["authority"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_lengths": list(self.arm_lengths),
            "authority": self.authority,
            "cardinality": self.cardinality,
            "counterexample_established": self.counterexample_established,
            "instance_payload_digest": self.instance_payload_digest,
            "scope_profile": self.scope_profile,
        }


@dataclass(frozen=True, slots=True)
class LiteratureSubregion:
    """A reported theorem region awaiting frozen source and formal review."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"authority", "region_id", "review_state", "selector_profile", "source_id"}
    )

    region_id: str
    selector_profile: str
    source_id: str
    review_state: str = "planning-unreviewed"
    authority: bool = False

    def __post_init__(self) -> None:
        require_string(self.region_id, label="LiteratureSubregion.region_id")
        _closed_string(self.selector_profile, LITERATURE_SELECTOR_PROFILES, label="LiteratureSubregion.selector_profile")
        require_string(self.source_id, label="LiteratureSubregion.source_id")
        _exact(self.review_state, "planning-unreviewed", label="LiteratureSubregion.review_state")
        _false(self.authority, label="LiteratureSubregion.authority")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "LiteratureSubregion":
        require_exact_keys(value, cls._FIELDS, label="LiteratureSubregion")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "region_id": self.region_id,
            "review_state": self.review_state,
            "selector_profile": self.selector_profile,
            "source_id": self.source_id,
        }


@dataclass(frozen=True, slots=True)
class ReductionSubregion:
    """A conditional auxiliary route, not a covered part of the root claim."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "auxiliary_statement_profile",
            "formal_assembly_required",
            "reduction_id",
            "relation_profile",
            "source_id",
        }
    )

    reduction_id: str
    auxiliary_statement_profile: str
    source_id: str
    relation_profile: str
    formal_assembly_required: bool = True
    authority: bool = False

    def __post_init__(self) -> None:
        require_string(self.reduction_id, label="ReductionSubregion.reduction_id")
        _exact(
            self.auxiliary_statement_profile,
            "every-five-arm-spider-has-graceful-labeling-with-hub-label-zero-v1",
            label="ReductionSubregion.auxiliary_statement_profile",
        )
        require_string(self.source_id, label="ReductionSubregion.source_id")
        _closed_string(self.relation_profile, REDUCTION_RELATION_PROFILES, label="ReductionSubregion.relation_profile")
        _exact(self.formal_assembly_required, True, label="ReductionSubregion.formal_assembly_required")
        _false(self.authority, label="ReductionSubregion.authority")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ReductionSubregion":
        require_exact_keys(value, cls._FIELDS, label="ReductionSubregion")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "auxiliary_statement_profile": self.auxiliary_statement_profile,
            "formal_assembly_required": self.formal_assembly_required,
            "reduction_id": self.reduction_id,
            "relation_profile": self.relation_profile,
            "source_id": self.source_id,
        }


@dataclass(frozen=True, slots=True)
class BoundedObservation:
    """Finite telemetry with an exact ceiling and permanently zero authority."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "confers_claim_status",
            "maximum_total_edge_count",
            "method_profile",
            "observation_id",
            "observed_profile_count",
            "per_instance_node_limit",
            "result_profile",
        }
    )

    observation_id: str
    maximum_total_edge_count: int
    observed_profile_count: int
    method_profile: str
    result_profile: str
    per_instance_node_limit: int | None
    authority: bool = False
    confers_claim_status: bool = False

    def __post_init__(self) -> None:
        require_string(self.observation_id, label="BoundedObservation.observation_id")
        require_int(self.maximum_total_edge_count, label="BoundedObservation.maximum_total_edge_count", minimum=12)
        require_int(self.observed_profile_count, label="BoundedObservation.observed_profile_count", minimum=1)
        require_string(self.method_profile, label="BoundedObservation.method_profile")
        _closed_string(self.result_profile, OBSERVATION_RESULT_PROFILES, label="BoundedObservation.result_profile")
        if self.per_instance_node_limit is not None:
            require_int(self.per_instance_node_limit, label="BoundedObservation.per_instance_node_limit", minimum=0)
        _false(self.authority, label="BoundedObservation.authority")
        _false(self.confers_claim_status, label="BoundedObservation.confers_claim_status")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "BoundedObservation":
        require_exact_keys(value, cls._FIELDS, label="BoundedObservation")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "confers_claim_status": self.confers_claim_status,
            "maximum_total_edge_count": self.maximum_total_edge_count,
            "method_profile": self.method_profile,
            "observation_id": self.observation_id,
            "observed_profile_count": self.observed_profile_count,
            "per_instance_node_limit": self.per_instance_node_limit,
            "result_profile": self.result_profile,
        }


@dataclass(frozen=True, slots=True)
class ExactNegativeCompoundPlan:
    """Future evidence shape for one exact negative candidate, not evidence."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "candidate_present",
            "candidate_scope",
            "compound_profile",
            "required_component_roles",
            "required_validation_routes",
            "root_bridge_profile",
            "root_claim_established",
            "singleton_conclusion_profile",
        }
    )

    candidate_scope: ExactCounterexampleScope | None = None
    compound_profile: str = "exact-spider-cnf-lrat-compound-candidate-v1"
    required_component_roles: tuple[str, ...] = NEGATIVE_COMPONENT_ROLES
    required_validation_routes: tuple[str, ...] = NEGATIVE_VALIDATION_ROUTES
    singleton_conclusion_profile: str = "exact-bound-instance-is-not-graceful-v1"
    root_bridge_profile: str = "one-valid-singleton-counterexample-refutes-universal-root-v1"
    candidate_present: bool = False
    authority: bool = False
    root_claim_established: bool = False

    def __post_init__(self) -> None:
        if self.candidate_scope is not None:
            if type(self.candidate_scope) is not ExactCounterexampleScope:
                raise GraphSchemaError("ExactNegativeCompoundPlan candidate scope has wrong type")
            self.candidate_scope.__post_init__()
        _exact(self.compound_profile, "exact-spider-cnf-lrat-compound-candidate-v1", label="ExactNegativeCompoundPlan.compound_profile")
        _exact(self.required_component_roles, NEGATIVE_COMPONENT_ROLES, label="ExactNegativeCompoundPlan.required_component_roles")
        _exact(self.required_validation_routes, NEGATIVE_VALIDATION_ROUTES, label="ExactNegativeCompoundPlan.required_validation_routes")
        _exact(self.singleton_conclusion_profile, "exact-bound-instance-is-not-graceful-v1", label="ExactNegativeCompoundPlan.singleton_conclusion_profile")
        _exact(self.root_bridge_profile, "one-valid-singleton-counterexample-refutes-universal-root-v1", label="ExactNegativeCompoundPlan.root_bridge_profile")
        _false(self.candidate_present, label="ExactNegativeCompoundPlan.candidate_present")
        _false(self.authority, label="ExactNegativeCompoundPlan.authority")
        _false(self.root_claim_established, label="ExactNegativeCompoundPlan.root_claim_established")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExactNegativeCompoundPlan":
        require_exact_keys(value, cls._FIELDS, label="ExactNegativeCompoundPlan")
        raw_scope = value["candidate_scope"]
        raw_component_roles = value["required_component_roles"]
        raw_validation_routes = value["required_validation_routes"]
        if type(raw_component_roles) is not list:
            raise GraphSchemaError(
                "ExactNegativeCompoundPlan.required_component_roles must be an array"
            )
        if type(raw_validation_routes) is not list:
            raise GraphSchemaError(
                "ExactNegativeCompoundPlan.required_validation_routes must be an array"
            )
        return cls(
            candidate_scope=None if raw_scope is None else ExactCounterexampleScope.from_dict(raw_scope),
            compound_profile=value["compound_profile"],
            required_component_roles=_string_tuple(
                raw_component_roles,
                label="ExactNegativeCompoundPlan.required_component_roles",
            ),
            required_validation_routes=_string_tuple(
                raw_validation_routes,
                label="ExactNegativeCompoundPlan.required_validation_routes",
            ),
            singleton_conclusion_profile=value["singleton_conclusion_profile"],
            root_bridge_profile=value["root_bridge_profile"],
            candidate_present=value["candidate_present"],
            authority=value["authority"],
            root_claim_established=value["root_claim_established"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "candidate_present": self.candidate_present,
            "candidate_scope": None if self.candidate_scope is None else self.candidate_scope.to_dict(),
            "compound_profile": self.compound_profile,
            "required_component_roles": list(self.required_component_roles),
            "required_validation_routes": list(self.required_validation_routes),
            "root_bridge_profile": self.root_bridge_profile,
            "root_claim_established": self.root_claim_established,
            "singleton_conclusion_profile": self.singleton_conclusion_profile,
        }


@dataclass(frozen=True, slots=True)
class PlanningDependency:
    """A useful possible route that has no core-v1 proof-edge interpretation."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "claim_status",
            "core_edge_kind",
            "dependency_id",
            "relation_profile",
            "required_future_work",
            "source_ref",
            "target_scope_profile",
        }
    )

    dependency_id: str
    source_ref: str
    relation_profile: str
    required_future_work: tuple[str, ...]
    target_scope_profile: str = ROOT_SCOPE_PROFILE
    core_edge_kind: None = None
    claim_status: None = None
    authority: bool = False

    def __post_init__(self) -> None:
        require_string(self.dependency_id, label="PlanningDependency.dependency_id")
        require_string(self.source_ref, label="PlanningDependency.source_ref")
        require_string(self.relation_profile, label="PlanningDependency.relation_profile")
        if type(self.required_future_work) is not tuple:
            raise GraphSchemaError(
                "PlanningDependency.required_future_work must be a tuple"
            )
        _string_tuple(self.required_future_work, label="PlanningDependency.required_future_work")
        _exact(self.target_scope_profile, ROOT_SCOPE_PROFILE, label="PlanningDependency.target_scope_profile")
        _optional_none(self.core_edge_kind, label="PlanningDependency.core_edge_kind")
        _optional_none(self.claim_status, label="PlanningDependency.claim_status")
        _false(self.authority, label="PlanningDependency.authority")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PlanningDependency":
        require_exact_keys(value, cls._FIELDS, label="PlanningDependency")
        raw_required_future_work = value["required_future_work"]
        if type(raw_required_future_work) is not list:
            raise GraphSchemaError(
                "PlanningDependency.required_future_work must be an array"
            )
        return cls(
            dependency_id=value["dependency_id"],
            source_ref=value["source_ref"],
            relation_profile=value["relation_profile"],
            required_future_work=_string_tuple(
                raw_required_future_work,
                label="PlanningDependency.required_future_work",
            ),
            target_scope_profile=value["target_scope_profile"],
            core_edge_kind=value["core_edge_kind"],
            claim_status=value["claim_status"],
            authority=value["authority"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "claim_status": self.claim_status,
            "core_edge_kind": self.core_edge_kind,
            "dependency_id": self.dependency_id,
            "relation_profile": self.relation_profile,
            "required_future_work": list(self.required_future_work),
            "source_ref": self.source_ref,
            "target_scope_profile": self.target_scope_profile,
        }


@dataclass(frozen=True, slots=True)
class BudgetCeiling:
    _FIELDS: ClassVar[frozenset[str]] = frozenset({"maximum", "name", "unit"})

    name: str
    maximum: int
    unit: str

    def __post_init__(self) -> None:
        require_string(self.name, label="BudgetCeiling.name")
        require_int(self.maximum, label="BudgetCeiling.maximum", minimum=1)
        require_string(self.unit, label="BudgetCeiling.unit")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "BudgetCeiling":
        require_exact_keys(value, cls._FIELDS, label="BudgetCeiling")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"maximum": self.maximum, "name": self.name, "unit": self.unit}


@dataclass(frozen=True, slots=True)
class StrategyAction:
    """One canonical LLM-facing discovery action with a closed authority ceiling."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "action_id",
            "action_kind",
            "authority_effect",
            "budget_ceilings",
            "expected_evidence_profile",
            "producer_trust",
            "target_scope_ref",
        }
    )

    action_id: str
    action_kind: str
    target_scope_ref: str
    expected_evidence_profile: str
    budget_ceilings: tuple[BudgetCeiling, ...]
    producer_trust: str = UNTRUSTED_LLM_PRODUCER
    authority_effect: str = NO_AUTHORITY_EFFECT

    def __post_init__(self) -> None:
        require_string(self.action_id, label="StrategyAction.action_id")
        _closed_string(self.action_kind, ACTION_KINDS, label="StrategyAction.action_kind")
        require_string(self.target_scope_ref, label="StrategyAction.target_scope_ref")
        require_string(self.expected_evidence_profile, label="StrategyAction.expected_evidence_profile")
        if type(self.budget_ceilings) is not tuple or not self.budget_ceilings:
            raise GraphSchemaError("StrategyAction.budget_ceilings must be a nonempty tuple")
        if any(type(item) is not BudgetCeiling for item in self.budget_ceilings):
            raise GraphSchemaError("StrategyAction.budget_ceilings contain a wrong type")
        for item in self.budget_ceilings:
            item.__post_init__()
        names = tuple(item.name for item in self.budget_ceilings)
        if names != tuple(sorted(set(names))):
            raise GraphSchemaError("StrategyAction budget names must be sorted and unique")
        _exact(self.producer_trust, UNTRUSTED_LLM_PRODUCER, label="StrategyAction.producer_trust")
        _exact(self.authority_effect, NO_AUTHORITY_EFFECT, label="StrategyAction.authority_effect")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "StrategyAction":
        require_exact_keys(value, cls._FIELDS, label="StrategyAction")
        raw = value["budget_ceilings"]
        if type(raw) is not list:
            raise GraphSchemaError("StrategyAction.budget_ceilings must be an array")
        return cls(
            action_id=value["action_id"],
            action_kind=value["action_kind"],
            target_scope_ref=value["target_scope_ref"],
            expected_evidence_profile=value["expected_evidence_profile"],
            budget_ceilings=tuple(BudgetCeiling.from_dict(item) for item in raw),
            producer_trust=value["producer_trust"],
            authority_effect=value["authority_effect"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "action_id": self.action_id,
            "action_kind": self.action_kind,
            "authority_effect": self.authority_effect,
            "budget_ceilings": [item.to_dict() for item in self.budget_ceilings],
            "expected_evidence_profile": self.expected_evidence_profile,
            "producer_trust": self.producer_trust,
            "target_scope_ref": self.target_scope_ref,
        }


@dataclass(frozen=True, slots=True)
class UniversalCampaignSeed:
    """Canonical starting frontier; never itself a runtime campaign record."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "core_records_created",
            "exact_counterexample_scopes",
            "frontier_profile",
            "literature_subregions",
            "negative_compound_plan",
            "observations",
            "planning_dependencies",
            "reduction_subregions",
            "root_scope",
            "schema_version",
            "seed_state",
            "strategy_actions",
        }
    )

    root_scope: UniversalSixArmScope
    literature_subregions: tuple[LiteratureSubregion, ...]
    reduction_subregions: tuple[ReductionSubregion, ...]
    observations: tuple[BoundedObservation, ...]
    exact_counterexample_scopes: tuple[ExactCounterexampleScope, ...]
    negative_compound_plan: ExactNegativeCompoundPlan
    planning_dependencies: tuple[PlanningDependency, ...]
    strategy_actions: tuple[StrategyAction, ...]
    frontier_profile: str = FRONTIER_PROFILE
    seed_state: str = SEED_STATE
    authority: bool = False
    core_records_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="UniversalCampaignSeed.schema_version")
        _exact(self.frontier_profile, FRONTIER_PROFILE, label="UniversalCampaignSeed.frontier_profile")
        _exact(self.seed_state, SEED_STATE, label="UniversalCampaignSeed.seed_state")
        _false(self.authority, label="UniversalCampaignSeed.authority")
        _false(self.core_records_created, label="UniversalCampaignSeed.core_records_created")
        typed = (
            (self.root_scope, UniversalSixArmScope, "root_scope"),
            (self.negative_compound_plan, ExactNegativeCompoundPlan, "negative_compound_plan"),
        )
        for value, expected, label in typed:
            if type(value) is not expected:
                raise GraphSchemaError(f"UniversalCampaignSeed.{label} has wrong type")
            value.__post_init__()
        arrays = (
            (self.literature_subregions, LiteratureSubregion, "literature_subregions"),
            (self.reduction_subregions, ReductionSubregion, "reduction_subregions"),
            (self.observations, BoundedObservation, "observations"),
            (self.exact_counterexample_scopes, ExactCounterexampleScope, "exact_counterexample_scopes"),
            (self.planning_dependencies, PlanningDependency, "planning_dependencies"),
            (self.strategy_actions, StrategyAction, "strategy_actions"),
        )
        for values, expected, label in arrays:
            if type(values) is not tuple or any(type(item) is not expected for item in values):
                raise GraphSchemaError(f"UniversalCampaignSeed.{label} has wrong container or item type")
            for item in values:
                item.__post_init__()
        if not self.literature_subregions or not self.reduction_subregions or not self.observations:
            raise GraphSchemaError("UniversalCampaignSeed requires literature, reduction, and observation entries")
        if self.exact_counterexample_scopes:
            raise GraphSchemaError("the preapproval seed must not claim a counterexample scope")
        if {action.action_kind for action in self.strategy_actions} != ACTION_KINDS:
            raise GraphSchemaError("UniversalCampaignSeed must contain all five discovery action kinds")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "UniversalCampaignSeed":
        require_exact_keys(value, cls._FIELDS, label="UniversalCampaignSeed")

        def array(name: str, parser: Any) -> tuple[Any, ...]:
            raw = value[name]
            if type(raw) is not list:
                raise GraphSchemaError(f"UniversalCampaignSeed.{name} must be an array")
            return tuple(parser(item) for item in raw)

        return cls(
            root_scope=UniversalSixArmScope.from_dict(value["root_scope"]),
            literature_subregions=array("literature_subregions", LiteratureSubregion.from_dict),
            reduction_subregions=array("reduction_subregions", ReductionSubregion.from_dict),
            observations=array("observations", BoundedObservation.from_dict),
            exact_counterexample_scopes=array("exact_counterexample_scopes", ExactCounterexampleScope.from_dict),
            negative_compound_plan=ExactNegativeCompoundPlan.from_dict(value["negative_compound_plan"]),
            planning_dependencies=array("planning_dependencies", PlanningDependency.from_dict),
            strategy_actions=array("strategy_actions", StrategyAction.from_dict),
            frontier_profile=value["frontier_profile"],
            seed_state=value["seed_state"],
            authority=value["authority"],
            core_records_created=value["core_records_created"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "UniversalCampaignSeed":
        if type(payload) is not bytes or not 0 < len(payload) <= MAX_FRONTIER_BYTES:
            raise GraphSchemaError("UniversalCampaignSeed payload is outside its byte boundary")
        return cls.from_dict(decode_canonical_object(payload, label="UniversalCampaignSeed"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "core_records_created": self.core_records_created,
            "exact_counterexample_scopes": [item.to_dict() for item in self.exact_counterexample_scopes],
            "frontier_profile": self.frontier_profile,
            "literature_subregions": [item.to_dict() for item in self.literature_subregions],
            "negative_compound_plan": self.negative_compound_plan.to_dict(),
            "observations": [item.to_dict() for item in self.observations],
            "planning_dependencies": [item.to_dict() for item in self.planning_dependencies],
            "reduction_subregions": [item.to_dict() for item in self.reduction_subregions],
            "root_scope": self.root_scope.to_dict(),
            "schema_version": self.schema_version,
            "seed_state": self.seed_state,
            "strategy_actions": [item.to_dict() for item in self.strategy_actions],
        }

    def to_bytes(self) -> bytes:
        payload = encode_canonical_object(self.to_dict(), label="UniversalCampaignSeed")
        if len(payload) > MAX_FRONTIER_BYTES:
            raise GraphSchemaError("UniversalCampaignSeed exceeds its byte boundary")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def proofgraph_records(self) -> tuple[()]:
        """Return no core records; promotion requires a different reviewed API."""

        return ()


def _budget(*items: tuple[str, int, str]) -> tuple[BudgetCeiling, ...]:
    return tuple(BudgetCeiling(*item) for item in sorted(items))


def default_universal_campaign_seed() -> UniversalCampaignSeed:
    """Return the checked-in v1 research frontier with no runtime authority."""

    literature = LiteratureSubregion(
        region_id="equal-arm-six-leg-family",
        selector_profile="all-six-arm-lengths-equal-v1",
        source_id="bahls-lake-wertheim-2010-families-of-spiders",
    )
    reduction = ReductionSubregion(
        reduction_id="hub-zero-five-arm-conditional-route",
        auxiliary_statement_profile="every-five-arm-spider-has-graceful-labeling-with-hub-label-zero-v1",
        source_id="dumitru-nacu-2026-proposition-3.8",
        relation_profile="conditional-sufficient-route-to-universal-root-v1",
    )
    observations = (
        BoundedObservation(
            observation_id="local-dfs-through-15-edges",
            maximum_total_edge_count=15,
            observed_profile_count=7,
            method_profile="deterministic-dfs-primary-and-independent-certificate-check-v1",
            result_profile="locally-double-checked-all-found-v1",
            per_instance_node_limit=2_000,
        ),
        BoundedObservation(
            observation_id="literature-report-through-34-edges",
            maximum_total_edge_count=34,
            observed_profile_count=2_235,
            method_profile="dumitru-nacu-2026-reported-enumeration-not-locally-replayed-v1",
            result_profile="literature-reported-all-positive-v1",
            per_instance_node_limit=None,
        ),
    )
    dependencies = (
        PlanningDependency(
            dependency_id="plan-formalize-equal-arm-literature-region",
            source_ref=literature.region_id,
            relation_profile="reported-subregion-coverage-requires-source-and-formal-review-v1",
            required_future_work=(
                "archive-and-hash-source",
                "formalize-theorem-and-scope",
                "prove-coverage-relation",
            ),
        ),
        PlanningDependency(
            dependency_id="plan-prove-hub-zero-five-arm-route",
            source_ref=reduction.reduction_id,
            relation_profile=reduction.relation_profile,
            required_future_work=(
                "formalize-conditional-reduction",
                "prove-hub-zero-five-arm-auxiliary",
                "validate-exact-scope-transport",
            ),
        ),
    )
    actions = (
        StrategyAction(
            action_id="extract-literature-boundaries",
            action_kind="literature-boundary-extraction",
            target_scope_ref=ROOT_SCOPE_PROFILE,
            expected_evidence_profile="source-pinned-theorem-scope-candidates-v1",
            budget_ceilings=_budget(("documents", 32, "documents"), ("output_bytes", 262_144, "bytes")),
        ),
        StrategyAction(
            action_id="search-hub-zero-reduction-proof",
            action_kind="reduction-proof-search",
            target_scope_ref=reduction.reduction_id,
            expected_evidence_profile="formal-lemma-and-assembly-candidates-v1",
            budget_ceilings=_budget(("proposal_count", 128, "proposals"), ("wall_seconds", 86_400, "seconds")),
        ),
        StrategyAction(
            action_id="synthesize-constructive-families",
            action_kind="constructive-family-synthesis",
            target_scope_ref=ROOT_SCOPE_PROFILE,
            expected_evidence_profile="parameterized-labeling-lemma-candidates-v1",
            budget_ceilings=_budget(("proposal_count", 256, "proposals"), ("wall_seconds", 86_400, "seconds")),
        ),
        StrategyAction(
            action_id="search-exact-singleton-counterexample",
            action_kind="exact-singleton-counterexample-search",
            target_scope_ref="exact-singleton-candidate-selected-under-root-v1",
            expected_evidence_profile="exact-instance-cnf-lrat-compound-candidate-v1",
            budget_ceilings=_budget(("maximum_total_edges", 64, "edges"), ("profile_count", 10_000, "profiles"), ("wall_seconds", 86_400, "seconds")),
        ),
        StrategyAction(
            action_id="extend-bounded-positive-frontier",
            action_kind="bounded-computation",
            target_scope_ref="sorted-six-arm-profiles-total-edges-at-most-32-v1",
            expected_evidence_profile="per-instance-double-checked-positive-candidates-or-inconclusive-telemetry-v1",
            budget_ceilings=_budget(("maximum_total_edges", 32, "edges"), ("node_count_per_instance", 1_000_000, "nodes"), ("wall_seconds", 86_400, "seconds")),
        ),
    )
    return UniversalCampaignSeed(
        root_scope=UniversalSixArmScope(),
        literature_subregions=(literature,),
        reduction_subregions=(reduction,),
        observations=observations,
        exact_counterexample_scopes=(),
        negative_compound_plan=ExactNegativeCompoundPlan(),
        planning_dependencies=dependencies,
        strategy_actions=actions,
    )


__all__ = [
    "ACTION_KINDS",
    "BoundedObservation",
    "BudgetCeiling",
    "ExactCounterexampleScope",
    "ExactNegativeCompoundPlan",
    "FRONTIER_PROFILE",
    "LiteratureSubregion",
    "NO_AUTHORITY_EFFECT",
    "PlanningDependency",
    "ReductionSubregion",
    "StrategyAction",
    "UNTRUSTED_LLM_PRODUCER",
    "UniversalCampaignSeed",
    "UniversalSixArmScope",
    "default_universal_campaign_seed",
]
