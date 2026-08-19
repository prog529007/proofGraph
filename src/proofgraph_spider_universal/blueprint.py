"""Source-only blueprint for the first universal spider discovery campaign.

This is deliberately not :class:`proofgraph.onboarding.CampaignPlan`: no
problem package, policy, semantic approval, activation, or executor authority
has been frozen.  The blueprint provides deterministic identities and an
retention layout for arbitrary LLM outputs while remaining ineligible for
authoritative runtime use.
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
    require_schema_version,
    require_string,
)
from proofgraph_spiders.universal_frontier import (
    ACTION_KINDS,
    BudgetCeiling,
    default_universal_campaign_seed,
)

from .artifacts import (
    hub_zero_conditional_reduction_statement,
    hub_zero_five_arm_statement,
    safe_zone_assembly_statement,
    universal_root_statement,
)
from .domain import (
    DISCOVERY_SUBMISSION_ARTIFACT_KIND,
    DOMAIN_PACK_AND_VERSION,
    VALIDATED_CONSTRUCTION_ARTIFACT_KIND,
    VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND,
    VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND,
)
from .scopes import (
    ConstructiveFamilyScope,
    HubZeroFiveArmScope,
    LiteratureSubregionScope,
    UniversalRootScope,
)


BLUEPRINT_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.discovery-campaign-blueprint/1"
)
MAX_BLUEPRINT_BYTES: Final[int] = 256 * 1024

CAMPAIGN_SOURCE_INVENTORY: Final[tuple[str, ...]] = (
    "README.md",
    "campaign.blueprint.json",
    "campaign.source.json",
    "proposal.contract.json",
    "scope.catalog.json",
    "source.inventory.json",
    "statements.catalog.json",
)
# Historical replay fixtures live beside the source-only proposal for portable
# testing, but are deliberately excluded from the authority-bearing blueprint
# inventory and therefore cannot change its frozen payload digest.
CAMPAIGN_NONAUTHORITATIVE_AUXILIARY_DIRECTORIES: Final[tuple[str, ...]] = (
    "fixtures",
)

_ADAPTER_TARGETS: Final[frozenset[str]] = frozenset(
    {
        VALIDATED_CONSTRUCTION_ARTIFACT_KIND,
        VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND,
        VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND,
    }
)


def _exact(value: object, expected: object, *, label: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise GraphSchemaError(f"{label} must be exactly {expected!r}")


def _false(value: object, *, label: str) -> None:
    if type(value) is not bool or value:
        raise GraphSchemaError(f"{label} must be false")


def _string_tuple(value: object, *, label: str, nonempty: bool = True) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise GraphSchemaError(f"{label} must be an exact tuple")
    result = tuple(require_string(item, label=f"{label}[{index}]") for index, item in enumerate(value))
    if nonempty and not result:
        raise GraphSchemaError(f"{label} must not be empty")
    if result != tuple(sorted(set(result))):
        raise GraphSchemaError(f"{label} must be sorted and unique")
    return result


@dataclass(frozen=True, slots=True)
class CampaignNodeBlueprint:
    """One bounded focus whose retained adapter summary has a closed codec."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "action_id",
            "action_kind",
            "adapter_target_artifact_kinds",
            "authority",
            "budget_ceilings",
            "focus_scope_digest",
            "node_id",
            "output_artifact_kind",
            "schema_version",
            "target_scope_digest",
        }
    )

    node_id: str
    action_id: str
    action_kind: str
    target_scope_digest: str
    focus_scope_digest: str | None
    budget_ceilings: tuple[BudgetCeiling, ...]
    adapter_target_artifact_kinds: tuple[str, ...]
    output_artifact_kind: str = DISCOVERY_SUBMISSION_ARTIFACT_KIND
    authority: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="CampaignNodeBlueprint.schema_version")
        require_string(self.node_id, label="CampaignNodeBlueprint.node_id")
        require_string(self.action_id, label="CampaignNodeBlueprint.action_id")
        if self.action_kind not in ACTION_KINDS:
            raise GraphSchemaError("CampaignNodeBlueprint.action_kind is unsupported")
        require_canonical_digest(self.target_scope_digest, label="CampaignNodeBlueprint.target_scope_digest")
        if self.focus_scope_digest is not None:
            require_canonical_digest(self.focus_scope_digest, label="CampaignNodeBlueprint.focus_scope_digest")
        if type(self.budget_ceilings) is not tuple or not self.budget_ceilings:
            raise GraphSchemaError("CampaignNodeBlueprint.budget_ceilings must be a nonempty tuple")
        if any(type(item) is not BudgetCeiling for item in self.budget_ceilings):
            raise GraphSchemaError("CampaignNodeBlueprint.budget_ceilings has a wrong item type")
        for item in self.budget_ceilings:
            item.__post_init__()
        names = tuple(item.name for item in self.budget_ceilings)
        if names != tuple(sorted(set(names))):
            raise GraphSchemaError("CampaignNodeBlueprint budget names must be sorted and unique")
        adapters = _string_tuple(self.adapter_target_artifact_kinds, label="CampaignNodeBlueprint.adapter_target_artifact_kinds", nonempty=False)
        if any(item not in _ADAPTER_TARGETS for item in adapters):
            raise GraphSchemaError("CampaignNodeBlueprint has an unsupported adapter target")
        _exact(self.output_artifact_kind, DISCOVERY_SUBMISSION_ARTIFACT_KIND, label="CampaignNodeBlueprint.output_artifact_kind")
        _false(self.authority, label="CampaignNodeBlueprint.authority")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CampaignNodeBlueprint":
        require_exact_keys(value, cls._FIELDS, label="CampaignNodeBlueprint")
        raw_budget = value["budget_ceilings"]
        raw_adapters = value["adapter_target_artifact_kinds"]
        if type(raw_budget) is not list:
            raise GraphSchemaError("CampaignNodeBlueprint.budget_ceilings must be an array")
        if type(raw_adapters) is not list:
            raise GraphSchemaError("CampaignNodeBlueprint.adapter_target_artifact_kinds must be an array")
        return cls(
            node_id=value["node_id"],
            action_id=value["action_id"],
            action_kind=value["action_kind"],
            target_scope_digest=value["target_scope_digest"],
            focus_scope_digest=value["focus_scope_digest"],
            budget_ceilings=tuple(BudgetCeiling.from_dict(item) for item in raw_budget),
            adapter_target_artifact_kinds=_string_tuple(tuple(raw_adapters), label="CampaignNodeBlueprint.adapter_target_artifact_kinds", nonempty=False),
            output_artifact_kind=value["output_artifact_kind"],
            authority=value["authority"],
            schema_version=value["schema_version"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "action_id": self.action_id,
            "action_kind": self.action_kind,
            "adapter_target_artifact_kinds": list(self.adapter_target_artifact_kinds),
            "authority": self.authority,
            "budget_ceilings": [item.to_dict() for item in self.budget_ceilings],
            "focus_scope_digest": self.focus_scope_digest,
            "node_id": self.node_id,
            "output_artifact_kind": self.output_artifact_kind,
            "schema_version": self.schema_version,
            "target_scope_digest": self.target_scope_digest,
        }


@dataclass(frozen=True, slots=True)
class UniversalDiscoveryBlueprint:
    """Canonical preapproval plan with no executable or semantic authority."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "blueprint_profile",
            "campaign_state",
            "core_records_created",
            "domain_pack_and_version",
            "domain_registration_state",
            "eligible_for_execution",
            "frontier_seed_digest",
            "hub_zero_scope_digest",
            "hub_zero_statement_digest",
            "conditional_reduction_statement_digest",
            "node_blueprints",
            "profile_state",
            "root_scope_digest",
            "root_statement_digest",
            "safe_zone_assembly_statement_digest",
            "schema_version",
            "source_inventory",
        }
    )

    frontier_seed_digest: str
    root_scope_digest: str
    root_statement_digest: str
    hub_zero_scope_digest: str
    hub_zero_statement_digest: str
    safe_zone_assembly_statement_digest: str
    conditional_reduction_statement_digest: str
    node_blueprints: tuple[CampaignNodeBlueprint, ...]
    source_inventory: tuple[str, ...] = CAMPAIGN_SOURCE_INVENTORY
    domain_pack_and_version: str = DOMAIN_PACK_AND_VERSION
    domain_registration_state: str = "recipe-only-reviewed-implementation-digest-required"
    profile_state: str = "not-built-no-frozen-problem-package"
    campaign_state: str = "source-blueprint-only-not-activated"
    eligible_for_execution: bool = False
    core_records_created: bool = False
    authority: bool = False
    blueprint_profile: str = BLUEPRINT_PROFILE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="UniversalDiscoveryBlueprint.schema_version")
        _exact(self.blueprint_profile, BLUEPRINT_PROFILE, label="UniversalDiscoveryBlueprint.blueprint_profile")
        for name in (
            "frontier_seed_digest",
            "root_scope_digest",
            "root_statement_digest",
            "hub_zero_scope_digest",
            "hub_zero_statement_digest",
            "safe_zone_assembly_statement_digest",
            "conditional_reduction_statement_digest",
        ):
            require_canonical_digest(getattr(self, name), label=f"UniversalDiscoveryBlueprint.{name}")
        _exact(self.domain_pack_and_version, DOMAIN_PACK_AND_VERSION, label="UniversalDiscoveryBlueprint.domain_pack_and_version")
        _exact(self.domain_registration_state, "recipe-only-reviewed-implementation-digest-required", label="UniversalDiscoveryBlueprint.domain_registration_state")
        _exact(self.profile_state, "not-built-no-frozen-problem-package", label="UniversalDiscoveryBlueprint.profile_state")
        _exact(self.campaign_state, "source-blueprint-only-not-activated", label="UniversalDiscoveryBlueprint.campaign_state")
        _false(self.eligible_for_execution, label="UniversalDiscoveryBlueprint.eligible_for_execution")
        _false(self.core_records_created, label="UniversalDiscoveryBlueprint.core_records_created")
        _false(self.authority, label="UniversalDiscoveryBlueprint.authority")
        if type(self.node_blueprints) is not tuple or any(type(item) is not CampaignNodeBlueprint for item in self.node_blueprints):
            raise GraphSchemaError("UniversalDiscoveryBlueprint.node_blueprints has a wrong container or item type")
        if len(self.node_blueprints) != 5:
            raise GraphSchemaError("UniversalDiscoveryBlueprint requires exactly five research nodes")
        for item in self.node_blueprints:
            item.__post_init__()
        node_ids = tuple(item.node_id for item in self.node_blueprints)
        action_ids = tuple(item.action_id for item in self.node_blueprints)
        if node_ids != tuple(sorted(set(node_ids))):
            raise GraphSchemaError("UniversalDiscoveryBlueprint node IDs must be sorted and unique")
        if len(action_ids) != len(set(action_ids)):
            raise GraphSchemaError("UniversalDiscoveryBlueprint action IDs must be unique")
        if {item.action_kind for item in self.node_blueprints} != ACTION_KINDS:
            raise GraphSchemaError("UniversalDiscoveryBlueprint must retain all five frontier action kinds")
        _exact(self.source_inventory, CAMPAIGN_SOURCE_INVENTORY, label="UniversalDiscoveryBlueprint.source_inventory")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "UniversalDiscoveryBlueprint":
        require_exact_keys(value, cls._FIELDS, label="UniversalDiscoveryBlueprint")
        raw_nodes = value["node_blueprints"]
        raw_inventory = value["source_inventory"]
        if type(raw_nodes) is not list:
            raise GraphSchemaError("UniversalDiscoveryBlueprint.node_blueprints must be an array")
        if type(raw_inventory) is not list:
            raise GraphSchemaError("UniversalDiscoveryBlueprint.source_inventory must be an array")
        return cls(
            frontier_seed_digest=value["frontier_seed_digest"],
            root_scope_digest=value["root_scope_digest"],
            root_statement_digest=value["root_statement_digest"],
            hub_zero_scope_digest=value["hub_zero_scope_digest"],
            hub_zero_statement_digest=value["hub_zero_statement_digest"],
            safe_zone_assembly_statement_digest=value["safe_zone_assembly_statement_digest"],
            conditional_reduction_statement_digest=value["conditional_reduction_statement_digest"],
            node_blueprints=tuple(CampaignNodeBlueprint.from_dict(item) for item in raw_nodes),
            source_inventory=tuple(raw_inventory),
            domain_pack_and_version=value["domain_pack_and_version"],
            domain_registration_state=value["domain_registration_state"],
            profile_state=value["profile_state"],
            campaign_state=value["campaign_state"],
            eligible_for_execution=value["eligible_for_execution"],
            core_records_created=value["core_records_created"],
            authority=value["authority"],
            blueprint_profile=value["blueprint_profile"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "UniversalDiscoveryBlueprint":
        if type(payload) is not bytes or not 0 < len(payload) <= MAX_BLUEPRINT_BYTES:
            raise GraphSchemaError("UniversalDiscoveryBlueprint payload is outside its byte boundary")
        return cls.from_dict(decode_canonical_object(payload, label="UniversalDiscoveryBlueprint"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "blueprint_profile": self.blueprint_profile,
            "campaign_state": self.campaign_state,
            "conditional_reduction_statement_digest": self.conditional_reduction_statement_digest,
            "core_records_created": self.core_records_created,
            "domain_pack_and_version": self.domain_pack_and_version,
            "domain_registration_state": self.domain_registration_state,
            "eligible_for_execution": self.eligible_for_execution,
            "frontier_seed_digest": self.frontier_seed_digest,
            "hub_zero_scope_digest": self.hub_zero_scope_digest,
            "hub_zero_statement_digest": self.hub_zero_statement_digest,
            "node_blueprints": [item.to_dict() for item in self.node_blueprints],
            "profile_state": self.profile_state,
            "root_scope_digest": self.root_scope_digest,
            "root_statement_digest": self.root_statement_digest,
            "safe_zone_assembly_statement_digest": self.safe_zone_assembly_statement_digest,
            "schema_version": self.schema_version,
            "source_inventory": list(self.source_inventory),
        }

    def to_bytes(self) -> bytes:
        payload = encode_canonical_object(self.to_dict(), label="UniversalDiscoveryBlueprint")
        if len(payload) > MAX_BLUEPRINT_BYTES:
            raise GraphSchemaError("UniversalDiscoveryBlueprint exceeds its byte boundary")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def proofgraph_records(self) -> tuple[()]:
        return ()


def default_universal_discovery_blueprint() -> UniversalDiscoveryBlueprint:
    """Build the exact checked-in source blueprint from the existing frontier."""

    seed = default_universal_campaign_seed()
    actions = {item.action_id: item for item in seed.strategy_actions}
    root_scope = UniversalRootScope()
    hub_scope = HubZeroFiveArmScope()
    equal_scope = LiteratureSubregionScope.for_region("equal-arm-six-leg-family")
    bounded_scope = LiteratureSubregionScope.for_region("reported-positive-through-34-edges")
    equal_family = ConstructiveFamilyScope((0, 0, 0, 0, 0, 0))

    specs = (
        (
            "bounded-positive-frontier",
            "extend-bounded-positive-frontier",
            bounded_scope.payload_digest,
            (),
        ),
        (
            "constructive-family-discovery",
            "synthesize-constructive-families",
            equal_family.payload_digest,
            (VALIDATED_CONSTRUCTION_ARTIFACT_KIND, VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND),
        ),
        (
            "exact-counterexample-falsification",
            "search-exact-singleton-counterexample",
            None,
            (VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND,),
        ),
        (
            "hub-zero-reduction-discovery",
            "search-hub-zero-reduction-proof",
            hub_scope.payload_digest,
            (VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND,),
        ),
        (
            "literature-boundary-discovery",
            "extract-literature-boundaries",
            equal_scope.payload_digest,
            (VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND,),
        ),
    )
    nodes = tuple(
        CampaignNodeBlueprint(
            node_id=node_id,
            action_id=action_id,
            action_kind=actions[action_id].action_kind,
            target_scope_digest=root_scope.payload_digest,
            focus_scope_digest=focus_digest,
            budget_ceilings=actions[action_id].budget_ceilings,
            adapter_target_artifact_kinds=tuple(sorted(adapter_targets)),
        )
        for node_id, action_id, focus_digest, adapter_targets in specs
    )
    root_statement = universal_root_statement()
    hub_statement = hub_zero_five_arm_statement()
    safe_zone_statement = safe_zone_assembly_statement()
    conditional_reduction_statement = hub_zero_conditional_reduction_statement()
    return UniversalDiscoveryBlueprint(
        frontier_seed_digest=seed.payload_digest,
        root_scope_digest=root_scope.payload_digest,
        root_statement_digest=root_statement.payload_digest,
        hub_zero_scope_digest=hub_scope.payload_digest,
        hub_zero_statement_digest=hub_statement.payload_digest,
        safe_zone_assembly_statement_digest=safe_zone_statement.payload_digest,
        conditional_reduction_statement_digest=conditional_reduction_statement.payload_digest,
        node_blueprints=nodes,
    )


__all__ = [
    "BLUEPRINT_PROFILE",
    "CAMPAIGN_SOURCE_INVENTORY",
    "CampaignNodeBlueprint",
    "MAX_BLUEPRINT_BYTES",
    "UniversalDiscoveryBlueprint",
    "default_universal_discovery_blueprint",
]
