"""Canonical discovery scopes for the universal six-arm spider campaign.

These values describe research targets only.  Every scope is deliberately
authority-inert and none of them constructs a core ProofGraph ``Claim``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final, TypeAlias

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
from proofgraph_spiders.models import (
    SIX_ARM_SPIDER_VERTEX_ENCODING,
    SixArmSpiderInstance,
)


SCOPE_WIRE_PROFILE: Final[str] = "proofgraph.spiders.universal.discovery-scope/1"
MAX_SCOPE_BYTES: Final[int] = 64 * 1024

UNIVERSAL_ROOT_SCOPE_KIND: Final[str] = "universal-root"
LITERATURE_SUBREGION_SCOPE_KIND: Final[str] = "literature-subregion"
HUB_ZERO_FIVE_ARM_SCOPE_KIND: Final[str] = "hub-zero-five-arm-auxiliary"
CONSTRUCTIVE_FAMILY_SCOPE_KIND: Final[str] = "constructive-family"
EXACT_SINGLETON_SCOPE_KIND: Final[str] = "exact-singleton"

UNIVERSAL_ROOT_PROFILE: Final[str] = (
    "all-sorted-six-nontrivial-arm-spiders-v1"
)
HUB_ZERO_FIVE_ARM_PROFILE: Final[str] = (
    "every-sorted-five-nontrivial-arm-spider-has-hub-zero-graceful-labeling-v1"
)
FIVE_ARM_SCOPE_PROFILE: Final[str] = "all-sorted-five-nontrivial-arm-spiders-v1"
HUB_ZERO_REDUCTION_RELATION_PROFILE: Final[str] = (
    "hub-zero-five-arm-safe-zone-reduction-for-sorted-six-nontrivial-arms-v1"
)
AFFINE_FAMILY_PROFILE: Final[str] = "affine-offset-six-arm-family-v1"

LITERATURE_REGION_SPECS: Final[Mapping[str, tuple[str, str, int | None]]] = MappingProxyType({
    "equal-arm-six-leg-family": (
        "all-six-arm-lengths-equal-v1",
        "all-equal",
        None,
    ),
    "reported-positive-through-34-edges": (
        "sorted-six-arm-total-edge-count-at-most-34-v1",
        "none",
        34,
    ),
})


def _exact(value: object, expected: object, *, label: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise GraphSchemaError(f"{label} must be exactly {expected!r}")


def _false(value: object, *, label: str) -> None:
    if type(value) is not bool or value:
        raise GraphSchemaError(f"{label} must be false")


def _scope_bytes(model: object, value: Mapping[str, Any], *, label: str) -> bytes:
    post_init = getattr(model, "__post_init__", None)
    if not callable(post_init):
        raise GraphSchemaError(f"{label} has no scope validator")
    post_init()
    payload = encode_canonical_object(value, label=label)
    if len(payload) > MAX_SCOPE_BYTES:
        raise GraphSchemaError(f"{label} exceeds its byte boundary")
    return payload


@dataclass(frozen=True, slots=True)
class UniversalRootScope:
    """The exact unresolved root ``forall 2 <= a1 <= ... <= a6``."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "arm_order",
            "authority",
            "minimum_arm_length",
            "quantifier",
            "schema_version",
            "scope_kind",
            "scope_profile",
            "vertex_encoding",
        }
    )

    scope_kind: str = UNIVERSAL_ROOT_SCOPE_KIND
    scope_profile: str = UNIVERSAL_ROOT_PROFILE
    quantifier: str = "forall"
    arm_count: int = 6
    minimum_arm_length: int = 2
    arm_order: str = "nondecreasing"
    vertex_encoding: str = SIX_ARM_SPIDER_VERTEX_ENCODING
    authority: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="UniversalRootScope.schema_version")
        _exact(self.scope_kind, UNIVERSAL_ROOT_SCOPE_KIND, label="UniversalRootScope.scope_kind")
        _exact(self.scope_profile, UNIVERSAL_ROOT_PROFILE, label="UniversalRootScope.scope_profile")
        _exact(self.quantifier, "forall", label="UniversalRootScope.quantifier")
        _exact(self.arm_count, 6, label="UniversalRootScope.arm_count")
        _exact(self.minimum_arm_length, 2, label="UniversalRootScope.minimum_arm_length")
        _exact(self.arm_order, "nondecreasing", label="UniversalRootScope.arm_order")
        _exact(self.vertex_encoding, SIX_ARM_SPIDER_VERTEX_ENCODING, label="UniversalRootScope.vertex_encoding")
        _false(self.authority, label="UniversalRootScope.authority")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "UniversalRootScope":
        require_exact_keys(value, cls._FIELDS, label="UniversalRootScope")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_count": self.arm_count,
            "arm_order": self.arm_order,
            "authority": self.authority,
            "minimum_arm_length": self.minimum_arm_length,
            "quantifier": self.quantifier,
            "schema_version": self.schema_version,
            "scope_kind": self.scope_kind,
            "scope_profile": self.scope_profile,
            "vertex_encoding": self.vertex_encoding,
        }

    def to_bytes(self) -> bytes:
        return _scope_bytes(self, self.to_dict(), label="UniversalRootScope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class LiteratureSubregionScope:
    """One closed literature/search region, without asserting its coverage."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "authority",
            "equality_constraint",
            "maximum_total_edge_count",
            "minimum_arm_length",
            "region_id",
            "schema_version",
            "scope_kind",
            "selector_profile",
        }
    )

    region_id: str
    selector_profile: str
    equality_constraint: str
    maximum_total_edge_count: int | None
    scope_kind: str = LITERATURE_SUBREGION_SCOPE_KIND
    arm_count: int = 6
    minimum_arm_length: int = 2
    authority: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="LiteratureSubregionScope.schema_version")
        _exact(self.scope_kind, LITERATURE_SUBREGION_SCOPE_KIND, label="LiteratureSubregionScope.scope_kind")
        require_string(self.region_id, label="LiteratureSubregionScope.region_id")
        expected = LITERATURE_REGION_SPECS.get(self.region_id)
        if expected is None:
            raise GraphSchemaError("LiteratureSubregionScope.region_id is unsupported")
        _exact(
            (self.selector_profile, self.equality_constraint, self.maximum_total_edge_count),
            expected,
            label="LiteratureSubregionScope selector",
        )
        _exact(self.arm_count, 6, label="LiteratureSubregionScope.arm_count")
        _exact(self.minimum_arm_length, 2, label="LiteratureSubregionScope.minimum_arm_length")
        _false(self.authority, label="LiteratureSubregionScope.authority")

    @classmethod
    def for_region(cls, region_id: str) -> "LiteratureSubregionScope":
        expected = LITERATURE_REGION_SPECS.get(region_id)
        if expected is None:
            raise GraphSchemaError("LiteratureSubregionScope.region_id is unsupported")
        return cls(region_id, *expected)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "LiteratureSubregionScope":
        require_exact_keys(value, cls._FIELDS, label="LiteratureSubregionScope")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_count": self.arm_count,
            "authority": self.authority,
            "equality_constraint": self.equality_constraint,
            "maximum_total_edge_count": self.maximum_total_edge_count,
            "minimum_arm_length": self.minimum_arm_length,
            "region_id": self.region_id,
            "schema_version": self.schema_version,
            "scope_kind": self.scope_kind,
            "selector_profile": self.selector_profile,
        }

    def to_bytes(self) -> bytes:
        return _scope_bytes(self, self.to_dict(), label="LiteratureSubregionScope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class HubZeroFiveArmScope:
    """The smallest hub-zero auxiliary sufficient for the restricted root."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "arm_order",
            "auxiliary_statement_profile",
            "authority",
            "hub_label",
            "minimum_arm_length",
            "quantifier",
            "reduction_relation_profile",
            "schema_version",
            "scope_kind",
            "scope_profile",
        }
    )

    scope_kind: str = HUB_ZERO_FIVE_ARM_SCOPE_KIND
    scope_profile: str = FIVE_ARM_SCOPE_PROFILE
    auxiliary_statement_profile: str = HUB_ZERO_FIVE_ARM_PROFILE
    reduction_relation_profile: str = HUB_ZERO_REDUCTION_RELATION_PROFILE
    quantifier: str = "forall"
    arm_count: int = 5
    minimum_arm_length: int = 2
    arm_order: str = "nondecreasing"
    hub_label: int = 0
    authority: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="HubZeroFiveArmScope.schema_version")
        _exact(self.scope_kind, HUB_ZERO_FIVE_ARM_SCOPE_KIND, label="HubZeroFiveArmScope.scope_kind")
        _exact(self.scope_profile, FIVE_ARM_SCOPE_PROFILE, label="HubZeroFiveArmScope.scope_profile")
        _exact(self.auxiliary_statement_profile, HUB_ZERO_FIVE_ARM_PROFILE, label="HubZeroFiveArmScope.auxiliary_statement_profile")
        _exact(self.reduction_relation_profile, HUB_ZERO_REDUCTION_RELATION_PROFILE, label="HubZeroFiveArmScope.reduction_relation_profile")
        _exact(self.quantifier, "forall", label="HubZeroFiveArmScope.quantifier")
        _exact(self.arm_count, 5, label="HubZeroFiveArmScope.arm_count")
        _exact(self.minimum_arm_length, 2, label="HubZeroFiveArmScope.minimum_arm_length")
        _exact(self.arm_order, "nondecreasing", label="HubZeroFiveArmScope.arm_order")
        _exact(self.hub_label, 0, label="HubZeroFiveArmScope.hub_label")
        _false(self.authority, label="HubZeroFiveArmScope.authority")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HubZeroFiveArmScope":
        require_exact_keys(value, cls._FIELDS, label="HubZeroFiveArmScope")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_count": self.arm_count,
            "arm_order": self.arm_order,
            "auxiliary_statement_profile": self.auxiliary_statement_profile,
            "authority": self.authority,
            "hub_label": self.hub_label,
            "minimum_arm_length": self.minimum_arm_length,
            "quantifier": self.quantifier,
            "reduction_relation_profile": self.reduction_relation_profile,
            "schema_version": self.schema_version,
            "scope_kind": self.scope_kind,
            "scope_profile": self.scope_profile,
        }

    def to_bytes(self) -> bytes:
        return _scope_bytes(self, self.to_dict(), label="HubZeroFiveArmScope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class ConstructiveFamilyScope:
    """A canonical affine family ``(n+d1,...,n+d6)`` with ``d1 = 0``."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "authority",
            "family_profile",
            "minimum_parameter",
            "offsets",
            "parameter_name",
            "schema_version",
            "scope_kind",
        }
    )

    offsets: tuple[int, ...]
    scope_kind: str = CONSTRUCTIVE_FAMILY_SCOPE_KIND
    family_profile: str = AFFINE_FAMILY_PROFILE
    parameter_name: str = "n"
    minimum_parameter: int = 2
    arm_count: int = 6
    authority: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="ConstructiveFamilyScope.schema_version")
        _exact(self.scope_kind, CONSTRUCTIVE_FAMILY_SCOPE_KIND, label="ConstructiveFamilyScope.scope_kind")
        _exact(self.family_profile, AFFINE_FAMILY_PROFILE, label="ConstructiveFamilyScope.family_profile")
        _exact(self.parameter_name, "n", label="ConstructiveFamilyScope.parameter_name")
        _exact(self.minimum_parameter, 2, label="ConstructiveFamilyScope.minimum_parameter")
        _exact(self.arm_count, 6, label="ConstructiveFamilyScope.arm_count")
        if type(self.offsets) is not tuple or len(self.offsets) != 6:
            raise GraphSchemaError("ConstructiveFamilyScope.offsets must be an exact six-item tuple")
        for index, offset in enumerate(self.offsets):
            require_int(offset, label=f"ConstructiveFamilyScope.offsets[{index}]", minimum=0)
        if self.offsets != tuple(sorted(self.offsets)) or self.offsets[0] != 0:
            raise GraphSchemaError("ConstructiveFamilyScope.offsets must be sorted and start at zero")
        _false(self.authority, label="ConstructiveFamilyScope.authority")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ConstructiveFamilyScope":
        require_exact_keys(value, cls._FIELDS, label="ConstructiveFamilyScope")
        raw_offsets = value["offsets"]
        if type(raw_offsets) is not list:
            raise GraphSchemaError("ConstructiveFamilyScope.offsets must be an array")
        return cls(
            offsets=tuple(raw_offsets),
            scope_kind=value["scope_kind"],
            family_profile=value["family_profile"],
            parameter_name=value["parameter_name"],
            minimum_parameter=value["minimum_parameter"],
            arm_count=value["arm_count"],
            authority=value["authority"],
            schema_version=value["schema_version"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_count": self.arm_count,
            "authority": self.authority,
            "family_profile": self.family_profile,
            "minimum_parameter": self.minimum_parameter,
            "offsets": list(self.offsets),
            "parameter_name": self.parameter_name,
            "schema_version": self.schema_version,
            "scope_kind": self.scope_kind,
        }

    def to_bytes(self) -> bytes:
        return _scope_bytes(self, self.to_dict(), label="ConstructiveFamilyScope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class ExactSingletonScope:
    """One exact six-arm instance; the scope does not assert an outcome."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_lengths",
            "authority",
            "cardinality",
            "instance_payload_digest",
            "schema_version",
            "scope_kind",
            "vertex_encoding",
        }
    )

    arm_lengths: tuple[int, ...]
    instance_payload_digest: str
    scope_kind: str = EXACT_SINGLETON_SCOPE_KIND
    cardinality: int = 1
    vertex_encoding: str = SIX_ARM_SPIDER_VERTEX_ENCODING
    authority: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="ExactSingletonScope.schema_version")
        _exact(self.scope_kind, EXACT_SINGLETON_SCOPE_KIND, label="ExactSingletonScope.scope_kind")
        instance = SixArmSpiderInstance(
            arm_lengths=self.arm_lengths,
            vertex_encoding=self.vertex_encoding,
            schema_version=self.schema_version,
        )
        require_canonical_digest(self.instance_payload_digest, label="ExactSingletonScope.instance_payload_digest")
        if self.instance_payload_digest != instance.payload_digest:
            raise GraphSchemaError("ExactSingletonScope instance digest does not match its arms")
        _exact(self.cardinality, 1, label="ExactSingletonScope.cardinality")
        _false(self.authority, label="ExactSingletonScope.authority")

    @classmethod
    def for_instance(cls, instance: SixArmSpiderInstance) -> "ExactSingletonScope":
        if type(instance) is not SixArmSpiderInstance:
            raise GraphSchemaError("ExactSingletonScope requires an exact SixArmSpiderInstance")
        instance.__post_init__()
        return cls(instance.arm_lengths, instance.payload_digest, vertex_encoding=instance.vertex_encoding)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExactSingletonScope":
        require_exact_keys(value, cls._FIELDS, label="ExactSingletonScope")
        raw_lengths = value["arm_lengths"]
        if type(raw_lengths) is not list:
            raise GraphSchemaError("ExactSingletonScope.arm_lengths must be an array")
        return cls(
            arm_lengths=tuple(raw_lengths),
            instance_payload_digest=value["instance_payload_digest"],
            scope_kind=value["scope_kind"],
            cardinality=value["cardinality"],
            vertex_encoding=value["vertex_encoding"],
            authority=value["authority"],
            schema_version=value["schema_version"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_lengths": list(self.arm_lengths),
            "authority": self.authority,
            "cardinality": self.cardinality,
            "instance_payload_digest": self.instance_payload_digest,
            "schema_version": self.schema_version,
            "scope_kind": self.scope_kind,
            "vertex_encoding": self.vertex_encoding,
        }

    def to_bytes(self) -> bytes:
        return _scope_bytes(self, self.to_dict(), label="ExactSingletonScope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


DiscoveryScope: TypeAlias = (
    UniversalRootScope
    | LiteratureSubregionScope
    | HubZeroFiveArmScope
    | ConstructiveFamilyScope
    | ExactSingletonScope
)

_SCOPE_PARSERS: Final[Mapping[str, type[Any]]] = MappingProxyType({
    UNIVERSAL_ROOT_SCOPE_KIND: UniversalRootScope,
    LITERATURE_SUBREGION_SCOPE_KIND: LiteratureSubregionScope,
    HUB_ZERO_FIVE_ARM_SCOPE_KIND: HubZeroFiveArmScope,
    CONSTRUCTIVE_FAMILY_SCOPE_KIND: ConstructiveFamilyScope,
    EXACT_SINGLETON_SCOPE_KIND: ExactSingletonScope,
})


def discovery_scope_from_dict(value: Mapping[str, Any]) -> DiscoveryScope:
    if type(value) is not dict:
        raise GraphSchemaError("DiscoveryScope must be an exact object")
    scope_kind = require_string(value.get("scope_kind"), label="DiscoveryScope.scope_kind")
    parser = _SCOPE_PARSERS.get(scope_kind)
    if parser is None:
        raise GraphSchemaError("DiscoveryScope.scope_kind is unsupported")
    return parser.from_dict(value)


def discovery_scope_from_bytes(payload: bytes) -> DiscoveryScope:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_SCOPE_BYTES:
        raise GraphSchemaError("DiscoveryScope payload is outside its byte boundary")
    return discovery_scope_from_dict(decode_canonical_object(payload, label="DiscoveryScope"))


def discovery_scope_to_bytes(scope: DiscoveryScope) -> bytes:
    if type(scope) not in tuple(_SCOPE_PARSERS.values()):
        raise GraphSchemaError("DiscoveryScope has an unsupported concrete type")
    return scope.to_bytes()


def discovery_scope_digest(scope: DiscoveryScope) -> str:
    return sha256_digest(discovery_scope_to_bytes(scope))


__all__ = [
    "AFFINE_FAMILY_PROFILE",
    "CONSTRUCTIVE_FAMILY_SCOPE_KIND",
    "ConstructiveFamilyScope",
    "DiscoveryScope",
    "EXACT_SINGLETON_SCOPE_KIND",
    "ExactSingletonScope",
    "FIVE_ARM_SCOPE_PROFILE",
    "HUB_ZERO_FIVE_ARM_PROFILE",
    "HUB_ZERO_FIVE_ARM_SCOPE_KIND",
    "HUB_ZERO_REDUCTION_RELATION_PROFILE",
    "HubZeroFiveArmScope",
    "LITERATURE_REGION_SPECS",
    "LITERATURE_SUBREGION_SCOPE_KIND",
    "LiteratureSubregionScope",
    "MAX_SCOPE_BYTES",
    "SCOPE_WIRE_PROFILE",
    "UNIVERSAL_ROOT_PROFILE",
    "UNIVERSAL_ROOT_SCOPE_KIND",
    "UniversalRootScope",
    "discovery_scope_digest",
    "discovery_scope_from_bytes",
    "discovery_scope_from_dict",
    "discovery_scope_to_bytes",
]
