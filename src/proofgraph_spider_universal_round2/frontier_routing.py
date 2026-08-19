"""Canonical, authority-inert successor routing for spider round two.

The research workers which produced the round-two submissions remain free-form.
This module is a downstream orchestration format: it binds selected successor
questions to the retained snapshot and exact retained output identities.  It is
not a worker-output contract, a ProofGraph domain pack, or an authority-bearing
record adapter.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
from types import MappingProxyType
from typing import Any, ClassVar, Final, TypeAlias

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)


MAX_ROUTING_BYTES: Final[int] = 256 * 1024

ROUTING_PLAN_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.round2.frontier-routing-plan/1"
)
SOURCE_BINDING_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.round2.source-submission-binding/1"
)

SAFE_ZONE_SOURCE_ROLE: Final[str] = "safe-zone-formalization"
LITERATURE_SOURCE_ROLE: Final[str] = "five-arm-literature-verification"
RESIDUAL_SOURCE_ROLE: Final[str] = "residual-s222pq"
SOURCE_ROLE_ORDER: Final[tuple[str, ...]] = (
    SAFE_ZONE_SOURCE_ROLE,
    LITERATURE_SOURCE_ROLE,
    RESIDUAL_SOURCE_ROLE,
)
SOURCE_NODE_IDS: Final[Mapping[str, str]] = MappingProxyType(
    {
        SAFE_ZONE_SOURCE_ROLE: "safe-zone-formalization-round2",
        LITERATURE_SOURCE_ROLE: "five-arm-literature-verification-round2",
        RESIDUAL_SOURCE_ROLE: "residual-s222pq-round2",
    }
)

SAFE_ZONE_EVEN_LABELS_ROUTE: Final[str] = (
    "safe-zone-even-complementary-label-exact-range"
)
SAFE_ZONE_EVEN_DIFFERENCES_ROUTE: Final[str] = (
    "safe-zone-even-primary-difference-exact-range"
)
SAFE_ZONE_ODD_LABELS_ROUTE: Final[str] = (
    "safe-zone-odd-complementary-label-exact-range"
)
SAFE_ZONE_ODD_DIFFERENCES_ROUTE: Final[str] = (
    "safe-zone-odd-primary-difference-exact-range"
)
FIVE_ARM_LITERATURE_ROUTE: Final[str] = "five-arm-literature-complement"
RESIDUAL_CPQ_ROUTE: Final[str] = "residual-s222pq-cpq-construction"
ONE_OUTLIER_ROUTE: Final[str] = "residual-s2223q-one-outlier-path"

ROUTE_TYPE_ORDER: Final[tuple[str, ...]] = (
    SAFE_ZONE_EVEN_LABELS_ROUTE,
    SAFE_ZONE_EVEN_DIFFERENCES_ROUTE,
    SAFE_ZONE_ODD_LABELS_ROUTE,
    SAFE_ZONE_ODD_DIFFERENCES_ROUTE,
    FIVE_ARM_LITERATURE_ROUTE,
    RESIDUAL_CPQ_ROUTE,
    ONE_OUTLIER_ROUTE,
)

_SAFE_ROUTE_SPECS: Final[
    Mapping[tuple[str, str], tuple[str, str, str, str, str, str]]
] = MappingProxyType({
    (
        "even",
        "complementary-labels",
    ): (
        SAFE_ZONE_EVEN_LABELS_ROUTE,
        "spider.l5 = 2 * half",
        "evenSafeZoneCandidate spider half",
        "canonicalAssemblyLabels spider (evenSafeZoneCandidate spider half)",
        "0",
        "spider.vertexCount",
    ),
    (
        "even",
        "primary-differences",
    ): (
        SAFE_ZONE_EVEN_DIFFERENCES_ROUTE,
        "spider.l5 = 2 * half",
        "evenSafeZoneCandidate spider half",
        "canonicalPrimaryDifferences spider (evenSafeZoneCandidate spider half)",
        "(residualFive spider).edgeCount + 1",
        "spider.l5",
    ),
    (
        "odd",
        "complementary-labels",
    ): (
        SAFE_ZONE_ODD_LABELS_ROUTE,
        "spider.l5 = 2 * half + 1",
        "oddSafeZoneCandidate spider half",
        "canonicalAssemblyLabels spider (oddSafeZoneCandidate spider half)",
        "0",
        "spider.vertexCount",
    ),
    (
        "odd",
        "primary-differences",
    ): (
        SAFE_ZONE_ODD_DIFFERENCES_ROUTE,
        "spider.l5 = 2 * half + 1",
        "oddSafeZoneCandidate spider half",
        "canonicalPrimaryDifferences spider (oddSafeZoneCandidate spider half)",
        "(residualFive spider).edgeCount + 1",
        "spider.l5",
    ),
})

_BASE_CERTIFICATES: Final[
    Mapping[int, tuple[tuple[int, ...], tuple[int, ...]]]
] = MappingProxyType({
    3: ((7, 11, 8), (5, 6, 4)),
    4: ((8, 12, 6), (5, 4, 7, 9)),
    5: ((9, 4, 5), (7, 13, 10, 6, 8)),
    6: ((10, 4, 5), (8, 6, 9, 14, 7, 11)),
})


class FrontierRoutingSchemaError(ValueError):
    """A round-two routing value failed its closed schema."""


def _fail(message: str) -> None:
    raise FrontierRoutingSchemaError(message)


def _exact(value: object, expected: object, *, label: str) -> None:
    if type(value) is not type(expected) or value != expected:
        _fail(f"{label} must be exactly {expected!r}")


def _false(value: object, *, label: str) -> None:
    if type(value) is not bool or value:
        _fail(f"{label} must be false")


def _none(value: object, *, label: str) -> None:
    if value is not None:
        _fail(f"{label} must be null")


def _require_string(value: object, *, label: str) -> str:
    if type(value) is not str or not value or value.strip() != value:
        _fail(f"{label} must be a nonempty trimmed string")
    return value


def _require_int(value: object, *, label: str, minimum: int | None = None) -> int:
    if type(value) is not int:
        _fail(f"{label} must be an integer")
    if minimum is not None and value < minimum:
        _fail(f"{label} must be at least {minimum}")
    return value


def _require_digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest string")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise FrontierRoutingSchemaError(
            f"{label} must be a canonical sha256 digest"
        ) from exc


def _exact_keys(
    value: object, expected: frozenset[str], *, label: str
) -> dict[str, Any]:
    if type(value) is not dict:
        _fail(f"{label} must be an object")
    actual = frozenset(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        details: list[str] = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if extra:
            details.append("unexpected " + ", ".join(extra))
        _fail(f"{label} has inexact fields ({'; '.join(details)})")
    return value


def _string_tuple(
    value: object,
    *,
    label: str,
    exact: tuple[str, ...] | None = None,
    nonempty: bool = True,
) -> tuple[str, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be an exact tuple")
    result = tuple(
        _require_string(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if nonempty and not result:
        _fail(f"{label} must not be empty")
    if exact is not None:
        _exact(result, exact, label=label)
    return result


def _digest_tuple(value: object, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple or not value:
        _fail(f"{label} must be a nonempty exact tuple")
    if len(value) > 32:
        _fail(f"{label} exceeds the 32-output routing boundary")
    result = tuple(
        _require_digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if len(result) != len(set(result)):
        _fail(f"{label} must not contain duplicate digests")
    return result


def _require_inert(
    *, authority: object, claim_status: object, core_records_created: object, label: str
) -> None:
    _false(authority, label=f"{label}.authority")
    _none(claim_status, label=f"{label}.claim_status")
    _false(core_records_created, label=f"{label}.core_records_created")


def _decode_canonical_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_ROUTING_BYTES:
        _fail(f"{label} payload is outside its byte boundary")
    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > 32:
                _fail(f"{label} payload exceeds its nesting-depth boundary")
        elif byte in (0x5D, 0x7D):
            depth -= 1
            if depth < 0:
                _fail(f"{label} payload has unbalanced containers")
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise FrontierRoutingSchemaError(f"{label} payload must be UTF-8") from exc

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError(f"non-finite JSON constant {value!r}")

    try:
        value = json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise FrontierRoutingSchemaError(f"{label} payload is not strict JSON") from exc
    if type(value) is not dict:
        _fail(f"{label} payload must contain one object")
    try:
        canonical = canonical_json_bytes(value)
    except (TypeError, ValueError) as exc:
        raise FrontierRoutingSchemaError(
            f"{label} payload is not canonical JSON"
        ) from exc
    if canonical != payload:
        _fail(f"{label} payload bytes are not canonical JSON")
    return value


class _CanonicalRoutingObject:
    __slots__ = ()

    _WIRE_LABEL: ClassVar[str]

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_ROUTING_BYTES:
            _fail(f"{self._WIRE_LABEL} exceeds its byte boundary")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes):
        return cls.from_dict(_decode_canonical_object(payload, label=cls._WIRE_LABEL))

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def proofgraph_records(self) -> tuple[()]:
        return ()


@dataclass(frozen=True, slots=True)
class SourceSubmissionBinding(_CanonicalRoutingObject):
    """Bind one closed source role to its retained free-form submission outputs."""

    _WIRE_LABEL: ClassVar[str] = "SourceSubmissionBinding"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "binding_profile",
            "claim_status",
            "core_records_created",
            "node_id",
            "output_payload_digests",
            "primary_output_payload_digest",
            "research_submission_digest",
            "schema_version",
            "source_role",
        }
    )

    source_role: str
    node_id: str
    research_submission_digest: str
    output_payload_digests: tuple[str, ...]
    primary_output_payload_digest: str
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    binding_profile: str = SOURCE_BINDING_PROFILE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_string(
            self.source_role,
            label="SourceSubmissionBinding.source_role",
        )
        if self.source_role not in SOURCE_NODE_IDS:
            _fail("SourceSubmissionBinding.source_role is unsupported")
        _exact(
            self.node_id,
            SOURCE_NODE_IDS[self.source_role],
            label="SourceSubmissionBinding.node_id",
        )
        _require_digest(
            self.research_submission_digest,
            label="SourceSubmissionBinding.research_submission_digest",
        )
        outputs = _digest_tuple(
            self.output_payload_digests,
            label="SourceSubmissionBinding.output_payload_digests",
        )
        _require_digest(
            self.primary_output_payload_digest,
            label="SourceSubmissionBinding.primary_output_payload_digest",
        )
        if self.primary_output_payload_digest != outputs[0]:
            _fail(
                "SourceSubmissionBinding primary output must be the first ordered output"
            )
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label="SourceSubmissionBinding",
        )
        _exact(
            self.binding_profile,
            SOURCE_BINDING_PROFILE,
            label="SourceSubmissionBinding.binding_profile",
        )
        _exact(
            self.schema_version,
            SCHEMA_VERSION,
            label="SourceSubmissionBinding.schema_version",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SourceSubmissionBinding":
        raw = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        outputs = raw["output_payload_digests"]
        if type(outputs) is not list:
            _fail("SourceSubmissionBinding.output_payload_digests must be an array")
        return cls(
            source_role=raw["source_role"],
            node_id=raw["node_id"],
            research_submission_digest=raw["research_submission_digest"],
            output_payload_digests=tuple(outputs),
            primary_output_payload_digest=raw["primary_output_payload_digest"],
            authority=raw["authority"],
            claim_status=raw["claim_status"],
            core_records_created=raw["core_records_created"],
            binding_profile=raw["binding_profile"],
            schema_version=raw["schema_version"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "binding_profile": self.binding_profile,
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "node_id": self.node_id,
            "output_payload_digests": list(self.output_payload_digests),
            "primary_output_payload_digest": self.primary_output_payload_digest,
            "research_submission_digest": self.research_submission_digest,
            "schema_version": self.schema_version,
            "source_role": self.source_role,
        }


def _validate_route_source(
    *,
    source_binding_role: object,
    source_node_id: object,
    source_binding_digest: object,
    expected_role: str,
    label: str,
) -> None:
    _exact(source_binding_role, expected_role, label=f"{label}.source_binding_role")
    _exact(
        source_node_id,
        SOURCE_NODE_IDS[expected_role],
        label=f"{label}.source_node_id",
    )
    _require_digest(source_binding_digest, label=f"{label}.source_binding_digest")


@dataclass(frozen=True, slots=True)
class SafeZoneExactRangeRoute(_CanonicalRoutingObject):
    """One of the four closed parity/exact-range Safe-Zone obligations."""

    _WIRE_LABEL: ClassVar[str] = "SafeZoneExactRangeRoute"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "candidate_term",
            "claim_status",
            "core_records_created",
            "exact_range_count",
            "exact_range_sequence",
            "exact_range_start",
            "obligation_kind",
            "parameter_quantifier",
            "parity",
            "parity_hypothesis",
            "route_id",
            "route_type",
            "schema_version",
            "source_binding_digest",
            "source_binding_role",
            "source_node_id",
        }
    )

    parity: str
    obligation_kind: str
    route_type: str
    route_id: str
    parity_hypothesis: str
    candidate_term: str
    exact_range_sequence: str
    exact_range_start: str
    exact_range_count: str
    source_binding_digest: str
    source_binding_role: str = SAFE_ZONE_SOURCE_ROLE
    source_node_id: str = SOURCE_NODE_IDS[SAFE_ZONE_SOURCE_ROLE]
    parameter_quantifier: str = "forall spider : SixArmSpider, forall half : Nat"
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_string(self.parity, label="SafeZoneExactRangeRoute.parity")
        _require_string(
            self.obligation_kind,
            label="SafeZoneExactRangeRoute.obligation_kind",
        )
        key = (self.parity, self.obligation_kind)
        if key not in _SAFE_ROUTE_SPECS:
            _fail("SafeZoneExactRangeRoute parity/obligation pair is unsupported")
        (
            route_type,
            parity_hypothesis,
            candidate_term,
            sequence,
            start,
            count,
        ) = _SAFE_ROUTE_SPECS[key]
        for name, value, expected in (
            ("route_type", self.route_type, route_type),
            ("route_id", self.route_id, route_type),
            ("parity_hypothesis", self.parity_hypothesis, parity_hypothesis),
            ("candidate_term", self.candidate_term, candidate_term),
            ("exact_range_sequence", self.exact_range_sequence, sequence),
            ("exact_range_start", self.exact_range_start, start),
            ("exact_range_count", self.exact_range_count, count),
        ):
            _exact(value, expected, label=f"SafeZoneExactRangeRoute.{name}")
        _exact(
            self.parameter_quantifier,
            "forall spider : SixArmSpider, forall half : Nat",
            label="SafeZoneExactRangeRoute.parameter_quantifier",
        )
        _validate_route_source(
            source_binding_role=self.source_binding_role,
            source_node_id=self.source_node_id,
            source_binding_digest=self.source_binding_digest,
            expected_role=SAFE_ZONE_SOURCE_ROLE,
            label="SafeZoneExactRangeRoute",
        )
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label="SafeZoneExactRangeRoute",
        )
        _exact(
            self.schema_version,
            SCHEMA_VERSION,
            label="SafeZoneExactRangeRoute.schema_version",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SafeZoneExactRangeRoute":
        return cls(**_exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "candidate_term": self.candidate_term,
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "exact_range_count": self.exact_range_count,
            "exact_range_sequence": self.exact_range_sequence,
            "exact_range_start": self.exact_range_start,
            "obligation_kind": self.obligation_kind,
            "parameter_quantifier": self.parameter_quantifier,
            "parity": self.parity,
            "parity_hypothesis": self.parity_hypothesis,
            "route_id": self.route_id,
            "route_type": self.route_type,
            "schema_version": self.schema_version,
            "source_binding_digest": self.source_binding_digest,
            "source_binding_role": self.source_binding_role,
            "source_node_id": self.source_node_id,
        }


@dataclass(frozen=True, slots=True)
class FiveArmLiteratureComplementRoute(_CanonicalRoutingObject):
    """The exact sorted-five-arm complement left by the verified regions."""

    _WIRE_LABEL: ClassVar[str] = "FiveArmLiteratureComplementRoute"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "arm_order",
            "arm_variables",
            "authority",
            "base_domain_predicates",
            "claim_status",
            "core_records_created",
            "frontier_predicate",
            "frontier_predicates",
            "minimum_arm_length",
            "route_id",
            "route_type",
            "schema_version",
            "source_binding_digest",
            "source_binding_role",
            "source_node_id",
            "target_predicate",
        }
    )

    source_binding_digest: str
    route_type: str = FIVE_ARM_LITERATURE_ROUTE
    route_id: str = FIVE_ARM_LITERATURE_ROUTE
    arm_variables: tuple[str, ...] = ("a0", "a1", "a2", "a3", "a4")
    arm_count: int = 5
    minimum_arm_length: int = 2
    arm_order: str = "nondecreasing"
    base_domain_predicates: tuple[str, ...] = (
        "2 <= a0",
        "a0 <= a1",
        "a1 <= a2",
        "a2 <= a3",
        "a3 <= a4",
    )
    frontier_predicates: tuple[str, ...] = (
        "a4 >= a0 + 2",
        "a3 >= 3",
    )
    frontier_predicate: str = "a4 >= a0 + 2 and a3 >= 3"
    target_predicate: str = "hub_zero_graceful(S(a0,a1,a2,a3,a4))"
    source_binding_role: str = LITERATURE_SOURCE_ROLE
    source_node_id: str = SOURCE_NODE_IDS[LITERATURE_SOURCE_ROLE]
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _exact(self.route_type, FIVE_ARM_LITERATURE_ROUTE, label=f"{self._WIRE_LABEL}.route_type")
        _exact(self.route_id, FIVE_ARM_LITERATURE_ROUTE, label=f"{self._WIRE_LABEL}.route_id")
        _string_tuple(
            self.arm_variables,
            label=f"{self._WIRE_LABEL}.arm_variables",
            exact=("a0", "a1", "a2", "a3", "a4"),
        )
        _exact(self.arm_count, 5, label=f"{self._WIRE_LABEL}.arm_count")
        _exact(
            self.minimum_arm_length,
            2,
            label=f"{self._WIRE_LABEL}.minimum_arm_length",
        )
        _exact(self.arm_order, "nondecreasing", label=f"{self._WIRE_LABEL}.arm_order")
        _string_tuple(
            self.base_domain_predicates,
            label=f"{self._WIRE_LABEL}.base_domain_predicates",
            exact=(
                "2 <= a0",
                "a0 <= a1",
                "a1 <= a2",
                "a2 <= a3",
                "a3 <= a4",
            ),
        )
        _string_tuple(
            self.frontier_predicates,
            label=f"{self._WIRE_LABEL}.frontier_predicates",
            exact=("a4 >= a0 + 2", "a3 >= 3"),
        )
        _exact(
            self.frontier_predicate,
            "a4 >= a0 + 2 and a3 >= 3",
            label=f"{self._WIRE_LABEL}.frontier_predicate",
        )
        _exact(
            self.target_predicate,
            "hub_zero_graceful(S(a0,a1,a2,a3,a4))",
            label=f"{self._WIRE_LABEL}.target_predicate",
        )
        _validate_route_source(
            source_binding_role=self.source_binding_role,
            source_node_id=self.source_node_id,
            source_binding_digest=self.source_binding_digest,
            expected_role=LITERATURE_SOURCE_ROLE,
            label=self._WIRE_LABEL,
        )
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label=self._WIRE_LABEL,
        )
        _exact(self.schema_version, SCHEMA_VERSION, label=f"{self._WIRE_LABEL}.schema_version")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FiveArmLiteratureComplementRoute":
        raw = dict(_exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL))
        for field in ("arm_variables", "base_domain_predicates", "frontier_predicates"):
            if type(raw[field]) is not list:
                _fail(f"{cls._WIRE_LABEL}.{field} must be an array")
            raw[field] = tuple(raw[field])
        return cls(**raw)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_count": self.arm_count,
            "arm_order": self.arm_order,
            "arm_variables": list(self.arm_variables),
            "authority": self.authority,
            "base_domain_predicates": list(self.base_domain_predicates),
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "frontier_predicate": self.frontier_predicate,
            "frontier_predicates": list(self.frontier_predicates),
            "minimum_arm_length": self.minimum_arm_length,
            "route_id": self.route_id,
            "route_type": self.route_type,
            "schema_version": self.schema_version,
            "source_binding_digest": self.source_binding_digest,
            "source_binding_role": self.source_binding_role,
            "source_node_id": self.source_node_id,
            "target_predicate": self.target_predicate,
        }


@dataclass(frozen=True, slots=True)
class ResidualCPQConstructionRoute(_CanonicalRoutingObject):
    """The general sufficient two-path completion obligation ``C(p,q)``."""

    _WIRE_LABEL: ClassVar[str] = "ResidualCPQConstructionRoute"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "block_hub_label",
            "claim_status",
            "construction_symbol",
            "construction_requirement",
            "core_records_created",
            "family_arms",
            "logical_strength",
            "m_definition",
            "n_definition",
            "ordered_block_lengths",
            "parameter_domain",
            "remaining_difference_set",
            "remaining_label_set",
            "route_id",
            "route_type",
            "schema_version",
            "source_binding_digest",
            "source_binding_role",
            "source_node_id",
            "target_predicate",
            "uniform_short_arm_gadget",
        }
    )

    source_binding_digest: str
    route_type: str = RESIDUAL_CPQ_ROUTE
    route_id: str = RESIDUAL_CPQ_ROUTE
    family_arms: tuple[str, ...] = ("2", "2", "2", "p", "q")
    parameter_domain: str = "2 <= p <= q"
    construction_symbol: str = "C(p,q)"
    m_definition: str = "M = p + q + 6"
    n_definition: str = "n = p + q"
    uniform_short_arm_gadget: str = "[M,1];[M-2,2];[M-3,3]"
    remaining_label_set: str = "{4,5,...,n+2} union {n+5}"
    remaining_difference_set: str = "{1,2,...,n-1} union {n+1}"
    ordered_block_lengths: tuple[str, ...] = ("p", "q")
    block_hub_label: int = 0
    construction_requirement: str = (
        "partition the remaining labels into ordered p- and q-blocks whose "
        "hub-started combined edge-difference multiset is the remaining difference set"
    )
    target_predicate: str = "hub_zero_graceful(S(2,2,2,p,q))"
    logical_strength: str = "sufficient-only-not-necessary"
    source_binding_role: str = RESIDUAL_SOURCE_ROLE
    source_node_id: str = SOURCE_NODE_IDS[RESIDUAL_SOURCE_ROLE]
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name, value, expected in (
            ("route_type", self.route_type, RESIDUAL_CPQ_ROUTE),
            ("route_id", self.route_id, RESIDUAL_CPQ_ROUTE),
            ("parameter_domain", self.parameter_domain, "2 <= p <= q"),
            ("construction_symbol", self.construction_symbol, "C(p,q)"),
            ("m_definition", self.m_definition, "M = p + q + 6"),
            ("n_definition", self.n_definition, "n = p + q"),
            (
                "uniform_short_arm_gadget",
                self.uniform_short_arm_gadget,
                "[M,1];[M-2,2];[M-3,3]",
            ),
            (
                "remaining_label_set",
                self.remaining_label_set,
                "{4,5,...,n+2} union {n+5}",
            ),
            (
                "remaining_difference_set",
                self.remaining_difference_set,
                "{1,2,...,n-1} union {n+1}",
            ),
            (
                "construction_requirement",
                self.construction_requirement,
                "partition the remaining labels into ordered p- and q-blocks whose "
                "hub-started combined edge-difference multiset is the remaining difference set",
            ),
            (
                "target_predicate",
                self.target_predicate,
                "hub_zero_graceful(S(2,2,2,p,q))",
            ),
            (
                "logical_strength",
                self.logical_strength,
                "sufficient-only-not-necessary",
            ),
        ):
            _exact(value, expected, label=f"{self._WIRE_LABEL}.{name}")
        _string_tuple(
            self.family_arms,
            label=f"{self._WIRE_LABEL}.family_arms",
            exact=("2", "2", "2", "p", "q"),
        )
        _string_tuple(
            self.ordered_block_lengths,
            label=f"{self._WIRE_LABEL}.ordered_block_lengths",
            exact=("p", "q"),
        )
        _exact(self.block_hub_label, 0, label=f"{self._WIRE_LABEL}.block_hub_label")
        _validate_route_source(
            source_binding_role=self.source_binding_role,
            source_node_id=self.source_node_id,
            source_binding_digest=self.source_binding_digest,
            expected_role=RESIDUAL_SOURCE_ROLE,
            label=self._WIRE_LABEL,
        )
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label=self._WIRE_LABEL,
        )
        _exact(self.schema_version, SCHEMA_VERSION, label=f"{self._WIRE_LABEL}.schema_version")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ResidualCPQConstructionRoute":
        raw = dict(_exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL))
        for field in ("family_arms", "ordered_block_lengths"):
            if type(raw[field]) is not list:
                _fail(f"{cls._WIRE_LABEL}.{field} must be an array")
            raw[field] = tuple(raw[field])
        return cls(**raw)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "block_hub_label": self.block_hub_label,
            "claim_status": self.claim_status,
            "construction_symbol": self.construction_symbol,
            "construction_requirement": self.construction_requirement,
            "core_records_created": self.core_records_created,
            "family_arms": list(self.family_arms),
            "logical_strength": self.logical_strength,
            "m_definition": self.m_definition,
            "n_definition": self.n_definition,
            "ordered_block_lengths": list(self.ordered_block_lengths),
            "parameter_domain": self.parameter_domain,
            "remaining_difference_set": self.remaining_difference_set,
            "remaining_label_set": self.remaining_label_set,
            "route_id": self.route_id,
            "route_type": self.route_type,
            "schema_version": self.schema_version,
            "source_binding_digest": self.source_binding_digest,
            "source_binding_role": self.source_binding_role,
            "source_node_id": self.source_node_id,
            "target_predicate": self.target_predicate,
            "uniform_short_arm_gadget": self.uniform_short_arm_gadget,
        }


@dataclass(frozen=True, slots=True)
class ExceptionalBaseCertificate(_CanonicalRoutingObject):
    """One exact retained q=3..6 certificate dependency from the report."""

    _WIRE_LABEL: ClassVar[str] = "ExceptionalBaseCertificate"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "claim_status",
            "core_records_created",
            "length_q_arm_labels",
            "length_three_arm_labels",
            "q",
            "schema_version",
            "uniform_short_arm_gadget",
        }
    )

    q: int
    length_three_arm_labels: tuple[int, ...]
    length_q_arm_labels: tuple[int, ...]
    uniform_short_arm_gadget: str = "[M,1];[M-2,2];[M-3,3] with M=q+9"
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_int(self.q, label=f"{self._WIRE_LABEL}.q")
        if self.q not in _BASE_CERTIFICATES:
            _fail("ExceptionalBaseCertificate.q must be one of 3, 4, 5, 6")
        expected_three, expected_q = _BASE_CERTIFICATES[self.q]
        _exact(
            self.length_three_arm_labels,
            expected_three,
            label=f"{self._WIRE_LABEL}.length_three_arm_labels",
        )
        _exact(
            self.length_q_arm_labels,
            expected_q,
            label=f"{self._WIRE_LABEL}.length_q_arm_labels",
        )
        _exact(
            self.uniform_short_arm_gadget,
            "[M,1];[M-2,2];[M-3,3] with M=q+9",
            label=f"{self._WIRE_LABEL}.uniform_short_arm_gadget",
        )
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label=self._WIRE_LABEL,
        )
        _exact(self.schema_version, SCHEMA_VERSION, label=f"{self._WIRE_LABEL}.schema_version")

        # The fixed table is internally checked without elevating it to evidence.
        maximum = self.q + 9
        arms = (
            (maximum, 1),
            (maximum - 2, 2),
            (maximum - 3, 3),
            self.length_three_arm_labels,
            self.length_q_arm_labels,
        )
        labels = [label for arm in arms for label in arm]
        differences: list[int] = []
        for arm in arms:
            previous = 0
            for label in arm:
                differences.append(abs(label - previous))
                previous = label
        if sorted(labels) != list(range(1, maximum + 1)):
            _fail("ExceptionalBaseCertificate labels do not form the exact range")
        if sorted(differences) != list(range(1, maximum + 1)):
            _fail("ExceptionalBaseCertificate differences do not form the exact range")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExceptionalBaseCertificate":
        raw = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        for field in ("length_three_arm_labels", "length_q_arm_labels"):
            if type(raw[field]) is not list:
                _fail(f"{cls._WIRE_LABEL}.{field} must be an array")
            raw[field] = tuple(raw[field])
        return cls(**raw)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "length_q_arm_labels": list(self.length_q_arm_labels),
            "length_three_arm_labels": list(self.length_three_arm_labels),
            "q": self.q,
            "schema_version": self.schema_version,
            "uniform_short_arm_gadget": self.uniform_short_arm_gadget,
        }


@dataclass(frozen=True, slots=True)
class BaseCertificateDependency(_CanonicalRoutingObject):
    """Closed dependency covering the q values below the Q(q) route."""

    _WIRE_LABEL: ClassVar[str] = "BaseCertificateDependency"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "certificates",
            "claim_status",
            "core_records_created",
            "dependency_relation",
            "dependency_type",
            "required_q_values",
            "schema_version",
        }
    )

    certificates: tuple[ExceptionalBaseCertificate, ...]
    required_q_values: tuple[int, ...] = (3, 4, 5, 6)
    dependency_type: str = "explicit-q-3-through-6-base-certificates"
    dependency_relation: str = "covers-exceptional-q-below-q-ge-7-route"
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _exact(self.required_q_values, (3, 4, 5, 6), label=f"{self._WIRE_LABEL}.required_q_values")
        _exact(
            self.dependency_type,
            "explicit-q-3-through-6-base-certificates",
            label=f"{self._WIRE_LABEL}.dependency_type",
        )
        _exact(
            self.dependency_relation,
            "covers-exceptional-q-below-q-ge-7-route",
            label=f"{self._WIRE_LABEL}.dependency_relation",
        )
        if type(self.certificates) is not tuple or len(self.certificates) != 4:
            _fail("BaseCertificateDependency.certificates must be an exact four-item tuple")
        if any(type(item) is not ExceptionalBaseCertificate for item in self.certificates):
            _fail("BaseCertificateDependency has a wrong certificate type")
        for item in self.certificates:
            item.__post_init__()
        _exact(
            tuple(item.q for item in self.certificates),
            (3, 4, 5, 6),
            label=f"{self._WIRE_LABEL}.certificate q order",
        )
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label=self._WIRE_LABEL,
        )
        _exact(self.schema_version, SCHEMA_VERSION, label=f"{self._WIRE_LABEL}.schema_version")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "BaseCertificateDependency":
        raw = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        certificates = raw["certificates"]
        q_values = raw["required_q_values"]
        if type(certificates) is not list:
            _fail("BaseCertificateDependency.certificates must be an array")
        if type(q_values) is not list:
            _fail("BaseCertificateDependency.required_q_values must be an array")
        return cls(
            certificates=tuple(ExceptionalBaseCertificate.from_dict(item) for item in certificates),
            required_q_values=tuple(q_values),
            dependency_type=raw["dependency_type"],
            dependency_relation=raw["dependency_relation"],
            authority=raw["authority"],
            claim_status=raw["claim_status"],
            core_records_created=raw["core_records_created"],
            schema_version=raw["schema_version"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "certificates": [item.to_dict() for item in self.certificates],
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "dependency_relation": self.dependency_relation,
            "dependency_type": self.dependency_type,
            "required_q_values": list(self.required_q_values),
            "schema_version": self.schema_version,
        }


def default_base_certificate_dependency() -> BaseCertificateDependency:
    return BaseCertificateDependency(
        certificates=tuple(
            ExceptionalBaseCertificate(
                q=q,
                length_three_arm_labels=values[0],
                length_q_arm_labels=values[1],
            )
            for q, values in sorted(_BASE_CERTIFICATES.items())
        )
    )


@dataclass(frozen=True, slots=True)
class OneOutlierGracefulPathRoute(_CanonicalRoutingObject):
    """The p=3 Q(q) route, with the four lower-q dependencies explicit."""

    _WIRE_LABEL: ClassVar[str] = "OneOutlierGracefulPathRoute"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "base_certificate_dependency",
            "claim_status",
            "core_records_created",
            "family_arms",
            "first_entry",
            "internal_difference_set",
            "obligation_predicate",
            "p",
            "parameter_domain",
            "permutation_label_set",
            "q_minimum",
            "route_id",
            "route_type",
            "schema_version",
            "sequence_name",
            "source_binding_digest",
            "source_binding_role",
            "source_node_id",
            "target_predicate",
            "translated_label_offset",
            "q_obligation_symbol",
        }
    )

    source_binding_digest: str
    base_certificate_dependency: BaseCertificateDependency
    route_type: str = ONE_OUTLIER_ROUTE
    route_id: str = ONE_OUTLIER_ROUTE
    family_arms: tuple[str, ...] = ("2", "2", "2", "3", "q")
    p: int = 3
    parameter_domain: str = "q >= 7"
    q_minimum: int = 7
    q_obligation_symbol: str = "Q(q)"
    sequence_name: str = "A=(a_1,...,a_q)"
    permutation_label_set: str = "{0,1,...,q-2} union {q+3}"
    first_entry: str = "a_1 = q-3"
    internal_difference_set: str = "{1,2,...,q-1}"
    obligation_predicate: str = (
        "A permutes the permutation label set, has the prescribed first entry, "
        "and its consecutive absolute differences equal the internal difference set"
    )
    translated_label_offset: int = 5
    target_predicate: str = "hub_zero_graceful(S(2,2,2,3,q))"
    source_binding_role: str = RESIDUAL_SOURCE_ROLE
    source_node_id: str = SOURCE_NODE_IDS[RESIDUAL_SOURCE_ROLE]
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name, value, expected in (
            ("route_type", self.route_type, ONE_OUTLIER_ROUTE),
            ("route_id", self.route_id, ONE_OUTLIER_ROUTE),
            ("parameter_domain", self.parameter_domain, "q >= 7"),
            ("q_obligation_symbol", self.q_obligation_symbol, "Q(q)"),
            ("sequence_name", self.sequence_name, "A=(a_1,...,a_q)"),
            (
                "permutation_label_set",
                self.permutation_label_set,
                "{0,1,...,q-2} union {q+3}",
            ),
            ("first_entry", self.first_entry, "a_1 = q-3"),
            (
                "internal_difference_set",
                self.internal_difference_set,
                "{1,2,...,q-1}",
            ),
            (
                "obligation_predicate",
                self.obligation_predicate,
                "A permutes the permutation label set, has the prescribed first entry, "
                "and its consecutive absolute differences equal the internal difference set",
            ),
            (
                "target_predicate",
                self.target_predicate,
                "hub_zero_graceful(S(2,2,2,3,q))",
            ),
        ):
            _exact(value, expected, label=f"{self._WIRE_LABEL}.{name}")
        _string_tuple(
            self.family_arms,
            label=f"{self._WIRE_LABEL}.family_arms",
            exact=("2", "2", "2", "3", "q"),
        )
        _exact(self.p, 3, label=f"{self._WIRE_LABEL}.p")
        _exact(self.q_minimum, 7, label=f"{self._WIRE_LABEL}.q_minimum")
        _exact(
            self.translated_label_offset,
            5,
            label=f"{self._WIRE_LABEL}.translated_label_offset",
        )
        if type(self.base_certificate_dependency) is not BaseCertificateDependency:
            _fail("OneOutlierGracefulPathRoute has a wrong dependency type")
        self.base_certificate_dependency.__post_init__()
        _validate_route_source(
            source_binding_role=self.source_binding_role,
            source_node_id=self.source_node_id,
            source_binding_digest=self.source_binding_digest,
            expected_role=RESIDUAL_SOURCE_ROLE,
            label=self._WIRE_LABEL,
        )
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label=self._WIRE_LABEL,
        )
        _exact(self.schema_version, SCHEMA_VERSION, label=f"{self._WIRE_LABEL}.schema_version")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "OneOutlierGracefulPathRoute":
        raw = dict(_exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL))
        arms = raw["family_arms"]
        if type(arms) is not list:
            _fail("OneOutlierGracefulPathRoute.family_arms must be an array")
        raw["family_arms"] = tuple(arms)
        raw["base_certificate_dependency"] = BaseCertificateDependency.from_dict(
            raw["base_certificate_dependency"]
        )
        return cls(**raw)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "base_certificate_dependency": self.base_certificate_dependency.to_dict(),
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "family_arms": list(self.family_arms),
            "first_entry": self.first_entry,
            "internal_difference_set": self.internal_difference_set,
            "obligation_predicate": self.obligation_predicate,
            "p": self.p,
            "parameter_domain": self.parameter_domain,
            "permutation_label_set": self.permutation_label_set,
            "q_minimum": self.q_minimum,
            "route_id": self.route_id,
            "route_type": self.route_type,
            "schema_version": self.schema_version,
            "sequence_name": self.sequence_name,
            "source_binding_digest": self.source_binding_digest,
            "source_binding_role": self.source_binding_role,
            "source_node_id": self.source_node_id,
            "target_predicate": self.target_predicate,
            "translated_label_offset": self.translated_label_offset,
            "q_obligation_symbol": self.q_obligation_symbol,
        }


FrontierRoute: TypeAlias = (
    SafeZoneExactRangeRoute
    | FiveArmLiteratureComplementRoute
    | ResidualCPQConstructionRoute
    | OneOutlierGracefulPathRoute
)


def frontier_route_from_dict(value: Mapping[str, Any]) -> FrontierRoute:
    if type(value) is not dict:
        _fail("frontier route must be an object")
    route_type = value.get("route_type")
    _require_string(route_type, label="frontier route route_type")
    if route_type in {
        SAFE_ZONE_EVEN_LABELS_ROUTE,
        SAFE_ZONE_EVEN_DIFFERENCES_ROUTE,
        SAFE_ZONE_ODD_LABELS_ROUTE,
        SAFE_ZONE_ODD_DIFFERENCES_ROUTE,
    }:
        return SafeZoneExactRangeRoute.from_dict(value)
    if route_type == FIVE_ARM_LITERATURE_ROUTE:
        return FiveArmLiteratureComplementRoute.from_dict(value)
    if route_type == RESIDUAL_CPQ_ROUTE:
        return ResidualCPQConstructionRoute.from_dict(value)
    if route_type == ONE_OUTLIER_ROUTE:
        return OneOutlierGracefulPathRoute.from_dict(value)
    _fail("frontier route type is unsupported")


def frontier_route_from_bytes(payload: bytes) -> FrontierRoute:
    return frontier_route_from_dict(
        _decode_canonical_object(payload, label="FrontierRoute")
    )


@dataclass(frozen=True, slots=True)
class FrontierRoutingPlan(_CanonicalRoutingObject):
    """The exact seven-route, three-source successor plan for round two."""

    _WIRE_LABEL: ClassVar[str] = "FrontierRoutingPlan"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "claim_status",
            "constrains_worker_output",
            "core_records_created",
            "eligible_for_execution",
            "orchestration_stage",
            "parent_round2_snapshot_digest",
            "route_count",
            "routes",
            "routing_plan_profile",
            "schema_version",
            "source_bindings",
            "source_only_preapproval",
        }
    )

    parent_round2_snapshot_digest: str
    source_bindings: tuple[SourceSubmissionBinding, ...]
    routes: tuple[FrontierRoute, ...]
    route_count: int = 7
    orchestration_stage: str = "downstream-after-free-form-research"
    constrains_worker_output: bool = False
    source_only_preapproval: bool = True
    eligible_for_execution: bool = False
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    routing_plan_profile: str = ROUTING_PLAN_PROFILE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_digest(
            self.parent_round2_snapshot_digest,
            label="FrontierRoutingPlan.parent_round2_snapshot_digest",
        )
        if type(self.source_bindings) is not tuple or len(self.source_bindings) != 3:
            _fail("FrontierRoutingPlan.source_bindings must be an exact three-item tuple")
        if any(type(item) is not SourceSubmissionBinding for item in self.source_bindings):
            _fail("FrontierRoutingPlan has a wrong source binding type")
        for item in self.source_bindings:
            item.__post_init__()
        _exact(
            tuple(item.source_role for item in self.source_bindings),
            SOURCE_ROLE_ORDER,
            label="FrontierRoutingPlan source binding order",
        )
        if len({item.research_submission_digest for item in self.source_bindings}) != 3:
            _fail("FrontierRoutingPlan research submission bindings must be unique")
        if len({item.payload_digest for item in self.source_bindings}) != 3:
            _fail("FrontierRoutingPlan source binding identities must be unique")

        if type(self.routes) is not tuple or len(self.routes) != 7:
            _fail("FrontierRoutingPlan.routes must be an exact seven-item tuple")
        expected_types = (
            SafeZoneExactRangeRoute,
            SafeZoneExactRangeRoute,
            SafeZoneExactRangeRoute,
            SafeZoneExactRangeRoute,
            FiveArmLiteratureComplementRoute,
            ResidualCPQConstructionRoute,
            OneOutlierGracefulPathRoute,
        )
        if tuple(type(item) for item in self.routes) != expected_types:
            _fail("FrontierRoutingPlan route class order is not canonical")
        for item in self.routes:
            item.__post_init__()
        _exact(
            tuple(item.route_type for item in self.routes),
            ROUTE_TYPE_ORDER,
            label="FrontierRoutingPlan route type order",
        )
        if len({item.payload_digest for item in self.routes}) != 7:
            _fail("FrontierRoutingPlan route identities must be unique")

        bindings = {item.source_role: item for item in self.source_bindings}
        expected_roles = (
            SAFE_ZONE_SOURCE_ROLE,
            SAFE_ZONE_SOURCE_ROLE,
            SAFE_ZONE_SOURCE_ROLE,
            SAFE_ZONE_SOURCE_ROLE,
            LITERATURE_SOURCE_ROLE,
            RESIDUAL_SOURCE_ROLE,
            RESIDUAL_SOURCE_ROLE,
        )
        for index, (route, role) in enumerate(zip(self.routes, expected_roles, strict=True)):
            binding = bindings[role]
            _exact(
                route.source_binding_role,
                role,
                label=f"FrontierRoutingPlan.routes[{index}].source_binding_role",
            )
            _exact(
                route.source_node_id,
                binding.node_id,
                label=f"FrontierRoutingPlan.routes[{index}].source_node_id",
            )
            _exact(
                route.source_binding_digest,
                binding.payload_digest,
                label=f"FrontierRoutingPlan.routes[{index}].source_binding_digest",
            )

        _exact(self.route_count, 7, label="FrontierRoutingPlan.route_count")
        _exact(
            self.orchestration_stage,
            "downstream-after-free-form-research",
            label="FrontierRoutingPlan.orchestration_stage",
        )
        _false(
            self.constrains_worker_output,
            label="FrontierRoutingPlan.constrains_worker_output",
        )
        _exact(
            self.source_only_preapproval,
            True,
            label="FrontierRoutingPlan.source_only_preapproval",
        )
        _false(self.eligible_for_execution, label="FrontierRoutingPlan.eligible_for_execution")
        _require_inert(
            authority=self.authority,
            claim_status=self.claim_status,
            core_records_created=self.core_records_created,
            label="FrontierRoutingPlan",
        )
        _exact(
            self.routing_plan_profile,
            ROUTING_PLAN_PROFILE,
            label="FrontierRoutingPlan.routing_plan_profile",
        )
        _exact(self.schema_version, SCHEMA_VERSION, label="FrontierRoutingPlan.schema_version")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FrontierRoutingPlan":
        raw = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        source_bindings = raw["source_bindings"]
        routes = raw["routes"]
        if type(source_bindings) is not list:
            _fail("FrontierRoutingPlan.source_bindings must be an array")
        if type(routes) is not list:
            _fail("FrontierRoutingPlan.routes must be an array")
        return cls(
            parent_round2_snapshot_digest=raw["parent_round2_snapshot_digest"],
            source_bindings=tuple(
                SourceSubmissionBinding.from_dict(item) for item in source_bindings
            ),
            routes=tuple(frontier_route_from_dict(item) for item in routes),
            route_count=raw["route_count"],
            orchestration_stage=raw["orchestration_stage"],
            constrains_worker_output=raw["constrains_worker_output"],
            source_only_preapproval=raw["source_only_preapproval"],
            eligible_for_execution=raw["eligible_for_execution"],
            authority=raw["authority"],
            claim_status=raw["claim_status"],
            core_records_created=raw["core_records_created"],
            routing_plan_profile=raw["routing_plan_profile"],
            schema_version=raw["schema_version"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "claim_status": self.claim_status,
            "constrains_worker_output": self.constrains_worker_output,
            "core_records_created": self.core_records_created,
            "eligible_for_execution": self.eligible_for_execution,
            "orchestration_stage": self.orchestration_stage,
            "parent_round2_snapshot_digest": self.parent_round2_snapshot_digest,
            "route_count": self.route_count,
            "routes": [item.to_dict() for item in self.routes],
            "routing_plan_profile": self.routing_plan_profile,
            "schema_version": self.schema_version,
            "source_bindings": [item.to_dict() for item in self.source_bindings],
            "source_only_preapproval": self.source_only_preapproval,
        }


def build_source_submission_binding(
    *,
    source_role: str,
    research_submission_digest: str,
    output_payload_digests: tuple[str, ...],
    primary_output_payload_digest: str,
) -> SourceSubmissionBinding:
    """Build one exact role-bound retained-output identity."""

    _require_string(source_role, label="build_source_submission_binding.source_role")
    if source_role not in SOURCE_NODE_IDS:
        _fail("build_source_submission_binding source_role is unsupported")
    return SourceSubmissionBinding(
        source_role=source_role,
        node_id=SOURCE_NODE_IDS[source_role],
        research_submission_digest=research_submission_digest,
        output_payload_digests=output_payload_digests,
        primary_output_payload_digest=primary_output_payload_digest,
    )


def _safe_route(
    parity: str,
    obligation_kind: str,
    binding: SourceSubmissionBinding,
) -> SafeZoneExactRangeRoute:
    spec = _SAFE_ROUTE_SPECS[(parity, obligation_kind)]
    route_type, parity_hypothesis, candidate, sequence, start, count = spec
    return SafeZoneExactRangeRoute(
        parity=parity,
        obligation_kind=obligation_kind,
        route_type=route_type,
        route_id=route_type,
        parity_hypothesis=parity_hypothesis,
        candidate_term=candidate,
        exact_range_sequence=sequence,
        exact_range_start=start,
        exact_range_count=count,
        source_binding_digest=binding.payload_digest,
    )


def build_frontier_routing_plan(
    *,
    parent_round2_snapshot_digest: str,
    safe_zone_submission_digest: str,
    safe_zone_output_digests: tuple[str, ...],
    literature_submission_digest: str,
    literature_output_digests: tuple[str, ...],
    residual_submission_digest: str,
    residual_output_digests: tuple[str, ...],
) -> FrontierRoutingPlan:
    """Build the fixed seven-route plan from exact retained round-two identities."""

    for label, outputs in (
        ("safe_zone_output_digests", safe_zone_output_digests),
        ("literature_output_digests", literature_output_digests),
        ("residual_output_digests", residual_output_digests),
    ):
        if type(outputs) is not tuple or not outputs:
            _fail(f"{label} must be a nonempty exact tuple")

    safe = build_source_submission_binding(
        source_role=SAFE_ZONE_SOURCE_ROLE,
        research_submission_digest=safe_zone_submission_digest,
        output_payload_digests=safe_zone_output_digests,
        primary_output_payload_digest=safe_zone_output_digests[0],
    )
    literature = build_source_submission_binding(
        source_role=LITERATURE_SOURCE_ROLE,
        research_submission_digest=literature_submission_digest,
        output_payload_digests=literature_output_digests,
        primary_output_payload_digest=literature_output_digests[0],
    )
    residual = build_source_submission_binding(
        source_role=RESIDUAL_SOURCE_ROLE,
        research_submission_digest=residual_submission_digest,
        output_payload_digests=residual_output_digests,
        primary_output_payload_digest=residual_output_digests[0],
    )

    routes: tuple[FrontierRoute, ...] = (
        _safe_route("even", "complementary-labels", safe),
        _safe_route("even", "primary-differences", safe),
        _safe_route("odd", "complementary-labels", safe),
        _safe_route("odd", "primary-differences", safe),
        FiveArmLiteratureComplementRoute(source_binding_digest=literature.payload_digest),
        ResidualCPQConstructionRoute(source_binding_digest=residual.payload_digest),
        OneOutlierGracefulPathRoute(
            source_binding_digest=residual.payload_digest,
            base_certificate_dependency=default_base_certificate_dependency(),
        ),
    )
    return FrontierRoutingPlan(
        parent_round2_snapshot_digest=parent_round2_snapshot_digest,
        source_bindings=(safe, literature, residual),
        routes=routes,
    )


__all__ = [
    "BaseCertificateDependency",
    "ExceptionalBaseCertificate",
    "FIVE_ARM_LITERATURE_ROUTE",
    "FiveArmLiteratureComplementRoute",
    "FrontierRoute",
    "FrontierRoutingPlan",
    "FrontierRoutingSchemaError",
    "LITERATURE_SOURCE_ROLE",
    "MAX_ROUTING_BYTES",
    "ONE_OUTLIER_ROUTE",
    "OneOutlierGracefulPathRoute",
    "RESIDUAL_CPQ_ROUTE",
    "RESIDUAL_SOURCE_ROLE",
    "ROUTE_TYPE_ORDER",
    "ROUTING_PLAN_PROFILE",
    "ResidualCPQConstructionRoute",
    "SAFE_ZONE_EVEN_DIFFERENCES_ROUTE",
    "SAFE_ZONE_EVEN_LABELS_ROUTE",
    "SAFE_ZONE_ODD_DIFFERENCES_ROUTE",
    "SAFE_ZONE_ODD_LABELS_ROUTE",
    "SAFE_ZONE_SOURCE_ROLE",
    "SOURCE_NODE_IDS",
    "SOURCE_ROLE_ORDER",
    "SafeZoneExactRangeRoute",
    "SourceSubmissionBinding",
    "build_frontier_routing_plan",
    "build_source_submission_binding",
    "default_base_certificate_dependency",
    "frontier_route_from_bytes",
    "frontier_route_from_dict",
]
