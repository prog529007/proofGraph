"""Authority-inert round-seven TopFive frontier semantics.

This module freezes a chosen sufficient-route frontier for structured proof
discovery.  It is not a worker-output contract, an execution plan, a
ProofGraph record adapter, or a decision procedure for the mathematical
complement of the known positive families.
"""

from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
import json
from typing import Any, ClassVar, Final, Literal, TypeAlias

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)


MAX_FRONTIER_BYTES: Final[int] = 256 * 1024
MAX_GENERATOR_WORD_LENGTH: Final[int] = 4096

SCOPE_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.round7.chosen-topfive-frontier/1"
)
ALPHA_WITNESS_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.round7.alpha-zipper-positive-witness/1"
)
REFRESH_WITNESS_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.round7.complement-refresh-positive-witness/1"
)
CHOSEN_SUCCESSOR_NAME: Final[str] = (
    "chosen-topfive-sufficient-route-frontier-round7"
)
CHOSEN_SUCCESSOR_EXPRESSION: Final[str] = "R \\ (F union E union G)"
UNRESOLVED_SUCCESSOR_EXPLANATION: Final[str] = (
    "no supplied positive F/E/G removal witness; this is not a proof of "
    "membership in the chosen successor or of nonmembership in any family"
)

FAMILY_F: Final[str] = "F"
FAMILY_E: Final[str] = "E"
FAMILY_G: Final[str] = "G"
ALPHA_FAMILY_IDS: Final[tuple[str, str]] = (FAMILY_F, FAMILY_E)
REMOVAL_FAMILY_ORDER: Final[tuple[str, str, str]] = (
    FAMILY_F,
    FAMILY_E,
    FAMILY_G,
)


class RoundSevenFrontierSchemaError(ValueError):
    """A round-seven frontier or positive witness failed its closed schema."""


def _fail(message: str) -> None:
    raise RoundSevenFrontierSchemaError(message)


def _strictly_equal(value: object, expected: object) -> bool:
    if type(value) is not type(expected):
        return False
    if is_dataclass(expected) and not isinstance(expected, type):
        return all(
            _strictly_equal(getattr(value, field.name), getattr(expected, field.name))
            for field in fields(expected)
        )
    if type(expected) in (tuple, list):
        return len(value) == len(expected) and all(
            _strictly_equal(actual, exact)
            for actual, exact in zip(value, expected, strict=True)
        )
    if type(expected) is dict:
        if len(value) != len(expected):
            return False
        unmatched = list(value.items())
        for expected_key, expected_value in expected.items():
            for index, (actual_key, actual_value) in enumerate(unmatched):
                if _strictly_equal(actual_key, expected_key):
                    if not _strictly_equal(actual_value, expected_value):
                        return False
                    unmatched.pop(index)
                    break
            else:
                return False
        return not unmatched
    return value == expected


def _exact(value: object, expected: object, *, label: str) -> None:
    if not _strictly_equal(value, expected):
        _fail(f"{label} must be exactly {expected!r}")


def _false(value: object, *, label: str) -> None:
    if type(value) is not bool or value:
        _fail(f"{label} must be false")


def _none(value: object, *, label: str) -> None:
    if value is not None:
        _fail(f"{label} must be null")


def _string(value: object, *, label: str) -> str:
    if type(value) is not str or not value or value.strip() != value:
        _fail(f"{label} must be a nonempty trimmed string")
    return value


def _integer(value: object, *, label: str, minimum: int | None = None) -> int:
    if type(value) is not int:
        _fail(f"{label} must be an integer")
    if minimum is not None and value < minimum:
        _fail(f"{label} must be at least {minimum}")
    return value


def _digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise RoundSevenFrontierSchemaError(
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
        parts: list[str] = []
        if missing:
            parts.append("missing " + ", ".join(missing))
        if extra:
            parts.append("unexpected " + ", ".join(extra))
        _fail(f"{label} has inexact fields ({'; '.join(parts)})")
    return value


def _wire_list(value: object, *, label: str) -> list[Any]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return value


def _int_tuple(
    value: object,
    *,
    label: str,
    length: int | None = None,
    minimum: int | None = None,
    maximum_length: int | None = None,
) -> tuple[int, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be an exact tuple")
    if length is not None and len(value) != length:
        _fail(f"{label} must contain exactly {length} integers")
    if maximum_length is not None and len(value) > maximum_length:
        _fail(f"{label} exceeds its length boundary")
    return tuple(
        _integer(item, label=f"{label}[{index}]", minimum=minimum)
        for index, item in enumerate(value)
    )


def _int_tuple_from_wire(
    value: object,
    *,
    label: str,
    length: int | None = None,
    minimum: int | None = None,
    maximum_length: int | None = None,
) -> tuple[int, ...]:
    items = _wire_list(value, label=label)
    return _int_tuple(
        tuple(items),
        label=label,
        length=length,
        minimum=minimum,
        maximum_length=maximum_length,
    )


def _decode_canonical_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_FRONTIER_BYTES:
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
    if depth != 0 or in_string:
        _fail(f"{label} payload has unbalanced JSON syntax")
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RoundSevenFrontierSchemaError(f"{label} payload must be UTF-8") from exc

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = item
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError(f"non-finite JSON constant {value!r}")

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise RoundSevenFrontierSchemaError(
            f"{label} payload is not strict JSON"
        ) from exc
    if type(decoded) is not dict:
        _fail(f"{label} payload must contain one object")
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError) as exc:
        raise RoundSevenFrontierSchemaError(
            f"{label} payload is not canonical JSON"
        ) from exc
    if canonical != payload:
        _fail(f"{label} payload bytes are not canonical JSON")
    return decoded


class _CanonicalValue:
    __slots__ = ()

    _WIRE_LABEL: ClassVar[str]

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def to_bytes(self) -> bytes:
        try:
            self.__post_init__()
        except RoundSevenFrontierSchemaError:
            raise
        except (AttributeError, TypeError) as exc:
            raise RoundSevenFrontierSchemaError(
                f"{self._WIRE_LABEL} is not a complete valid instance"
            ) from exc
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_FRONTIER_BYTES:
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
class FiveArmProfile(_CanonicalValue):
    """One exact sorted five-arm profile in the minimum-two project scope."""

    _WIRE_LABEL: ClassVar[str] = "FiveArmProfile"
    _FIELDS: ClassVar[frozenset[str]] = frozenset({"arms", "profile"})

    arms: tuple[int, ...]
    profile: str = "sorted-five-arm-profile-v1"

    def __post_init__(self) -> None:
        arms = _int_tuple(self.arms, label="FiveArmProfile.arms", length=5, minimum=2)
        if tuple(sorted(arms)) != arms:
            _fail("FiveArmProfile.arms must be nondecreasing")
        _exact(self.profile, "sorted-five-arm-profile-v1", label="FiveArmProfile.profile")

    @property
    def total(self) -> int:
        return sum(self.arms)

    def in_r0(self) -> bool:
        return self.arms[2] >= 3 and self.arms[4] >= self.arms[0] + 2

    def walecki_family(self) -> str | None:
        a = self.arms
        # The exact lower bound for A inside R is d>=5; B--E start at d=3.
        d = a[1]
        if (
            d >= 5
            and d % 2 == 1
            and a == ((d + 1) // 2, d, d, d, d)
        ):
            return "A"
        d = a[1]
        if d >= 3 and d % 2 == 1 and a == ((d + 1) // 2, d, d, 2 * d, 3 * d):
            return "B"
        d = a[0]
        if d >= 3 and d % 2 == 1 and a == (d, d, (3 * d + 1) // 2, 2 * d, 3 * d):
            return "C"
        d = a[1]
        if d >= 3 and d % 2 == 1 and a == ((d + 1) // 2, d, d, 2 * d, 4 * d):
            return "D"
        d = a[0]
        if d >= 3 and d % 2 == 1 and a == (d, (3 * d + 1) // 2, 2 * d, 3 * d, 3 * d):
            return "E"
        return None

    def in_r(self) -> bool:
        return self.in_r0() and self.walecki_family() is None

    def to_dict(self) -> dict[str, Any]:
        return {"arms": list(self.arms), "profile": self.profile}

    @classmethod
    def from_dict(cls, value: object) -> "FiveArmProfile":
        wire = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        return cls(
            arms=_int_tuple_from_wire(
                wire["arms"], label="FiveArmProfile.arms", length=5, minimum=2
            ),
            profile=wire["profile"],
        )


def _revalidate_five_arm_profile(
    value: object, *, label: str
) -> FiveArmProfile:
    if type(value) is not FiveArmProfile:
        _fail(f"{label} must be an exact FiveArmProfile")
    try:
        expected = FiveArmProfile(arms=value.arms, profile=value.profile)
    except AttributeError as exc:
        raise RoundSevenFrontierSchemaError(
            f"{label} is not a complete FiveArmProfile"
        ) from exc
    _exact(value, expected, label=label)
    return expected


@dataclass(frozen=True, slots=True)
class FrozenSource:
    """Exact byte identity of one frozen mathematical source."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"path", "role", "size_bytes", "payload_digest"}
    )

    role: str
    path: str
    size_bytes: int
    payload_digest: str

    def __post_init__(self) -> None:
        _string(self.role, label="FrozenSource.role")
        _string(self.path, label="FrozenSource.path")
        _integer(self.size_bytes, label="FrozenSource.size_bytes", minimum=1)
        _digest(self.payload_digest, label="FrozenSource.payload_digest")

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "payload_digest": self.payload_digest,
            "role": self.role,
            "size_bytes": self.size_bytes,
        }

    @classmethod
    def from_dict(cls, value: object) -> "FrozenSource":
        wire = _exact_keys(value, cls._FIELDS, label="FrozenSource")
        return cls(
            role=wire["role"],
            path=wire["path"],
            size_bytes=wire["size_bytes"],
            payload_digest=wire["payload_digest"],
        )


@dataclass(frozen=True, slots=True)
class RoundSixCampaignBinding:
    """Exact retained round-six campaign and inherited routing identities."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "campaign_id",
            "cas_object_count",
            "ledger_record_count",
            "ledger_record_set_digest",
            "replay_input_digest",
            "route_index",
            "route_payload_digest",
            "route_selection_digest",
            "route_type",
            "routing_parent_snapshot_digest",
            "routing_plan_digest",
            "snapshot_digest",
            "snapshot_path",
            "snapshot_size_bytes",
            "source_binding_digest",
            "source_submission_digest",
        }
    )

    campaign_id: str = "spider-six-arm-universal-structured-discovery-round-6"
    snapshot_path: str = "runtime/spider_universal_sixth_campaign/campaign.snapshot.json"
    snapshot_size_bytes: int = 19_931
    snapshot_digest: str = "sha256:dc01d0b14328b14eb12283b8926c06a02e8acd9d173f0209ae4b5d4bbb0ccca0"
    replay_input_digest: str = "sha256:7b47a3768448db3cacc863072ec621c78528abaea3c72335aa7fa54d257fe19f"
    ledger_record_set_digest: str = "sha256:7b0b6aac68234109a700b99f32d76fef5272312ed1e07c231d7277f285b7a1f9"
    ledger_record_count: int = 224
    cas_object_count: int = 92
    routing_plan_digest: str = "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
    routing_parent_snapshot_digest: str = "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
    route_index: int = 4
    route_type: str = "five-arm-literature-complement"
    route_payload_digest: str = "sha256:ac0148a52d8b06514e2a891d8e617c0f95ef93afcd0bd318a2ba6ec82d9ba749"
    route_selection_digest: str = "sha256:c2b477cbd21f507fe567b554a9af595e746721edae87458d906d6c16dad1f815"
    source_binding_digest: str = "sha256:21ffd217b579171d53b859faaf1d9b310088d2d97dd09378366c8d6a3ecff585"
    source_submission_digest: str = "sha256:c0694352bba325f417017eaf7b668eb26780f490189bc083e266b89983128800"

    def __post_init__(self) -> None:
        expected = _default_round6_binding_values()
        for name, exact in expected.items():
            _exact(getattr(self, name), exact, label=f"RoundSixCampaignBinding.{name}")

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in sorted(self._FIELDS)}

    @classmethod
    def from_dict(cls, value: object) -> "RoundSixCampaignBinding":
        wire = _exact_keys(value, cls._FIELDS, label="RoundSixCampaignBinding")
        return cls(**wire)


def _default_round6_binding_values() -> dict[str, object]:
    return {
        "campaign_id": "spider-six-arm-universal-structured-discovery-round-6",
        "snapshot_path": "runtime/spider_universal_sixth_campaign/campaign.snapshot.json",
        "snapshot_size_bytes": 19_931,
        "snapshot_digest": "sha256:dc01d0b14328b14eb12283b8926c06a02e8acd9d173f0209ae4b5d4bbb0ccca0",
        "replay_input_digest": "sha256:7b47a3768448db3cacc863072ec621c78528abaea3c72335aa7fa54d257fe19f",
        "ledger_record_set_digest": "sha256:7b0b6aac68234109a700b99f32d76fef5272312ed1e07c231d7277f285b7a1f9",
        "ledger_record_count": 224,
        "cas_object_count": 92,
        "routing_plan_digest": "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f",
        "routing_parent_snapshot_digest": "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d",
        "route_index": 4,
        "route_type": "five-arm-literature-complement",
        "route_payload_digest": "sha256:ac0148a52d8b06514e2a891d8e617c0f95ef93afcd0bd318a2ba6ec82d9ba749",
        "route_selection_digest": "sha256:c2b477cbd21f507fe567b554a9af595e746721edae87458d906d6c16dad1f815",
        "source_binding_digest": "sha256:21ffd217b579171d53b859faaf1d9b310088d2d97dd09378366c8d6a3ecff585",
        "source_submission_digest": "sha256:c0694352bba325f417017eaf7b668eb26780f490189bc083e266b89983128800",
    }


@dataclass(frozen=True, slots=True)
class ResidualDefinition:
    """Literal definition of R0 and its five Walecki exclusions."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "arm_order",
            "minimum_arm_length",
            "r0_predicates",
            "residual_expression",
            "walecki_families",
        }
    )

    arm_count: int = 5
    minimum_arm_length: int = 2
    arm_order: str = "nondecreasing"
    r0_predicates: tuple[str, ...] = (
        "a2 >= 3",
        "a4 >= a0 + 2",
    )
    walecki_families: tuple[str, ...] = (
        "A: ((d+1)/2,d,d,d,d), odd d>=5",
        "B: ((d+1)/2,d,d,2d,3d), odd d>=3",
        "C: (d,d,(3d+1)/2,2d,3d), odd d>=3",
        "D: ((d+1)/2,d,d,2d,4d), odd d>=3",
        "E: (d,(3d+1)/2,2d,3d,3d), odd d>=3",
    )
    residual_expression: str = "R = R0 minus Walecki A--E"

    def __post_init__(self) -> None:
        for name, exact in _residual_definition_values().items():
            _exact(
                getattr(self, name), exact, label=f"ResidualDefinition.{name}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "arm_count": self.arm_count,
            "arm_order": self.arm_order,
            "minimum_arm_length": self.minimum_arm_length,
            "r0_predicates": list(self.r0_predicates),
            "residual_expression": self.residual_expression,
            "walecki_families": list(self.walecki_families),
        }

    @classmethod
    def from_dict(cls, value: object) -> "ResidualDefinition":
        wire = _exact_keys(value, cls._FIELDS, label="ResidualDefinition")
        return cls(
            arm_count=wire["arm_count"],
            minimum_arm_length=wire["minimum_arm_length"],
            arm_order=wire["arm_order"],
            r0_predicates=tuple(_wire_list(wire["r0_predicates"], label="r0_predicates")),
            walecki_families=tuple(
                _wire_list(wire["walecki_families"], label="walecki_families")
            ),
            residual_expression=wire["residual_expression"],
        )


def _residual_definition_values() -> dict[str, object]:
    return {
        "arm_count": 5,
        "minimum_arm_length": 2,
        "arm_order": "nondecreasing",
        "r0_predicates": ("a2 >= 3", "a4 >= a0 + 2"),
        "walecki_families": (
            "A: ((d+1)/2,d,d,d,d), odd d>=5",
            "B: ((d+1)/2,d,d,2d,3d), odd d>=3",
            "C: (d,d,(3d+1)/2,2d,3d), odd d>=3",
            "D: ((d+1)/2,d,d,2d,4d), odd d>=3",
            "E: (d,(3d+1)/2,2d,3d,3d), odd d>=3",
        ),
        "residual_expression": "R = R0 minus Walecki A--E",
    }


@dataclass(frozen=True, slots=True)
class AlphaZipperFamilyDefinition:
    """Exact ordered base and update semantics for F or E."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "base_arms",
            "base_cut",
            "base_delta",
            "base_seams",
            "family_id",
            "generator_domain",
            "ordered_state_semantics",
            "update_semantics",
        }
    )

    family_id: str
    base_arms: tuple[int, ...]
    base_seams: tuple[int, ...]
    base_delta: tuple[int, ...]
    base_cut: int
    generator_domain: tuple[int, ...] = (0, 1, 2, 3, 4)
    update_semantics: tuple[str, ...] = (
        "a_i' = a_i + 2*h_i",
        "h_i' = h_i",
        "h_j' = h_j + h_i for j != i",
        "c' = c + h_i",
        "delta_i = a_i + 2*h_i - 2*c is invariant",
    )
    ordered_state_semantics: str = "keep path identities; sort whole blocks only for profiles"

    def __post_init__(self) -> None:
        if self.family_id not in ALPHA_FAMILY_IDS:
            _fail("AlphaZipperFamilyDefinition.family_id is not F or E")
        exact = _alpha_family_constants(self.family_id)
        for name, value in exact.items():
            _exact(
                getattr(self, name),
                value,
                label=f"AlphaZipperFamilyDefinition.{name}",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_arms": list(self.base_arms),
            "base_cut": self.base_cut,
            "base_delta": list(self.base_delta),
            "base_seams": list(self.base_seams),
            "family_id": self.family_id,
            "generator_domain": list(self.generator_domain),
            "ordered_state_semantics": self.ordered_state_semantics,
            "update_semantics": list(self.update_semantics),
        }

    @classmethod
    def from_dict(cls, value: object) -> "AlphaZipperFamilyDefinition":
        wire = _exact_keys(value, cls._FIELDS, label="AlphaZipperFamilyDefinition")
        return cls(
            family_id=wire["family_id"],
            base_arms=_int_tuple_from_wire(wire["base_arms"], label="base_arms", length=5),
            base_seams=_int_tuple_from_wire(wire["base_seams"], label="base_seams", length=5),
            base_delta=_int_tuple_from_wire(wire["base_delta"], label="base_delta", length=5),
            base_cut=wire["base_cut"],
            generator_domain=_int_tuple_from_wire(
                wire["generator_domain"], label="generator_domain", length=5
            ),
            update_semantics=tuple(
                _wire_list(wire["update_semantics"], label="update_semantics")
            ),
            ordered_state_semantics=wire["ordered_state_semantics"],
        )


def _alpha_family_constants(family_id: str) -> dict[str, object]:
    common = {
        "generator_domain": (0, 1, 2, 3, 4),
        "update_semantics": (
            "a_i' = a_i + 2*h_i",
            "h_i' = h_i",
            "h_j' = h_j + h_i for j != i",
            "c' = c + h_i",
            "delta_i = a_i + 2*h_i - 2*c is invariant",
        ),
        "ordered_state_semantics": "keep path identities; sort whole blocks only for profiles",
    }
    if family_id == FAMILY_F:
        return {
            "family_id": FAMILY_F,
            "base_arms": (2, 4, 6, 8, 11),
            "base_seams": (15, 13, 12, 14, 11),
            "base_delta": (2, 0, 0, 6, 3),
            "base_cut": 15,
            **common,
        }
    if family_id == FAMILY_E:
        return {
            "family_id": FAMILY_E,
            "base_arms": (2, 4, 6, 8, 10),
            "base_seams": (13, 11, 15, 14, 12),
            "base_delta": (-2, -4, 6, 6, 4),
            "base_cut": 15,
            **common,
        }
    _fail("alpha family id must be F or E")


def _alpha_definition(family_id: str) -> AlphaZipperFamilyDefinition:
    return AlphaZipperFamilyDefinition(**_alpha_family_constants(family_id))


@dataclass(frozen=True, slots=True)
class ComplementRefreshFamilyDefinition:
    """Exact formula and scope boundary for the complement-refresh family G."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "base_arms",
            "designated_path_indexes",
            "family_id",
            "f_intersection",
            "formula",
            "parameter_domain",
            "per_step_increments",
            "repeatability_invariant",
        }
    )

    family_id: str = FAMILY_G
    base_arms: tuple[int, ...] = (2, 4, 6, 8, 11)
    designated_path_indexes: tuple[int, ...] = (0, 1, 2, 3)
    per_step_increments: tuple[int, ...] = (2, 2, 2, 2, 1)
    parameter_domain: str = "t >= 0"
    formula: str = "G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t)"
    repeatability_invariant: str = "designated path leaves remain exactly {1,2,3,4}"
    f_intersection: str = "G intersection F = {G_0}"

    def __post_init__(self) -> None:
        for name, exact in _refresh_definition_values().items():
            _exact(
                getattr(self, name),
                exact,
                label=f"ComplementRefreshFamilyDefinition.{name}",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_arms": list(self.base_arms),
            "designated_path_indexes": list(self.designated_path_indexes),
            "f_intersection": self.f_intersection,
            "family_id": self.family_id,
            "formula": self.formula,
            "parameter_domain": self.parameter_domain,
            "per_step_increments": list(self.per_step_increments),
            "repeatability_invariant": self.repeatability_invariant,
        }

    @classmethod
    def from_dict(cls, value: object) -> "ComplementRefreshFamilyDefinition":
        wire = _exact_keys(value, cls._FIELDS, label="ComplementRefreshFamilyDefinition")
        return cls(
            family_id=wire["family_id"],
            base_arms=_int_tuple_from_wire(wire["base_arms"], label="base_arms", length=5),
            designated_path_indexes=_int_tuple_from_wire(
                wire["designated_path_indexes"], label="designated_path_indexes", length=4
            ),
            per_step_increments=_int_tuple_from_wire(
                wire["per_step_increments"], label="per_step_increments", length=5
            ),
            parameter_domain=wire["parameter_domain"],
            formula=wire["formula"],
            repeatability_invariant=wire["repeatability_invariant"],
            f_intersection=wire["f_intersection"],
        )


def _refresh_definition_values() -> dict[str, object]:
    return {
        "family_id": FAMILY_G,
        "base_arms": (2, 4, 6, 8, 11),
        "designated_path_indexes": (0, 1, 2, 3),
        "per_step_increments": (2, 2, 2, 2, 1),
        "parameter_domain": "t >= 0",
        "formula": "G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t)",
        "repeatability_invariant": "designated path leaves remain exactly {1,2,3,4}",
        "f_intersection": "G intersection F = {G_0}",
    }


@dataclass(frozen=True, slots=True)
class ChosenSuccessorDefinition:
    """Semantic set expression, explicitly not a complement decision procedure."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "full_hub_zero_complement",
            "membership_decision_profile",
            "name",
            "not_universal_root",
            "route_strength",
            "set_expression",
            "unresolved_without_positive_witness",
        }
    )

    name: str = CHOSEN_SUCCESSOR_NAME
    set_expression: str = CHOSEN_SUCCESSOR_EXPRESSION
    route_strength: str = "TopFivePathCover sufficient route; stronger than hub-zero gracefulness"
    membership_decision_profile: str = "positive-removal-witnesses-only"
    unresolved_without_positive_witness: str = UNRESOLVED_SUCCESSOR_EXPLANATION
    full_hub_zero_complement: bool = False
    not_universal_root: bool = True

    def __post_init__(self) -> None:
        for name, exact in _successor_definition_values().items():
            _exact(
                getattr(self, name),
                exact,
                label=f"ChosenSuccessorDefinition.{name}",
            )

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in sorted(self._FIELDS)}

    @classmethod
    def from_dict(cls, value: object) -> "ChosenSuccessorDefinition":
        wire = _exact_keys(value, cls._FIELDS, label="ChosenSuccessorDefinition")
        return cls(**wire)


def _successor_definition_values() -> dict[str, object]:
    return {
        "name": CHOSEN_SUCCESSOR_NAME,
        "set_expression": CHOSEN_SUCCESSOR_EXPRESSION,
        "route_strength": "TopFivePathCover sufficient route; stronger than hub-zero gracefulness",
        "membership_decision_profile": "positive-removal-witnesses-only",
        "unresolved_without_positive_witness": UNRESOLVED_SUCCESSOR_EXPLANATION,
        "full_hub_zero_complement": False,
        "not_universal_root": True,
    }


def _frozen_sources() -> tuple[FrozenSource, ...]:
    # The all-generator source identities are patched only after the independent
    # formalization worker freezes them; exact scope construction fails closed
    # if any source byte identity later drifts.
    return (
        FrozenSource(
            "F-paper-recurrence",
            "runtime/spider_universal_round6/topfive_recurrence.md",
            15_481,
            "sha256:a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7",
        ),
        FrozenSource(
            "E-paper-family",
            "runtime/spider_universal_round7/topfive_successor_search.md",
            14_990,
            "sha256:56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2",
        ),
        FrozenSource(
            "G-paper-complement-refresh",
            "runtime/spider_universal_round7/topfive_structural_attack.md",
            18_206,
            "sha256:803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3",
        ),
        FrozenSource(
            "TopFive-soundness-Lean-source",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean",
            16_044,
            "sha256:6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224",
        ),
        FrozenSource(
            "TopFive-soundness-Lean-audit",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean",
            2_075,
            "sha256:cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20",
        ),
        FrozenSource(
            "F-zipper-Lean-source",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean",
            58_294,
            "sha256:8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067",
        ),
        FrozenSource(
            "F-zipper-Lean-audit",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAudit.lean",
            2_685,
            "sha256:3cd2f186c0934ea8be8e8e9d4733127f9ee3b83c9330899f673ef7dea4a87ef3",
        ),
        FrozenSource(
            "all-low-alpha-generators-formalization-report",
            "runtime/spider_universal_round7/topfive_zipper_all_formalization.md",
            7_946,
            "sha256:6f7fc50621152f75b1c901373377578e08549e9533e739b910d0924618b84256",
        ),
        FrozenSource(
            "all-low-alpha-generators-Lean-source",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAll.lean",
            58_730,
            "sha256:6c8386a707cd646452ffff4e861eed3fc9bca58f8fe112e0988865f12d9d99b3",
        ),
        FrozenSource(
            "all-low-alpha-generators-Lean-audit",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAllAudit.lean",
            5_753,
            "sha256:43e568666e2190f3c68d9b72d2310205f3a0b2b42c327f0c418cb7d480327c1d",
        ),
    )


@dataclass(frozen=True, slots=True)
class TopFiveFrontierScope(_CanonicalValue):
    """Frozen authority-inert scope for the chosen TopFive sufficient route."""

    _WIRE_LABEL: ClassVar[str] = "TopFiveFrontierScope"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "alpha_families",
            "authority",
            "claim_status",
            "complement_refresh_family",
            "constrains_worker_output",
            "core_records_created",
            "eligible_for_execution",
            "frozen_sources",
            "residual",
            "round6_binding",
            "schema_version",
            "scope_profile",
            "source_only_preapproval",
            "successor",
        }
    )

    round6_binding: RoundSixCampaignBinding
    frozen_sources: tuple[FrozenSource, ...]
    residual: ResidualDefinition
    alpha_families: tuple[AlphaZipperFamilyDefinition, ...]
    complement_refresh_family: ComplementRefreshFamilyDefinition
    successor: ChosenSuccessorDefinition
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    eligible_for_execution: bool = False
    constrains_worker_output: bool = False
    source_only_preapproval: bool = True
    scope_profile: str = SCOPE_PROFILE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _exact(self.round6_binding, RoundSixCampaignBinding(), label="scope.round6_binding")
        _exact(self.frozen_sources, _frozen_sources(), label="scope.frozen_sources")
        _exact(self.residual, ResidualDefinition(), label="scope.residual")
        _exact(
            self.alpha_families,
            (_alpha_definition(FAMILY_F), _alpha_definition(FAMILY_E)),
            label="scope.alpha_families",
        )
        _exact(
            self.complement_refresh_family,
            ComplementRefreshFamilyDefinition(),
            label="scope.complement_refresh_family",
        )
        _exact(self.successor, ChosenSuccessorDefinition(), label="scope.successor")
        _false(self.authority, label="scope.authority")
        _none(self.claim_status, label="scope.claim_status")
        _false(self.core_records_created, label="scope.core_records_created")
        _false(self.eligible_for_execution, label="scope.eligible_for_execution")
        _false(self.constrains_worker_output, label="scope.constrains_worker_output")
        _exact(self.source_only_preapproval, True, label="scope.source_only_preapproval")
        _exact(self.scope_profile, SCOPE_PROFILE, label="scope.scope_profile")
        _exact(self.schema_version, SCHEMA_VERSION, label="scope.schema_version")

    def to_dict(self) -> dict[str, Any]:
        return {
            "alpha_families": [item.to_dict() for item in self.alpha_families],
            "authority": self.authority,
            "claim_status": self.claim_status,
            "complement_refresh_family": self.complement_refresh_family.to_dict(),
            "constrains_worker_output": self.constrains_worker_output,
            "core_records_created": self.core_records_created,
            "eligible_for_execution": self.eligible_for_execution,
            "frozen_sources": [item.to_dict() for item in self.frozen_sources],
            "residual": self.residual.to_dict(),
            "round6_binding": self.round6_binding.to_dict(),
            "schema_version": self.schema_version,
            "scope_profile": self.scope_profile,
            "source_only_preapproval": self.source_only_preapproval,
            "successor": self.successor.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: object) -> "TopFiveFrontierScope":
        wire = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        return cls(
            round6_binding=RoundSixCampaignBinding.from_dict(wire["round6_binding"]),
            frozen_sources=tuple(
                FrozenSource.from_dict(item)
                for item in _wire_list(wire["frozen_sources"], label="frozen_sources")
            ),
            residual=ResidualDefinition.from_dict(wire["residual"]),
            alpha_families=tuple(
                AlphaZipperFamilyDefinition.from_dict(item)
                for item in _wire_list(wire["alpha_families"], label="alpha_families")
            ),
            complement_refresh_family=ComplementRefreshFamilyDefinition.from_dict(
                wire["complement_refresh_family"]
            ),
            successor=ChosenSuccessorDefinition.from_dict(wire["successor"]),
            authority=wire["authority"],
            claim_status=wire["claim_status"],
            core_records_created=wire["core_records_created"],
            eligible_for_execution=wire["eligible_for_execution"],
            constrains_worker_output=wire["constrains_worker_output"],
            source_only_preapproval=wire["source_only_preapproval"],
            scope_profile=wire["scope_profile"],
            schema_version=wire["schema_version"],
        )


def default_topfive_frontier_scope() -> TopFiveFrontierScope:
    return TopFiveFrontierScope(
        round6_binding=RoundSixCampaignBinding(),
        frozen_sources=_frozen_sources(),
        residual=ResidualDefinition(),
        alpha_families=(_alpha_definition(FAMILY_F), _alpha_definition(FAMILY_E)),
        complement_refresh_family=ComplementRefreshFamilyDefinition(),
        successor=ChosenSuccessorDefinition(),
    )


def _derive_alpha_state(
    family_id: str, generator_word: tuple[int, ...]
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...], int, FiveArmProfile]:
    if type(family_id) is not str or family_id not in ALPHA_FAMILY_IDS:
        _fail("alpha witness family_id must be F or E")
    word = _int_tuple(
        generator_word,
        label="generator_word",
        minimum=0,
        maximum_length=MAX_GENERATOR_WORD_LENGTH,
    )
    if any(index > 4 for index in word):
        _fail("generator_word entries must lie in {0,1,2,3,4}")
    definition = _alpha_definition(family_id)
    arms = list(definition.base_arms)
    seams = list(definition.base_seams)
    cut = definition.base_cut
    for index in word:
        h = seams[index]
        arms[index] += 2 * h
        for other in range(5):
            if other != index:
                seams[other] += h
        cut += h
    delta = tuple(arm + 2 * seam - 2 * cut for arm, seam in zip(arms, seams, strict=True))
    _exact(delta, definition.base_delta, label="derived alpha delta")
    profile = FiveArmProfile(tuple(sorted(arms)))
    return tuple(arms), tuple(seams), delta, cut, profile


@dataclass(frozen=True, slots=True)
class AlphaZipperWitness(_CanonicalValue):
    """A positive F/E membership witness; never a nonmembership witness."""

    _WIRE_LABEL: ClassVar[str] = "AlphaZipperWitness"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "claim_status",
            "core_records_created",
            "cut",
            "delta",
            "eligible_for_execution",
            "family_id",
            "generator_word",
            "ordered_arms",
            "profile",
            "seams",
            "sorted_profile",
            "constrains_worker_output",
        }
    )

    family_id: str
    generator_word: tuple[int, ...]
    ordered_arms: tuple[int, ...]
    seams: tuple[int, ...]
    delta: tuple[int, ...]
    cut: int
    sorted_profile: FiveArmProfile
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    eligible_for_execution: bool = False
    constrains_worker_output: bool = False
    profile: str = ALPHA_WITNESS_PROFILE

    def __post_init__(self) -> None:
        derived = _derive_alpha_state(self.family_id, self.generator_word)
        for name, actual, exact in zip(
            ("ordered_arms", "seams", "delta", "cut", "sorted_profile"),
            (self.ordered_arms, self.seams, self.delta, self.cut, self.sorted_profile),
            derived,
            strict=True,
        ):
            _exact(actual, exact, label=f"AlphaZipperWitness.{name}")
        if not self.sorted_profile.in_r():
            _fail("AlphaZipperWitness must derive a positive family profile inside R")
        _false(self.authority, label="AlphaZipperWitness.authority")
        _none(self.claim_status, label="AlphaZipperWitness.claim_status")
        _false(self.core_records_created, label="AlphaZipperWitness.core_records_created")
        _false(self.eligible_for_execution, label="AlphaZipperWitness.eligible_for_execution")
        _false(
            self.constrains_worker_output,
            label="AlphaZipperWitness.constrains_worker_output",
        )
        _exact(self.profile, ALPHA_WITNESS_PROFILE, label="AlphaZipperWitness.profile")

    def to_dict(self) -> dict[str, Any]:
        return {
            "authority": self.authority,
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "cut": self.cut,
            "delta": list(self.delta),
            "eligible_for_execution": self.eligible_for_execution,
            "family_id": self.family_id,
            "generator_word": list(self.generator_word),
            "ordered_arms": list(self.ordered_arms),
            "profile": self.profile,
            "seams": list(self.seams),
            "sorted_profile": self.sorted_profile.to_dict(),
            "constrains_worker_output": self.constrains_worker_output,
        }

    @classmethod
    def from_dict(cls, value: object) -> "AlphaZipperWitness":
        wire = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        return cls(
            family_id=wire["family_id"],
            generator_word=_int_tuple_from_wire(
                wire["generator_word"],
                label="generator_word",
                maximum_length=MAX_GENERATOR_WORD_LENGTH,
            ),
            ordered_arms=_int_tuple_from_wire(
                wire["ordered_arms"], label="ordered_arms", length=5
            ),
            seams=_int_tuple_from_wire(wire["seams"], label="seams", length=5),
            delta=_int_tuple_from_wire(wire["delta"], label="delta", length=5),
            cut=wire["cut"],
            sorted_profile=FiveArmProfile.from_dict(wire["sorted_profile"]),
            authority=wire["authority"],
            claim_status=wire["claim_status"],
            core_records_created=wire["core_records_created"],
            eligible_for_execution=wire["eligible_for_execution"],
            constrains_worker_output=wire["constrains_worker_output"],
            profile=wire["profile"],
        )


def derive_alpha_zipper_witness(
    family_id: Literal["F", "E"], generator_word: tuple[int, ...]
) -> AlphaZipperWitness:
    arms, seams, delta, cut, profile = _derive_alpha_state(family_id, generator_word)
    return AlphaZipperWitness(
        family_id=family_id,
        generator_word=generator_word,
        ordered_arms=arms,
        seams=seams,
        delta=delta,
        cut=cut,
        sorted_profile=profile,
    )


@dataclass(frozen=True, slots=True)
class ComplementRefreshWitness(_CanonicalValue):
    """A positive G membership witness at one exact natural parameter t."""

    _WIRE_LABEL: ClassVar[str] = "ComplementRefreshWitness"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "claim_status",
            "core_records_created",
            "eligible_for_execution",
            "family_id",
            "ordered_arms",
            "profile",
            "sorted_profile",
            "t",
            "total",
            "constrains_worker_output",
        }
    )

    t: int
    ordered_arms: tuple[int, ...]
    total: int
    sorted_profile: FiveArmProfile
    family_id: str = FAMILY_G
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    eligible_for_execution: bool = False
    constrains_worker_output: bool = False
    profile: str = REFRESH_WITNESS_PROFILE

    def __post_init__(self) -> None:
        t = _integer(self.t, label="ComplementRefreshWitness.t", minimum=0)
        arms = (2 + 2 * t, 4 + 2 * t, 6 + 2 * t, 8 + 2 * t, 11 + t)
        _exact(self.ordered_arms, arms, label="ComplementRefreshWitness.ordered_arms")
        _exact(self.total, 31 + 9 * t, label="ComplementRefreshWitness.total")
        _exact(
            self.sorted_profile,
            FiveArmProfile(tuple(sorted(arms))),
            label="ComplementRefreshWitness.sorted_profile",
        )
        if not self.sorted_profile.in_r():
            _fail("ComplementRefreshWitness must derive a positive family profile inside R")
        _exact(self.family_id, FAMILY_G, label="ComplementRefreshWitness.family_id")
        _false(self.authority, label="ComplementRefreshWitness.authority")
        _none(self.claim_status, label="ComplementRefreshWitness.claim_status")
        _false(self.core_records_created, label="ComplementRefreshWitness.core_records_created")
        _false(
            self.eligible_for_execution,
            label="ComplementRefreshWitness.eligible_for_execution",
        )
        _false(
            self.constrains_worker_output,
            label="ComplementRefreshWitness.constrains_worker_output",
        )
        _exact(self.profile, REFRESH_WITNESS_PROFILE, label="ComplementRefreshWitness.profile")

    def to_dict(self) -> dict[str, Any]:
        return {
            "authority": self.authority,
            "claim_status": self.claim_status,
            "core_records_created": self.core_records_created,
            "eligible_for_execution": self.eligible_for_execution,
            "family_id": self.family_id,
            "ordered_arms": list(self.ordered_arms),
            "profile": self.profile,
            "sorted_profile": self.sorted_profile.to_dict(),
            "t": self.t,
            "total": self.total,
            "constrains_worker_output": self.constrains_worker_output,
        }

    @classmethod
    def from_dict(cls, value: object) -> "ComplementRefreshWitness":
        wire = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        return cls(
            t=wire["t"],
            ordered_arms=_int_tuple_from_wire(
                wire["ordered_arms"], label="ordered_arms", length=5
            ),
            total=wire["total"],
            sorted_profile=FiveArmProfile.from_dict(wire["sorted_profile"]),
            family_id=wire["family_id"],
            authority=wire["authority"],
            claim_status=wire["claim_status"],
            core_records_created=wire["core_records_created"],
            eligible_for_execution=wire["eligible_for_execution"],
            constrains_worker_output=wire["constrains_worker_output"],
            profile=wire["profile"],
        )


def derive_complement_refresh_witness(t: int) -> ComplementRefreshWitness:
    checked = _integer(t, label="t", minimum=0)
    arms = (2 + 2 * checked, 4 + 2 * checked, 6 + 2 * checked, 8 + 2 * checked, 11 + checked)
    return ComplementRefreshWitness(
        t=checked,
        ordered_arms=arms,
        total=sum(arms),
        sorted_profile=FiveArmProfile(tuple(sorted(arms))),
    )


FamilyWitness: TypeAlias = AlphaZipperWitness | ComplementRefreshWitness


def _rederive_family_witness(
    witness: object, *, label: str
) -> FamilyWitness:
    try:
        if type(witness) is AlphaZipperWitness:
            expected: FamilyWitness = derive_alpha_zipper_witness(
                witness.family_id, witness.generator_word
            )
        elif type(witness) is ComplementRefreshWitness:
            expected = derive_complement_refresh_witness(witness.t)
        else:
            _fail(f"{label} has an unsupported type")
        _exact(witness, expected, label=label)
        return expected
    except RoundSevenFrontierSchemaError:
        raise
    except AttributeError as exc:
        raise RoundSevenFrontierSchemaError(
            f"{label} is not a complete positive witness"
        ) from exc


def _family_witness_from_dict(value: object, *, label: str) -> FamilyWitness:
    if type(value) is not dict:
        _fail(f"{label} must be an object")
    profile = value.get("profile")
    if profile == ALPHA_WITNESS_PROFILE:
        return AlphaZipperWitness.from_dict(value)
    if profile == REFRESH_WITNESS_PROFILE:
        return ComplementRefreshWitness.from_dict(value)
    _fail(f"{label}.profile is not a supported positive-witness profile")


def family_witness_from_bytes(payload: bytes) -> FamilyWitness:
    wire = _decode_canonical_object(payload, label="FamilyWitness")
    return _family_witness_from_dict(wire, label="FamilyWitness")


def _canonical_positive_witnesses(
    profile: FiveArmProfile,
    witnesses: object,
    *,
    label: str,
) -> tuple[FamilyWitness, ...]:
    if type(witnesses) is not tuple:
        _fail(f"{label} must be an exact tuple")
    by_family: dict[str, list[FamilyWitness]] = {
        family_id: [] for family_id in REMOVAL_FAMILY_ORDER
    }
    for index, witness in enumerate(witnesses):
        validated = _rederive_family_witness(
            witness, label=f"{label}[{index}]"
        )
        if validated.sorted_profile != profile:
            _fail(f"{label}[{index}] targets a different profile")
        by_family[validated.family_id].append(validated)
    canonical: list[FamilyWitness] = []
    for family_id in REMOVAL_FAMILY_ORDER:
        candidates = by_family[family_id]
        if candidates:
            canonical.append(min(candidates, key=lambda item: item.to_bytes()))
    return tuple(canonical)


def _canonical_observation_values(
    profile: object,
    witnesses: object,
    *,
    label: str,
) -> tuple[FiveArmProfile, tuple[FamilyWitness, ...], dict[str, Any]]:
    validated_profile = _revalidate_five_arm_profile(
        profile, label=f"{label}.profile"
    )
    canonical_witnesses = _canonical_positive_witnesses(
        validated_profile,
        witnesses,
        label=f"{label}.supplied_positive_removal_witnesses",
    )
    families = tuple(witness.family_id for witness in canonical_witnesses)
    in_r0 = validated_profile.in_r0()
    walecki_family = validated_profile.walecki_family()
    in_r = in_r0 and walecki_family is None
    if not in_r:
        values: dict[str, Any] = {
            "classification": "outside-R",
            "excluded_from_chosen_successor": True,
            "in_r": False,
            "in_r0": in_r0,
            "interpretation": (
                "outside the residual R, hence outside its chosen TopFive subset"
            ),
            "successor_membership": False,
            "supplied_positive_removal_families": (),
            "walecki_family": walecki_family,
        }
    elif families:
        values = {
            "classification": "removed-by-supplied-positive-family-witness",
            "excluded_from_chosen_successor": True,
            "in_r": True,
            "in_r0": True,
            "interpretation": (
                "a supplied exact positive witness places the profile in "
                "F union E union G"
            ),
            "successor_membership": False,
            "supplied_positive_removal_families": families,
            "walecki_family": None,
        }
    else:
        values = {
            "classification": "unresolved-relative-to-successor",
            "excluded_from_chosen_successor": False,
            "in_r": True,
            "in_r0": True,
            "interpretation": UNRESOLVED_SUCCESSOR_EXPLANATION,
            "successor_membership": None,
            "supplied_positive_removal_families": (),
            "walecki_family": None,
        }
    return validated_profile, canonical_witnesses, values


@dataclass(frozen=True, slots=True)
class FrontierObservation(_CanonicalValue):
    """A non-authoritative observation relative to supplied positive witnesses."""

    _WIRE_LABEL: ClassVar[str] = "FrontierObservation"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "classification",
            "excluded_from_chosen_successor",
            "in_r",
            "in_r0",
            "interpretation",
            "profile",
            "successor_membership",
            "supplied_positive_removal_families",
            "supplied_positive_removal_witnesses",
            "walecki_family",
        }
    )

    profile: FiveArmProfile
    in_r0: bool
    walecki_family: str | None
    in_r: bool
    supplied_positive_removal_families: tuple[str, ...]
    supplied_positive_removal_witnesses: tuple[FamilyWitness, ...]
    classification: str
    excluded_from_chosen_successor: bool
    successor_membership: Literal[False] | None
    interpretation: str

    def __post_init__(self) -> None:
        try:
            self._validate_fields()
        except RoundSevenFrontierSchemaError:
            raise
        except (AttributeError, TypeError) as exc:
            raise RoundSevenFrontierSchemaError(
                "FrontierObservation is not a complete valid instance"
            ) from exc

    def _validate_fields(self) -> None:
        profile, canonical_witnesses, expected = _canonical_observation_values(
            self.profile,
            self.supplied_positive_removal_witnesses,
            label="FrontierObservation",
        )
        _exact(profile, self.profile, label="FrontierObservation.profile")
        _exact(
            self.supplied_positive_removal_witnesses,
            canonical_witnesses,
            label="FrontierObservation.supplied_positive_removal_witnesses",
        )
        for name, exact in expected.items():
            _exact(
                getattr(self, name),
                exact,
                label=f"FrontierObservation.{name}",
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "classification": self.classification,
            "excluded_from_chosen_successor": self.excluded_from_chosen_successor,
            "in_r": self.in_r,
            "in_r0": self.in_r0,
            "interpretation": self.interpretation,
            "profile": self.profile.to_dict(),
            "successor_membership": self.successor_membership,
            "supplied_positive_removal_families": list(
                self.supplied_positive_removal_families
            ),
            "supplied_positive_removal_witnesses": [
                witness.to_dict()
                for witness in self.supplied_positive_removal_witnesses
            ],
            "walecki_family": self.walecki_family,
        }

    @classmethod
    def from_dict(cls, value: object) -> "FrontierObservation":
        wire = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        return cls(
            profile=FiveArmProfile.from_dict(wire["profile"]),
            in_r0=wire["in_r0"],
            walecki_family=wire["walecki_family"],
            in_r=wire["in_r"],
            supplied_positive_removal_families=tuple(
                _wire_list(
                    wire["supplied_positive_removal_families"],
                    label="supplied_positive_removal_families",
                )
            ),
            supplied_positive_removal_witnesses=tuple(
                _family_witness_from_dict(
                    item,
                    label=f"supplied_positive_removal_witnesses[{index}]",
                )
                for index, item in enumerate(
                    _wire_list(
                        wire["supplied_positive_removal_witnesses"],
                        label="supplied_positive_removal_witnesses",
                    )
                )
            ),
            classification=wire["classification"],
            excluded_from_chosen_successor=wire[
                "excluded_from_chosen_successor"
            ],
            successor_membership=wire["successor_membership"],
            interpretation=wire["interpretation"],
        )

    @property
    def authority(self) -> bool:
        return False

    @property
    def claim_status(self) -> None:
        return None

    @property
    def core_records_created(self) -> bool:
        return False

    @property
    def eligible_for_execution(self) -> bool:
        return False

    @property
    def constrains_worker_output(self) -> bool:
        return False

    def proofgraph_records(self) -> tuple[()]:
        return ()


def classify_profile(
    profile: FiveArmProfile,
    witnesses: tuple[FamilyWitness, ...] = (),
) -> FrontierObservation:
    profile, canonical_witnesses, values = _canonical_observation_values(
        profile=profile,
        witnesses=witnesses,
        label="classify_profile",
    )
    return FrontierObservation(
        profile=profile,
        supplied_positive_removal_witnesses=canonical_witnesses,
        **values,
    )


__all__ = [
    "ALPHA_FAMILY_IDS",
    "ALPHA_WITNESS_PROFILE",
    "AlphaZipperFamilyDefinition",
    "AlphaZipperWitness",
    "CHOSEN_SUCCESSOR_EXPRESSION",
    "CHOSEN_SUCCESSOR_NAME",
    "ChosenSuccessorDefinition",
    "ComplementRefreshFamilyDefinition",
    "ComplementRefreshWitness",
    "FAMILY_E",
    "FAMILY_F",
    "FAMILY_G",
    "FamilyWitness",
    "FiveArmProfile",
    "FrontierObservation",
    "FrozenSource",
    "MAX_FRONTIER_BYTES",
    "MAX_GENERATOR_WORD_LENGTH",
    "REFRESH_WITNESS_PROFILE",
    "REMOVAL_FAMILY_ORDER",
    "ResidualDefinition",
    "RoundSevenFrontierSchemaError",
    "RoundSixCampaignBinding",
    "SCOPE_PROFILE",
    "TopFiveFrontierScope",
    "UNRESOLVED_SUCCESSOR_EXPLANATION",
    "classify_profile",
    "default_topfive_frontier_scope",
    "derive_alpha_zipper_witness",
    "derive_complement_refresh_witness",
    "family_witness_from_bytes",
]
