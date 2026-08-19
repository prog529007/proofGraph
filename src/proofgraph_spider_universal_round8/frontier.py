"""Authority-inert round-eight TopFive frontier semantics.

This module adds the positive refresh family ``H`` to the reviewed round-seven
frontier.  It is a source-only mathematical model: it creates no ProofGraph
records, grants no authority, schedules no execution, and never treats a
missing positive witness as evidence of successor membership.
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
from proofgraph_spider_universal_round7 import (
    FAMILY_E,
    FAMILY_F,
    FAMILY_G,
    AlphaZipperWitness,
    ComplementRefreshWitness,
    FiveArmProfile,
    FrozenSource,
    RoundSevenFrontierSchemaError,
    TopFiveFrontierScope as RoundSevenTopFiveFrontierScope,
    default_topfive_frontier_scope as default_round7_topfive_frontier_scope,
    derive_alpha_zipper_witness,
    derive_complement_refresh_witness,
)


MAX_FRONTIER_BYTES: Final[int] = 256 * 1024

SCOPE_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.round8.chosen-topfive-frontier/1"
)
H_WITNESS_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.round8.refresh-h-positive-witness/1"
)
CHOSEN_SUCCESSOR_NAME: Final[str] = (
    "chosen-topfive-sufficient-route-frontier-round8"
)
CHOSEN_SUCCESSOR_EXPRESSION: Final[str] = (
    "R \\ (F union E union G union H)"
)
UNRESOLVED_SUCCESSOR_EXPLANATION: Final[str] = (
    "no supplied positive F/E/G/H removal witness; this is not a proof of "
    "membership in the chosen successor or of nonmembership in any family"
)

FAMILY_H: Final[str] = "H"
REMOVAL_FAMILY_ORDER: Final[tuple[str, str, str, str]] = (
    FAMILY_F,
    FAMILY_E,
    FAMILY_G,
    FAMILY_H,
)

class RoundEightFrontierSchemaError(ValueError):
    """A round-eight frontier or positive witness failed its closed schema."""


def _fail(message: str) -> None:
    raise RoundEightFrontierSchemaError(message)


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
        raise RoundEightFrontierSchemaError(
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
) -> tuple[int, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be an exact tuple")
    if length is not None and len(value) != length:
        _fail(f"{label} must contain exactly {length} integers")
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
) -> tuple[int, ...]:
    return _int_tuple(
        tuple(_wire_list(value, label=label)),
        label=label,
        length=length,
        minimum=minimum,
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
        raise RoundEightFrontierSchemaError(
            f"{label} payload must be UTF-8"
        ) from exc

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
        raise RoundEightFrontierSchemaError(
            f"{label} payload is not strict JSON"
        ) from exc
    if type(decoded) is not dict:
        _fail(f"{label} payload must contain one object")
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError) as exc:
        raise RoundEightFrontierSchemaError(
            f"{label} payload is not canonical JSON"
        ) from exc
    if canonical != payload:
        _fail(f"{label} payload bytes are not canonical JSON")
    return decoded


def _translate_round7_error(label: str, exc: Exception) -> RoundEightFrontierSchemaError:
    return RoundEightFrontierSchemaError(f"{label} failed inherited round-seven validation")


class _CanonicalValue:
    __slots__ = ()

    _WIRE_LABEL: ClassVar[str]

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError

    def to_bytes(self) -> bytes:
        try:
            self.__post_init__()
        except RoundEightFrontierSchemaError:
            raise
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error(self._WIRE_LABEL, exc) from exc
        except (AttributeError, TypeError) as exc:
            raise RoundEightFrontierSchemaError(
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
class RoundSevenCampaignBinding:
    """Exact durable round-seven campaign, ledger, CAS, and routing identity."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "campaign_id",
            "cas_object_count",
            "ledger_record_count",
            "ledger_record_set_digest",
            "replay_input_digest",
            "research_transcript_digest",
            "route_index",
            "route_payload_digest",
            "route_selection_digest",
            "route_type",
            "routing_parent_snapshot_digest",
            "routing_plan_artifact_digest",
            "routing_plan_digest",
            "snapshot_digest",
            "snapshot_path",
            "snapshot_profile",
            "snapshot_size_bytes",
            "source_binding_digest",
            "source_submission_digest",
        }
    )

    campaign_id: str = "spider-six-arm-universal-structured-discovery-round-7"
    snapshot_path: str = (
        "runtime/spider_universal_seventh_campaign/campaign.snapshot.json"
    )
    snapshot_size_bytes: int = 17_362
    snapshot_digest: str = (
        "sha256:6aa4378d38be631145e9fcb01a35bdedb0fd3757ad4fd95e2cb7b1b1e66bec8f"
    )
    snapshot_profile: str = (
        "proofgraph.spiders.universal.research-round7-snapshot/1"
    )
    replay_input_digest: str = (
        "sha256:51de232923115325bc37f7d4acbc6feb7f61a295ee86a2bf95a5cbb2c55d964a"
    )
    ledger_record_set_digest: str = (
        "sha256:bd9a4bfb892cdbc44480d910dda71f9cb6ad8f3a2936a6261c8f3c1bfa81447a"
    )
    ledger_record_count: int = 259
    cas_object_count: int = 106
    research_transcript_digest: str = (
        "sha256:824a9cdcd3487475bc744feb4f9933a52f37346258e505dc4c7104ae3c2189b7"
    )
    routing_plan_digest: str = (
        "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f"
    )
    routing_plan_artifact_digest: str = (
        "sha256:4c81e8c3be9a8c6d66373a5cd1f4e7bdbbde6a41a2e72317feeabb5012581828"
    )
    routing_parent_snapshot_digest: str = (
        "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d"
    )
    route_index: int = 4
    route_type: str = "five-arm-literature-complement"
    route_payload_digest: str = (
        "sha256:ac0148a52d8b06514e2a891d8e617c0f95ef93afcd0bd318a2ba6ec82d9ba749"
    )
    route_selection_digest: str = (
        "sha256:754d02095214b2ebbea9ba3735876a442cbd1a3b84e23d601264f8e728fc468a"
    )
    source_binding_digest: str = (
        "sha256:21ffd217b579171d53b859faaf1d9b310088d2d97dd09378366c8d6a3ecff585"
    )
    source_submission_digest: str = (
        "sha256:c0694352bba325f417017eaf7b668eb26780f490189bc083e266b89983128800"
    )

    def __post_init__(self) -> None:
        for name, exact in _round7_campaign_values().items():
            _exact(
                getattr(self, name),
                exact,
                label=f"RoundSevenCampaignBinding.{name}",
            )

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in sorted(self._FIELDS)}

    @classmethod
    def from_dict(cls, value: object) -> "RoundSevenCampaignBinding":
        return cls(**_exact_keys(value, cls._FIELDS, label=cls.__name__))


def _round7_campaign_values() -> dict[str, object]:
    return {
        "campaign_id": "spider-six-arm-universal-structured-discovery-round-7",
        "snapshot_path": "runtime/spider_universal_seventh_campaign/campaign.snapshot.json",
        "snapshot_size_bytes": 17_362,
        "snapshot_digest": "sha256:6aa4378d38be631145e9fcb01a35bdedb0fd3757ad4fd95e2cb7b1b1e66bec8f",
        "snapshot_profile": "proofgraph.spiders.universal.research-round7-snapshot/1",
        "replay_input_digest": "sha256:51de232923115325bc37f7d4acbc6feb7f61a295ee86a2bf95a5cbb2c55d964a",
        "ledger_record_set_digest": "sha256:bd9a4bfb892cdbc44480d910dda71f9cb6ad8f3a2936a6261c8f3c1bfa81447a",
        "ledger_record_count": 259,
        "cas_object_count": 106,
        "research_transcript_digest": "sha256:824a9cdcd3487475bc744feb4f9933a52f37346258e505dc4c7104ae3c2189b7",
        "routing_plan_digest": "sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f",
        "routing_plan_artifact_digest": "sha256:4c81e8c3be9a8c6d66373a5cd1f4e7bdbbde6a41a2e72317feeabb5012581828",
        "routing_parent_snapshot_digest": "sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d",
        "route_index": 4,
        "route_type": "five-arm-literature-complement",
        "route_payload_digest": "sha256:ac0148a52d8b06514e2a891d8e617c0f95ef93afcd0bd318a2ba6ec82d9ba749",
        "route_selection_digest": "sha256:754d02095214b2ebbea9ba3735876a442cbd1a3b84e23d601264f8e728fc468a",
        "source_binding_digest": "sha256:21ffd217b579171d53b859faaf1d9b310088d2d97dd09378366c8d6a3ecff585",
        "source_submission_digest": "sha256:c0694352bba325f417017eaf7b668eb26780f490189bc083e266b89983128800",
    }


def _round7_frontier_sources() -> tuple[FrozenSource, ...]:
    return (
        FrozenSource(
            "round7-frontier-retained-scope",
            "runtime/spider_universal_round7/topfive_frontier.scope.json",
            5_759,
            "sha256:ef8b694cb3220332d361c11f87ffff2a3a6bd6767d532e25ddf832f6f00f2a58",
        ),
        FrozenSource(
            "round7-frontier-model-source",
            "src/proofgraph_spider_universal_round7/frontier.py",
            57_736,
            "sha256:87dee9c49b38c4eadaa43cec42b94228817881b1292fceb5f31aaeee259efc80",
        ),
        FrozenSource(
            "round7-frontier-public-api-source",
            "src/proofgraph_spider_universal_round7/__init__.py",
            1_826,
            "sha256:6058100d9087e63d884fa97abec589f0c1e192f670e5d56016032bbf423f1831",
        ),
        FrozenSource(
            "round7-frontier-hostile-test-source",
            "tests/test_spider_universal_round7_frontier.py",
            38_617,
            "sha256:0a4b8f5062344a971fe6a7568cf97bde985e7bb80b9cce5c008fd1b77e6cf134",
        ),
    )


@dataclass(frozen=True, slots=True)
class RoundSevenFrontierBinding:
    """Exact reviewed round-seven scope and Python source boundary."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"frontier_sources", "scope_payload_digest", "scope_profile"}
    )

    frontier_sources: tuple[FrozenSource, ...]
    scope_payload_digest: str = (
        "sha256:ef8b694cb3220332d361c11f87ffff2a3a6bd6767d532e25ddf832f6f00f2a58"
    )
    scope_profile: str = (
        "proofgraph.spiders.universal.round7.chosen-topfive-frontier/1"
    )

    def __post_init__(self) -> None:
        _exact(
            self.frontier_sources,
            _round7_frontier_sources(),
            label="RoundSevenFrontierBinding.frontier_sources",
        )
        _exact(
            self.scope_payload_digest,
            "sha256:ef8b694cb3220332d361c11f87ffff2a3a6bd6767d532e25ddf832f6f00f2a58",
            label="RoundSevenFrontierBinding.scope_payload_digest",
        )
        _exact(
            self.scope_profile,
            "proofgraph.spiders.universal.round7.chosen-topfive-frontier/1",
            label="RoundSevenFrontierBinding.scope_profile",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "frontier_sources": [item.to_dict() for item in self.frontier_sources],
            "scope_payload_digest": self.scope_payload_digest,
            "scope_profile": self.scope_profile,
        }

    @classmethod
    def from_dict(cls, value: object) -> "RoundSevenFrontierBinding":
        wire = _exact_keys(value, cls._FIELDS, label=cls.__name__)
        try:
            sources = tuple(
                FrozenSource.from_dict(item)
                for item in _wire_list(
                    wire["frontier_sources"], label="frontier_sources"
                )
            )
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error(cls.__name__, exc) from exc
        return cls(
            frontier_sources=sources,
            scope_payload_digest=wire["scope_payload_digest"],
            scope_profile=wire["scope_profile"],
        )


@dataclass(frozen=True, slots=True)
class RefreshHFamilyDefinition:
    """Exact positive family obtained by refreshing the all-even E base."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "base_arms",
            "construction_strength",
            "designated_path_indexes",
            "e_intersection",
            "f_intersection",
            "family_id",
            "formula",
            "g_intersection",
            "h0_canonical_family",
            "in_r_statement",
            "new_contribution",
            "parameter_domain",
            "per_step_increments",
            "total_formula",
        }
    )

    family_id: str = FAMILY_H
    base_arms: tuple[int, ...] = (2, 4, 6, 8, 10)
    designated_path_indexes: tuple[int, ...] = (0, 2, 3, 4)
    per_step_increments: tuple[int, ...] = (2, 1, 2, 2, 2)
    parameter_domain: str = "t >= 0"
    formula: str = "H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t)"
    total_formula: str = "M_t = 30+9t"
    in_r_statement: str = "H subset R"
    f_intersection: str = "H intersection F = empty"
    e_intersection: str = "H intersection E = {H_0}"
    g_intersection: str = "H intersection G = empty"
    new_contribution: str = "H+ = {H_t : t >= 1}"
    h0_canonical_family: str = FAMILY_E
    construction_strength: str = "paper-level positive TopFive certificate family"

    def __post_init__(self) -> None:
        for name, exact in _h_family_values().items():
            _exact(
                getattr(self, name),
                exact,
                label=f"RefreshHFamilyDefinition.{name}",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_arms": list(self.base_arms),
            "construction_strength": self.construction_strength,
            "designated_path_indexes": list(self.designated_path_indexes),
            "e_intersection": self.e_intersection,
            "f_intersection": self.f_intersection,
            "family_id": self.family_id,
            "formula": self.formula,
            "g_intersection": self.g_intersection,
            "h0_canonical_family": self.h0_canonical_family,
            "in_r_statement": self.in_r_statement,
            "new_contribution": self.new_contribution,
            "parameter_domain": self.parameter_domain,
            "per_step_increments": list(self.per_step_increments),
            "total_formula": self.total_formula,
        }

    @classmethod
    def from_dict(cls, value: object) -> "RefreshHFamilyDefinition":
        wire = _exact_keys(value, cls._FIELDS, label=cls.__name__)
        return cls(
            family_id=wire["family_id"],
            base_arms=_int_tuple_from_wire(
                wire["base_arms"], label="base_arms", length=5
            ),
            designated_path_indexes=_int_tuple_from_wire(
                wire["designated_path_indexes"],
                label="designated_path_indexes",
                length=4,
            ),
            per_step_increments=_int_tuple_from_wire(
                wire["per_step_increments"],
                label="per_step_increments",
                length=5,
            ),
            parameter_domain=wire["parameter_domain"],
            formula=wire["formula"],
            total_formula=wire["total_formula"],
            in_r_statement=wire["in_r_statement"],
            f_intersection=wire["f_intersection"],
            e_intersection=wire["e_intersection"],
            g_intersection=wire["g_intersection"],
            new_contribution=wire["new_contribution"],
            h0_canonical_family=wire["h0_canonical_family"],
            construction_strength=wire["construction_strength"],
        )


def _h_family_values() -> dict[str, object]:
    return {
        "family_id": FAMILY_H,
        "base_arms": (2, 4, 6, 8, 10),
        "designated_path_indexes": (0, 2, 3, 4),
        "per_step_increments": (2, 1, 2, 2, 2),
        "parameter_domain": "t >= 0",
        "formula": "H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t)",
        "total_formula": "M_t = 30+9t",
        "in_r_statement": "H subset R",
        "f_intersection": "H intersection F = empty",
        "e_intersection": "H intersection E = {H_0}",
        "g_intersection": "H intersection G = empty",
        "new_contribution": "H+ = {H_t : t >= 1}",
        "h0_canonical_family": FAMILY_E,
        "construction_strength": "paper-level positive TopFive certificate family",
    }


@dataclass(frozen=True, slots=True)
class ChosenSuccessorDefinition:
    """Chosen sufficient-route set, not a complement decision procedure."""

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
    route_strength: str = (
        "TopFivePathCover sufficient route; stronger than hub-zero gracefulness"
    )
    membership_decision_profile: str = "positive-removal-witnesses-only"
    unresolved_without_positive_witness: str = UNRESOLVED_SUCCESSOR_EXPLANATION
    full_hub_zero_complement: bool = False
    not_universal_root: bool = True

    def __post_init__(self) -> None:
        for name, exact in _successor_values().items():
            _exact(
                getattr(self, name), exact, label=f"ChosenSuccessorDefinition.{name}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in sorted(self._FIELDS)}

    @classmethod
    def from_dict(cls, value: object) -> "ChosenSuccessorDefinition":
        return cls(**_exact_keys(value, cls._FIELDS, label=cls.__name__))


def _successor_values() -> dict[str, object]:
    return {
        "name": CHOSEN_SUCCESSOR_NAME,
        "set_expression": CHOSEN_SUCCESSOR_EXPRESSION,
        "route_strength": "TopFivePathCover sufficient route; stronger than hub-zero gracefulness",
        "membership_decision_profile": "positive-removal-witnesses-only",
        "unresolved_without_positive_witness": UNRESOLVED_SUCCESSOR_EXPLANATION,
        "full_hub_zero_complement": False,
        "not_universal_root": True,
    }


def _reviewed_round8_sources() -> tuple[FrozenSource, ...]:
    return (
        FrozenSource(
            "H-paper-refresh-family",
            "runtime/spider_universal_round8/topfive_successor_discovery.md",
            23_147,
            "sha256:8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42",
        ),
        FrozenSource(
            "alpha-word-sorting-formalization-report",
            "runtime/spider_universal_round8/topfive_zipper_sorted_all_formalization.md",
            5_118,
            "sha256:d3aff57347f224369e938adf76cb68662bd02f54617a17ba345300aa9657bac6",
        ),
        FrozenSource(
            "alpha-word-sorting-Lean-source",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean",
            9_392,
            "sha256:c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200",
        ),
        FrozenSource(
            "alpha-word-sorting-Lean-audit",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAllAudit.lean",
            3_303,
            "sha256:f4ce2c4a3658b696065b8badfcb9ebfe157b951fffc739ffc2fd3b4e9ab73a5a",
        ),
    )


def _complete_round8_sources() -> tuple[FrozenSource, ...]:
    return _reviewed_round8_sources() + (
        FrozenSource(
            "G-complement-refresh-formalization-report",
            "runtime/spider_universal_round8/topfive_complement_refresh_formalization.md",
            8_431,
            "sha256:da177afc9d8355274b7270d5a63f001d504a441ae61b893bab0e3dadc446fa38",
        ),
        FrozenSource(
            "G-complement-refresh-Lean-source",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean",
            54_088,
            "sha256:9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6",
        ),
        FrozenSource(
            "G-complement-refresh-Lean-audit",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean",
            4_423,
            "sha256:a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256",
        ),
    )


@dataclass(frozen=True, slots=True)
class TopFiveFrontierScope(_CanonicalValue):
    """Fully frozen authority-inert round-eight TopFive scope."""

    _WIRE_LABEL: ClassVar[str] = "TopFiveFrontierScope"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "claim_status",
            "constrains_worker_output",
            "core_records_created",
            "eligible_for_execution",
            "frozen_sources",
            "h_family",
            "inherited_round7_scope",
            "round7_campaign_binding",
            "round7_frontier_binding",
            "schema_version",
            "scope_profile",
            "source_only_preapproval",
            "successor",
        }
    )

    round7_campaign_binding: RoundSevenCampaignBinding
    round7_frontier_binding: RoundSevenFrontierBinding
    inherited_round7_scope: RoundSevenTopFiveFrontierScope
    frozen_sources: tuple[FrozenSource, ...]
    h_family: RefreshHFamilyDefinition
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
        _exact(
            self.round7_campaign_binding,
            RoundSevenCampaignBinding(),
            label="scope.round7_campaign_binding",
        )
        _exact(
            self.round7_frontier_binding,
            RoundSevenFrontierBinding(_round7_frontier_sources()),
            label="scope.round7_frontier_binding",
        )
        try:
            inherited = default_round7_topfive_frontier_scope()
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error("scope.inherited_round7_scope", exc) from exc
        _exact(
            self.inherited_round7_scope,
            inherited,
            label="scope.inherited_round7_scope",
        )
        _exact(
            self.inherited_round7_scope.payload_digest,
            self.round7_frontier_binding.scope_payload_digest,
            label="scope inherited round-seven payload digest",
        )
        _exact(
            self.frozen_sources,
            _complete_round8_sources(),
            label="scope.frozen_sources",
        )
        _exact(self.h_family, RefreshHFamilyDefinition(), label="scope.h_family")
        _exact(self.successor, ChosenSuccessorDefinition(), label="scope.successor")
        _false(self.authority, label="scope.authority")
        _none(self.claim_status, label="scope.claim_status")
        _false(self.core_records_created, label="scope.core_records_created")
        _false(self.eligible_for_execution, label="scope.eligible_for_execution")
        _false(
            self.constrains_worker_output,
            label="scope.constrains_worker_output",
        )
        _exact(self.source_only_preapproval, True, label="scope.source_only_preapproval")
        _exact(self.scope_profile, SCOPE_PROFILE, label="scope.scope_profile")
        _exact(self.schema_version, SCHEMA_VERSION, label="scope.schema_version")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "claim_status": self.claim_status,
            "constrains_worker_output": self.constrains_worker_output,
            "core_records_created": self.core_records_created,
            "eligible_for_execution": self.eligible_for_execution,
            "frozen_sources": [item.to_dict() for item in self.frozen_sources],
            "h_family": self.h_family.to_dict(),
            "inherited_round7_scope": self.inherited_round7_scope.to_dict(),
            "round7_campaign_binding": self.round7_campaign_binding.to_dict(),
            "round7_frontier_binding": self.round7_frontier_binding.to_dict(),
            "schema_version": self.schema_version,
            "scope_profile": self.scope_profile,
            "source_only_preapproval": self.source_only_preapproval,
            "successor": self.successor.to_dict(),
        }

    @classmethod
    def from_dict(cls, value: object) -> "TopFiveFrontierScope":
        wire = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        try:
            inherited = RoundSevenTopFiveFrontierScope.from_dict(
                wire["inherited_round7_scope"]
            )
            frozen = tuple(
                FrozenSource.from_dict(item)
                for item in _wire_list(wire["frozen_sources"], label="frozen_sources")
            )
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error(cls._WIRE_LABEL, exc) from exc
        return cls(
            round7_campaign_binding=RoundSevenCampaignBinding.from_dict(
                wire["round7_campaign_binding"]
            ),
            round7_frontier_binding=RoundSevenFrontierBinding.from_dict(
                wire["round7_frontier_binding"]
            ),
            inherited_round7_scope=inherited,
            frozen_sources=frozen,
            h_family=RefreshHFamilyDefinition.from_dict(wire["h_family"]),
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
    """Build the exact fully frozen round-eight scope."""

    return TopFiveFrontierScope(
        round7_campaign_binding=RoundSevenCampaignBinding(),
        round7_frontier_binding=RoundSevenFrontierBinding(
            _round7_frontier_sources()
        ),
        inherited_round7_scope=default_round7_topfive_frontier_scope(),
        frozen_sources=_complete_round8_sources(),
        h_family=RefreshHFamilyDefinition(),
        successor=ChosenSuccessorDefinition(),
    )


def _revalidate_five_arm_profile(value: object, *, label: str) -> FiveArmProfile:
    if type(value) is not FiveArmProfile:
        _fail(f"{label} must be an exact inherited FiveArmProfile")
    try:
        expected = FiveArmProfile(arms=value.arms, profile=value.profile)
    except RoundSevenFrontierSchemaError as exc:
        raise _translate_round7_error(label, exc) from exc
    except AttributeError as exc:
        raise RoundEightFrontierSchemaError(
            f"{label} is not a complete FiveArmProfile"
        ) from exc
    _exact(value, expected, label=label)
    return expected


@dataclass(frozen=True, slots=True)
class RefreshHWitness(_CanonicalValue):
    """One exact positive H witness, with H_0 canonically aliased to E."""

    _WIRE_LABEL: ClassVar[str] = "RefreshHWitness"
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "canonical_removal_family",
            "claim_status",
            "constrains_worker_output",
            "core_records_created",
            "eligible_for_execution",
            "family_id",
            "ordered_arms",
            "profile",
            "sorted_profile",
            "t",
            "total",
        }
    )

    t: int
    ordered_arms: tuple[int, ...]
    total: int
    sorted_profile: FiveArmProfile
    canonical_removal_family: str
    family_id: str = FAMILY_H
    authority: bool = False
    claim_status: None = None
    core_records_created: bool = False
    eligible_for_execution: bool = False
    constrains_worker_output: bool = False
    profile: str = H_WITNESS_PROFILE

    def __post_init__(self) -> None:
        t = _integer(self.t, label="RefreshHWitness.t", minimum=0)
        arms = (2 + 2 * t, 4 + t, 6 + 2 * t, 8 + 2 * t, 10 + 2 * t)
        _exact(self.ordered_arms, arms, label="RefreshHWitness.ordered_arms")
        _exact(self.total, 30 + 9 * t, label="RefreshHWitness.total")
        try:
            profile = FiveArmProfile(tuple(sorted(arms)))
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error("RefreshHWitness.sorted_profile", exc) from exc
        _exact(
            self.sorted_profile,
            profile,
            label="RefreshHWitness.sorted_profile",
        )
        if not profile.in_r():
            _fail("RefreshHWitness must derive a positive H profile inside R")
        canonical_family = FAMILY_E if t == 0 else FAMILY_H
        _exact(
            self.canonical_removal_family,
            canonical_family,
            label="RefreshHWitness.canonical_removal_family",
        )
        _exact(self.family_id, FAMILY_H, label="RefreshHWitness.family_id")
        _false(self.authority, label="RefreshHWitness.authority")
        _none(self.claim_status, label="RefreshHWitness.claim_status")
        _false(self.core_records_created, label="RefreshHWitness.core_records_created")
        _false(self.eligible_for_execution, label="RefreshHWitness.eligible_for_execution")
        _false(
            self.constrains_worker_output,
            label="RefreshHWitness.constrains_worker_output",
        )
        _exact(self.profile, H_WITNESS_PROFILE, label="RefreshHWitness.profile")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "canonical_removal_family": self.canonical_removal_family,
            "claim_status": self.claim_status,
            "constrains_worker_output": self.constrains_worker_output,
            "core_records_created": self.core_records_created,
            "eligible_for_execution": self.eligible_for_execution,
            "family_id": self.family_id,
            "ordered_arms": list(self.ordered_arms),
            "profile": self.profile,
            "sorted_profile": self.sorted_profile.to_dict(),
            "t": self.t,
            "total": self.total,
        }

    @classmethod
    def from_dict(cls, value: object) -> "RefreshHWitness":
        wire = _exact_keys(value, cls._FIELDS, label=cls._WIRE_LABEL)
        try:
            sorted_profile = FiveArmProfile.from_dict(wire["sorted_profile"])
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error(cls._WIRE_LABEL, exc) from exc
        return cls(
            t=wire["t"],
            ordered_arms=_int_tuple_from_wire(
                wire["ordered_arms"], label="ordered_arms", length=5
            ),
            total=wire["total"],
            sorted_profile=sorted_profile,
            canonical_removal_family=wire["canonical_removal_family"],
            family_id=wire["family_id"],
            authority=wire["authority"],
            claim_status=wire["claim_status"],
            core_records_created=wire["core_records_created"],
            eligible_for_execution=wire["eligible_for_execution"],
            constrains_worker_output=wire["constrains_worker_output"],
            profile=wire["profile"],
        )


def derive_refresh_h_witness(t: int) -> RefreshHWitness:
    checked = _integer(t, label="t", minimum=0)
    arms = (
        2 + 2 * checked,
        4 + checked,
        6 + 2 * checked,
        8 + 2 * checked,
        10 + 2 * checked,
    )
    try:
        sorted_profile = FiveArmProfile(tuple(sorted(arms)))
    except RoundSevenFrontierSchemaError as exc:
        raise _translate_round7_error("derive_refresh_h_witness", exc) from exc
    return RefreshHWitness(
        t=checked,
        ordered_arms=arms,
        total=sum(arms),
        sorted_profile=sorted_profile,
        canonical_removal_family=FAMILY_E if checked == 0 else FAMILY_H,
    )


RoundSevenFamilyWitness: TypeAlias = AlphaZipperWitness | ComplementRefreshWitness
FamilyWitness: TypeAlias = RoundSevenFamilyWitness | RefreshHWitness


def _rederive_family_witness(witness: object, *, label: str) -> FamilyWitness:
    try:
        if type(witness) is AlphaZipperWitness:
            expected: FamilyWitness = derive_alpha_zipper_witness(
                witness.family_id, witness.generator_word
            )
        elif type(witness) is ComplementRefreshWitness:
            expected = derive_complement_refresh_witness(witness.t)
        elif type(witness) is RefreshHWitness:
            expected = derive_refresh_h_witness(witness.t)
        else:
            _fail(f"{label} has an unsupported type")
        _exact(witness, expected, label=label)
        return expected
    except RoundEightFrontierSchemaError:
        raise
    except RoundSevenFrontierSchemaError as exc:
        raise _translate_round7_error(label, exc) from exc
    except AttributeError as exc:
        raise RoundEightFrontierSchemaError(
            f"{label} is not a complete positive witness"
        ) from exc


def _family_witness_from_dict(value: object, *, label: str) -> FamilyWitness:
    if type(value) is not dict:
        _fail(f"{label} must be an object")
    witness_profile = value.get("profile")
    try:
        if witness_profile == (
            "proofgraph.spiders.universal.round7.alpha-zipper-positive-witness/1"
        ):
            return AlphaZipperWitness.from_dict(value)
        if witness_profile == (
            "proofgraph.spiders.universal.round7.complement-refresh-positive-witness/1"
        ):
            return ComplementRefreshWitness.from_dict(value)
    except RoundSevenFrontierSchemaError as exc:
        raise _translate_round7_error(label, exc) from exc
    if witness_profile == H_WITNESS_PROFILE:
        return RefreshHWitness.from_dict(value)
    _fail(f"{label}.profile is not a supported positive-witness profile")


def family_witness_from_bytes(payload: bytes) -> FamilyWitness:
    wire = _decode_canonical_object(payload, label="FamilyWitness")
    return _family_witness_from_dict(wire, label="FamilyWitness")


def _canonical_family_and_witness(
    witness: FamilyWitness,
) -> tuple[str, FamilyWitness]:
    if type(witness) is RefreshHWitness and witness.t == 0:
        try:
            return FAMILY_E, derive_alpha_zipper_witness(FAMILY_E, ())
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error("H_0 canonical normalization", exc) from exc
    return witness.family_id, witness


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
        validated = _rederive_family_witness(witness, label=f"{label}[{index}]")
        if not _strictly_equal(validated.sorted_profile, profile):
            _fail(f"{label}[{index}] targets a different profile")
        family_id, canonical_witness = _canonical_family_and_witness(validated)
        if not _strictly_equal(canonical_witness.sorted_profile, profile):
            _fail(f"{label}[{index}] canonical normalization changed profile")
        by_family[family_id].append(canonical_witness)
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
                "F union E union G union H"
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
    """A non-authoritative result relative only to supplied positive witnesses."""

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
        except RoundEightFrontierSchemaError:
            raise
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error(self._WIRE_LABEL, exc) from exc
        except (AttributeError, TypeError) as exc:
            raise RoundEightFrontierSchemaError(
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
                getattr(self, name), exact, label=f"FrontierObservation.{name}"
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
        try:
            profile = FiveArmProfile.from_dict(wire["profile"])
        except RoundSevenFrontierSchemaError as exc:
            raise _translate_round7_error(cls._WIRE_LABEL, exc) from exc
        return cls(
            profile=profile,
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


def classify_profile(
    profile: FiveArmProfile,
    witnesses: tuple[FamilyWitness, ...] = (),
) -> FrontierObservation:
    validated_profile, canonical_witnesses, values = _canonical_observation_values(
        profile=profile,
        witnesses=witnesses,
        label="classify_profile",
    )
    return FrontierObservation(
        profile=validated_profile,
        supplied_positive_removal_witnesses=canonical_witnesses,
        **values,
    )


__all__ = [
    "CHOSEN_SUCCESSOR_EXPRESSION",
    "CHOSEN_SUCCESSOR_NAME",
    "ChosenSuccessorDefinition",
    "FAMILY_E",
    "FAMILY_F",
    "FAMILY_G",
    "FAMILY_H",
    "FamilyWitness",
    "FiveArmProfile",
    "FrontierObservation",
    "H_WITNESS_PROFILE",
    "MAX_FRONTIER_BYTES",
    "REMOVAL_FAMILY_ORDER",
    "RefreshHFamilyDefinition",
    "RefreshHWitness",
    "RoundEightFrontierSchemaError",
    "RoundSevenCampaignBinding",
    "RoundSevenFrontierBinding",
    "SCOPE_PROFILE",
    "TopFiveFrontierScope",
    "UNRESOLVED_SUCCESSOR_EXPLANATION",
    "classify_profile",
    "default_topfive_frontier_scope",
    "derive_refresh_h_witness",
    "family_witness_from_bytes",
]
