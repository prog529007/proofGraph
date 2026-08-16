"""Exact singleton scope for the source-only ``S(2^6)`` calibration.

The scope binds the ground proposition being calibrated, not the universal
six-arm-spider family.  It is deliberately stricter than an instance-only
scope: the deterministic graph and the solver-derived labeling are part of
the identity.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph_sat.errors import SATError
from proofgraph_sat.wire import (
    CanonicalJSONLimits,
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
    sha256_digest,
)
from proofgraph_spiders.positive_models import (
    S2X6_ARM_LENGTHS,
    S2X6_GRAPH_DIGEST,
    S2X6_INSTANCE_DIGEST,
    S2X6_LABELING_DIGEST,
    S2X6_SOLVER_VERTEX_LABELS,
)

from .errors import SpiderPositiveCalibrationSchemaError


S2X6_POSITIVE_SCOPE_SCHEMA: Final[str] = (
    "proofgraph.spiders.positive.s2x6/ExactPositiveSingletonScope@1"
)
S2X6_POSITIVE_SCOPE_TYPE: Final[str] = (
    "exact-s2x6-solver-derived-labeling-positive-v1"
)

_SCOPE_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=8 * 1024,
    max_depth=4,
    max_integer_digits=20,
)


def _exact(value: object, expected: object, *, label: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise SpiderPositiveCalibrationSchemaError(
            f"{label} must equal the exact S(2^6) calibration value"
        )


def _exact_int_tuple(
    value: object, expected: tuple[int, ...], *, label: str
) -> tuple[int, ...]:
    if (
        type(value) is not tuple
        or len(value) != len(expected)
        or any(type(item) is not int for item in value)
        or any(item != expected_item for item, expected_item in zip(value, expected))
    ):
        raise SpiderPositiveCalibrationSchemaError(
            f"{label} must equal the exact S(2^6) calibration sequence"
        )
    return value


@dataclass(frozen=True, slots=True)
class S2X6PositiveSingletonScope:
    """The sole logical scope: one instance and one exact positive witness."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_lengths",
            "cardinality",
            "graceful_labeling_payload_digest",
            "graph_payload_digest",
            "instance_payload_digest",
            "schema_version",
            "scope_type",
            "vertex_labels",
        }
    )

    instance_payload_digest: str = S2X6_INSTANCE_DIGEST
    graph_payload_digest: str = S2X6_GRAPH_DIGEST
    graceful_labeling_payload_digest: str = S2X6_LABELING_DIGEST
    arm_lengths: tuple[int, ...] = S2X6_ARM_LENGTHS
    vertex_labels: tuple[int, ...] = S2X6_SOLVER_VERTEX_LABELS
    cardinality: int = 1
    scope_type: str = S2X6_POSITIVE_SCOPE_TYPE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        try:
            require_schema_version(
                self.schema_version,
                label="S2X6PositiveSingletonScope.schema_version",
            )
            _exact(
                self.scope_type,
                S2X6_POSITIVE_SCOPE_TYPE,
                label="S2X6PositiveSingletonScope.scope_type",
            )
            value = require_exact_int(
                self.cardinality,
                label="S2X6PositiveSingletonScope.cardinality",
            )
            _exact(
                value,
                1,
                label="S2X6PositiveSingletonScope.cardinality",
            )
            _exact_int_tuple(
                self.arm_lengths,
                S2X6_ARM_LENGTHS,
                label="S2X6PositiveSingletonScope.arm_lengths",
            )
            _exact_int_tuple(
                self.vertex_labels,
                S2X6_SOLVER_VERTEX_LABELS,
                label="S2X6PositiveSingletonScope.vertex_labels",
            )
            for field_name, expected in (
                ("instance_payload_digest", S2X6_INSTANCE_DIGEST),
                ("graph_payload_digest", S2X6_GRAPH_DIGEST),
                ("graceful_labeling_payload_digest", S2X6_LABELING_DIGEST),
            ):
                actual = require_digest(
                    getattr(self, field_name),
                    label=f"S2X6PositiveSingletonScope.{field_name}",
                )
                _exact(
                    actual,
                    expected,
                    label=f"S2X6PositiveSingletonScope.{field_name}",
                )
        except SpiderPositiveCalibrationSchemaError:
            raise
        except SATError as exc:
            raise SpiderPositiveCalibrationSchemaError(str(exc)) from exc

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "S2X6PositiveSingletonScope":
        try:
            require_exact_keys(value, cls._FIELDS, label="S2X6PositiveSingletonScope")
            raw_arms = value["arm_lengths"]
            raw_labels = value["vertex_labels"]
            if type(raw_arms) is not list or type(raw_labels) is not list:
                raise SpiderPositiveCalibrationSchemaError(
                    "scope arm_lengths and vertex_labels must be exact arrays"
                )
            return cls(
                instance_payload_digest=value["instance_payload_digest"],
                graph_payload_digest=value["graph_payload_digest"],
                graceful_labeling_payload_digest=value[
                    "graceful_labeling_payload_digest"
                ],
                arm_lengths=tuple(raw_arms),
                vertex_labels=tuple(raw_labels),
                cardinality=value["cardinality"],
                scope_type=value["scope_type"],
                schema_version=value["schema_version"],
            )
        except SpiderPositiveCalibrationSchemaError:
            raise
        except (KeyError, SATError) as exc:
            raise SpiderPositiveCalibrationSchemaError(str(exc)) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "S2X6PositiveSingletonScope":
        try:
            value = decode_canonical_object(
                payload,
                label="S2X6PositiveSingletonScope",
                limits=_SCOPE_LIMITS,
            )
            return cls.from_dict(value)
        except SpiderPositiveCalibrationSchemaError:
            raise
        except SATError as exc:
            raise SpiderPositiveCalibrationSchemaError(str(exc)) from exc

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_lengths": list(self.arm_lengths),
            "cardinality": self.cardinality,
            "graceful_labeling_payload_digest": (
                self.graceful_labeling_payload_digest
            ),
            "graph_payload_digest": self.graph_payload_digest,
            "instance_payload_digest": self.instance_payload_digest,
            "schema_version": self.schema_version,
            "scope_type": self.scope_type,
            "vertex_labels": list(self.vertex_labels),
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(),
            label="S2X6PositiveSingletonScope",
            limits=_SCOPE_LIMITS,
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "S2X6_POSITIVE_SCOPE_SCHEMA",
    "S2X6_POSITIVE_SCOPE_TYPE",
    "S2X6PositiveSingletonScope",
]
