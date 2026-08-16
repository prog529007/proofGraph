"""Strict wire models for the incubating six-arm spider extension.

These types are intentionally not registered in ``proofgraph.graphs@1``.
That domain-pack version and its approved C5 implementation closure remain
frozen.  A later reviewed pack version can promote these exact schemas (or a
successor) without changing the evidence accepted under version 1.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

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
)


SIX_ARM_COUNT = 6
MINIMUM_NONTRIVIAL_ARM_LENGTH = 2
SIX_ARM_SPIDER_VERTEX_ENCODING = "hub-zero-arms-contiguous-outward-v1"


@dataclass(frozen=True, slots=True)
class SixArmSpiderInstance:
    """One canonical sorted profile of a six-nontrivial-arm spider.

    Arm lengths count edges.  Vertex ``0`` is the common hub.  Starting at
    vertex ``1``, every arm occupies one contiguous interval in profile order,
    with vertices ordered by increasing distance from the hub.  Sorting the
    six lengths removes the arm-permutation ambiguity at the instance level.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"schema_version", "arm_lengths", "vertex_encoding"}
    )

    arm_lengths: tuple[int, ...]
    vertex_encoding: str = SIX_ARM_SPIDER_VERTEX_ENCODING
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="SixArmSpiderInstance.schema_version"
        )
        if (
            type(self.vertex_encoding) is not str
            or self.vertex_encoding != SIX_ARM_SPIDER_VERTEX_ENCODING
        ):
            raise GraphSchemaError(
                "SixArmSpiderInstance.vertex_encoding is unsupported"
            )
        if type(self.arm_lengths) is not tuple:
            raise GraphSchemaError("SixArmSpiderInstance.arm_lengths must be a tuple")
        if len(self.arm_lengths) != SIX_ARM_COUNT:
            raise GraphSchemaError(
                f"SixArmSpiderInstance.arm_lengths must contain exactly {SIX_ARM_COUNT} values"
            )
        for index, length in enumerate(self.arm_lengths):
            require_int(
                length,
                label=f"SixArmSpiderInstance.arm_lengths[{index}]",
                minimum=MINIMUM_NONTRIVIAL_ARM_LENGTH,
            )
        if self.arm_lengths != tuple(sorted(self.arm_lengths)):
            raise GraphSchemaError(
                "SixArmSpiderInstance.arm_lengths must be nondecreasing"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SixArmSpiderInstance":
        require_exact_keys(value, cls._FIELDS, label="SixArmSpiderInstance")
        require_schema_version(
            value["schema_version"], label="SixArmSpiderInstance.schema_version"
        )
        raw_lengths = value["arm_lengths"]
        if type(raw_lengths) is not list:
            raise GraphSchemaError(
                "SixArmSpiderInstance.arm_lengths must be an array"
            )
        vertex_encoding = value["vertex_encoding"]
        if type(vertex_encoding) is not str:
            raise GraphSchemaError(
                "SixArmSpiderInstance.vertex_encoding must be a string"
            )
        return cls(
            arm_lengths=tuple(
                require_int(
                    length,
                    label=f"SixArmSpiderInstance.arm_lengths[{index}]",
                    minimum=MINIMUM_NONTRIVIAL_ARM_LENGTH,
                )
                for index, length in enumerate(raw_lengths)
            ),
            vertex_encoding=vertex_encoding,
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SixArmSpiderInstance":
        if type(payload) is not bytes:
            raise GraphSchemaError(
                "SixArmSpiderInstance payload must be exactly bytes"
            )
        return cls.from_dict(
            decode_canonical_object(payload, label="SixArmSpiderInstance")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_lengths": list(self.arm_lengths),
            "schema_version": self.schema_version,
            "vertex_encoding": self.vertex_encoding,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="SixArmSpiderInstance")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @property
    def edge_count(self) -> int:
        return sum(self.arm_lengths)

    @property
    def vertex_count(self) -> int:
        return self.edge_count + 1

    def arm_vertices(self, arm_index: int) -> tuple[int, ...]:
        """Return one arm's vertices from the hub outward (hub omitted)."""

        require_int(arm_index, label="arm_index", minimum=0)
        if arm_index >= SIX_ARM_COUNT:
            raise GraphSchemaError(
                f"arm_index must be smaller than {SIX_ARM_COUNT}"
            )
        start = 1 + sum(self.arm_lengths[:arm_index])
        return tuple(range(start, start + self.arm_lengths[arm_index]))


@dataclass(frozen=True, slots=True)
class GracefulLabelingCertificate:
    """A candidate vertex labeling bound to one instance and one graph.

    The model deliberately enforces only the exact wire shape.  In particular,
    label count, range, injectivity, and edge differences are semantic
    obligations checked by the primary and independent verifiers.  Malformed
    mathematical candidates can therefore be retained and rejected rather
    than becoming schema errors.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "schema_version",
            "instance_payload_digest",
            "graph_payload_digest",
            "vertex_labels",
        }
    )

    instance_payload_digest: str
    graph_payload_digest: str
    vertex_labels: tuple[int, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="GracefulLabelingCertificate.schema_version"
        )
        require_canonical_digest(
            self.instance_payload_digest,
            label="GracefulLabelingCertificate.instance_payload_digest",
        )
        require_canonical_digest(
            self.graph_payload_digest,
            label="GracefulLabelingCertificate.graph_payload_digest",
        )
        if type(self.vertex_labels) is not tuple:
            raise GraphSchemaError(
                "GracefulLabelingCertificate.vertex_labels must be a tuple"
            )
        for index, label in enumerate(self.vertex_labels):
            require_int(
                label,
                label=f"GracefulLabelingCertificate.vertex_labels[{index}]",
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "GracefulLabelingCertificate":
        require_exact_keys(value, cls._FIELDS, label="GracefulLabelingCertificate")
        require_schema_version(
            value["schema_version"],
            label="GracefulLabelingCertificate.schema_version",
        )
        raw_labels = value["vertex_labels"]
        if type(raw_labels) is not list:
            raise GraphSchemaError(
                "GracefulLabelingCertificate.vertex_labels must be an array"
            )
        return cls(
            instance_payload_digest=require_canonical_digest(
                value["instance_payload_digest"],
                label="GracefulLabelingCertificate.instance_payload_digest",
            ),
            graph_payload_digest=require_canonical_digest(
                value["graph_payload_digest"],
                label="GracefulLabelingCertificate.graph_payload_digest",
            ),
            vertex_labels=tuple(
                require_int(
                    label,
                    label=f"GracefulLabelingCertificate.vertex_labels[{index}]",
                )
                for index, label in enumerate(raw_labels)
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "GracefulLabelingCertificate":
        if type(payload) is not bytes:
            raise GraphSchemaError(
                "GracefulLabelingCertificate payload must be exactly bytes"
            )
        return cls.from_dict(
            decode_canonical_object(payload, label="GracefulLabelingCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "graph_payload_digest": self.graph_payload_digest,
            "instance_payload_digest": self.instance_payload_digest,
            "schema_version": self.schema_version,
            "vertex_labels": list(self.vertex_labels),
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="GracefulLabelingCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "GracefulLabelingCertificate",
    "MINIMUM_NONTRIVIAL_ARM_LENGTH",
    "SIX_ARM_COUNT",
    "SIX_ARM_SPIDER_VERTEX_ENCODING",
    "SixArmSpiderInstance",
]
