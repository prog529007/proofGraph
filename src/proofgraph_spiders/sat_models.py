"""Strict wire identity for the incubating graceful-spider CNF encoding.

The record binds one spider instance and deterministic graph to one exact
DIMACS payload.  It is intentionally unregistered and carries no SAT/UNSAT or
ProofGraph claim authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from proofgraph_sat.errors import SATSchemaError
from proofgraph_sat.wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
    sha256_digest,
)


GRACEFUL_SPIDER_CNF_ENCODING = "graceful-spider-onehot-pairwise-v1"
GRACEFUL_SPIDER_VARIABLE_ENCODING = (
    "vertex-major-label-then-edge-major-difference-v1"
)
GRACEFUL_SPIDER_CLAUSE_ENCODING = (
    "vertex-label-difference-exactly-one-then-edge-label-link-v1"
)


@dataclass(frozen=True, slots=True)
class GracefulSpiderCNFEncoding:
    """Exact metadata for one canonical graceful-spider DIMACS formula."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "clause_count",
            "clause_encoding",
            "edge_count",
            "encoding",
            "formula_payload_digest",
            "graph_payload_digest",
            "instance_payload_digest",
            "schema_version",
            "total_literal_count",
            "variable_count",
            "variable_encoding",
            "vertex_count",
        }
    )

    instance_payload_digest: str
    graph_payload_digest: str
    formula_payload_digest: str
    vertex_count: int
    edge_count: int
    variable_count: int
    clause_count: int
    total_literal_count: int
    encoding: str = GRACEFUL_SPIDER_CNF_ENCODING
    variable_encoding: str = GRACEFUL_SPIDER_VARIABLE_ENCODING
    clause_encoding: str = GRACEFUL_SPIDER_CLAUSE_ENCODING
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="GracefulSpiderCNFEncoding.schema_version"
        )
        for field_name in (
            "instance_payload_digest",
            "graph_payload_digest",
            "formula_payload_digest",
        ):
            require_digest(
                getattr(self, field_name),
                label=f"GracefulSpiderCNFEncoding.{field_name}",
            )
        constants = {
            "encoding": GRACEFUL_SPIDER_CNF_ENCODING,
            "variable_encoding": GRACEFUL_SPIDER_VARIABLE_ENCODING,
            "clause_encoding": GRACEFUL_SPIDER_CLAUSE_ENCODING,
        }
        for field_name, expected in constants.items():
            value = getattr(self, field_name)
            if type(value) is not str or value != expected:
                raise SATSchemaError(
                    f"GracefulSpiderCNFEncoding.{field_name} is unsupported"
                )
        require_exact_int(
            self.vertex_count,
            label="GracefulSpiderCNFEncoding.vertex_count",
            minimum=1,
        )
        require_exact_int(
            self.edge_count,
            label="GracefulSpiderCNFEncoding.edge_count",
            minimum=0,
        )
        require_exact_int(
            self.variable_count,
            label="GracefulSpiderCNFEncoding.variable_count",
            minimum=0,
        )
        require_exact_int(
            self.clause_count,
            label="GracefulSpiderCNFEncoding.clause_count",
            minimum=0,
        )
        require_exact_int(
            self.total_literal_count,
            label="GracefulSpiderCNFEncoding.total_literal_count",
            minimum=0,
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "GracefulSpiderCNFEncoding":
        require_exact_keys(value, cls._FIELDS, label="GracefulSpiderCNFEncoding")
        require_schema_version(
            value["schema_version"],
            label="GracefulSpiderCNFEncoding.schema_version",
        )
        return cls(
            instance_payload_digest=require_digest(
                value["instance_payload_digest"],
                label="GracefulSpiderCNFEncoding.instance_payload_digest",
            ),
            graph_payload_digest=require_digest(
                value["graph_payload_digest"],
                label="GracefulSpiderCNFEncoding.graph_payload_digest",
            ),
            formula_payload_digest=require_digest(
                value["formula_payload_digest"],
                label="GracefulSpiderCNFEncoding.formula_payload_digest",
            ),
            vertex_count=require_exact_int(
                value["vertex_count"],
                label="GracefulSpiderCNFEncoding.vertex_count",
                minimum=1,
            ),
            edge_count=require_exact_int(
                value["edge_count"],
                label="GracefulSpiderCNFEncoding.edge_count",
                minimum=0,
            ),
            variable_count=require_exact_int(
                value["variable_count"],
                label="GracefulSpiderCNFEncoding.variable_count",
                minimum=0,
            ),
            clause_count=require_exact_int(
                value["clause_count"],
                label="GracefulSpiderCNFEncoding.clause_count",
                minimum=0,
            ),
            total_literal_count=require_exact_int(
                value["total_literal_count"],
                label="GracefulSpiderCNFEncoding.total_literal_count",
                minimum=0,
            ),
            encoding=value["encoding"],
            variable_encoding=value["variable_encoding"],
            clause_encoding=value["clause_encoding"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "GracefulSpiderCNFEncoding":
        return cls.from_dict(
            decode_canonical_object(payload, label="GracefulSpiderCNFEncoding")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "clause_count": self.clause_count,
            "clause_encoding": self.clause_encoding,
            "edge_count": self.edge_count,
            "encoding": self.encoding,
            "formula_payload_digest": self.formula_payload_digest,
            "graph_payload_digest": self.graph_payload_digest,
            "instance_payload_digest": self.instance_payload_digest,
            "schema_version": self.schema_version,
            "total_literal_count": self.total_literal_count,
            "variable_count": self.variable_count,
            "variable_encoding": self.variable_encoding,
            "vertex_count": self.vertex_count,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="GracefulSpiderCNFEncoding"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "GRACEFUL_SPIDER_CLAUSE_ENCODING",
    "GRACEFUL_SPIDER_CNF_ENCODING",
    "GRACEFUL_SPIDER_VARIABLE_ENCODING",
    "GracefulSpiderCNFEncoding",
]
