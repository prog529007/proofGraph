"""Strict proof-object models for the isolated :math:`R(3,3)` CNF adapter.

The node table uses its array positions as node identifiers.  This keeps the
wire format compact while leaving tree topology, reachability, and preorder
canonicality to the semantic verifiers.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, TypeAlias

from proofgraph.canonical import sha256_digest

from .errors import RamseySchemaError
from .wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_keys,
    require_int,
    require_schema_version,
)


R33_CNF_ENCODING = "triangle-order-negative-then-positive-dimacs-v1"
R33_VARIABLE_ENCODING = "lex-edge-order-red-bit-lsb-first-v1"
R33_REFUTATION_ALGORITHM = (
    "fixed-lex-false-first-least-falsified-clause-tree-v1"
)
R33_ASSIGNMENT_ALGORITHM = "complete-satisfying-assignment-v1"

FOUND_ASSIGNMENT = "found_assignment"
REFUTED = "refuted"
NODE_LIMIT = "node_limit"
R33_SOLVE_STATUSES = (FOUND_ASSIGNMENT, REFUTED, NODE_LIMIT)

R33_VERTEX_COUNT = 6
R33_VARIABLE_COUNT = 15
MIN_R33_BOUNDARY_VERTEX_COUNT = 5
MAX_REFUTATION_NODES = 65_535
MAX_REFUTATION_PAYLOAD_BYTES = 8 * 1024 * 1024
MAX_SEARCH_NODES = 1_000_000


def _require_exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        raise RamseySchemaError(f"{label} must equal {expected!r}")
    return value


@dataclass(frozen=True, slots=True)
class FalsifiedClauseLeaf:
    """A leaf naming the zero-based exact CNF clause falsified on its path."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset({"clause_index", "kind"})

    clause_index: int

    def __post_init__(self) -> None:
        require_int(
            self.clause_index,
            label="FalsifiedClauseLeaf.clause_index",
            minimum=0,
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FalsifiedClauseLeaf":
        require_exact_keys(value, cls._FIELDS, label="FalsifiedClauseLeaf")
        _require_exact_string(
            value["kind"], "leaf", label="FalsifiedClauseLeaf.kind"
        )
        return cls(
            clause_index=require_int(
                value["clause_index"],
                label="FalsifiedClauseLeaf.clause_index",
                minimum=0,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {"clause_index": self.clause_index, "kind": "leaf"}


@dataclass(frozen=True, slots=True)
class SplitNode:
    """An exhaustive false/true split on one one-based DIMACS variable."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"false_child", "kind", "true_child", "variable"}
    )

    variable: int
    false_child: int
    true_child: int

    def __post_init__(self) -> None:
        require_int(self.variable, label="SplitNode.variable", minimum=1)
        require_int(self.false_child, label="SplitNode.false_child", minimum=0)
        require_int(self.true_child, label="SplitNode.true_child", minimum=0)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SplitNode":
        require_exact_keys(value, cls._FIELDS, label="SplitNode")
        _require_exact_string(value["kind"], "split", label="SplitNode.kind")
        return cls(
            variable=require_int(
                value["variable"], label="SplitNode.variable", minimum=1
            ),
            false_child=require_int(
                value["false_child"],
                label="SplitNode.false_child",
                minimum=0,
            ),
            true_child=require_int(
                value["true_child"],
                label="SplitNode.true_child",
                minimum=0,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "false_child": self.false_child,
            "kind": "split",
            "true_child": self.true_child,
            "variable": self.variable,
        }


RefutationNode: TypeAlias = FalsifiedClauseLeaf | SplitNode


def _node_from_dict(value: object, *, index: int) -> RefutationNode:
    if type(value) is not dict:
        raise RamseySchemaError(
            f"R33RefutationCertificate.nodes[{index}] must be an object"
        )
    kind = value.get("kind")
    if type(kind) is not str:
        raise RamseySchemaError(
            f"R33RefutationCertificate.nodes[{index}].kind must be a string"
        )
    if kind == "leaf":
        return FalsifiedClauseLeaf.from_dict(value)
    if kind == "split":
        return SplitNode.from_dict(value)
    raise RamseySchemaError(
        f"R33RefutationCertificate.nodes[{index}].kind is unknown"
    )


@dataclass(frozen=True, slots=True)
class R33RefutationCertificate:
    """A canonical exhaustive decision-tree refutation of the exact K6 CNF."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "algorithm",
            "cnf_encoding",
            "formula_dimacs_digest",
            "nodes",
            "root_node",
            "schema_version",
            "variable_encoding",
            "vertex_count",
        }
    )

    formula_dimacs_digest: str
    nodes: tuple[RefutationNode, ...]
    root_node: int = 0
    vertex_count: int = R33_VERTEX_COUNT
    cnf_encoding: str = R33_CNF_ENCODING
    variable_encoding: str = R33_VARIABLE_ENCODING
    algorithm: str = R33_REFUTATION_ALGORITHM
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="R33RefutationCertificate.schema_version"
        )
        if type(self.vertex_count) is not int or self.vertex_count != R33_VERTEX_COUNT:
            raise RamseySchemaError(
                "R33RefutationCertificate.vertex_count must be integer 6"
            )
        require_digest(
            self.formula_dimacs_digest,
            label="R33RefutationCertificate.formula_dimacs_digest",
        )
        _require_exact_string(
            self.cnf_encoding,
            R33_CNF_ENCODING,
            label="R33RefutationCertificate.cnf_encoding",
        )
        _require_exact_string(
            self.variable_encoding,
            R33_VARIABLE_ENCODING,
            label="R33RefutationCertificate.variable_encoding",
        )
        _require_exact_string(
            self.algorithm,
            R33_REFUTATION_ALGORITHM,
            label="R33RefutationCertificate.algorithm",
        )
        require_int(
            self.root_node,
            label="R33RefutationCertificate.root_node",
            minimum=0,
        )
        if type(self.nodes) is not tuple:
            raise RamseySchemaError(
                "R33RefutationCertificate.nodes must be a tuple"
            )
        if not self.nodes:
            raise RamseySchemaError(
                "R33RefutationCertificate.nodes must not be empty"
            )
        if len(self.nodes) > MAX_REFUTATION_NODES:
            raise RamseySchemaError(
                f"R33RefutationCertificate.nodes exceeds {MAX_REFUTATION_NODES}"
            )
        for index, node in enumerate(self.nodes):
            if type(node) not in (FalsifiedClauseLeaf, SplitNode):
                raise RamseySchemaError(
                    f"R33RefutationCertificate.nodes[{index}] has the wrong type"
                )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "R33RefutationCertificate":
        require_exact_keys(value, cls._FIELDS, label="R33RefutationCertificate")
        require_schema_version(
            value["schema_version"],
            label="R33RefutationCertificate.schema_version",
        )
        raw_nodes = value["nodes"]
        if type(raw_nodes) is not list:
            raise RamseySchemaError(
                "R33RefutationCertificate.nodes must be an array"
            )
        if len(raw_nodes) > MAX_REFUTATION_NODES:
            raise RamseySchemaError(
                f"R33RefutationCertificate.nodes exceeds {MAX_REFUTATION_NODES}"
            )
        return cls(
            formula_dimacs_digest=require_digest(
                value["formula_dimacs_digest"],
                label="R33RefutationCertificate.formula_dimacs_digest",
            ),
            nodes=tuple(
                _node_from_dict(node, index=index)
                for index, node in enumerate(raw_nodes)
            ),
            root_node=require_int(
                value["root_node"],
                label="R33RefutationCertificate.root_node",
                minimum=0,
            ),
            vertex_count=require_int(
                value["vertex_count"],
                label="R33RefutationCertificate.vertex_count",
                minimum=0,
            ),
            cnf_encoding=_require_exact_string(
                value["cnf_encoding"],
                R33_CNF_ENCODING,
                label="R33RefutationCertificate.cnf_encoding",
            ),
            variable_encoding=_require_exact_string(
                value["variable_encoding"],
                R33_VARIABLE_ENCODING,
                label="R33RefutationCertificate.variable_encoding",
            ),
            algorithm=_require_exact_string(
                value["algorithm"],
                R33_REFUTATION_ALGORITHM,
                label="R33RefutationCertificate.algorithm",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "R33RefutationCertificate":
        if type(payload) is not bytes:
            raise RamseySchemaError(
                "R33RefutationCertificate: payload must be bytes"
            )
        if len(payload) > MAX_REFUTATION_PAYLOAD_BYTES:
            raise RamseySchemaError(
                "R33RefutationCertificate: payload exceeds "
                f"{MAX_REFUTATION_PAYLOAD_BYTES} bytes"
            )
        try:
            decoded = decode_canonical_object(
                payload, label="R33RefutationCertificate"
            )
        except RecursionError as exc:
            raise RamseySchemaError(
                "R33RefutationCertificate: JSON nesting is too deep"
            ) from exc
        return cls.from_dict(decoded)

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "cnf_encoding": self.cnf_encoding,
            "formula_dimacs_digest": self.formula_dimacs_digest,
            "nodes": [node.to_dict() for node in self.nodes],
            "root_node": self.root_node,
            "schema_version": self.schema_version,
            "variable_encoding": self.variable_encoding,
            "vertex_count": self.vertex_count,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="R33RefutationCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class RamseyAssignmentCertificate:
    """A complete satisfying assignment bound to one exact R33-boundary CNF."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "algorithm",
            "assignment_code",
            "cnf_encoding",
            "formula_dimacs_digest",
            "schema_version",
            "variable_encoding",
            "vertex_count",
        }
    )

    vertex_count: int
    formula_dimacs_digest: str
    assignment_code: int
    cnf_encoding: str = R33_CNF_ENCODING
    variable_encoding: str = R33_VARIABLE_ENCODING
    algorithm: str = R33_ASSIGNMENT_ALGORITHM
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="RamseyAssignmentCertificate.schema_version"
        )
        if type(self.vertex_count) is not int or self.vertex_count not in (5, 6):
            raise RamseySchemaError(
                "RamseyAssignmentCertificate.vertex_count must be integer 5 or 6"
            )
        require_digest(
            self.formula_dimacs_digest,
            label="RamseyAssignmentCertificate.formula_dimacs_digest",
        )
        variable_count = self.vertex_count * (self.vertex_count - 1) // 2
        require_int(
            self.assignment_code,
            label="RamseyAssignmentCertificate.assignment_code",
            minimum=0,
            maximum=(1 << variable_count) - 1,
        )
        _require_exact_string(
            self.cnf_encoding,
            R33_CNF_ENCODING,
            label="RamseyAssignmentCertificate.cnf_encoding",
        )
        _require_exact_string(
            self.variable_encoding,
            R33_VARIABLE_ENCODING,
            label="RamseyAssignmentCertificate.variable_encoding",
        )
        _require_exact_string(
            self.algorithm,
            R33_ASSIGNMENT_ALGORITHM,
            label="RamseyAssignmentCertificate.algorithm",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "RamseyAssignmentCertificate":
        require_exact_keys(value, cls._FIELDS, label="RamseyAssignmentCertificate")
        require_schema_version(
            value["schema_version"],
            label="RamseyAssignmentCertificate.schema_version",
        )
        return cls(
            vertex_count=require_int(
                value["vertex_count"],
                label="RamseyAssignmentCertificate.vertex_count",
                minimum=0,
            ),
            formula_dimacs_digest=require_digest(
                value["formula_dimacs_digest"],
                label="RamseyAssignmentCertificate.formula_dimacs_digest",
            ),
            assignment_code=require_int(
                value["assignment_code"],
                label="RamseyAssignmentCertificate.assignment_code",
                minimum=0,
            ),
            cnf_encoding=_require_exact_string(
                value["cnf_encoding"],
                R33_CNF_ENCODING,
                label="RamseyAssignmentCertificate.cnf_encoding",
            ),
            variable_encoding=_require_exact_string(
                value["variable_encoding"],
                R33_VARIABLE_ENCODING,
                label="RamseyAssignmentCertificate.variable_encoding",
            ),
            algorithm=_require_exact_string(
                value["algorithm"],
                R33_ASSIGNMENT_ALGORITHM,
                label="RamseyAssignmentCertificate.algorithm",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "RamseyAssignmentCertificate":
        return cls.from_dict(
            decode_canonical_object(payload, label="RamseyAssignmentCertificate")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "assignment_code": self.assignment_code,
            "cnf_encoding": self.cnf_encoding,
            "formula_dimacs_digest": self.formula_dimacs_digest,
            "schema_version": self.schema_version,
            "variable_encoding": self.variable_encoding,
            "vertex_count": self.vertex_count,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="RamseyAssignmentCertificate"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class R33SolveResult:
    """Typed in-memory outcome; resource exhaustion never carries evidence."""

    status: str
    nodes_visited: int
    assignment: RamseyAssignmentCertificate | None = None
    refutation: R33RefutationCertificate | None = None

    def __post_init__(self) -> None:
        if type(self.status) is not str or self.status not in R33_SOLVE_STATUSES:
            raise RamseySchemaError("R33SolveResult.status is invalid")
        require_int(
            self.nodes_visited,
            label="R33SolveResult.nodes_visited",
            minimum=0,
            maximum=MAX_SEARCH_NODES,
        )
        if self.status == FOUND_ASSIGNMENT:
            if type(self.assignment) is not RamseyAssignmentCertificate:
                raise RamseySchemaError(
                    "found_assignment must carry an assignment certificate"
                )
            if self.refutation is not None:
                raise RamseySchemaError(
                    "found_assignment must not carry a refutation"
                )
        elif self.status == REFUTED:
            if type(self.refutation) is not R33RefutationCertificate:
                raise RamseySchemaError("refuted must carry a refutation certificate")
            if self.assignment is not None:
                raise RamseySchemaError("refuted must not carry an assignment")
        elif self.assignment is not None or self.refutation is not None:
            raise RamseySchemaError("node_limit must not carry proof evidence")


__all__ = [
    "FOUND_ASSIGNMENT",
    "FalsifiedClauseLeaf",
    "MAX_REFUTATION_NODES",
    "MAX_REFUTATION_PAYLOAD_BYTES",
    "MAX_SEARCH_NODES",
    "MIN_R33_BOUNDARY_VERTEX_COUNT",
    "NODE_LIMIT",
    "R33_ASSIGNMENT_ALGORITHM",
    "R33_CNF_ENCODING",
    "R33_REFUTATION_ALGORITHM",
    "R33_SOLVE_STATUSES",
    "R33_VARIABLE_COUNT",
    "R33_VARIABLE_ENCODING",
    "R33_VERTEX_COUNT",
    "R33RefutationCertificate",
    "R33SolveResult",
    "REFUTED",
    "RamseyAssignmentCertificate",
    "RefutationNode",
    "SplitNode",
]
