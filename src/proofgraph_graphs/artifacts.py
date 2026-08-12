"""Closed artifact-kind registry for the graph domain pack."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeAlias

from proofgraph.canonical import validate_artifact_kind

from .errors import GraphSchemaError
from .models import (
    C5Counterexample,
    GraphCanonicalizationCertificate,
    GraphIsomorphismCertificate,
    OddCycleWitness,
    SimpleGraph,
    VertexMinimalityCertificate,
)


GraphArtifactPayload: TypeAlias = (
    C5Counterexample
    | SimpleGraph
    | GraphIsomorphismCertificate
    | GraphCanonicalizationCertificate
    | OddCycleWitness
    | VertexMinimalityCertificate
)

_GRAPH_PAYLOAD_TYPES: Final[tuple[type[Any], ...]] = (
    C5Counterexample,
    SimpleGraph,
    GraphIsomorphismCertificate,
    GraphCanonicalizationCertificate,
    OddCycleWitness,
    VertexMinimalityCertificate,
)


@dataclass(frozen=True, slots=True)
class GraphArtifactKindRegistration:
    """One exact graph payload schema associated with one artifact kind."""

    kind: str
    schema_name: str
    payload_type: type[Any]
    logical_scope_required: bool = True

    def __post_init__(self) -> None:
        try:
            validate_artifact_kind(self.kind)
        except (TypeError, ValueError) as exc:
            raise GraphSchemaError("invalid graph artifact kind") from exc
        if not self.kind.startswith("proofgraph.graphs/"):
            raise GraphSchemaError(
                "graph artifact kinds must use the proofgraph.graphs namespace"
            )
        if type(self.schema_name) is not str or not self.schema_name:
            raise GraphSchemaError("graph artifact schema_name must be nonempty")
        if self.payload_type not in _GRAPH_PAYLOAD_TYPES:
            raise GraphSchemaError("graph artifact payload_type is unsupported")
        if self.schema_name != self.payload_type.__name__:
            raise GraphSchemaError(
                "graph artifact schema_name must equal its payload type name"
            )
        if type(self.logical_scope_required) is not bool:
            raise GraphSchemaError(
                "graph artifact logical_scope_required must be boolean"
            )

    def metadata(self) -> dict[str, Any]:
        """Return only canonical-JSON metadata, never the Python type object."""

        return {
            "kind": self.kind,
            "logical_scope_required": self.logical_scope_required,
            "schema_name": self.schema_name,
        }

    def decode(self, payload: bytes) -> GraphArtifactPayload:
        if not isinstance(payload, bytes):
            raise GraphSchemaError("registered graph artifact payload must be bytes")
        return self.payload_type.from_bytes(payload)


def _registration(kind_suffix: str, payload_type: type[Any]) -> GraphArtifactKindRegistration:
    return GraphArtifactKindRegistration(
        kind=f"proofgraph.graphs/{kind_suffix}@1",
        schema_name=payload_type.__name__,
        payload_type=payload_type,
    )


_REGISTRATIONS: Final[tuple[GraphArtifactKindRegistration, ...]] = (
    _registration("C5Counterexample", C5Counterexample),
    _registration("GraphCanonicalizationCertificate", GraphCanonicalizationCertificate),
    _registration("GraphIsomorphismCertificate", GraphIsomorphismCertificate),
    _registration("OddCycleWitness", OddCycleWitness),
    _registration("SimpleGraph", SimpleGraph),
    _registration("VertexMinimalityCertificate", VertexMinimalityCertificate),
)

if tuple(item.kind for item in _REGISTRATIONS) != tuple(
    sorted(item.kind for item in _REGISTRATIONS)
):
    raise RuntimeError("graph artifact-kind registry must be sorted")
if len({item.kind for item in _REGISTRATIONS}) != len(_REGISTRATIONS):
    raise RuntimeError("graph artifact-kind registry contains a collision")

GRAPH_ARTIFACT_KIND_REGISTRY: Final[
    MappingProxyType[str, GraphArtifactKindRegistration]
] = MappingProxyType({item.kind: item for item in _REGISTRATIONS})


def get_artifact_kind_registration(kind: str) -> GraphArtifactKindRegistration:
    if type(kind) is not str:
        raise GraphSchemaError("graph artifact kind must be a string")
    try:
        validate_artifact_kind(kind)
    except (TypeError, ValueError) as exc:
        raise GraphSchemaError("invalid graph artifact kind") from exc
    selected = GRAPH_ARTIFACT_KIND_REGISTRY.get(kind)
    if selected is None:
        raise GraphSchemaError(f"unregistered graph artifact kind {kind!r}")
    return selected


def decode_registered_artifact(kind: str, payload: bytes) -> GraphArtifactPayload:
    return get_artifact_kind_registration(kind).decode(payload)


__all__ = [
    "GRAPH_ARTIFACT_KIND_REGISTRY",
    "GraphArtifactKindRegistration",
    "GraphArtifactPayload",
    "decode_registered_artifact",
    "get_artifact_kind_registration",
]
