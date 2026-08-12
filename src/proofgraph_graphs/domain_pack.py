"""Current core-facing adapter for the finite simple-graph domain pack."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from .artifacts import (
    GRAPH_ARTIFACT_KIND_REGISTRY,
    GraphArtifactKindRegistration,
    GraphArtifactPayload,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from .scope import (
    FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA,
    FiniteSimpleGraphScope,
)


DOMAIN_PACK_INTERFACE_VERSION = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID = "proofgraph.graphs"
DOMAIN_PACK_VERSION = "1"
DOMAIN_PACK_AND_VERSION = f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"


class GraphDomainPack:
    """Strict structural implementation of :class:`proofgraph.interfaces.DomainPack`.

    The core remains domain-neutral and never imports this module.  Richer
    graph-pack operations stay behind this adapter rather than becoming core
    acceptance logic.
    """

    __slots__ = ()

    interface_version = DOMAIN_PACK_INTERFACE_VERSION
    domain_pack_id = DOMAIN_PACK_ID
    domain_pack_version = DOMAIN_PACK_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def normalize_scope(self, payload: Mapping[str, Any]) -> bytes:
        return FiniteSimpleGraphScope.from_dict(payload).to_bytes()

    def conformance_metadata(self) -> Mapping[str, Any]:
        return {
            "artifact_kinds": [
                registration.metadata()
                for registration in GRAPH_ARTIFACT_KIND_REGISTRY.values()
            ],
            "domain_pack_and_version": self.domain_pack_and_version,
            "domain_pack_id": self.domain_pack_id,
            "domain_pack_version": self.domain_pack_version,
            "interface_version": self.interface_version,
            "schema_version": 1,
            "scope_schema": FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA,
        }

    def artifact_kind_registration(
        self, kind: str
    ) -> GraphArtifactKindRegistration:
        return get_artifact_kind_registration(kind)

    def decode_artifact_payload(
        self, kind: str, payload: bytes
    ) -> GraphArtifactPayload:
        return decode_registered_artifact(kind, payload)


GRAPH_DOMAIN_PACK: Final[GraphDomainPack] = GraphDomainPack()


__all__ = [
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "GRAPH_DOMAIN_PACK",
    "GraphDomainPack",
]
