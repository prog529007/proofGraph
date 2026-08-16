"""Core-facing adapter for the isolated :math:`R(3,3)` Ramsey domain."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from .artifacts import (
    RAMSEY_ARTIFACT_KIND_REGISTRY,
    RamseyArtifactKindRegistration,
    RamseyArtifactPayload,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from .scope import R33_BOUNDARY_SCOPE_SCHEMA, R33BoundaryScope


DOMAIN_PACK_INTERFACE_VERSION: Final[str] = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID: Final[str] = "proofgraph.ramsey"
DOMAIN_PACK_VERSION: Final[str] = "1"
DOMAIN_PACK_AND_VERSION: Final[str] = (
    f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"
)


class RamseyDomainPack:
    """Strict structural implementation of ``proofgraph.interfaces.DomainPack``."""

    __slots__ = ()

    interface_version = DOMAIN_PACK_INTERFACE_VERSION
    domain_pack_id = DOMAIN_PACK_ID
    domain_pack_version = DOMAIN_PACK_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def normalize_scope(self, payload: Mapping[str, Any]) -> bytes:
        return R33BoundaryScope.from_dict(payload).to_bytes()

    def conformance_metadata(self) -> Mapping[str, Any]:
        return {
            "artifact_kinds": [
                registration.metadata()
                for registration in RAMSEY_ARTIFACT_KIND_REGISTRY.values()
            ],
            "domain_pack_and_version": self.domain_pack_and_version,
            "domain_pack_id": self.domain_pack_id,
            "domain_pack_version": self.domain_pack_version,
            "interface_version": self.interface_version,
            "schema_version": 1,
            "scope_schema": R33_BOUNDARY_SCOPE_SCHEMA,
        }

    def artifact_kind_registration(
        self, kind: str
    ) -> RamseyArtifactKindRegistration:
        return get_artifact_kind_registration(kind)

    def decode_artifact_payload(
        self, kind: str, payload: bytes
    ) -> RamseyArtifactPayload:
        return decode_registered_artifact(kind, payload)


RAMSEY_DOMAIN_PACK: Final[RamseyDomainPack] = RamseyDomainPack()


__all__ = [
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "RAMSEY_DOMAIN_PACK",
    "RamseyDomainPack",
]
