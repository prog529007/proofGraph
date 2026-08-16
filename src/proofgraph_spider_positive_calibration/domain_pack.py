"""Core-facing structural adapter for the exact-positive source package."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from .artifacts import (
    S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY,
    S2X6PositiveArtifactKindRegistration,
    S2X6PositiveArtifactPayload,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from .scope import S2X6_POSITIVE_SCOPE_SCHEMA, S2X6PositiveSingletonScope


DOMAIN_PACK_INTERFACE_VERSION: Final[str] = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID: Final[str] = "proofgraph.spiders.positive.s2x6"
DOMAIN_PACK_VERSION: Final[str] = "1"
DOMAIN_PACK_AND_VERSION: Final[str] = f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"


class S2X6PositiveCalibrationDomainPack:
    """Strict local adapter with no core registration side effect."""

    __slots__ = ()

    interface_version = DOMAIN_PACK_INTERFACE_VERSION
    domain_pack_id = DOMAIN_PACK_ID
    domain_pack_version = DOMAIN_PACK_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def normalize_scope(self, payload: Mapping[str, Any]) -> bytes:
        return S2X6PositiveSingletonScope.from_dict(payload).to_bytes()

    def conformance_metadata(self) -> Mapping[str, Any]:
        return {
            "artifact_kinds": [
                item.metadata()
                for item in S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY.values()
            ],
            "domain_pack_and_version": self.domain_pack_and_version,
            "domain_pack_id": self.domain_pack_id,
            "domain_pack_version": self.domain_pack_version,
            "interface_version": self.interface_version,
            "schema_version": 1,
            "scope_schema": S2X6_POSITIVE_SCOPE_SCHEMA,
        }

    def artifact_kind_registration(
        self, kind: str
    ) -> S2X6PositiveArtifactKindRegistration:
        return get_artifact_kind_registration(kind)

    def decode_artifact_payload(
        self, kind: str, payload: bytes
    ) -> S2X6PositiveArtifactPayload:
        return decode_registered_artifact(kind, payload)


S2X6_POSITIVE_CALIBRATION_DOMAIN_PACK: Final[
    S2X6PositiveCalibrationDomainPack
] = S2X6PositiveCalibrationDomainPack()


__all__ = [
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "S2X6_POSITIVE_CALIBRATION_DOMAIN_PACK",
    "S2X6PositiveCalibrationDomainPack",
]
