"""Core-facing structural adapter for the isolated receipt calibration."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from .artifacts import (
    SAT_RECEIPT_ARTIFACT_KIND_REGISTRY,
    SATReceiptArtifactKindRegistration,
    SATReceiptArtifactPayload,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from .models import PHP54_SCOPE_SCHEMA, PHP54Scope


DOMAIN_PACK_INTERFACE_VERSION: Final[str] = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID: Final[str] = "proofgraph.satcalibration"
DOMAIN_PACK_VERSION: Final[str] = "1"
DOMAIN_PACK_AND_VERSION: Final[str] = f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"


class SATReceiptCalibrationDomainPack:
    """Strict adapter with no registration side effect in the core."""

    __slots__ = ()

    interface_version = DOMAIN_PACK_INTERFACE_VERSION
    domain_pack_id = DOMAIN_PACK_ID
    domain_pack_version = DOMAIN_PACK_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def normalize_scope(self, payload: Mapping[str, Any]) -> bytes:
        return PHP54Scope.from_dict(payload).to_bytes()

    def conformance_metadata(self) -> Mapping[str, Any]:
        return {
            "artifact_kinds": [
                item.metadata()
                for item in SAT_RECEIPT_ARTIFACT_KIND_REGISTRY.values()
            ],
            "domain_pack_and_version": self.domain_pack_and_version,
            "domain_pack_id": self.domain_pack_id,
            "domain_pack_version": self.domain_pack_version,
            "interface_version": self.interface_version,
            "schema_version": 1,
            "scope_schema": PHP54_SCOPE_SCHEMA,
        }

    def artifact_kind_registration(
        self, kind: str
    ) -> SATReceiptArtifactKindRegistration:
        return get_artifact_kind_registration(kind)

    def decode_artifact_payload(
        self, kind: str, payload: bytes
    ) -> SATReceiptArtifactPayload:
        return decode_registered_artifact(kind, payload)


SAT_RECEIPT_CALIBRATION_DOMAIN_PACK: Final[SATReceiptCalibrationDomainPack] = (
    SATReceiptCalibrationDomainPack()
)


__all__ = [
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "SAT_RECEIPT_CALIBRATION_DOMAIN_PACK",
    "SATReceiptCalibrationDomainPack",
]
