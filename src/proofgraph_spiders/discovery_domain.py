"""Explicit domain registration for graceful-spider discovery candidates.

Importing this module does not mutate a global registry or acceptance policy.
Applications must call :func:`spider_discovery_domain_registration` and place
the returned value in a trusted :class:`proofgraph.domain_registry.DomainPackRegistry`.
The registered payload is a locally checkable positive certificate only; a
search exhaustion result is deliberately not an artifact kind.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes
from proofgraph.canonical import sha256_digest
from proofgraph.domain_registry import (
    ArtifactKindRegistration,
    DomainPackRegistration,
)
from proofgraph_graphs.errors import GraphSchemaError

from .models import GracefulLabelingCertificate, SixArmSpiderInstance


DOMAIN_PACK_INTERFACE_VERSION: Final[str] = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID: Final[str] = "proofgraph.spiders.discovery"
DOMAIN_PACK_VERSION: Final[str] = "1"
DOMAIN_PACK_AND_VERSION: Final[str] = f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"
GRACEFUL_LABELING_ARTIFACT_KIND: Final[str] = (
    f"{DOMAIN_PACK_ID}/GracefulLabelingCertificate@1"
)


class SpiderDiscoveryDomainPack:
    """Canonical singleton-instance scopes for positive spider witnesses."""

    __slots__ = ()

    interface_version = DOMAIN_PACK_INTERFACE_VERSION
    domain_pack_id = DOMAIN_PACK_ID
    domain_pack_version = DOMAIN_PACK_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def normalize_scope(self, payload: Mapping[str, Any]) -> bytes:
        if not isinstance(payload, Mapping):
            raise GraphSchemaError("spider discovery scope must be an object")
        # ScopeRef recursively freezes JSON arrays/mappings to tuples and
        # MappingProxyType.  Recover the ordinary JSON wire shape through the
        # canonical encoder before invoking the domain's strict wire parser.
        ordinary = json.loads(canonical_json_bytes(payload).decode("utf-8"))
        if type(ordinary) is not dict:
            raise GraphSchemaError("spider discovery scope must encode an object")
        return SixArmSpiderInstance.from_dict(ordinary).to_bytes()

    def conformance_metadata(self) -> Mapping[str, Any]:
        return {
            "artifact_kinds": [
                {
                    "kind": GRACEFUL_LABELING_ARTIFACT_KIND,
                    "logical_scope_required": True,
                    "schema_name": "GracefulLabelingCertificate",
                }
            ],
            "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
            "domain_pack_id": DOMAIN_PACK_ID,
            "domain_pack_version": DOMAIN_PACK_VERSION,
            "interface_version": DOMAIN_PACK_INTERFACE_VERSION,
            "schema_version": 1,
            "scope_schema": "SixArmSpiderInstance",
        }


def _decode_certificate(payload: bytes) -> GracefulLabelingCertificate:
    if type(payload) is not bytes:
        raise GraphSchemaError("graceful-labeling payload must be exact bytes")
    return GracefulLabelingCertificate.from_bytes(payload)


def _encode_certificate(value: object) -> bytes:
    if type(value) is not GracefulLabelingCertificate:
        raise GraphSchemaError(
            "graceful-labeling encoder requires an exact certificate"
        )
    value.__post_init__()
    return value.to_bytes()


def spider_discovery_domain_registration() -> DomainPackRegistration:
    """Return the explicit core registration for this authority-inert pack."""

    return DomainPackRegistration(
        pack=SpiderDiscoveryDomainPack(),
        implementation_digest=sha256_digest(
            b"proofgraph.spiders.discovery implementation closure v1"
        ),
        artifact_kinds=(
            ArtifactKindRegistration(
                kind=GRACEFUL_LABELING_ARTIFACT_KIND,
                schema_name="GracefulLabelingCertificate",
                decode=_decode_certificate,
                encode=_encode_certificate,
                logical_scope_required=True,
            ),
        ),
    )


def canonical_instance_scope(instance: SixArmSpiderInstance) -> Mapping[str, Any]:
    """Return an immutable-by-convention canonical scope object for *instance*."""

    if type(instance) is not SixArmSpiderInstance:
        raise GraphSchemaError("instance must be an exact SixArmSpiderInstance")
    instance.__post_init__()
    # Round-trip through canonical JSON to ensure callers receive only the
    # ordinary JSON shape used by ScopeRef and not a mutable model reference.
    decoded = json.loads(canonical_json_bytes(instance.to_dict()).decode("utf-8"))
    assert isinstance(decoded, dict)
    return decoded


__all__ = [
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "GRACEFUL_LABELING_ARTIFACT_KIND",
    "SpiderDiscoveryDomainPack",
    "canonical_instance_scope",
    "spider_discovery_domain_registration",
]
