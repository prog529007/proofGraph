"""Explicit domain registration for PHP(5,4) raw-LRAT candidates."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from proofgraph.domain_registry import ArtifactKindRegistration, DomainPackRegistration

from .errors import PHP54SchemaError
from .models import PHP54_SCOPE_SCHEMA, PHP54Scope, RawLRATRefutation


DOMAIN_PACK_INTERFACE_VERSION: Final[str] = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID: Final[str] = "proofgraph.sat.php54"
DOMAIN_PACK_VERSION: Final[str] = "1"
DOMAIN_PACK_AND_VERSION: Final[str] = f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"
RAW_LRAT_REFUTATION_KIND: Final[str] = f"{DOMAIN_PACK_ID}/RawLRATRefutation@1"


class PHP54DomainPack:
    """Singleton-scope codec adapter with no registration side effect."""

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
                {
                    "kind": RAW_LRAT_REFUTATION_KIND,
                    "logical_scope_required": True,
                    "schema_name": "RawLRATRefutation",
                }
            ],
            "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
            "domain_pack_id": DOMAIN_PACK_ID,
            "domain_pack_version": DOMAIN_PACK_VERSION,
            "interface_version": DOMAIN_PACK_INTERFACE_VERSION,
            "schema_version": 1,
            "scope_schema": PHP54_SCOPE_SCHEMA,
        }


def _decode_raw_lrat(payload: bytes) -> RawLRATRefutation:
    return RawLRATRefutation.from_bytes(payload)


def _encode_raw_lrat(value: object) -> bytes:
    if type(value) is not RawLRATRefutation:
        raise PHP54SchemaError(
            "raw-LRAT encoder requires an exact RawLRATRefutation"
        )
    return value.to_bytes()


PHP54_DOMAIN_PACK: Final[PHP54DomainPack] = PHP54DomainPack()


def php54_domain_registration(
    *, reviewed_implementation_digest: str
) -> DomainPackRegistration:
    """Bind this authority-inert codec to a caller-reviewed source closure."""

    return DomainPackRegistration(
        pack=PHP54_DOMAIN_PACK,
        implementation_digest=reviewed_implementation_digest,
        artifact_kinds=(
            ArtifactKindRegistration(
                kind=RAW_LRAT_REFUTATION_KIND,
                schema_name="RawLRATRefutation",
                decode=_decode_raw_lrat,
                encode=_encode_raw_lrat,
                logical_scope_required=True,
            ),
        ),
    )


__all__ = [
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "PHP54_DOMAIN_PACK",
    "PHP54DomainPack",
    "RAW_LRAT_REFUTATION_KIND",
    "php54_domain_registration",
]
