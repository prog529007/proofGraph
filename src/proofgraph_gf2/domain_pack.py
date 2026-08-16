"""Explicit, authority-inert domain registration for GF(2) certificates."""

from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes
from proofgraph.domain_registry import ArtifactKindRegistration, DomainPackRegistration

from .errors import GF2SchemaError
from .models import (
    GF2InconsistencyCertificate,
    GF2LinearSystem,
    GF2SolutionCertificate,
)


DOMAIN_PACK_INTERFACE_VERSION: Final[str] = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID: Final[str] = "proofgraph.gf2"
DOMAIN_PACK_VERSION: Final[str] = "1"
DOMAIN_PACK_AND_VERSION: Final[str] = f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"
INCONSISTENCY_ARTIFACT_KIND: Final[str] = (
    f"{DOMAIN_PACK_ID}/GF2InconsistencyCertificate@1"
)
SOLUTION_ARTIFACT_KIND: Final[str] = f"{DOMAIN_PACK_ID}/GF2SolutionCertificate@1"


class GF2DomainPack:
    """Canonical exact-instance scopes for finite GF(2) linear systems."""

    __slots__ = ()

    interface_version = DOMAIN_PACK_INTERFACE_VERSION
    domain_pack_id = DOMAIN_PACK_ID
    domain_pack_version = DOMAIN_PACK_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def normalize_scope(self, payload: Mapping[str, Any]) -> bytes:
        if not isinstance(payload, Mapping):
            raise GF2SchemaError("GF(2) scope must be an object")
        try:
            ordinary = json.loads(canonical_json_bytes(payload).decode("utf-8"))
        except Exception as exc:
            raise GF2SchemaError("GF(2) scope is not canonical JSON data") from exc
        if type(ordinary) is not dict:
            raise GF2SchemaError("GF(2) scope must encode one object")
        return GF2LinearSystem.from_dict(ordinary).to_bytes()

    def conformance_metadata(self) -> Mapping[str, Any]:
        return {
            "artifact_kinds": [
                {
                    "kind": INCONSISTENCY_ARTIFACT_KIND,
                    "logical_scope_required": True,
                    "schema_name": "GF2InconsistencyCertificate",
                },
                {
                    "kind": SOLUTION_ARTIFACT_KIND,
                    "logical_scope_required": True,
                    "schema_name": "GF2SolutionCertificate",
                },
            ],
            "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
            "domain_pack_id": DOMAIN_PACK_ID,
            "domain_pack_version": DOMAIN_PACK_VERSION,
            "interface_version": DOMAIN_PACK_INTERFACE_VERSION,
            "schema_version": 1,
            "scope_schema": "GF2LinearSystem",
        }


def _decode_inconsistency(payload: bytes) -> GF2InconsistencyCertificate:
    return GF2InconsistencyCertificate.from_bytes(payload)


def _encode_inconsistency(value: object) -> bytes:
    if type(value) is not GF2InconsistencyCertificate:
        raise GF2SchemaError(
            "inconsistency encoder requires an exact GF2InconsistencyCertificate"
        )
    return value.to_bytes()


def _decode_solution(payload: bytes) -> GF2SolutionCertificate:
    return GF2SolutionCertificate.from_bytes(payload)


def _encode_solution(value: object) -> bytes:
    if type(value) is not GF2SolutionCertificate:
        raise GF2SchemaError(
            "solution encoder requires an exact GF2SolutionCertificate"
        )
    return value.to_bytes()


def gf2_domain_registration(
    *, reviewed_implementation_digest: str
) -> DomainPackRegistration:
    """Return a registration bound to a caller-reviewed implementation closure.

    This module does not guess its own source closure or replace code review
    with a fixed label.  A package or application must compute and bind the
    exact closure it reviewed before this codec registration can become part
    of an authority-bearing campaign.
    """

    return DomainPackRegistration(
        pack=GF2DomainPack(),
        implementation_digest=reviewed_implementation_digest,
        artifact_kinds=(
            ArtifactKindRegistration(
                kind=INCONSISTENCY_ARTIFACT_KIND,
                schema_name="GF2InconsistencyCertificate",
                decode=_decode_inconsistency,
                encode=_encode_inconsistency,
                logical_scope_required=True,
            ),
            ArtifactKindRegistration(
                kind=SOLUTION_ARTIFACT_KIND,
                schema_name="GF2SolutionCertificate",
                decode=_decode_solution,
                encode=_encode_solution,
                logical_scope_required=True,
            ),
        ),
    )


def canonical_instance_scope(instance: GF2LinearSystem) -> Mapping[str, Any]:
    if type(instance) is not GF2LinearSystem:
        raise GF2SchemaError("instance must be an exact GF2LinearSystem")
    decoded = json.loads(instance.to_bytes().decode("utf-8"))
    assert type(decoded) is dict
    return decoded


__all__ = [
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "GF2DomainPack",
    "INCONSISTENCY_ARTIFACT_KIND",
    "SOLUTION_ARTIFACT_KIND",
    "canonical_instance_scope",
    "gf2_domain_registration",
]
