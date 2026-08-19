"""Explicit codec registration for the universal spider discovery domain.

Calling :func:`universal_spider_domain_registration` makes strict codecs
available to an application-owned registry.  It does not add an artifact kind
to an acceptance policy, approve a problem, activate a campaign, or validate a
candidate.  The caller must supply the digest of a separately reviewed
implementation closure; this module does not self-attest its own source.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes
from proofgraph.domain_registry import ArtifactKindRegistration, DomainPackRegistration
from proofgraph_graphs.errors import GraphSchemaError

from .artifacts import (
    DiscoverySubmission,
    ResearchStatement,
    ValidatedConstructionCandidate,
    ValidatedCounterexampleCompoundCandidate,
    ValidatedFormalLemmaCandidate,
)
from .scopes import (
    CONSTRUCTIVE_FAMILY_SCOPE_KIND,
    EXACT_SINGLETON_SCOPE_KIND,
    HUB_ZERO_FIVE_ARM_SCOPE_KIND,
    LITERATURE_SUBREGION_SCOPE_KIND,
    UNIVERSAL_ROOT_SCOPE_KIND,
    discovery_scope_from_dict,
)


DOMAIN_PACK_INTERFACE_VERSION: Final[str] = "proofgraph.domain-pack/1"
DOMAIN_PACK_ID: Final[str] = "proofgraph.spiders.universal.discovery"
DOMAIN_PACK_VERSION: Final[str] = "1"
DOMAIN_PACK_AND_VERSION: Final[str] = f"{DOMAIN_PACK_ID}@{DOMAIN_PACK_VERSION}"

DISCOVERY_SUBMISSION_ARTIFACT_KIND: Final[str] = (
    f"{DOMAIN_PACK_ID}/DiscoverySubmission@1"
)
RESEARCH_STATEMENT_ARTIFACT_KIND: Final[str] = (
    f"{DOMAIN_PACK_ID}/ResearchStatement@1"
)
VALIDATED_CONSTRUCTION_ARTIFACT_KIND: Final[str] = (
    f"{DOMAIN_PACK_ID}/ValidatedConstructionCandidate@1"
)
VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND: Final[str] = (
    f"{DOMAIN_PACK_ID}/ValidatedCounterexampleCompoundCandidate@1"
)
VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND: Final[str] = (
    f"{DOMAIN_PACK_ID}/ValidatedFormalLemmaCandidate@1"
)

ARTIFACT_KINDS: Final[tuple[str, ...]] = (
    DISCOVERY_SUBMISSION_ARTIFACT_KIND,
    RESEARCH_STATEMENT_ARTIFACT_KIND,
    VALIDATED_CONSTRUCTION_ARTIFACT_KIND,
    VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND,
    VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND,
)


def _codec(
    *,
    kind: str,
    schema_name: str,
    model_type: type[Any],
) -> ArtifactKindRegistration:
    def decode(payload: bytes) -> object:
        if type(payload) is not bytes:
            raise GraphSchemaError(f"{schema_name} payload must be exact bytes")
        return model_type.from_bytes(payload)

    def encode(value: object) -> bytes:
        if type(value) is not model_type:
            raise GraphSchemaError(f"{schema_name} encoder requires its exact model type")
        value.__post_init__()
        payload = value.to_bytes()
        if type(payload) is not bytes:
            raise GraphSchemaError(f"{schema_name} encoder did not return exact bytes")
        return payload

    return ArtifactKindRegistration(
        kind=kind,
        schema_name=schema_name,
        decode=decode,
        encode=encode,
        logical_scope_required=True,
    )


def _artifact_registrations() -> tuple[ArtifactKindRegistration, ...]:
    registrations = (
        _codec(
            kind=DISCOVERY_SUBMISSION_ARTIFACT_KIND,
            schema_name="DiscoverySubmission",
            model_type=DiscoverySubmission,
        ),
        _codec(
            kind=RESEARCH_STATEMENT_ARTIFACT_KIND,
            schema_name="ResearchStatement",
            model_type=ResearchStatement,
        ),
        _codec(
            kind=VALIDATED_CONSTRUCTION_ARTIFACT_KIND,
            schema_name="ValidatedConstructionCandidate",
            model_type=ValidatedConstructionCandidate,
        ),
        _codec(
            kind=VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND,
            schema_name="ValidatedCounterexampleCompoundCandidate",
            model_type=ValidatedCounterexampleCompoundCandidate,
        ),
        _codec(
            kind=VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND,
            schema_name="ValidatedFormalLemmaCandidate",
            model_type=ValidatedFormalLemmaCandidate,
        ),
    )
    if tuple(item.kind for item in registrations) != tuple(sorted(ARTIFACT_KINDS)):
        raise GraphSchemaError("universal spider artifact registration order drifted")
    return registrations


class UniversalSpiderDiscoveryDomainPack:
    """Closed scope and artifact codecs for a still-unapproved campaign."""

    __slots__ = ()

    interface_version = DOMAIN_PACK_INTERFACE_VERSION
    domain_pack_id = DOMAIN_PACK_ID
    domain_pack_version = DOMAIN_PACK_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def normalize_scope(self, payload: Mapping[str, Any]) -> bytes:
        if not isinstance(payload, Mapping):
            raise GraphSchemaError("universal spider discovery scope must be an object")
        try:
            ordinary = json.loads(canonical_json_bytes(payload).decode("utf-8"))
        except (TypeError, ValueError, UnicodeDecodeError) as exc:
            raise GraphSchemaError("universal spider discovery scope is not canonical JSON") from exc
        if type(ordinary) is not dict:
            raise GraphSchemaError("universal spider discovery scope must encode an object")
        return discovery_scope_from_dict(ordinary).to_bytes()

    def conformance_metadata(self) -> Mapping[str, Any]:
        artifact_kinds = _artifact_registrations()
        return {
            "artifact_authority": False,
            "artifact_kinds": [dict(item.metadata()) for item in artifact_kinds],
            "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
            "domain_pack_id": DOMAIN_PACK_ID,
            "domain_pack_version": DOMAIN_PACK_VERSION,
            "interface_version": DOMAIN_PACK_INTERFACE_VERSION,
            "registration_effect": "codec-availability-only-not-acceptance-policy",
            "schema_version": 1,
            "scope_kinds": sorted(
                (
                    CONSTRUCTIVE_FAMILY_SCOPE_KIND,
                    EXACT_SINGLETON_SCOPE_KIND,
                    HUB_ZERO_FIVE_ARM_SCOPE_KIND,
                    LITERATURE_SUBREGION_SCOPE_KIND,
                    UNIVERSAL_ROOT_SCOPE_KIND,
                )
            ),
        }


def universal_spider_domain_registration(
    *, reviewed_implementation_digest: str
) -> DomainPackRegistration:
    """Build a codec registration bound to caller-supplied review identity.

    The returned registration is not an acceptance-policy entry.  In
    particular, constructing it cannot approve any of its five artifact kinds
    and cannot make a ``Validated*Candidate`` authoritative.
    """

    return DomainPackRegistration(
        pack=UniversalSpiderDiscoveryDomainPack(),
        implementation_digest=reviewed_implementation_digest,
        artifact_kinds=_artifact_registrations(),
    )


__all__ = [
    "ARTIFACT_KINDS",
    "DISCOVERY_SUBMISSION_ARTIFACT_KIND",
    "DOMAIN_PACK_AND_VERSION",
    "DOMAIN_PACK_ID",
    "DOMAIN_PACK_INTERFACE_VERSION",
    "DOMAIN_PACK_VERSION",
    "RESEARCH_STATEMENT_ARTIFACT_KIND",
    "UniversalSpiderDiscoveryDomainPack",
    "VALIDATED_CONSTRUCTION_ARTIFACT_KIND",
    "VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND",
    "VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND",
    "universal_spider_domain_registration",
]
