"""Domain-neutral scope and coverage validation boundary."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol, runtime_checkable

from .canonical import canonical_json_bytes, sha256_digest
from .errors import IntegrityError, SchemaError
from .models import CoverageCertificate, CoverageObligation, ScopeRef


class CoverageRelation(str, Enum):
    EQUALITY = "equality"
    CONTAINMENT = "containment"
    DISJOINTNESS = "disjointness"
    EXACT_UNION_COVERAGE = "exact_union_coverage"


@dataclass(frozen=True, slots=True)
class CoverageCheck:
    accepted: bool
    relation: CoverageRelation
    diagnostic: str


@runtime_checkable
class CoverageValidator(Protocol):
    interface_version: str
    validator_digest: str
    domain_pack_and_version: str

    def validate(
        self,
        obligation: CoverageObligation,
        certificate: CoverageCertificate,
        payload: bytes,
    ) -> CoverageCheck: ...


def obligation_digest(obligation: CoverageObligation) -> str:
    return sha256_digest(canonical_json_bytes(obligation.to_dict()))


def validate_scope_ref_shape(scope: ScopeRef) -> None:
    """Check only the opaque core-visible invariants of a normalized scope."""

    if not scope.domain_pack_and_version.strip():
        raise SchemaError("scope domain pack identity must be nonempty")
    # Scope normalization is supplied by the domain. The core deliberately
    # does not re-hash scope_payload and pretend that is a semantic normalizer.


def validate_coverage_binding(
    obligation: CoverageObligation,
    certificate: CoverageCertificate,
    payload: bytes,
    validator: CoverageValidator,
) -> CoverageCheck:
    """Check exact bindings, then invoke the independently pinned validator."""

    try:
        relation = CoverageRelation(obligation.relation)
    except ValueError as exc:
        raise SchemaError(f"unsupported coverage relation {obligation.relation!r}") from exc
    validate_scope_ref_shape(obligation.parent_scope)
    if not obligation.child_scopes:
        raise SchemaError("coverage obligation must contain at least one child scope")
    domains = {
        obligation.parent_scope.domain_pack_and_version,
        *(scope.domain_pack_and_version for scope in obligation.child_scopes),
    }
    if len(domains) != 1:
        raise SchemaError("coverage obligation mixes domain pack versions")
    domain = next(iter(domains))
    if validator.domain_pack_and_version != domain:
        raise IntegrityError("coverage validator is bound to another domain pack version")
    expected_obligation = obligation_digest(obligation)
    if certificate.obligation_digest != expected_obligation:
        raise IntegrityError("coverage certificate targets another obligation")
    if certificate.payload_digest != sha256_digest(payload):
        raise IntegrityError("coverage certificate payload digest does not match bytes")
    result = validator.validate(obligation, certificate, payload)
    if result.relation is not relation:
        raise IntegrityError("coverage validator reported a different relation")
    return result


class ExactScopeEqualityValidator:
    """Minimal checked core validator for byte-identical normalized scopes.

    It proves only equality where every child scope reference is exactly the
    parent scope reference. It never infers containment, disjointness, or
    union coverage from opaque payloads.
    """

    interface_version = "core.coverage-validator/1"
    domain_pack_and_version = "core.synthetic-scope@1"

    def __init__(self, validator_digest: str):
        self.validator_digest = validator_digest

    def validate(
        self,
        obligation: CoverageObligation,
        certificate: CoverageCertificate,
        payload: bytes,
    ) -> CoverageCheck:
        relation = CoverageRelation(obligation.relation)
        if certificate.certificate_type != "core/ExactScopeIdentity@1":
            return CoverageCheck(False, relation, "unsupported certificate type")
        if relation is not CoverageRelation.EQUALITY:
            return CoverageCheck(False, relation, "identity checker proves equality only")
        accepted = all(child == obligation.parent_scope for child in obligation.child_scopes)
        return CoverageCheck(
            accepted,
            relation,
            "all normalized scope references are identical"
            if accepted
            else "a child normalized scope differs from its parent",
        )


__all__ = [
    "CoverageCheck",
    "CoverageRelation",
    "CoverageValidator",
    "ExactScopeEqualityValidator",
    "obligation_digest",
    "validate_coverage_binding",
    "validate_scope_ref_shape",
]

