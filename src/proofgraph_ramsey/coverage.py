"""Exact-union coverage evidence for the two R33 boundary children."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.coverage import (
    CoverageCheck,
    CoverageRelation,
    obligation_digest,
)
from proofgraph.models import CoverageCertificate, CoverageObligation, ScopeRef

from .domain_pack import DOMAIN_PACK_AND_VERSION
from .errors import RamseySchemaError
from .scope import (
    K5_LOWER_BOUNDARY,
    K6_UPPER_BOUNDARY,
    R33_BOUNDARY_OBLIGATIONS,
    R33BoundaryScope,
    r33_lower_scope,
    r33_root_scope,
    r33_upper_scope,
)
from .wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_keys,
    require_schema_version,
)


R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE: Final[str] = (
    "proofgraph.ramsey/R33BoundaryExactUnion@1"
)
R33_BOUNDARY_COVERAGE_RELATION: Final[str] = "exact_union_coverage"
R33_BOUNDARY_COVERAGE_VALIDATOR_INTERFACE_VERSION: Final[str] = (
    "core.coverage-validator/1"
)
MAX_R33_BOUNDARY_COVERAGE_PAYLOAD_BYTES: Final[int] = 16 * 1024

_EXPECTED_CHILD_OBLIGATION_SETS: Final[tuple[tuple[str, ...], ...]] = (
    (K5_LOWER_BOUNDARY,),
    (K6_UPPER_BOUNDARY,),
)


def _require_exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        raise RamseySchemaError(f"{label} must equal {expected!r}")
    return value


def _validate_obligation_set(value: object, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise RamseySchemaError(f"{label} must be a tuple")
    if not value:
        raise RamseySchemaError(f"{label} must not be empty")
    for index, obligation in enumerate(value):
        if type(obligation) is not str:
            raise RamseySchemaError(f"{label}[{index}] must be a string")
        if obligation not in R33_BOUNDARY_OBLIGATIONS:
            raise RamseySchemaError(f"{label}[{index}] is not recognized")
    if value != tuple(sorted(set(value))):
        raise RamseySchemaError(f"{label} must be sorted and unique")
    return value


@dataclass(frozen=True, slots=True)
class R33BoundaryCoveragePayload:
    """Canonical payload binding one root scope to its ordered two children."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "certificate_type",
            "child_obligation_sets",
            "child_scope_digests",
            "domain_pack_and_version",
            "parent_obligations",
            "parent_scope_digest",
            "relation",
            "schema_version",
        }
    )

    parent_scope_digest: str
    child_scope_digests: tuple[str, ...]
    parent_obligations: tuple[str, ...] = R33_BOUNDARY_OBLIGATIONS
    child_obligation_sets: tuple[tuple[str, ...], ...] = (
        _EXPECTED_CHILD_OBLIGATION_SETS
    )
    domain_pack_and_version: str = DOMAIN_PACK_AND_VERSION
    relation: str = R33_BOUNDARY_COVERAGE_RELATION
    certificate_type: str = R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version,
            label="R33BoundaryCoveragePayload.schema_version",
        )
        _require_exact_string(
            self.domain_pack_and_version,
            DOMAIN_PACK_AND_VERSION,
            label="R33BoundaryCoveragePayload.domain_pack_and_version",
        )
        _require_exact_string(
            self.relation,
            R33_BOUNDARY_COVERAGE_RELATION,
            label="R33BoundaryCoveragePayload.relation",
        )
        _require_exact_string(
            self.certificate_type,
            R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE,
            label="R33BoundaryCoveragePayload.certificate_type",
        )
        require_digest(
            self.parent_scope_digest,
            label="R33BoundaryCoveragePayload.parent_scope_digest",
        )
        if type(self.child_scope_digests) is not tuple:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload.child_scope_digests must be a tuple"
            )
        if len(self.child_scope_digests) != 2:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload must bind exactly two child digests"
            )
        for index, digest in enumerate(self.child_scope_digests):
            require_digest(
                digest,
                label=f"R33BoundaryCoveragePayload.child_scope_digests[{index}]",
            )
        _validate_obligation_set(
            self.parent_obligations,
            label="R33BoundaryCoveragePayload.parent_obligations",
        )
        if self.parent_obligations != R33_BOUNDARY_OBLIGATIONS:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload.parent_obligations must be the R33 root"
            )
        if type(self.child_obligation_sets) is not tuple:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload.child_obligation_sets must be a tuple"
            )
        for index, obligations in enumerate(self.child_obligation_sets):
            _validate_obligation_set(
                obligations,
                label=(
                    "R33BoundaryCoveragePayload.child_obligation_sets"
                    f"[{index}]"
                ),
            )
        if self.child_obligation_sets != _EXPECTED_CHILD_OBLIGATION_SETS:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload children must be the ordered "
                "K5-lower and K6-upper singleton scopes"
            )

    @classmethod
    def from_scopes(
        cls,
        parent_scope: R33BoundaryScope,
        child_scopes: tuple[R33BoundaryScope, ...],
    ) -> "R33BoundaryCoveragePayload":
        if type(parent_scope) is not R33BoundaryScope:
            raise RamseySchemaError("coverage parent_scope has the wrong type")
        if type(child_scopes) is not tuple:
            raise RamseySchemaError("coverage child_scopes must be a tuple")
        if any(type(scope) is not R33BoundaryScope for scope in child_scopes):
            raise RamseySchemaError("a coverage child_scope has the wrong type")
        return cls(
            parent_scope_digest=parent_scope.payload_digest,
            child_scope_digests=tuple(
                scope.payload_digest for scope in child_scopes
            ),
            parent_obligations=parent_scope.obligations,
            child_obligation_sets=tuple(
                scope.obligations for scope in child_scopes
            ),
        )

    @classmethod
    def from_dict(
        cls, value: Mapping[str, Any]
    ) -> "R33BoundaryCoveragePayload":
        require_exact_keys(value, cls._FIELDS, label="R33BoundaryCoveragePayload")
        require_schema_version(
            value["schema_version"],
            label="R33BoundaryCoveragePayload.schema_version",
        )
        _require_exact_string(
            value["domain_pack_and_version"],
            DOMAIN_PACK_AND_VERSION,
            label="R33BoundaryCoveragePayload.domain_pack_and_version",
        )
        _require_exact_string(
            value["relation"],
            R33_BOUNDARY_COVERAGE_RELATION,
            label="R33BoundaryCoveragePayload.relation",
        )
        _require_exact_string(
            value["certificate_type"],
            R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE,
            label="R33BoundaryCoveragePayload.certificate_type",
        )

        raw_child_digests = value["child_scope_digests"]
        if type(raw_child_digests) is not list:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload.child_scope_digests must be an array"
            )
        raw_parent = value["parent_obligations"]
        if type(raw_parent) is not list:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload.parent_obligations must be an array"
            )
        raw_children = value["child_obligation_sets"]
        if type(raw_children) is not list or any(
            type(item) is not list for item in raw_children
        ):
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload.child_obligation_sets must be "
                "an array of arrays"
            )

        return cls(
            parent_scope_digest=require_digest(
                value["parent_scope_digest"],
                label="R33BoundaryCoveragePayload.parent_scope_digest",
            ),
            child_scope_digests=tuple(raw_child_digests),
            parent_obligations=tuple(raw_parent),
            child_obligation_sets=tuple(tuple(item) for item in raw_children),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "R33BoundaryCoveragePayload":
        if type(payload) is not bytes:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload: payload must be bytes"
            )
        if len(payload) > MAX_R33_BOUNDARY_COVERAGE_PAYLOAD_BYTES:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload: payload exceeds safety limit"
            )
        try:
            decoded = decode_canonical_object(
                payload, label="R33BoundaryCoveragePayload"
            )
        except RecursionError as exc:
            raise RamseySchemaError(
                "R33BoundaryCoveragePayload: JSON nesting is too deep"
            ) from exc
        return cls.from_dict(decoded)

    def to_dict(self) -> dict[str, Any]:
        return {
            "certificate_type": self.certificate_type,
            "child_obligation_sets": [
                list(obligations) for obligations in self.child_obligation_sets
            ],
            "child_scope_digests": list(self.child_scope_digests),
            "domain_pack_and_version": self.domain_pack_and_version,
            "parent_obligations": list(self.parent_obligations),
            "parent_scope_digest": self.parent_scope_digest,
            "relation": self.relation,
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="R33BoundaryCoveragePayload"
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _scope_ref_payload_has_exact_types(scope_ref: ScopeRef) -> bool:
    payload = scope_ref.scope_payload
    if not isinstance(payload, Mapping):
        return False
    if set(payload) != {"obligations", "schema_version", "scope_type"}:
        return False
    if any(type(key) is not str for key in payload):
        return False
    obligations = payload["obligations"]
    return (
        type(payload["schema_version"]) is int
        and type(payload["scope_type"]) is str
        and type(obligations) is tuple
        and all(type(item) is str for item in obligations)
    )


def _parse_bound_scope(scope_ref: ScopeRef) -> R33BoundaryScope | None:
    if type(scope_ref) is not ScopeRef:
        return None
    if (
        type(scope_ref.schema_version) is not int
        or scope_ref.schema_version != SCHEMA_VERSION
        or type(scope_ref.domain_pack_and_version) is not str
        or scope_ref.domain_pack_and_version != DOMAIN_PACK_AND_VERSION
        or type(scope_ref.normalized_scope_digest) is not str
        or not _scope_ref_payload_has_exact_types(scope_ref)
    ):
        return None
    try:
        validate_digest(scope_ref.normalized_scope_digest)
        normalized = canonical_json_bytes(scope_ref.scope_payload)
        scope = R33BoundaryScope.from_bytes(normalized)
    except (RamseySchemaError, TypeError, ValueError):
        return None
    if scope_ref.normalized_scope_digest != sha256_digest(normalized):
        return None
    return scope


class R33BoundaryExactUnionValidator:
    """Primary replay of the exact root = lower disjoint-union upper relation."""

    __slots__ = ("_validator_digest",)

    interface_version = R33_BOUNDARY_COVERAGE_VALIDATOR_INTERFACE_VERSION
    domain_pack_and_version = DOMAIN_PACK_AND_VERSION

    def __init__(self, validator_digest: str):
        if type(validator_digest) is not str:
            raise RamseySchemaError("coverage validator digest must be a string")
        try:
            self._validator_digest = validate_digest(validator_digest)
        except (TypeError, ValueError) as exc:
            raise RamseySchemaError("coverage validator digest is invalid") from exc

    @property
    def validator_digest(self) -> str:
        return self._validator_digest

    @staticmethod
    def _check(accepted: bool, diagnostic: str) -> CoverageCheck:
        return CoverageCheck(
            accepted,
            CoverageRelation.EXACT_UNION_COVERAGE,
            diagnostic,
        )

    def validate(
        self,
        obligation: CoverageObligation,
        certificate: CoverageCertificate,
        payload: bytes,
    ) -> CoverageCheck:
        try:
            if type(obligation) is not CoverageObligation:
                return self._check(False, "coverage obligation has the wrong type")
            if type(certificate) is not CoverageCertificate:
                return self._check(False, "coverage certificate has the wrong type")
            if type(payload) is not bytes:
                return self._check(False, "coverage payload has the wrong type")
            if (
                type(obligation.schema_version) is not int
                or obligation.schema_version != SCHEMA_VERSION
                or type(certificate.schema_version) is not int
                or certificate.schema_version != SCHEMA_VERSION
            ):
                return self._check(False, "coverage envelope schema is invalid")
            if (
                type(obligation.relation) is not str
                or obligation.relation != R33_BOUNDARY_COVERAGE_RELATION
            ):
                return self._check(False, "unsupported coverage relation")
            if (
                type(certificate.certificate_type) is not str
                or certificate.certificate_type
                != R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE
            ):
                return self._check(False, "unsupported coverage certificate type")
            if type(certificate.obligation_digest) is not str or type(
                certificate.payload_digest
            ) is not str:
                return self._check(False, "coverage envelope binding is invalid")
            validate_digest(certificate.obligation_digest)
            validate_digest(certificate.payload_digest)
            if (
                certificate.obligation_digest != obligation_digest(obligation)
                or certificate.payload_digest != sha256_digest(payload)
            ):
                return self._check(False, "coverage envelope binding is invalid")
            if type(obligation.child_scopes) is not tuple:
                return self._check(False, "child scopes have the wrong type")
            if len(obligation.child_scopes) != 2:
                return self._check(False, "exactly two child scopes are required")

            parent = _parse_bound_scope(obligation.parent_scope)
            children = tuple(
                _parse_bound_scope(scope) for scope in obligation.child_scopes
            )
            if parent is None or any(scope is None for scope in children):
                return self._check(False, "a normalized scope binding is invalid")

            parsed_payload = R33BoundaryCoveragePayload.from_bytes(payload)
            concrete_children = tuple(
                scope for scope in children if scope is not None
            )
            if parsed_payload.parent_scope_digest != parent.payload_digest:
                return self._check(False, "payload binds another parent scope")
            if parsed_payload.child_scope_digests != tuple(
                scope.payload_digest for scope in concrete_children
            ):
                return self._check(False, "payload binds other child scopes")
            if parsed_payload.parent_obligations != parent.obligations:
                return self._check(False, "payload parent obligations differ")
            if parsed_payload.child_obligation_sets != tuple(
                scope.obligations for scope in concrete_children
            ):
                return self._check(False, "payload child obligations differ")
            if parent.obligations != R33_BOUNDARY_OBLIGATIONS:
                return self._check(False, "parent is not the exact R33 root scope")
            if tuple(scope.obligations for scope in concrete_children) != (
                _EXPECTED_CHILD_OBLIGATION_SETS
            ):
                return self._check(False, "children are not the ordered boundaries")

            parent_set = set(parent.obligations)
            child_sets = [set(scope.obligations) for scope in concrete_children]
            if child_sets[0] & child_sets[1]:
                return self._check(False, "child scopes are not disjoint")
            if child_sets[0] | child_sets[1] != parent_set:
                return self._check(False, "children do not exactly cover the parent")
            return self._check(
                True,
                "ordered singleton children are disjoint and exactly cover "
                "the R33 root",
            )
        except (
            AttributeError,
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
            RecursionError,
        ):
            return self._check(False, "malformed R33 boundary coverage evidence")


def r33_scope_ref(scope: R33BoundaryScope) -> ScopeRef:
    """Wrap one exact normalized R33 scope in the core's opaque reference."""

    if type(scope) is not R33BoundaryScope:
        raise RamseySchemaError("R33 scope reference input has the wrong type")
    return ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=scope.payload_digest,
        scope_payload=scope.to_dict(),
    )


def r33_boundary_coverage_obligation() -> CoverageObligation:
    """Return the deterministic root-to-two-children coverage obligation."""

    return CoverageObligation(
        parent_scope=r33_scope_ref(r33_root_scope()),
        child_scopes=(
            r33_scope_ref(r33_lower_scope()),
            r33_scope_ref(r33_upper_scope()),
        ),
        relation=R33_BOUNDARY_COVERAGE_RELATION,
    )


def r33_boundary_coverage_evidence() -> tuple[
    CoverageObligation, CoverageCertificate, bytes
]:
    """Build the exact core envelope and its domain coverage payload."""

    parent = r33_root_scope()
    children = (r33_lower_scope(), r33_upper_scope())
    obligation = r33_boundary_coverage_obligation()
    payload = R33BoundaryCoveragePayload.from_scopes(parent, children).to_bytes()
    certificate = CoverageCertificate(
        obligation_digest=obligation_digest(obligation),
        certificate_type=R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE,
        payload_digest=sha256_digest(payload),
    )
    return obligation, certificate, payload


__all__ = [
    "MAX_R33_BOUNDARY_COVERAGE_PAYLOAD_BYTES",
    "R33_BOUNDARY_COVERAGE_CERTIFICATE_TYPE",
    "R33_BOUNDARY_COVERAGE_RELATION",
    "R33_BOUNDARY_COVERAGE_VALIDATOR_INTERFACE_VERSION",
    "R33BoundaryCoveragePayload",
    "R33BoundaryExactUnionValidator",
    "r33_boundary_coverage_evidence",
    "r33_boundary_coverage_obligation",
    "r33_scope_ref",
]
