"""Strict, PHP(5,4)-specific compound evidence models.

Only the compound manifest is intended to be registered by this isolated
domain.  DIMACS, solver output, native LRAT, and normalized LRAT remain
internal byte roles.  The records in this module do not issue execution
receipts, authorize evidence, create claims, or close claims.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final

from proofgraph_sat.errors import SATSchemaError
from proofgraph_sat.wire import (
    CanonicalJSONLimits,
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
    sha256_digest,
)

from .errors import SATReceiptSchemaError


PHP54_COMPOUND_ARTIFACT_KIND: Final[str] = (
    "proofgraph.satcalibration/PHP54UnsatCompoundEvidence@1"
)
PHP54_COMPOUND_PROFILE: Final[str] = "php-5-4-unsat-compound-evidence-v1"
PHP54_SCOPE_SCHEMA: Final[str] = "proofgraph.satcalibration/PHP54Scope@1"
PHP54_SCOPE_TYPE: Final[str] = "exact-php-5-pigeons-4-holes-cnf-v1"
PHP54_CONCLUSION: Final[str] = "exact-php54-canonical-cnf-is-unsat-v1"
PHP54_EVIDENCE_POLARITY: Final[str] = "supports-unsat-target"
PHP54_RECEIPT_STATUS: Final[str] = "not-issued-preapproval"
PHP54_NORMALIZATION_PROFILE: Final[str] = "cadical-deletion-only-to-dense-full-lrat-v1"

PHP54_FORMULA_DIGEST: Final[str] = (
    "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a"
)
PHP54_RESULT_DIGEST: Final[str] = (
    "sha256:bde6e1eede96772c07c8ce29fd18088863815bd043aa59a06f11f5838cf8a162"
)
PHP54_RAW_LRAT_DIGEST: Final[str] = (
    "sha256:48af7ef8461ac63263c9d99a561b40428349890f6bd7dd3f21e8d061faa8aa72"
)
PHP54_NORMALIZED_LRAT_DIGEST: Final[str] = (
    "sha256:38cf4cfafe7e4e93970566711bb60154c95bbec746903c47f1eac5d7452df534"
)

PHP54_FORMULA_BYTE_COUNT: Final[int] = 437
PHP54_RESULT_BYTE_COUNT: Final[int] = 16
PHP54_RAW_LRAT_BYTE_COUNT: Final[int] = 1807
PHP54_NORMALIZED_LRAT_BYTE_COUNT: Final[int] = 1800

CADICAL_VERSION: Final[str] = "3.0.1"
CADICAL_SOURCE_COMMIT: Final[str] = "c60730422e758ef1cebe7aeddf2dda31c996bf04"
CADICAL_SOURCE_TREE: Final[str] = "9630ba7aaccee77f6fec916e5babd6d1ccedd404"
CADICAL_LOCAL_BINARY_DIGEST: Final[str] = (
    "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb"
)
CADICAL_EXIT_CODE: Final[int] = 20
CADICAL_RESULT_STATUS: Final[str] = "UNSATISFIABLE"
CADICAL_PRODUCER_PROFILE: Final[str] = "cadical-3.0.1-native-text-lrat-v1"
CADICAL_PROVENANCE_AUTHORITY: Final[str] = "producer-provenance-only"
NORMALIZER_TRUST: Final[str] = "untrusted-producer-transform"

C_VALIDATION_ROUTE: Final[str] = "standalone-c-exact-byte-lrat-v1"
LEAN_VALIDATION_ROUTE: Final[str] = "lean-kernel-dynamic-exact-byte-lrat-v1"
REQUIRED_VALIDATION_ROUTES: Final[tuple[str, str]] = (
    C_VALIDATION_ROUTE,
    LEAN_VALIDATION_ROUTE,
)

ROLE_ORDER: Final[tuple[str, str, str, str]] = (
    "formula",
    "solver_result",
    "raw_lrat",
    "normalized_lrat",
)

MAX_COMPOUND_MANIFEST_BYTES: Final[int] = 32 * 1024
_MANIFEST_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=MAX_COMPOUND_MANIFEST_BYTES,
    max_depth=8,
    max_integer_digits=20,
)


@dataclass(frozen=True, slots=True)
class PHP54RoleSpec:
    payload_type: str
    media_type: str
    profile: str
    payload_digest: str
    byte_count: int


ROLE_SPECS: Final[Mapping[str, PHP54RoleSpec]] = MappingProxyType(
    {
        "formula": PHP54RoleSpec(
            payload_type="proofgraph.sat/InternalCanonicalDimacsCNF@1",
            media_type="text/x-dimacs; charset=us-ascii",
            profile="canonical-dimacs-cnf-v1",
            payload_digest=PHP54_FORMULA_DIGEST,
            byte_count=PHP54_FORMULA_BYTE_COUNT,
        ),
        "solver_result": PHP54RoleSpec(
            payload_type="proofgraph.sat/InternalCadicalResult@1",
            media_type="text/plain; charset=us-ascii",
            profile="cadical-3.0.1-competition-result-v1",
            payload_digest=PHP54_RESULT_DIGEST,
            byte_count=PHP54_RESULT_BYTE_COUNT,
        ),
        "raw_lrat": PHP54RoleSpec(
            payload_type="proofgraph.sat/InternalCadicalNativeLRAT@1",
            media_type="text/x-lrat; charset=us-ascii",
            profile=CADICAL_PRODUCER_PROFILE,
            payload_digest=PHP54_RAW_LRAT_DIGEST,
            byte_count=PHP54_RAW_LRAT_BYTE_COUNT,
        ),
        "normalized_lrat": PHP54RoleSpec(
            payload_type="proofgraph.sat/InternalNormalizedLRAT@1",
            media_type="text/x-lrat; charset=us-ascii",
            profile="dense-full-lrat-text-v1",
            payload_digest=PHP54_NORMALIZED_LRAT_DIGEST,
            byte_count=PHP54_NORMALIZED_LRAT_BYTE_COUNT,
        ),
    }
)


def _exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        raise SATReceiptSchemaError(f"{label} must equal {expected!r}")
    return value


def _exact_false(value: object, *, label: str) -> bool:
    if type(value) is not bool or value is not False:
        raise SATReceiptSchemaError(f"{label} must be exactly false")
    return False


@dataclass(frozen=True, slots=True)
class PHP54Scope:
    """The sole logical scope: one exact fixed PHP(5,4) DIMACS instance."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "cardinality",
            "formula_payload_digest",
            "hole_count",
            "pigeon_count",
            "schema_version",
            "scope_type",
        }
    )

    formula_payload_digest: str = PHP54_FORMULA_DIGEST
    pigeon_count: int = 5
    hole_count: int = 4
    cardinality: int = 1
    scope_type: str = PHP54_SCOPE_TYPE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        try:
            require_schema_version(self.schema_version, label="PHP54Scope.schema_version")
            _exact_string(self.scope_type, PHP54_SCOPE_TYPE, label="PHP54Scope.scope_type")
            _exact_string(
                self.formula_payload_digest,
                PHP54_FORMULA_DIGEST,
                label="PHP54Scope.formula_payload_digest",
            )
            for name, expected in (
                ("pigeon_count", 5),
                ("hole_count", 4),
                ("cardinality", 1),
            ):
                value = require_exact_int(getattr(self, name), label=f"PHP54Scope.{name}")
                if value != expected:
                    raise SATReceiptSchemaError(
                        f"PHP54Scope.{name} must equal exact integer {expected}"
                    )
        except SATReceiptSchemaError:
            raise
        except SATSchemaError as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PHP54Scope":
        try:
            require_exact_keys(value, cls._FIELDS, label="PHP54Scope")
            return cls(
                formula_payload_digest=value["formula_payload_digest"],
                pigeon_count=value["pigeon_count"],
                hole_count=value["hole_count"],
                cardinality=value["cardinality"],
                scope_type=value["scope_type"],
                schema_version=value["schema_version"],
            )
        except SATReceiptSchemaError:
            raise
        except (KeyError, SATSchemaError) as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "PHP54Scope":
        try:
            return cls.from_dict(decode_canonical_object(payload, label="PHP54Scope"))
        except SATReceiptSchemaError:
            raise
        except SATSchemaError as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "cardinality": self.cardinality,
            "formula_payload_digest": self.formula_payload_digest,
            "hole_count": self.hole_count,
            "pigeon_count": self.pigeon_count,
            "schema_version": self.schema_version,
            "scope_type": self.scope_type,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(self.to_dict(), label="PHP54Scope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class PHP54PayloadIdentity:
    """Exact identity for one internal, non-artifact byte role."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"byte_count", "media_type", "payload_digest", "payload_type", "profile", "role"}
    )

    role: str
    payload_type: str
    media_type: str
    profile: str
    payload_digest: str
    byte_count: int

    def __post_init__(self) -> None:
        if type(self.role) is not str or self.role not in ROLE_SPECS:
            raise SATReceiptSchemaError("PHP54PayloadIdentity.role is unsupported")
        expected = ROLE_SPECS[self.role]
        _exact_string(self.payload_type, expected.payload_type, label="payload_type")
        _exact_string(self.media_type, expected.media_type, label="media_type")
        _exact_string(self.profile, expected.profile, label="profile")
        _exact_string(self.payload_digest, expected.payload_digest, label="payload_digest")
        value = require_exact_int(self.byte_count, label="byte_count")
        if value != expected.byte_count:
            raise SATReceiptSchemaError("byte_count differs from the locked fixture")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PHP54PayloadIdentity":
        try:
            require_exact_keys(value, cls._FIELDS, label="PHP54PayloadIdentity")
            return cls(
                role=value["role"],
                payload_type=value["payload_type"],
                media_type=value["media_type"],
                profile=value["profile"],
                payload_digest=value["payload_digest"],
                byte_count=value["byte_count"],
            )
        except SATReceiptSchemaError:
            raise
        except (KeyError, SATSchemaError) as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "byte_count": self.byte_count,
            "media_type": self.media_type,
            "payload_digest": self.payload_digest,
            "payload_type": self.payload_type,
            "profile": self.profile,
            "role": self.role,
        }


@dataclass(frozen=True, slots=True)
class PHP54ProducerProvenance:
    """Pinned producer facts whose authority is explicitly zero."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "build_receipt_issued",
            "exit_code",
            "normalizer_trust",
            "producer_authority",
            "producer_binary_payload_digest",
            "producer_name",
            "producer_profile",
            "producer_source_commit",
            "producer_source_tree",
            "producer_version",
            "result_status",
            "run_receipt_issued",
        }
    )

    producer_name: str = "CaDiCaL"
    producer_version: str = CADICAL_VERSION
    producer_source_commit: str = CADICAL_SOURCE_COMMIT
    producer_source_tree: str = CADICAL_SOURCE_TREE
    producer_binary_payload_digest: str = CADICAL_LOCAL_BINARY_DIGEST
    producer_profile: str = CADICAL_PRODUCER_PROFILE
    exit_code: int = CADICAL_EXIT_CODE
    result_status: str = CADICAL_RESULT_STATUS
    normalizer_trust: str = NORMALIZER_TRUST
    producer_authority: str = CADICAL_PROVENANCE_AUTHORITY
    build_receipt_issued: bool = False
    run_receipt_issued: bool = False

    def __post_init__(self) -> None:
        for name, expected in (
            ("producer_name", "CaDiCaL"),
            ("producer_version", CADICAL_VERSION),
            ("producer_source_commit", CADICAL_SOURCE_COMMIT),
            ("producer_source_tree", CADICAL_SOURCE_TREE),
            ("producer_binary_payload_digest", CADICAL_LOCAL_BINARY_DIGEST),
            ("producer_profile", CADICAL_PRODUCER_PROFILE),
            ("result_status", CADICAL_RESULT_STATUS),
            ("normalizer_trust", NORMALIZER_TRUST),
            ("producer_authority", CADICAL_PROVENANCE_AUTHORITY),
        ):
            _exact_string(getattr(self, name), expected, label=f"PHP54ProducerProvenance.{name}")
        if require_exact_int(self.exit_code, label="PHP54ProducerProvenance.exit_code") != 20:
            raise SATReceiptSchemaError("PHP54ProducerProvenance.exit_code must equal 20")
        _exact_false(self.build_receipt_issued, label="build_receipt_issued")
        _exact_false(self.run_receipt_issued, label="run_receipt_issued")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PHP54ProducerProvenance":
        try:
            require_exact_keys(value, cls._FIELDS, label="PHP54ProducerProvenance")
            return cls(**value)
        except SATReceiptSchemaError:
            raise
        except (KeyError, TypeError, SATSchemaError) as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {name: getattr(self, name) for name in sorted(self._FIELDS)}


@dataclass(frozen=True, slots=True)
class PHP54UnsatCompoundEvidence:
    """One candidate bundle; validator execution receipts live outside it."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "artifact_profile",
            "claim_established",
            "components",
            "conclusion",
            "evidence_polarity",
            "normalization_profile",
            "producer_provenance",
            "proofgraph_authorized",
            "raw_components_independently_authoritative",
            "receipt_status",
            "required_validation_routes",
            "schema_version",
            "scope",
        }
    )

    components: tuple[PHP54PayloadIdentity, ...]
    scope: PHP54Scope
    producer_provenance: PHP54ProducerProvenance
    artifact_profile: str = PHP54_COMPOUND_PROFILE
    conclusion: str = PHP54_CONCLUSION
    evidence_polarity: str = PHP54_EVIDENCE_POLARITY
    normalization_profile: str = PHP54_NORMALIZATION_PROFILE
    receipt_status: str = PHP54_RECEIPT_STATUS
    required_validation_routes: tuple[str, str] = REQUIRED_VALIDATION_ROUTES
    raw_components_independently_authoritative: bool = False
    proofgraph_authorized: bool = False
    claim_established: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        try:
            require_schema_version(self.schema_version, label="PHP54UnsatCompoundEvidence.schema_version")
            for name, expected in (
                ("artifact_profile", PHP54_COMPOUND_PROFILE),
                ("conclusion", PHP54_CONCLUSION),
                ("evidence_polarity", PHP54_EVIDENCE_POLARITY),
                ("normalization_profile", PHP54_NORMALIZATION_PROFILE),
                ("receipt_status", PHP54_RECEIPT_STATUS),
            ):
                _exact_string(getattr(self, name), expected, label=f"PHP54UnsatCompoundEvidence.{name}")
            if type(self.components) is not tuple or len(self.components) != len(ROLE_ORDER):
                raise SATReceiptSchemaError("components must be the exact four-role tuple")
            if tuple(type(item) for item in self.components) != (PHP54PayloadIdentity,) * len(ROLE_ORDER):
                raise SATReceiptSchemaError("components must contain exact PHP54PayloadIdentity values")
            if tuple(item.role for item in self.components) != ROLE_ORDER:
                raise SATReceiptSchemaError("components must follow the exact internal role order")
            for item in self.components:
                item.__post_init__()
            if type(self.scope) is not PHP54Scope:
                raise SATReceiptSchemaError("scope must be exactly PHP54Scope")
            self.scope.__post_init__()
            if type(self.producer_provenance) is not PHP54ProducerProvenance:
                raise SATReceiptSchemaError("producer_provenance has the wrong exact type")
            self.producer_provenance.__post_init__()
            if type(self.required_validation_routes) is not tuple or self.required_validation_routes != REQUIRED_VALIDATION_ROUTES:
                raise SATReceiptSchemaError("required_validation_routes differ from the two fixed routes")
            _exact_false(
                self.raw_components_independently_authoritative,
                label="raw_components_independently_authoritative",
            )
            _exact_false(self.proofgraph_authorized, label="proofgraph_authorized")
            _exact_false(self.claim_established, label="claim_established")
        except SATReceiptSchemaError:
            raise
        except SATSchemaError as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "PHP54UnsatCompoundEvidence":
        try:
            require_exact_keys(value, cls._FIELDS, label="PHP54UnsatCompoundEvidence")
            raw_components = value["components"]
            if type(raw_components) is not list:
                raise SATReceiptSchemaError("components must be an array")
            routes = value["required_validation_routes"]
            if type(routes) is not list:
                raise SATReceiptSchemaError("required_validation_routes must be an array")
            return cls(
                components=tuple(PHP54PayloadIdentity.from_dict(item) for item in raw_components),
                scope=PHP54Scope.from_dict(value["scope"]),
                producer_provenance=PHP54ProducerProvenance.from_dict(value["producer_provenance"]),
                artifact_profile=value["artifact_profile"],
                conclusion=value["conclusion"],
                evidence_polarity=value["evidence_polarity"],
                normalization_profile=value["normalization_profile"],
                receipt_status=value["receipt_status"],
                required_validation_routes=tuple(routes),
                raw_components_independently_authoritative=value[
                    "raw_components_independently_authoritative"
                ],
                proofgraph_authorized=value["proofgraph_authorized"],
                claim_established=value["claim_established"],
                schema_version=value["schema_version"],
            )
        except SATReceiptSchemaError:
            raise
        except (KeyError, SATSchemaError, TypeError) as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "PHP54UnsatCompoundEvidence":
        try:
            return cls.from_dict(
                decode_canonical_object(
                    payload,
                    label="PHP54UnsatCompoundEvidence",
                    limits=_MANIFEST_LIMITS,
                )
            )
        except SATReceiptSchemaError:
            raise
        except SATSchemaError as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "artifact_profile": self.artifact_profile,
            "claim_established": self.claim_established,
            "components": [item.to_dict() for item in self.components],
            "conclusion": self.conclusion,
            "evidence_polarity": self.evidence_polarity,
            "normalization_profile": self.normalization_profile,
            "producer_provenance": self.producer_provenance.to_dict(),
            "proofgraph_authorized": self.proofgraph_authorized,
            "raw_components_independently_authoritative": self.raw_components_independently_authoritative,
            "receipt_status": self.receipt_status,
            "required_validation_routes": list(self.required_validation_routes),
            "schema_version": self.schema_version,
            "scope": self.scope.to_dict(),
        }

    def to_bytes(self) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(),
                label="PHP54UnsatCompoundEvidence",
                limits=_MANIFEST_LIMITS,
            )
        except SATSchemaError as exc:
            raise SATReceiptSchemaError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def exact_role_identity(role: str) -> PHP54PayloadIdentity:
    if type(role) is not str or role not in ROLE_SPECS:
        raise SATReceiptSchemaError("internal PHP54 role is unsupported")
    spec = ROLE_SPECS[role]
    return PHP54PayloadIdentity(
        role=role,
        payload_type=spec.payload_type,
        media_type=spec.media_type,
        profile=spec.profile,
        payload_digest=spec.payload_digest,
        byte_count=spec.byte_count,
    )


def canonical_php54_compound_evidence() -> PHP54UnsatCompoundEvidence:
    return PHP54UnsatCompoundEvidence(
        components=tuple(exact_role_identity(role) for role in ROLE_ORDER),
        scope=PHP54Scope(),
        producer_provenance=PHP54ProducerProvenance(),
    )


__all__ = [
    "CADICAL_LOCAL_BINARY_DIGEST",
    "C_VALIDATION_ROUTE",
    "LEAN_VALIDATION_ROUTE",
    "MAX_COMPOUND_MANIFEST_BYTES",
    "PHP54_COMPOUND_ARTIFACT_KIND",
    "PHP54_COMPOUND_PROFILE",
    "PHP54_FORMULA_DIGEST",
    "PHP54_NORMALIZED_LRAT_DIGEST",
    "PHP54PayloadIdentity",
    "PHP54ProducerProvenance",
    "PHP54RoleSpec",
    "PHP54_SCOPE_SCHEMA",
    "PHP54_SCOPE_TYPE",
    "PHP54Scope",
    "PHP54UnsatCompoundEvidence",
    "REQUIRED_VALIDATION_ROUTES",
    "ROLE_ORDER",
    "ROLE_SPECS",
    "canonical_php54_compound_evidence",
    "exact_role_identity",
]
