"""Authority-inert artifact codecs for structured spider proof discovery.

The worker boundary accepts arbitrary bounded blobs/files.  A retention
adapter records one free-form :class:`DiscoverySubmission` summary and exact
attachment digests; the discovery worker need not know this schema or decide
whether its thought is a lemma, construction, literature observation, or
counterexample.  Downstream adapters may produce typed candidate envelopes,
but even a syntactically complete ``Validated*Candidate`` is only a binding to
claimed validator-result digests.  This module neither verifies those results
nor grants ProofGraph authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph.canonical import sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_canonical_digest,
    require_exact_keys,
    require_schema_version,
    require_string,
)
from proofgraph_spiders.universal_frontier import NEGATIVE_VALIDATION_ROUTES

from .scopes import (
    ConstructiveFamilyScope,
    DiscoveryScope,
    ExactSingletonScope,
    HubZeroFiveArmScope,
    LiteratureSubregionScope,
    UniversalRootScope,
    discovery_scope_from_dict,
)


MAX_ARTIFACT_BYTES: Final[int] = 1024 * 1024
MAX_SUBMISSION_BODY_BYTES: Final[int] = 512 * 1024
MAX_STATEMENT_BYTES: Final[int] = 16 * 1024
MAX_ATTACHMENTS: Final[int] = 128

DISCOVERY_SUBMISSION_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.discovery-submission/1"
)
RESEARCH_STATEMENT_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.research-statement/1"
)
VALIDATED_FORMAL_LEMMA_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.validated-formal-lemma-candidate/1"
)
VALIDATED_CONSTRUCTION_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.validated-construction-candidate/1"
)
VALIDATED_COUNTEREXAMPLE_PROFILE: Final[str] = (
    "proofgraph.spiders.universal.validated-counterexample-compound-candidate/1"
)

UNTRUSTED_DISCOVERY_WORKER: Final[str] = "untrusted-discovery-worker"
UNCLASSIFIED_SUBMISSION: Final[str] = "unclassified-free-form-submission"
CANDIDATE_ONLY_STATE: Final[str] = (
    "validator-results-bound-candidate-only-not-policy-accepted"
)
NO_CLAIM_STATUS: Final[str] = "none"

FORMAL_LEMMA_VALIDATION_ROUTES: Final[tuple[str, ...]] = (
    "formal-syntax-and-scope-check-v1",
    "independent-proof-replay-v1",
    "lean-kernel-check-v1",
)
CONSTRUCTION_VALIDATION_ROUTES: Final[tuple[str, ...]] = (
    "construction-specialization-primary-v1",
    "construction-specialization-independent-v1",
    "lean-kernel-parametric-check-v1",
)
COUNTEREXAMPLE_VALIDATION_ROUTES: Final[tuple[str, ...]] = NEGATIVE_VALIDATION_ROUTES

ROOT_STATEMENT_TEXT: Final[str] = (
    "For every nondecreasing six-tuple of integer arm lengths "
    "2 <= a1 <= a2 <= a3 <= a4 <= a5 <= a6, the six-arm spider "
    "S(a1,a2,a3,a4,a5,a6) is graceful."
)
HUB_ZERO_STATEMENT_TEXT: Final[str] = (
    "For every nondecreasing five-tuple of integer arm lengths "
    "2 <= a1 <= a2 <= a3 <= a4 <= a5, the five-arm spider "
    "S(a1,a2,a3,a4,a5) has a graceful labeling whose hub has label 0."
)
SAFE_ZONE_ASSEMBLY_STATEMENT_TEXT: Final[str] = (
    "For every sorted six-arm spider whose arm lengths are at least two, there "
    "exists a safe-zone side, hub label, and ordered list of labels for the "
    "longest arm such that, for every graceful certificate of the residual "
    "sorted five-arm spider with hub label zero, transporting every residual "
    "label by x ↦ H+x when the hub is below the unused interval or x ↦ H−x "
    "when it is above, then appending the longest-arm labels in the established "
    "hub-first/contiguous-arm vertex order, yields a graceful certificate of "
    "the original six-arm spider."
)
HUB_ZERO_CONDITIONAL_REDUCTION_STATEMENT_TEXT: Final[str] = (
    "If every sorted five-arm spider whose arm lengths are at least two admits "
    "a graceful labeling with hub label zero, and the safe-zone assembly "
    "obligation holds, then every sorted six-arm spider whose arm lengths are "
    "at least two is graceful."
)

ROOT_STATEMENT_SEMANTIC_PROFILE: Final[str] = (
    "universal-six-nontrivial-arm-gracefulness-v1"
)
HUB_ZERO_STATEMENT_SEMANTIC_PROFILE: Final[str] = (
    "every-sorted-five-nontrivial-arm-spider-has-hub-zero-graceful-labeling-v1"
)
SAFE_ZONE_ASSEMBLY_SEMANTIC_PROFILE: Final[str] = (
    "safe-zone-assembly-obligation-for-sorted-six-nontrivial-arms-v1"
)
HUB_ZERO_CONDITIONAL_REDUCTION_SEMANTIC_PROFILE: Final[str] = (
    "hub-zero-five-arm-plus-safe-zone-implies-six-arm-root-v1"
)
CONSTRUCTIVE_FAMILY_STATEMENT_SEMANTIC_PROFILE: Final[str] = (
    "affine-offset-six-arm-family-gracefulness-v1"
)
EXACT_SINGLETON_GRACEFUL_SEMANTIC_PROFILE: Final[str] = (
    "exact-six-arm-singleton-graceful-v1"
)
EXACT_SINGLETON_NONGRACEFUL_SEMANTIC_PROFILE: Final[str] = (
    "exact-six-arm-singleton-nongraceful-v1"
)


def _exact(value: object, expected: object, *, label: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise GraphSchemaError(f"{label} must be exactly {expected!r}")


def _false(value: object, *, label: str) -> None:
    if type(value) is not bool or value:
        raise GraphSchemaError(f"{label} must be false")


def _true(value: object, *, label: str) -> None:
    if type(value) is not bool or not value:
        raise GraphSchemaError(f"{label} must be true")


def _bounded_text(value: object, *, label: str, maximum_bytes: int) -> str:
    result = require_string(value, label=label)
    if "\x00" in result or len(result.encode("utf-8")) > maximum_bytes:
        raise GraphSchemaError(f"{label} exceeds its text boundary")
    return result


def _digest_tuple(
    value: object,
    *,
    label: str,
    maximum: int = MAX_ATTACHMENTS,
    nonempty: bool = False,
) -> tuple[str, ...]:
    if type(value) is not tuple:
        raise GraphSchemaError(f"{label} must be an exact tuple")
    if (nonempty and not value) or len(value) > maximum:
        raise GraphSchemaError(f"{label} has an invalid entry count")
    result = tuple(
        require_canonical_digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if result != tuple(sorted(set(result))):
        raise GraphSchemaError(f"{label} must be sorted and unique")
    return result


def _digest_tuple_from_wire(
    value: object,
    *,
    label: str,
    maximum: int = MAX_ATTACHMENTS,
    nonempty: bool = False,
) -> tuple[str, ...]:
    if type(value) is not list:
        raise GraphSchemaError(f"{label} must be an array")
    return _digest_tuple(tuple(value), label=label, maximum=maximum, nonempty=nonempty)


def _artifact_bytes(value: Mapping[str, Any], *, label: str) -> bytes:
    payload = encode_canonical_object(value, label=label)
    if not 0 < len(payload) <= MAX_ARTIFACT_BYTES:
        raise GraphSchemaError(f"{label} payload is outside its byte boundary")
    return payload


def _decode(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_ARTIFACT_BYTES:
        raise GraphSchemaError(f"{label} payload is outside its byte boundary")
    return decode_canonical_object(payload, label=label)


def _scope_dict(scope: DiscoveryScope) -> dict[str, Any]:
    if type(scope) not in (
        UniversalRootScope,
        LiteratureSubregionScope,
        HubZeroFiveArmScope,
        ConstructiveFamilyScope,
        ExactSingletonScope,
    ):
        raise GraphSchemaError("candidate scope has an unsupported concrete type")
    return scope.to_dict()


@dataclass(frozen=True, slots=True)
class DiscoverySubmission:
    """An adapter-retained summary of arbitrary, permanently untrusted output."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "attachment_payload_digests",
            "authority",
            "body_media_type",
            "campaign_seed_digest",
            "classification",
            "confers_claim_status",
            "frontier_snapshot_digest",
            "producer_trust",
            "schema_version",
            "submission_body",
            "submission_profile",
            "target_scope_hint",
        }
    )

    campaign_seed_digest: str
    frontier_snapshot_digest: str
    submission_body: str
    attachment_payload_digests: tuple[str, ...] = ()
    target_scope_hint: DiscoveryScope | None = None
    submission_profile: str = DISCOVERY_SUBMISSION_PROFILE
    body_media_type: str = "text/markdown; charset=utf-8"
    producer_trust: str = UNTRUSTED_DISCOVERY_WORKER
    classification: str = UNCLASSIFIED_SUBMISSION
    authority: bool = False
    confers_claim_status: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="DiscoverySubmission.schema_version")
        _exact(self.submission_profile, DISCOVERY_SUBMISSION_PROFILE, label="DiscoverySubmission.submission_profile")
        require_canonical_digest(self.campaign_seed_digest, label="DiscoverySubmission.campaign_seed_digest")
        require_canonical_digest(self.frontier_snapshot_digest, label="DiscoverySubmission.frontier_snapshot_digest")
        _bounded_text(self.submission_body, label="DiscoverySubmission.submission_body", maximum_bytes=MAX_SUBMISSION_BODY_BYTES)
        _digest_tuple(self.attachment_payload_digests, label="DiscoverySubmission.attachment_payload_digests")
        if self.target_scope_hint is not None:
            _scope_dict(self.target_scope_hint)
        _exact(self.body_media_type, "text/markdown; charset=utf-8", label="DiscoverySubmission.body_media_type")
        _exact(self.producer_trust, UNTRUSTED_DISCOVERY_WORKER, label="DiscoverySubmission.producer_trust")
        _exact(self.classification, UNCLASSIFIED_SUBMISSION, label="DiscoverySubmission.classification")
        _false(self.authority, label="DiscoverySubmission.authority")
        _false(self.confers_claim_status, label="DiscoverySubmission.confers_claim_status")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DiscoverySubmission":
        require_exact_keys(value, cls._FIELDS, label="DiscoverySubmission")
        raw_scope = value["target_scope_hint"]
        return cls(
            campaign_seed_digest=value["campaign_seed_digest"],
            frontier_snapshot_digest=value["frontier_snapshot_digest"],
            submission_body=value["submission_body"],
            attachment_payload_digests=_digest_tuple_from_wire(
                value["attachment_payload_digests"],
                label="DiscoverySubmission.attachment_payload_digests",
            ),
            target_scope_hint=None if raw_scope is None else discovery_scope_from_dict(raw_scope),
            submission_profile=value["submission_profile"],
            body_media_type=value["body_media_type"],
            producer_trust=value["producer_trust"],
            classification=value["classification"],
            authority=value["authority"],
            confers_claim_status=value["confers_claim_status"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "DiscoverySubmission":
        return cls.from_dict(_decode(payload, label="DiscoverySubmission"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "attachment_payload_digests": list(self.attachment_payload_digests),
            "authority": self.authority,
            "body_media_type": self.body_media_type,
            "campaign_seed_digest": self.campaign_seed_digest,
            "classification": self.classification,
            "confers_claim_status": self.confers_claim_status,
            "frontier_snapshot_digest": self.frontier_snapshot_digest,
            "producer_trust": self.producer_trust,
            "schema_version": self.schema_version,
            "submission_body": self.submission_body,
            "submission_profile": self.submission_profile,
            "target_scope_hint": None if self.target_scope_hint is None else _scope_dict(self.target_scope_hint),
        }

    def to_bytes(self) -> bytes:
        return _artifact_bytes(self.to_dict(), label="DiscoverySubmission")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


_STATEMENT_KINDS: Final[frozenset[str]] = frozenset(
    {
        "constructive-family-graceful",
        "exact-singleton-graceful",
        "exact-singleton-nongraceful",
        "hub-zero-five-arm-auxiliary",
        "hub-zero-conditional-reduction",
        "safe-zone-assembly-obligation",
        "universal-root-graceful",
    }
)


def _family_statement(scope: ConstructiveFamilyScope) -> str:
    terms = tuple("n" if value == 0 else f"n+{value}" for value in scope.offsets)
    return (
        "For every integer n >= 2, the six-arm spider with sorted arm lengths "
        f"({','.join(terms)}) is graceful."
    )


def _singleton_statement(scope: ExactSingletonScope, *, graceful: bool) -> str:
    profile = ",".join(str(value) for value in scope.arm_lengths)
    outcome = "is graceful" if graceful else "is not graceful"
    return f"The exact six-arm spider S({profile}) {outcome}."


@dataclass(frozen=True, slots=True)
class ResearchStatement:
    """One exact source statement suitable for a non-authoritative Claim shell."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "confers_claim_status",
            "proposition",
            "schema_version",
            "semantic_profile",
            "statement_kind",
            "statement_profile",
            "target_scope",
        }
    )

    statement_kind: str
    target_scope: DiscoveryScope
    proposition: str
    semantic_profile: str
    statement_profile: str = RESEARCH_STATEMENT_PROFILE
    authority: bool = False
    confers_claim_status: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(self.schema_version, label="ResearchStatement.schema_version")
        _exact(self.statement_profile, RESEARCH_STATEMENT_PROFILE, label="ResearchStatement.statement_profile")
        if self.statement_kind not in _STATEMENT_KINDS:
            raise GraphSchemaError("ResearchStatement.statement_kind is unsupported")
        _scope_dict(self.target_scope)
        expected: tuple[type[Any], str, str]
        if self.statement_kind == "universal-root-graceful":
            expected = (
                UniversalRootScope,
                ROOT_STATEMENT_TEXT,
                ROOT_STATEMENT_SEMANTIC_PROFILE,
            )
        elif self.statement_kind == "hub-zero-five-arm-auxiliary":
            expected = (
                HubZeroFiveArmScope,
                HUB_ZERO_STATEMENT_TEXT,
                HUB_ZERO_STATEMENT_SEMANTIC_PROFILE,
            )
        elif self.statement_kind == "safe-zone-assembly-obligation":
            expected = (
                UniversalRootScope,
                SAFE_ZONE_ASSEMBLY_STATEMENT_TEXT,
                SAFE_ZONE_ASSEMBLY_SEMANTIC_PROFILE,
            )
        elif self.statement_kind == "hub-zero-conditional-reduction":
            expected = (
                UniversalRootScope,
                HUB_ZERO_CONDITIONAL_REDUCTION_STATEMENT_TEXT,
                HUB_ZERO_CONDITIONAL_REDUCTION_SEMANTIC_PROFILE,
            )
        elif self.statement_kind == "constructive-family-graceful":
            if type(self.target_scope) is not ConstructiveFamilyScope:
                raise GraphSchemaError("constructive statement has the wrong scope type")
            expected = (
                ConstructiveFamilyScope,
                _family_statement(self.target_scope),
                CONSTRUCTIVE_FAMILY_STATEMENT_SEMANTIC_PROFILE,
            )
        elif self.statement_kind == "exact-singleton-graceful":
            if type(self.target_scope) is not ExactSingletonScope:
                raise GraphSchemaError("singleton statement has the wrong scope type")
            expected = (
                ExactSingletonScope,
                _singleton_statement(self.target_scope, graceful=True),
                EXACT_SINGLETON_GRACEFUL_SEMANTIC_PROFILE,
            )
        else:
            if type(self.target_scope) is not ExactSingletonScope:
                raise GraphSchemaError("singleton statement has the wrong scope type")
            expected = (
                ExactSingletonScope,
                _singleton_statement(self.target_scope, graceful=False),
                EXACT_SINGLETON_NONGRACEFUL_SEMANTIC_PROFILE,
            )
        if type(self.target_scope) is not expected[0]:
            raise GraphSchemaError("ResearchStatement.statement_kind has the wrong scope type")
        _exact(self.proposition, expected[1], label="ResearchStatement.proposition")
        _exact(self.semantic_profile, expected[2], label="ResearchStatement.semantic_profile")
        _bounded_text(self.proposition, label="ResearchStatement.proposition", maximum_bytes=MAX_STATEMENT_BYTES)
        _false(self.authority, label="ResearchStatement.authority")
        _false(self.confers_claim_status, label="ResearchStatement.confers_claim_status")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ResearchStatement":
        require_exact_keys(value, cls._FIELDS, label="ResearchStatement")
        return cls(
            statement_kind=value["statement_kind"],
            target_scope=discovery_scope_from_dict(value["target_scope"]),
            proposition=value["proposition"],
            semantic_profile=value["semantic_profile"],
            statement_profile=value["statement_profile"],
            authority=value["authority"],
            confers_claim_status=value["confers_claim_status"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchStatement":
        return cls.from_dict(_decode(payload, label="ResearchStatement"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "confers_claim_status": self.confers_claim_status,
            "proposition": self.proposition,
            "schema_version": self.schema_version,
            "semantic_profile": self.semantic_profile,
            "statement_kind": self.statement_kind,
            "statement_profile": self.statement_profile,
            "target_scope": _scope_dict(self.target_scope),
        }

    def to_bytes(self) -> bytes:
        return _artifact_bytes(self.to_dict(), label="ResearchStatement")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def universal_root_statement() -> ResearchStatement:
    return ResearchStatement(
        "universal-root-graceful",
        UniversalRootScope(),
        ROOT_STATEMENT_TEXT,
        ROOT_STATEMENT_SEMANTIC_PROFILE,
    )


def hub_zero_five_arm_statement() -> ResearchStatement:
    return ResearchStatement(
        "hub-zero-five-arm-auxiliary",
        HubZeroFiveArmScope(),
        HUB_ZERO_STATEMENT_TEXT,
        HUB_ZERO_STATEMENT_SEMANTIC_PROFILE,
    )


def safe_zone_assembly_statement() -> ResearchStatement:
    return ResearchStatement(
        "safe-zone-assembly-obligation",
        UniversalRootScope(),
        SAFE_ZONE_ASSEMBLY_STATEMENT_TEXT,
        SAFE_ZONE_ASSEMBLY_SEMANTIC_PROFILE,
    )


def hub_zero_conditional_reduction_statement() -> ResearchStatement:
    return ResearchStatement(
        "hub-zero-conditional-reduction",
        UniversalRootScope(),
        HUB_ZERO_CONDITIONAL_REDUCTION_STATEMENT_TEXT,
        HUB_ZERO_CONDITIONAL_REDUCTION_SEMANTIC_PROFILE,
    )


def constructive_family_statement(scope: ConstructiveFamilyScope) -> ResearchStatement:
    if type(scope) is not ConstructiveFamilyScope:
        raise GraphSchemaError("constructive family statement requires its exact scope")
    return ResearchStatement(
        "constructive-family-graceful",
        scope,
        _family_statement(scope),
        CONSTRUCTIVE_FAMILY_STATEMENT_SEMANTIC_PROFILE,
    )


def exact_singleton_statement(scope: ExactSingletonScope, *, graceful: bool) -> ResearchStatement:
    if type(scope) is not ExactSingletonScope or type(graceful) is not bool:
        raise GraphSchemaError("exact singleton statement requires an exact scope and boolean polarity")
    kind = "exact-singleton-graceful" if graceful else "exact-singleton-nongraceful"
    semantic_profile = (
        EXACT_SINGLETON_GRACEFUL_SEMANTIC_PROFILE
        if graceful
        else EXACT_SINGLETON_NONGRACEFUL_SEMANTIC_PROFILE
    )
    return ResearchStatement(
        kind,
        scope,
        _singleton_statement(scope, graceful=graceful),
        semantic_profile,
    )


@dataclass(frozen=True, slots=True)
class ValidationBinding:
    """A claimed validator-result reference; not a validation result itself."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"result_digest", "route_profile", "validator_implementation_digest"}
    )

    route_profile: str
    result_digest: str
    validator_implementation_digest: str

    def __post_init__(self) -> None:
        require_string(self.route_profile, label="ValidationBinding.route_profile")
        require_canonical_digest(self.result_digest, label="ValidationBinding.result_digest")
        require_canonical_digest(self.validator_implementation_digest, label="ValidationBinding.validator_implementation_digest")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ValidationBinding":
        require_exact_keys(value, cls._FIELDS, label="ValidationBinding")
        return cls(**value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "result_digest": self.result_digest,
            "route_profile": self.route_profile,
            "validator_implementation_digest": self.validator_implementation_digest,
        }


def _validation_bindings(
    value: object,
    *,
    expected_routes: tuple[str, ...],
    label: str,
) -> tuple[ValidationBinding, ...]:
    if type(value) is not tuple or any(type(item) is not ValidationBinding for item in value):
        raise GraphSchemaError(f"{label} must be an exact ValidationBinding tuple")
    for item in value:
        item.__post_init__()
    if tuple(item.route_profile for item in value) != expected_routes:
        raise GraphSchemaError(f"{label} does not bind the exact required validation routes")
    result_digests = tuple(item.result_digest for item in value)
    if len(result_digests) != len(set(result_digests)):
        raise GraphSchemaError(f"{label} result digests must be unique")
    return value


def _bindings_from_wire(value: object, *, label: str) -> tuple[ValidationBinding, ...]:
    if type(value) is not list:
        raise GraphSchemaError(f"{label} must be an array")
    return tuple(ValidationBinding.from_dict(item) for item in value)


def _candidate_common(
    *,
    source_submission_digest: object,
    candidate_profile: object,
    expected_profile: str,
    candidate_state: object,
    schema_shape_is_not_validation: object,
    authority: object,
    confers_claim_status: object,
    claim_status: object,
    schema_version: object,
    label: str,
) -> None:
    require_schema_version(schema_version, label=f"{label}.schema_version")
    require_canonical_digest(source_submission_digest, label=f"{label}.source_submission_digest")
    _exact(candidate_profile, expected_profile, label=f"{label}.candidate_profile")
    _exact(candidate_state, CANDIDATE_ONLY_STATE, label=f"{label}.candidate_state")
    _true(schema_shape_is_not_validation, label=f"{label}.schema_shape_is_not_validation")
    _false(authority, label=f"{label}.authority")
    _false(confers_claim_status, label=f"{label}.confers_claim_status")
    _exact(claim_status, NO_CLAIM_STATUS, label=f"{label}.claim_status")


_CANDIDATE_COMMON_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authority",
        "candidate_profile",
        "candidate_state",
        "claim_status",
        "confers_claim_status",
        "schema_shape_is_not_validation",
        "schema_version",
        "source_submission_digest",
        "validation_bindings",
    }
)


@dataclass(frozen=True, slots=True)
class ValidatedFormalLemmaCandidate:
    """A formal lemma candidate bound to results but not accepted by policy."""

    _FIELDS: ClassVar[frozenset[str]] = _CANDIDATE_COMMON_FIELDS | frozenset(
        {"formal_proof_payload_digest", "statement"}
    )

    source_submission_digest: str
    statement: ResearchStatement
    formal_proof_payload_digest: str
    validation_bindings: tuple[ValidationBinding, ...]
    candidate_profile: str = VALIDATED_FORMAL_LEMMA_PROFILE
    candidate_state: str = CANDIDATE_ONLY_STATE
    schema_shape_is_not_validation: bool = True
    authority: bool = False
    confers_claim_status: bool = False
    claim_status: str = NO_CLAIM_STATUS
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _candidate_common(
            source_submission_digest=self.source_submission_digest,
            candidate_profile=self.candidate_profile,
            expected_profile=VALIDATED_FORMAL_LEMMA_PROFILE,
            candidate_state=self.candidate_state,
            schema_shape_is_not_validation=self.schema_shape_is_not_validation,
            authority=self.authority,
            confers_claim_status=self.confers_claim_status,
            claim_status=self.claim_status,
            schema_version=self.schema_version,
            label="ValidatedFormalLemmaCandidate",
        )
        if type(self.statement) is not ResearchStatement:
            raise GraphSchemaError("ValidatedFormalLemmaCandidate.statement has the wrong type")
        self.statement.__post_init__()
        require_canonical_digest(self.formal_proof_payload_digest, label="ValidatedFormalLemmaCandidate.formal_proof_payload_digest")
        _validation_bindings(self.validation_bindings, expected_routes=FORMAL_LEMMA_VALIDATION_ROUTES, label="ValidatedFormalLemmaCandidate.validation_bindings")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ValidatedFormalLemmaCandidate":
        require_exact_keys(value, cls._FIELDS, label="ValidatedFormalLemmaCandidate")
        return cls(
            source_submission_digest=value["source_submission_digest"],
            statement=ResearchStatement.from_dict(value["statement"]),
            formal_proof_payload_digest=value["formal_proof_payload_digest"],
            validation_bindings=_bindings_from_wire(value["validation_bindings"], label="ValidatedFormalLemmaCandidate.validation_bindings"),
            candidate_profile=value["candidate_profile"],
            candidate_state=value["candidate_state"],
            schema_shape_is_not_validation=value["schema_shape_is_not_validation"],
            authority=value["authority"],
            confers_claim_status=value["confers_claim_status"],
            claim_status=value["claim_status"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ValidatedFormalLemmaCandidate":
        return cls.from_dict(_decode(payload, label="ValidatedFormalLemmaCandidate"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "candidate_profile": self.candidate_profile,
            "candidate_state": self.candidate_state,
            "claim_status": self.claim_status,
            "confers_claim_status": self.confers_claim_status,
            "formal_proof_payload_digest": self.formal_proof_payload_digest,
            "schema_shape_is_not_validation": self.schema_shape_is_not_validation,
            "schema_version": self.schema_version,
            "source_submission_digest": self.source_submission_digest,
            "statement": self.statement.to_dict(),
            "validation_bindings": [item.to_dict() for item in self.validation_bindings],
        }

    def to_bytes(self) -> bytes:
        return _artifact_bytes(self.to_dict(), label="ValidatedFormalLemmaCandidate")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class ValidatedConstructionCandidate:
    """A family construction candidate bound to results but still inert."""

    _FIELDS: ClassVar[frozenset[str]] = _CANDIDATE_COMMON_FIELDS | frozenset(
        {"construction_payload_digest", "family_scope", "statement"}
    )

    source_submission_digest: str
    family_scope: ConstructiveFamilyScope
    statement: ResearchStatement
    construction_payload_digest: str
    validation_bindings: tuple[ValidationBinding, ...]
    candidate_profile: str = VALIDATED_CONSTRUCTION_PROFILE
    candidate_state: str = CANDIDATE_ONLY_STATE
    schema_shape_is_not_validation: bool = True
    authority: bool = False
    confers_claim_status: bool = False
    claim_status: str = NO_CLAIM_STATUS
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _candidate_common(
            source_submission_digest=self.source_submission_digest,
            candidate_profile=self.candidate_profile,
            expected_profile=VALIDATED_CONSTRUCTION_PROFILE,
            candidate_state=self.candidate_state,
            schema_shape_is_not_validation=self.schema_shape_is_not_validation,
            authority=self.authority,
            confers_claim_status=self.confers_claim_status,
            claim_status=self.claim_status,
            schema_version=self.schema_version,
            label="ValidatedConstructionCandidate",
        )
        if type(self.family_scope) is not ConstructiveFamilyScope:
            raise GraphSchemaError("ValidatedConstructionCandidate.family_scope has the wrong type")
        self.family_scope.__post_init__()
        if type(self.statement) is not ResearchStatement:
            raise GraphSchemaError("ValidatedConstructionCandidate.statement has the wrong type")
        self.statement.__post_init__()
        if self.statement != constructive_family_statement(self.family_scope):
            raise GraphSchemaError("ValidatedConstructionCandidate statement and family scope differ")
        require_canonical_digest(self.construction_payload_digest, label="ValidatedConstructionCandidate.construction_payload_digest")
        _validation_bindings(self.validation_bindings, expected_routes=CONSTRUCTION_VALIDATION_ROUTES, label="ValidatedConstructionCandidate.validation_bindings")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ValidatedConstructionCandidate":
        require_exact_keys(value, cls._FIELDS, label="ValidatedConstructionCandidate")
        return cls(
            source_submission_digest=value["source_submission_digest"],
            family_scope=ConstructiveFamilyScope.from_dict(value["family_scope"]),
            statement=ResearchStatement.from_dict(value["statement"]),
            construction_payload_digest=value["construction_payload_digest"],
            validation_bindings=_bindings_from_wire(value["validation_bindings"], label="ValidatedConstructionCandidate.validation_bindings"),
            candidate_profile=value["candidate_profile"],
            candidate_state=value["candidate_state"],
            schema_shape_is_not_validation=value["schema_shape_is_not_validation"],
            authority=value["authority"],
            confers_claim_status=value["confers_claim_status"],
            claim_status=value["claim_status"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ValidatedConstructionCandidate":
        return cls.from_dict(_decode(payload, label="ValidatedConstructionCandidate"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "candidate_profile": self.candidate_profile,
            "candidate_state": self.candidate_state,
            "claim_status": self.claim_status,
            "confers_claim_status": self.confers_claim_status,
            "construction_payload_digest": self.construction_payload_digest,
            "family_scope": self.family_scope.to_dict(),
            "schema_shape_is_not_validation": self.schema_shape_is_not_validation,
            "schema_version": self.schema_version,
            "source_submission_digest": self.source_submission_digest,
            "statement": self.statement.to_dict(),
            "validation_bindings": [item.to_dict() for item in self.validation_bindings],
        }

    def to_bytes(self) -> bytes:
        return _artifact_bytes(self.to_dict(), label="ValidatedConstructionCandidate")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class NegativeCompoundComponents:
    """Exact payload roles required before a singleton negative is reviewable."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"encoding_manifest", "formula", "graph", "instance", "normalized_lrat"}
    )

    instance: str
    graph: str
    encoding_manifest: str
    formula: str
    normalized_lrat: str

    def __post_init__(self) -> None:
        for name in ("instance", "graph", "encoding_manifest", "formula", "normalized_lrat"):
            require_canonical_digest(getattr(self, name), label=f"NegativeCompoundComponents.{name}")
        if len(set(self.to_digest_tuple())) != 5:
            raise GraphSchemaError("NegativeCompoundComponents payload digests must be distinct")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "NegativeCompoundComponents":
        require_exact_keys(value, cls._FIELDS, label="NegativeCompoundComponents")
        return cls(**value)

    def to_digest_tuple(self) -> tuple[str, ...]:
        return (self.instance, self.graph, self.encoding_manifest, self.formula, self.normalized_lrat)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "encoding_manifest": self.encoding_manifest,
            "formula": self.formula,
            "graph": self.graph,
            "instance": self.instance,
            "normalized_lrat": self.normalized_lrat,
        }


@dataclass(frozen=True, slots=True)
class ValidatedCounterexampleCompoundCandidate:
    """An exact negative compound bound to all future-required route results."""

    _FIELDS: ClassVar[frozenset[str]] = _CANDIDATE_COMMON_FIELDS | frozenset(
        {"components", "singleton_scope", "statement"}
    )

    source_submission_digest: str
    singleton_scope: ExactSingletonScope
    statement: ResearchStatement
    components: NegativeCompoundComponents
    validation_bindings: tuple[ValidationBinding, ...]
    candidate_profile: str = VALIDATED_COUNTEREXAMPLE_PROFILE
    candidate_state: str = CANDIDATE_ONLY_STATE
    schema_shape_is_not_validation: bool = True
    authority: bool = False
    confers_claim_status: bool = False
    claim_status: str = NO_CLAIM_STATUS
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _candidate_common(
            source_submission_digest=self.source_submission_digest,
            candidate_profile=self.candidate_profile,
            expected_profile=VALIDATED_COUNTEREXAMPLE_PROFILE,
            candidate_state=self.candidate_state,
            schema_shape_is_not_validation=self.schema_shape_is_not_validation,
            authority=self.authority,
            confers_claim_status=self.confers_claim_status,
            claim_status=self.claim_status,
            schema_version=self.schema_version,
            label="ValidatedCounterexampleCompoundCandidate",
        )
        if type(self.singleton_scope) is not ExactSingletonScope:
            raise GraphSchemaError("ValidatedCounterexampleCompoundCandidate.singleton_scope has the wrong type")
        self.singleton_scope.__post_init__()
        if type(self.statement) is not ResearchStatement:
            raise GraphSchemaError("ValidatedCounterexampleCompoundCandidate.statement has the wrong type")
        self.statement.__post_init__()
        if self.statement != exact_singleton_statement(self.singleton_scope, graceful=False):
            raise GraphSchemaError("ValidatedCounterexampleCompoundCandidate requires the exact negative singleton statement")
        if type(self.components) is not NegativeCompoundComponents:
            raise GraphSchemaError("ValidatedCounterexampleCompoundCandidate.components has the wrong type")
        self.components.__post_init__()
        if self.components.instance != self.singleton_scope.instance_payload_digest:
            raise GraphSchemaError("counterexample instance component differs from singleton scope")
        _validation_bindings(self.validation_bindings, expected_routes=COUNTEREXAMPLE_VALIDATION_ROUTES, label="ValidatedCounterexampleCompoundCandidate.validation_bindings")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ValidatedCounterexampleCompoundCandidate":
        require_exact_keys(value, cls._FIELDS, label="ValidatedCounterexampleCompoundCandidate")
        return cls(
            source_submission_digest=value["source_submission_digest"],
            singleton_scope=ExactSingletonScope.from_dict(value["singleton_scope"]),
            statement=ResearchStatement.from_dict(value["statement"]),
            components=NegativeCompoundComponents.from_dict(value["components"]),
            validation_bindings=_bindings_from_wire(value["validation_bindings"], label="ValidatedCounterexampleCompoundCandidate.validation_bindings"),
            candidate_profile=value["candidate_profile"],
            candidate_state=value["candidate_state"],
            schema_shape_is_not_validation=value["schema_shape_is_not_validation"],
            authority=value["authority"],
            confers_claim_status=value["confers_claim_status"],
            claim_status=value["claim_status"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ValidatedCounterexampleCompoundCandidate":
        return cls.from_dict(_decode(payload, label="ValidatedCounterexampleCompoundCandidate"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "candidate_profile": self.candidate_profile,
            "candidate_state": self.candidate_state,
            "claim_status": self.claim_status,
            "components": self.components.to_dict(),
            "confers_claim_status": self.confers_claim_status,
            "schema_shape_is_not_validation": self.schema_shape_is_not_validation,
            "schema_version": self.schema_version,
            "singleton_scope": self.singleton_scope.to_dict(),
            "source_submission_digest": self.source_submission_digest,
            "statement": self.statement.to_dict(),
            "validation_bindings": [item.to_dict() for item in self.validation_bindings],
        }

    def to_bytes(self) -> bytes:
        return _artifact_bytes(self.to_dict(), label="ValidatedCounterexampleCompoundCandidate")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "CANDIDATE_ONLY_STATE",
    "CONSTRUCTION_VALIDATION_ROUTES",
    "COUNTEREXAMPLE_VALIDATION_ROUTES",
    "DISCOVERY_SUBMISSION_PROFILE",
    "DiscoverySubmission",
    "EXACT_SINGLETON_GRACEFUL_SEMANTIC_PROFILE",
    "EXACT_SINGLETON_NONGRACEFUL_SEMANTIC_PROFILE",
    "FORMAL_LEMMA_VALIDATION_ROUTES",
    "HUB_ZERO_CONDITIONAL_REDUCTION_SEMANTIC_PROFILE",
    "HUB_ZERO_CONDITIONAL_REDUCTION_STATEMENT_TEXT",
    "HUB_ZERO_STATEMENT_SEMANTIC_PROFILE",
    "HUB_ZERO_STATEMENT_TEXT",
    "MAX_ARTIFACT_BYTES",
    "NegativeCompoundComponents",
    "RESEARCH_STATEMENT_PROFILE",
    "ROOT_STATEMENT_SEMANTIC_PROFILE",
    "ROOT_STATEMENT_TEXT",
    "ResearchStatement",
    "SAFE_ZONE_ASSEMBLY_SEMANTIC_PROFILE",
    "SAFE_ZONE_ASSEMBLY_STATEMENT_TEXT",
    "UNCLASSIFIED_SUBMISSION",
    "UNTRUSTED_DISCOVERY_WORKER",
    "VALIDATED_CONSTRUCTION_PROFILE",
    "VALIDATED_COUNTEREXAMPLE_PROFILE",
    "VALIDATED_FORMAL_LEMMA_PROFILE",
    "ValidatedConstructionCandidate",
    "ValidatedCounterexampleCompoundCandidate",
    "ValidatedFormalLemmaCandidate",
    "ValidationBinding",
    "constructive_family_statement",
    "exact_singleton_statement",
    "hub_zero_five_arm_statement",
    "hub_zero_conditional_reduction_statement",
    "safe_zone_assembly_statement",
    "universal_root_statement",
]
