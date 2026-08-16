"""Authority-inert wire models for the exact ``S(2^6)`` SAT control.

These records bind one checked-in CaDiCaL result to the exact spider instance,
graph, CNF encoding, DIMACS bytes, SAT model, and decoded graceful labeling.
They are deliberately unregistered.  In particular, a valid record is only a
local positive control for one singleton instance; it cannot authorize
negative evidence, establish the universal spider conjecture, or close a
ProofGraph claim.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar

from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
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


SPIDER_POSITIVE_COMPOUND_PROFILE = (
    "six-arm-graceful-spider-exact-s2x6-positive-chain-v1"
)
SPIDER_POSITIVE_AUTHORITY_PROFILE = "unregistered-authority-inert-incubator-v1"
SPIDER_POSITIVE_CANDIDATE_CONCLUSION = (
    "exact-s2x6-cadical-sat-and-graceful-control-candidate-v1"
)
SPIDER_POSITIVE_LOCAL_CONCLUSION = (
    "locally-verified-exact-s2x6-sat-and-graceful-control-v1"
)
SPIDER_POSITIVE_EVIDENCE_POLARITY = "positive"
SPIDER_POSITIVE_AUTHORIZATION_CEILING = "exact-s2x6-only"
SPIDER_POSITIVE_SINGLETON_SCOPE = "exact-s2x6-singleton-positive-control-v1"

CADICAL_S2X6_PRODUCER_PROFILE = "cadical-3.0.1-strict-complete-model-v1"
CADICAL_S2X6_SOLVER_NAME = "CaDiCaL"
CADICAL_S2X6_SOLVER_VERSION = "3.0.1"
CADICAL_S2X6_SOURCE_COMMIT = "c60730422e758ef1cebe7aeddf2dda31c996bf04"
CADICAL_S2X6_BINARY_DIGEST = (
    "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb"
)
CADICAL_S2X6_EXIT_CODE = 10
CADICAL_S2X6_SEMANTIC_STATUS = "SATISFIABLE"

S2X6_ARM_LENGTHS = (2, 2, 2, 2, 2, 2)
S2X6_INSTANCE_DIGEST = (
    "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
)
S2X6_SOLVER_VERTEX_LABELS = (0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)
S2X6_RESULT_DIGEST = (
    "sha256:e931ee5848128b416be99f50a9f3f5fd861a5ad810b4253838643954030231e6"
)
S2X6_RESULT_BYTE_COUNT = 1488
S2X6_MANIFEST_DIGEST = (
    "sha256:860e8c25c5ca7de501c2dd8fa7413d83eef490b7ba54364353ba3f2db2f7af63"
)
S2X6_GRAPH_DIGEST = (
    "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
)
S2X6_ENCODING_DIGEST = (
    "sha256:10e1561cdca0e1a2ebf1612a6d24927cd705446b98cba2d211bc17979cd9b542"
)
S2X6_FORMULA_DIGEST = (
    "sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c"
)
S2X6_MODEL_DIGEST = (
    "sha256:ae3e4b88a92b3910dd5dc9dba52660d6cd0c1f576704f7394c0ed7d613106913"
)
S2X6_LABELING_DIGEST = (
    "sha256:16f0525e582c273c7c05813b0e5db1eef6a26e2eb856f696b105dde874f99df2"
)

ROLE_ORDER = (
    "instance",
    "graph",
    "encoding_manifest",
    "formula",
    "solver_result",
    "sat_model",
    "graceful_labeling",
)

MAX_SPIDER_POSITIVE_MANIFEST_BYTES = 64 * 1024
MAX_SPIDER_POSITIVE_INSTANCE_BYTES = 4 * 1024
MAX_SPIDER_POSITIVE_GRAPH_BYTES = 64 * 1024
MAX_SPIDER_POSITIVE_ENCODING_BYTES = 64 * 1024
MAX_SPIDER_POSITIVE_FORMULA_BYTES = 16 * 1024 * 1024
MAX_SPIDER_POSITIVE_RESULT_BYTES = 16 * 1024 * 1024
MAX_SPIDER_POSITIVE_MODEL_BYTES = 2 * 1024 * 1024
MAX_SPIDER_POSITIVE_LABELING_BYTES = 64 * 1024
MAX_SPIDER_POSITIVE_TOTAL_COMPONENT_BYTES = (
    MAX_SPIDER_POSITIVE_INSTANCE_BYTES
    + MAX_SPIDER_POSITIVE_GRAPH_BYTES
    + MAX_SPIDER_POSITIVE_ENCODING_BYTES
    + MAX_SPIDER_POSITIVE_FORMULA_BYTES
    + MAX_SPIDER_POSITIVE_RESULT_BYTES
    + MAX_SPIDER_POSITIVE_MODEL_BYTES
    + MAX_SPIDER_POSITIVE_LABELING_BYTES
)

_MANIFEST_JSON_LIMITS = CanonicalJSONLimits(
    max_payload_bytes=MAX_SPIDER_POSITIVE_MANIFEST_BYTES,
    max_depth=8,
    max_integer_digits=20,
)


@dataclass(frozen=True, slots=True)
class _RoleSpec:
    payload_type: str
    media_type: str
    profile: str
    maximum_bytes: int


ROLE_SPECS: Mapping[str, _RoleSpec] = MappingProxyType({
    "instance": _RoleSpec(
        payload_type="proofgraph.spiders/SixArmSpiderInstance@1-incubator",
        media_type="application/vnd.proofgraph.six-arm-spider-instance+json",
        profile="canonical-sorted-six-arm-spider-instance-v1",
        maximum_bytes=MAX_SPIDER_POSITIVE_INSTANCE_BYTES,
    ),
    "graph": _RoleSpec(
        payload_type="proofgraph.spiders/DeterministicSpiderGraph@1-incubator",
        media_type="application/vnd.proofgraph.simple-graph+json",
        profile="hub-zero-arms-contiguous-outward-graph-v1",
        maximum_bytes=MAX_SPIDER_POSITIVE_GRAPH_BYTES,
    ),
    "encoding_manifest": _RoleSpec(
        payload_type="proofgraph.spiders/GracefulSpiderCNFEncoding@1-incubator",
        media_type="application/vnd.proofgraph.graceful-spider-cnf-encoding+json",
        profile="graceful-spider-onehot-pairwise-v1",
        maximum_bytes=MAX_SPIDER_POSITIVE_ENCODING_BYTES,
    ),
    "formula": _RoleSpec(
        payload_type="proofgraph.sat/CanonicalDimacsCNF@1-incubator",
        media_type="text/x-dimacs; charset=us-ascii",
        profile="strict-dimacs-cnf-v1",
        maximum_bytes=MAX_SPIDER_POSITIVE_FORMULA_BYTES,
    ),
    "solver_result": _RoleSpec(
        payload_type="proofgraph.sat/CadicalCompetitionResult@1-incubator",
        media_type="text/x-cadical-result; charset=us-ascii",
        profile=CADICAL_S2X6_PRODUCER_PROFILE,
        maximum_bytes=MAX_SPIDER_POSITIVE_RESULT_BYTES,
    ),
    "sat_model": _RoleSpec(
        payload_type="proofgraph.sat/SATModelCertificate@1-incubator",
        media_type="application/vnd.proofgraph.sat-model+json",
        profile="variable-index-ascending-bitstring-v1",
        maximum_bytes=MAX_SPIDER_POSITIVE_MODEL_BYTES,
    ),
    "graceful_labeling": _RoleSpec(
        payload_type="proofgraph.spiders/GracefulLabelingCertificate@1-incubator",
        media_type="application/vnd.proofgraph.graceful-labeling+json",
        profile="vertex-index-ascending-label-sequence-v1",
        maximum_bytes=MAX_SPIDER_POSITIVE_LABELING_BYTES,
    ),
})


def _require_exact(value: object, expected: object, *, label: str) -> None:
    if type(value) is not type(expected) or value != expected:
        raise SATSchemaError(f"{label} is unsupported")


def _require_exact_int_tuple(
    value: object, expected: tuple[int, ...], *, label: str
) -> tuple[int, ...]:
    if (
        type(value) is not tuple
        or len(value) != len(expected)
        or any(type(item) is not int for item in value)
        or any(item != expected_item for item, expected_item in zip(value, expected))
    ):
        raise SATSchemaError(f"{label} is unsupported")
    return value


@dataclass(frozen=True, slots=True)
class SpiderPositivePayloadIdentity:
    """Exact role, type, profile, digest, and size for one bound payload."""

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
            raise SATSchemaError("SpiderPositivePayloadIdentity.role is unsupported")
        spec = ROLE_SPECS[self.role]
        for field_name in ("payload_type", "media_type", "profile"):
            _require_exact(
                getattr(self, field_name),
                getattr(spec, field_name),
                label=f"SpiderPositivePayloadIdentity.{field_name}",
            )
        require_digest(
            self.payload_digest,
            label="SpiderPositivePayloadIdentity.payload_digest",
        )
        require_exact_int(
            self.byte_count,
            label="SpiderPositivePayloadIdentity.byte_count",
            minimum=1,
            maximum=spec.maximum_bytes,
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderPositivePayloadIdentity":
        require_exact_keys(value, cls._FIELDS, label="SpiderPositivePayloadIdentity")
        role = value["role"]
        if type(role) is not str or role not in ROLE_SPECS:
            raise SATSchemaError("SpiderPositivePayloadIdentity.role is unsupported")
        return cls(
            role=role,
            payload_type=value["payload_type"],
            media_type=value["media_type"],
            profile=value["profile"],
            payload_digest=require_digest(
                value["payload_digest"],
                label="SpiderPositivePayloadIdentity.payload_digest",
            ),
            byte_count=require_exact_int(
                value["byte_count"],
                label="SpiderPositivePayloadIdentity.byte_count",
                minimum=1,
                maximum=ROLE_SPECS[role].maximum_bytes,
            ),
        )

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
class ExactS2X6SingletonScope:
    """The only scope this positive control is permitted to describe."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"arm_lengths", "cardinality", "instance_payload_digest", "scope_profile"}
    )

    instance_payload_digest: str = S2X6_INSTANCE_DIGEST
    arm_lengths: tuple[int, ...] = S2X6_ARM_LENGTHS
    scope_profile: str = SPIDER_POSITIVE_SINGLETON_SCOPE
    cardinality: int = 1

    def __post_init__(self) -> None:
        _require_exact(
            self.scope_profile,
            SPIDER_POSITIVE_SINGLETON_SCOPE,
            label="ExactS2X6SingletonScope.scope_profile",
        )
        _require_exact(
            self.cardinality,
            1,
            label="ExactS2X6SingletonScope.cardinality",
        )
        _require_exact_int_tuple(
            self.arm_lengths,
            S2X6_ARM_LENGTHS,
            label="ExactS2X6SingletonScope.arm_lengths",
        )
        require_digest(
            self.instance_payload_digest,
            label="ExactS2X6SingletonScope.instance_payload_digest",
        )
        _require_exact(
            self.instance_payload_digest,
            S2X6_INSTANCE_DIGEST,
            label="ExactS2X6SingletonScope.instance_payload_digest",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExactS2X6SingletonScope":
        require_exact_keys(value, cls._FIELDS, label="ExactS2X6SingletonScope")
        raw_arms = value["arm_lengths"]
        if type(raw_arms) is not list:
            raise SATSchemaError("ExactS2X6SingletonScope.arm_lengths must be an array")
        return cls(
            instance_payload_digest=require_digest(
                value["instance_payload_digest"],
                label="ExactS2X6SingletonScope.instance_payload_digest",
            ),
            arm_lengths=tuple(raw_arms),
            scope_profile=value["scope_profile"],
            cardinality=value["cardinality"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_lengths": list(self.arm_lengths),
            "cardinality": self.cardinality,
            "instance_payload_digest": self.instance_payload_digest,
            "scope_profile": self.scope_profile,
        }


@dataclass(frozen=True, slots=True)
class CadicalS2X6SolverIdentity:
    """Pinned producer identity and positive semantic exit, not a receipt."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "exit_code",
            "producer_profile",
            "semantic_status",
            "solver_binary_payload_digest",
            "solver_name",
            "solver_source_commit",
            "solver_version",
        }
    )

    producer_profile: str = CADICAL_S2X6_PRODUCER_PROFILE
    solver_name: str = CADICAL_S2X6_SOLVER_NAME
    solver_version: str = CADICAL_S2X6_SOLVER_VERSION
    solver_source_commit: str = CADICAL_S2X6_SOURCE_COMMIT
    solver_binary_payload_digest: str = CADICAL_S2X6_BINARY_DIGEST
    exit_code: int = CADICAL_S2X6_EXIT_CODE
    semantic_status: str = CADICAL_S2X6_SEMANTIC_STATUS

    def __post_init__(self) -> None:
        constants = {
            "producer_profile": CADICAL_S2X6_PRODUCER_PROFILE,
            "solver_name": CADICAL_S2X6_SOLVER_NAME,
            "solver_version": CADICAL_S2X6_SOLVER_VERSION,
            "solver_source_commit": CADICAL_S2X6_SOURCE_COMMIT,
            "solver_binary_payload_digest": CADICAL_S2X6_BINARY_DIGEST,
            "exit_code": CADICAL_S2X6_EXIT_CODE,
            "semantic_status": CADICAL_S2X6_SEMANTIC_STATUS,
        }
        require_digest(
            self.solver_binary_payload_digest,
            label="CadicalS2X6SolverIdentity.solver_binary_payload_digest",
        )
        for field_name, expected in constants.items():
            _require_exact(
                getattr(self, field_name),
                expected,
                label=f"CadicalS2X6SolverIdentity.{field_name}",
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "CadicalS2X6SolverIdentity":
        require_exact_keys(value, cls._FIELDS, label="CadicalS2X6SolverIdentity")
        return cls(
            producer_profile=value["producer_profile"],
            solver_name=value["solver_name"],
            solver_version=value["solver_version"],
            solver_source_commit=value["solver_source_commit"],
            solver_binary_payload_digest=require_digest(
                value["solver_binary_payload_digest"],
                label="CadicalS2X6SolverIdentity.solver_binary_payload_digest",
            ),
            exit_code=value["exit_code"],
            semantic_status=value["semantic_status"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "exit_code": self.exit_code,
            "producer_profile": self.producer_profile,
            "semantic_status": self.semantic_status,
            "solver_binary_payload_digest": self.solver_binary_payload_digest,
            "solver_name": self.solver_name,
            "solver_source_commit": self.solver_source_commit,
            "solver_version": self.solver_version,
        }


@dataclass(frozen=True, slots=True)
class SpiderPositiveEvidenceManifest:
    """Canonical seven-link candidate for the exact positive control."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_profile",
            "authorization_ceiling",
            "candidate_conclusion",
            "components",
            "evidence_polarity",
            "manifest_profile",
            "negative_evidence_authorized",
            "proofgraph_authorized",
            "schema_version",
            "singleton_scope",
            "solver_identity",
            "universal_spider_claim_established",
        }
    )

    components: tuple[SpiderPositivePayloadIdentity, ...]
    singleton_scope: ExactS2X6SingletonScope = ExactS2X6SingletonScope()
    solver_identity: CadicalS2X6SolverIdentity = CadicalS2X6SolverIdentity()
    manifest_profile: str = SPIDER_POSITIVE_COMPOUND_PROFILE
    authority_profile: str = SPIDER_POSITIVE_AUTHORITY_PROFILE
    authorization_ceiling: str = SPIDER_POSITIVE_AUTHORIZATION_CEILING
    candidate_conclusion: str = SPIDER_POSITIVE_CANDIDATE_CONCLUSION
    evidence_polarity: str = SPIDER_POSITIVE_EVIDENCE_POLARITY
    negative_evidence_authorized: bool = False
    universal_spider_claim_established: bool = False
    proofgraph_authorized: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="SpiderPositiveEvidenceManifest.schema_version"
        )
        constants = {
            "manifest_profile": SPIDER_POSITIVE_COMPOUND_PROFILE,
            "authority_profile": SPIDER_POSITIVE_AUTHORITY_PROFILE,
            "authorization_ceiling": SPIDER_POSITIVE_AUTHORIZATION_CEILING,
            "candidate_conclusion": SPIDER_POSITIVE_CANDIDATE_CONCLUSION,
            "evidence_polarity": SPIDER_POSITIVE_EVIDENCE_POLARITY,
            "negative_evidence_authorized": False,
            "universal_spider_claim_established": False,
            "proofgraph_authorized": False,
        }
        for field_name, expected in constants.items():
            _require_exact(
                getattr(self, field_name),
                expected,
                label=f"SpiderPositiveEvidenceManifest.{field_name}",
            )
        if type(self.singleton_scope) is not ExactS2X6SingletonScope:
            raise SATSchemaError(
                "SpiderPositiveEvidenceManifest.singleton_scope has wrong type"
            )
        if type(self.solver_identity) is not CadicalS2X6SolverIdentity:
            raise SATSchemaError(
                "SpiderPositiveEvidenceManifest.solver_identity has wrong type"
            )
        self.singleton_scope.__post_init__()
        self.solver_identity.__post_init__()
        if type(self.components) is not tuple:
            raise SATSchemaError(
                "SpiderPositiveEvidenceManifest.components must be a tuple"
            )
        if len(self.components) != len(ROLE_ORDER):
            raise SATSchemaError(
                "SpiderPositiveEvidenceManifest must contain exactly seven components"
            )
        if any(
            type(component) is not SpiderPositivePayloadIdentity
            for component in self.components
        ):
            raise SATSchemaError(
                "SpiderPositiveEvidenceManifest components have wrong type"
            )
        total = 0
        for component in self.components:
            component.__post_init__()
            if component.byte_count > MAX_SPIDER_POSITIVE_TOTAL_COMPONENT_BYTES - total:
                raise SATSafetyLimitError(
                    "SpiderPositiveEvidenceManifest component byte total exceeds cap"
                )
            total += component.byte_count
        if tuple(component.role for component in self.components) != ROLE_ORDER:
            raise SATSchemaError(
                "SpiderPositiveEvidenceManifest components must exactly follow role order"
            )
        if (
            self.components[0].payload_digest
            != self.singleton_scope.instance_payload_digest
        ):
            raise SATSchemaError(
                "singleton scope must bind the exact instance component digest"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderPositiveEvidenceManifest":
        require_exact_keys(value, cls._FIELDS, label="SpiderPositiveEvidenceManifest")
        require_schema_version(
            value["schema_version"],
            label="SpiderPositiveEvidenceManifest.schema_version",
        )
        raw_components = value["components"]
        if type(raw_components) is not list:
            raise SATSchemaError(
                "SpiderPositiveEvidenceManifest.components must be an array"
            )
        return cls(
            components=tuple(
                SpiderPositivePayloadIdentity.from_dict(component)
                for component in raw_components
            ),
            singleton_scope=ExactS2X6SingletonScope.from_dict(
                value["singleton_scope"]
            ),
            solver_identity=CadicalS2X6SolverIdentity.from_dict(
                value["solver_identity"]
            ),
            manifest_profile=value["manifest_profile"],
            authority_profile=value["authority_profile"],
            authorization_ceiling=value["authorization_ceiling"],
            candidate_conclusion=value["candidate_conclusion"],
            evidence_polarity=value["evidence_polarity"],
            negative_evidence_authorized=value["negative_evidence_authorized"],
            universal_spider_claim_established=value[
                "universal_spider_claim_established"
            ],
            proofgraph_authorized=value["proofgraph_authorized"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderPositiveEvidenceManifest":
        return cls.from_dict(
            decode_canonical_object(
                payload,
                label="SpiderPositiveEvidenceManifest",
                limits=_MANIFEST_JSON_LIMITS,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_profile": self.authority_profile,
            "authorization_ceiling": self.authorization_ceiling,
            "candidate_conclusion": self.candidate_conclusion,
            "components": [component.to_dict() for component in self.components],
            "evidence_polarity": self.evidence_polarity,
            "manifest_profile": self.manifest_profile,
            "negative_evidence_authorized": self.negative_evidence_authorized,
            "proofgraph_authorized": self.proofgraph_authorized,
            "schema_version": self.schema_version,
            "singleton_scope": self.singleton_scope.to_dict(),
            "solver_identity": self.solver_identity.to_dict(),
            "universal_spider_claim_established": (
                self.universal_spider_claim_established
            ),
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(),
            label="SpiderPositiveEvidenceManifest",
            limits=_MANIFEST_JSON_LIMITS,
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class LocallyVerifiedS2X6PositiveFacts:
    """Checked local identities; never an artifact, receipt, or theorem."""

    manifest_payload_digest: str
    instance_payload_digest: str
    graph_payload_digest: str
    encoding_manifest_payload_digest: str
    formula_payload_digest: str
    solver_result_payload_digest: str
    sat_model_payload_digest: str
    graceful_labeling_payload_digest: str
    solver_binary_payload_digest: str
    vertex_labels: tuple[int, ...]
    local_conclusion: str = SPIDER_POSITIVE_LOCAL_CONCLUSION
    authorization_ceiling: str = SPIDER_POSITIVE_AUTHORIZATION_CEILING
    negative_evidence_authorized: bool = False
    universal_spider_claim_established: bool = False
    proofgraph_authorized: bool = False

    def __post_init__(self) -> None:
        for field_name in (
            "manifest_payload_digest",
            "instance_payload_digest",
            "graph_payload_digest",
            "encoding_manifest_payload_digest",
            "formula_payload_digest",
            "solver_result_payload_digest",
            "sat_model_payload_digest",
            "graceful_labeling_payload_digest",
            "solver_binary_payload_digest",
        ):
            require_digest(
                getattr(self, field_name),
                label=f"LocallyVerifiedS2X6PositiveFacts.{field_name}",
            )
        exact_digests = {
            "manifest_payload_digest": S2X6_MANIFEST_DIGEST,
            "instance_payload_digest": S2X6_INSTANCE_DIGEST,
            "graph_payload_digest": S2X6_GRAPH_DIGEST,
            "encoding_manifest_payload_digest": S2X6_ENCODING_DIGEST,
            "formula_payload_digest": S2X6_FORMULA_DIGEST,
            "solver_result_payload_digest": S2X6_RESULT_DIGEST,
            "sat_model_payload_digest": S2X6_MODEL_DIGEST,
            "graceful_labeling_payload_digest": S2X6_LABELING_DIGEST,
            "solver_binary_payload_digest": CADICAL_S2X6_BINARY_DIGEST,
        }
        for field_name, expected in exact_digests.items():
            _require_exact(
                getattr(self, field_name),
                expected,
                label=f"LocallyVerifiedS2X6PositiveFacts.{field_name}",
            )
        _require_exact_int_tuple(
            self.vertex_labels,
            S2X6_SOLVER_VERTEX_LABELS,
            label="LocallyVerifiedS2X6PositiveFacts.vertex_labels",
        )
        constants = {
            "local_conclusion": SPIDER_POSITIVE_LOCAL_CONCLUSION,
            "authorization_ceiling": SPIDER_POSITIVE_AUTHORIZATION_CEILING,
            "negative_evidence_authorized": False,
            "universal_spider_claim_established": False,
            "proofgraph_authorized": False,
        }
        for field_name, expected in constants.items():
            _require_exact(
                getattr(self, field_name),
                expected,
                label=f"LocallyVerifiedS2X6PositiveFacts.{field_name}",
            )


__all__ = [
    "CADICAL_S2X6_BINARY_DIGEST",
    "CADICAL_S2X6_EXIT_CODE",
    "CADICAL_S2X6_PRODUCER_PROFILE",
    "CADICAL_S2X6_SEMANTIC_STATUS",
    "CADICAL_S2X6_SOLVER_NAME",
    "CADICAL_S2X6_SOLVER_VERSION",
    "CADICAL_S2X6_SOURCE_COMMIT",
    "CadicalS2X6SolverIdentity",
    "ExactS2X6SingletonScope",
    "LocallyVerifiedS2X6PositiveFacts",
    "MAX_SPIDER_POSITIVE_MANIFEST_BYTES",
    "MAX_SPIDER_POSITIVE_TOTAL_COMPONENT_BYTES",
    "ROLE_ORDER",
    "ROLE_SPECS",
    "S2X6_ARM_LENGTHS",
    "S2X6_INSTANCE_DIGEST",
    "S2X6_RESULT_BYTE_COUNT",
    "S2X6_RESULT_DIGEST",
    "S2X6_SOLVER_VERTEX_LABELS",
    "SPIDER_POSITIVE_AUTHORIZATION_CEILING",
    "SPIDER_POSITIVE_AUTHORITY_PROFILE",
    "SPIDER_POSITIVE_CANDIDATE_CONCLUSION",
    "SPIDER_POSITIVE_COMPOUND_PROFILE",
    "SPIDER_POSITIVE_EVIDENCE_POLARITY",
    "SPIDER_POSITIVE_LOCAL_CONCLUSION",
    "SPIDER_POSITIVE_SINGLETON_SCOPE",
    "SpiderPositiveEvidenceManifest",
    "SpiderPositivePayloadIdentity",
]
