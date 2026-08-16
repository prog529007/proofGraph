"""Authority-inert wire models for compound graceful-spider UNSAT candidates.

The manifest in this module is deliberately not a ProofGraph artifact.  It
binds all byte inputs needed to *locally* check one exact spider CNF and one
strict LRAT trace, while recording the distinction between the provisional
universal family scope and the internal singleton-instance scope.  Nothing in
this module registers evidence, closes a claim, or grants negative authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar

from proofgraph_sat.dimacs import DIMACS_WIRE_PROFILE
from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
from proofgraph_sat.lrat_models import (
    LRAT_WIRE_PROFILE,
    MAX_LRAT_ACTIONS,
    MAX_LRAT_ADDITIONS,
    MAX_LRAT_CLAUSE_ID,
    MAX_LRAT_DELETIONS,
    MAX_LRAT_INITIAL_CLAUSES,
    MAX_LRAT_VARIABLES,
)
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


SPIDER_UNSAT_COMPOUND_PROFILE = (
    "six-arm-graceful-spider-compound-unsat-candidate-v1"
)
SPIDER_UNSAT_AUTHORITY_PROFILE = "unregistered-authority-inert-incubator-v1"
SPIDER_UNSAT_CANDIDATE_CONCLUSION = "exact-instance-cnf-unsat-candidate-v1"
SPIDER_UNSAT_LOCAL_CONCLUSION = "locally-verified-exact-instance-cnf-unsat-v1"
SPIDER_UNSAT_EVIDENCE_POLARITY = "negative"
SPIDER_UNSAT_ROOT_RELATION = (
    "singleton-counterexample-candidate-for-universal-refutation-v1"
)

ROOT_SCOPE_PROFILE = "all-sorted-six-nontrivial-arm-spiders-v1"
ROOT_STATEMENT_PROFILE = "every-instance-admits-a-graceful-labeling-v1"
ROOT_QUANTIFIER = "forall"
ROOT_ARM_ORDER = "nondecreasing"
SINGLETON_SCOPE_PROFILE = "one-canonical-six-arm-spider-instance-v1"
SINGLETON_QUANTIFIER = "exists"

INITIAL_CLAUSE_ID_PROFILE = "dimacs-line-order-one-based-v1"

ROLE_ORDER = (
    "instance",
    "graph",
    "encoding_manifest",
    "formula",
    "normalized_lrat",
)

MAX_SPIDER_UNSAT_MANIFEST_BYTES = 64 * 1024
MAX_SPIDER_UNSAT_INSTANCE_BYTES = 4 * 1024
MAX_SPIDER_UNSAT_GRAPH_BYTES = 64 * 1024
MAX_SPIDER_UNSAT_ENCODING_BYTES = 64 * 1024
MAX_SPIDER_UNSAT_FORMULA_BYTES = 16 * 1024 * 1024
MAX_SPIDER_UNSAT_PROOF_BYTES = 16 * 1024 * 1024
MAX_SPIDER_UNSAT_TOTAL_COMPONENT_BYTES = (
    MAX_SPIDER_UNSAT_INSTANCE_BYTES
    + MAX_SPIDER_UNSAT_GRAPH_BYTES
    + MAX_SPIDER_UNSAT_ENCODING_BYTES
    + MAX_SPIDER_UNSAT_FORMULA_BYTES
    + MAX_SPIDER_UNSAT_PROOF_BYTES
)

_MANIFEST_JSON_LIMITS = CanonicalJSONLimits(
    max_payload_bytes=MAX_SPIDER_UNSAT_MANIFEST_BYTES,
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
        maximum_bytes=MAX_SPIDER_UNSAT_INSTANCE_BYTES,
    ),
    "graph": _RoleSpec(
        payload_type="proofgraph.spiders/DeterministicSpiderGraph@1-incubator",
        media_type="application/vnd.proofgraph.simple-graph+json",
        profile="hub-zero-arms-contiguous-outward-graph-v1",
        maximum_bytes=MAX_SPIDER_UNSAT_GRAPH_BYTES,
    ),
    "encoding_manifest": _RoleSpec(
        payload_type="proofgraph.spiders/GracefulSpiderCNFEncoding@1-incubator",
        media_type="application/vnd.proofgraph.graceful-spider-cnf-encoding+json",
        profile="graceful-spider-onehot-pairwise-v1",
        maximum_bytes=MAX_SPIDER_UNSAT_ENCODING_BYTES,
    ),
    "formula": _RoleSpec(
        payload_type="proofgraph.sat/CanonicalDimacsCNF@1-incubator",
        media_type="text/x-dimacs; charset=us-ascii",
        profile=DIMACS_WIRE_PROFILE,
        maximum_bytes=MAX_SPIDER_UNSAT_FORMULA_BYTES,
    ),
    "normalized_lrat": _RoleSpec(
        payload_type="proofgraph.sat/LRATProofTrace@1-incubator",
        media_type="text/x-lrat; charset=us-ascii",
        profile=LRAT_WIRE_PROFILE,
        maximum_bytes=MAX_SPIDER_UNSAT_PROOF_BYTES,
    ),
})


def _require_exact_string(value: object, *, expected: str, label: str) -> str:
    if type(value) is not str or value != expected:
        raise SATSchemaError(f"{label} is unsupported")
    return value


@dataclass(frozen=True, slots=True)
class SpiderUnsatPayloadIdentity:
    """Exact role, type, wire profile, digest, and size for one input blob."""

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
            raise SATSchemaError("SpiderUnsatPayloadIdentity.role is unsupported")
        expected = ROLE_SPECS[self.role]
        _require_exact_string(
            self.payload_type,
            expected=expected.payload_type,
            label="SpiderUnsatPayloadIdentity.payload_type",
        )
        _require_exact_string(
            self.media_type,
            expected=expected.media_type,
            label="SpiderUnsatPayloadIdentity.media_type",
        )
        _require_exact_string(
            self.profile,
            expected=expected.profile,
            label="SpiderUnsatPayloadIdentity.profile",
        )
        require_digest(
            self.payload_digest,
            label="SpiderUnsatPayloadIdentity.payload_digest",
        )
        require_exact_int(
            self.byte_count,
            label="SpiderUnsatPayloadIdentity.byte_count",
            minimum=1,
            maximum=expected.maximum_bytes,
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderUnsatPayloadIdentity":
        require_exact_keys(value, cls._FIELDS, label="SpiderUnsatPayloadIdentity")
        role = value["role"]
        if type(role) is not str or role not in ROLE_SPECS:
            raise SATSchemaError("SpiderUnsatPayloadIdentity.role is unsupported")
        return cls(
            role=role,
            payload_type=value["payload_type"],
            media_type=value["media_type"],
            profile=value["profile"],
            payload_digest=require_digest(
                value["payload_digest"],
                label="SpiderUnsatPayloadIdentity.payload_digest",
            ),
            byte_count=require_exact_int(
                value["byte_count"],
                label="SpiderUnsatPayloadIdentity.byte_count",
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
class SpiderRootUniversalScope:
    """The provisional family scope; this is not a registered claim scope."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "arm_count",
            "arm_order",
            "minimum_arm_length",
            "quantifier",
            "scope_profile",
            "statement_profile",
        }
    )

    scope_profile: str = ROOT_SCOPE_PROFILE
    statement_profile: str = ROOT_STATEMENT_PROFILE
    quantifier: str = ROOT_QUANTIFIER
    arm_count: int = 6
    minimum_arm_length: int = 2
    arm_order: str = ROOT_ARM_ORDER

    def __post_init__(self) -> None:
        _require_exact_string(
            self.scope_profile,
            expected=ROOT_SCOPE_PROFILE,
            label="SpiderRootUniversalScope.scope_profile",
        )
        _require_exact_string(
            self.statement_profile,
            expected=ROOT_STATEMENT_PROFILE,
            label="SpiderRootUniversalScope.statement_profile",
        )
        _require_exact_string(
            self.quantifier,
            expected=ROOT_QUANTIFIER,
            label="SpiderRootUniversalScope.quantifier",
        )
        if type(self.arm_count) is not int or self.arm_count != 6:
            raise SATSchemaError("SpiderRootUniversalScope.arm_count must be exact integer 6")
        if type(self.minimum_arm_length) is not int or self.minimum_arm_length != 2:
            raise SATSchemaError(
                "SpiderRootUniversalScope.minimum_arm_length must be exact integer 2"
            )
        _require_exact_string(
            self.arm_order,
            expected=ROOT_ARM_ORDER,
            label="SpiderRootUniversalScope.arm_order",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderRootUniversalScope":
        require_exact_keys(value, cls._FIELDS, label="SpiderRootUniversalScope")
        return cls(
            scope_profile=value["scope_profile"],
            statement_profile=value["statement_profile"],
            quantifier=value["quantifier"],
            arm_count=value["arm_count"],
            minimum_arm_length=value["minimum_arm_length"],
            arm_order=value["arm_order"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "arm_count": self.arm_count,
            "arm_order": self.arm_order,
            "minimum_arm_length": self.minimum_arm_length,
            "quantifier": self.quantifier,
            "scope_profile": self.scope_profile,
            "statement_profile": self.statement_profile,
        }


@dataclass(frozen=True, slots=True)
class SpiderSingletonInstanceScope:
    """The only mathematical object whose exact CNF is checked."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"cardinality", "instance_payload_digest", "quantifier", "scope_profile"}
    )

    instance_payload_digest: str
    scope_profile: str = SINGLETON_SCOPE_PROFILE
    quantifier: str = SINGLETON_QUANTIFIER
    cardinality: int = 1

    def __post_init__(self) -> None:
        _require_exact_string(
            self.scope_profile,
            expected=SINGLETON_SCOPE_PROFILE,
            label="SpiderSingletonInstanceScope.scope_profile",
        )
        _require_exact_string(
            self.quantifier,
            expected=SINGLETON_QUANTIFIER,
            label="SpiderSingletonInstanceScope.quantifier",
        )
        if type(self.cardinality) is not int or self.cardinality != 1:
            raise SATSchemaError(
                "SpiderSingletonInstanceScope.cardinality must be exact integer 1"
            )
        require_digest(
            self.instance_payload_digest,
            label="SpiderSingletonInstanceScope.instance_payload_digest",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderSingletonInstanceScope":
        require_exact_keys(value, cls._FIELDS, label="SpiderSingletonInstanceScope")
        return cls(
            instance_payload_digest=require_digest(
                value["instance_payload_digest"],
                label="SpiderSingletonInstanceScope.instance_payload_digest",
            ),
            scope_profile=value["scope_profile"],
            quantifier=value["quantifier"],
            cardinality=value["cardinality"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "cardinality": self.cardinality,
            "instance_payload_digest": self.instance_payload_digest,
            "quantifier": self.quantifier,
            "scope_profile": self.scope_profile,
        }


@dataclass(frozen=True, slots=True)
class ClaimedLRATUnsatFacts:
    """Untrusted replay facts that both validators must independently derive."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "addition_count",
            "deletion_count",
            "final_empty_clause_id",
            "formula_clause_count",
            "formula_variable_count",
            "initial_clause_ids",
            "proof_step_count",
        }
    )

    formula_variable_count: int
    formula_clause_count: int
    proof_step_count: int
    addition_count: int
    deletion_count: int
    final_empty_clause_id: int
    initial_clause_ids: str = INITIAL_CLAUSE_ID_PROFILE

    def __post_init__(self) -> None:
        capped_fields = {
            "formula_variable_count": MAX_LRAT_VARIABLES,
            "formula_clause_count": MAX_LRAT_INITIAL_CLAUSES,
            "proof_step_count": MAX_LRAT_ACTIONS,
            "addition_count": MAX_LRAT_ADDITIONS,
            "deletion_count": MAX_LRAT_DELETIONS,
        }
        for field_name, maximum in capped_fields.items():
            require_exact_int(
                getattr(self, field_name),
                label=f"ClaimedLRATUnsatFacts.{field_name}",
                minimum=0,
                maximum=maximum,
            )
        require_exact_int(
            self.final_empty_clause_id,
            label="ClaimedLRATUnsatFacts.final_empty_clause_id",
            minimum=1,
            maximum=MAX_LRAT_CLAUSE_ID,
        )
        if self.proof_step_count != self.addition_count + self.deletion_count:
            raise SATSchemaError(
                "ClaimedLRATUnsatFacts proof steps must equal additions plus deletions"
            )
        if self.addition_count < 1:
            raise SATSchemaError("ClaimedLRATUnsatFacts requires an empty-clause addition")
        if self.final_empty_clause_id != self.formula_clause_count + self.addition_count:
            raise SATSchemaError(
                "ClaimedLRATUnsatFacts final id must follow dense addition ids"
            )
        _require_exact_string(
            self.initial_clause_ids,
            expected=INITIAL_CLAUSE_ID_PROFILE,
            label="ClaimedLRATUnsatFacts.initial_clause_ids",
        )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ClaimedLRATUnsatFacts":
        require_exact_keys(value, cls._FIELDS, label="ClaimedLRATUnsatFacts")
        return cls(
            formula_variable_count=value["formula_variable_count"],
            formula_clause_count=value["formula_clause_count"],
            proof_step_count=value["proof_step_count"],
            addition_count=value["addition_count"],
            deletion_count=value["deletion_count"],
            final_empty_clause_id=value["final_empty_clause_id"],
            initial_clause_ids=value["initial_clause_ids"],
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "addition_count": self.addition_count,
            "deletion_count": self.deletion_count,
            "final_empty_clause_id": self.final_empty_clause_id,
            "formula_clause_count": self.formula_clause_count,
            "formula_variable_count": self.formula_variable_count,
            "initial_clause_ids": self.initial_clause_ids,
            "proof_step_count": self.proof_step_count,
        }


@dataclass(frozen=True, slots=True)
class SpiderUnsatEvidenceManifest:
    """One unregistered compound candidate binding all five required blobs."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_profile",
            "candidate_conclusion",
            "claimed_lrat_facts",
            "components",
            "evidence_polarity",
            "manifest_profile",
            "proofgraph_authorized",
            "root_claim_established",
            "root_relation",
            "root_scope",
            "schema_version",
            "singleton_scope",
        }
    )

    components: tuple[SpiderUnsatPayloadIdentity, ...]
    singleton_scope: SpiderSingletonInstanceScope
    claimed_lrat_facts: ClaimedLRATUnsatFacts
    root_scope: SpiderRootUniversalScope = SpiderRootUniversalScope()
    manifest_profile: str = SPIDER_UNSAT_COMPOUND_PROFILE
    authority_profile: str = SPIDER_UNSAT_AUTHORITY_PROFILE
    candidate_conclusion: str = SPIDER_UNSAT_CANDIDATE_CONCLUSION
    evidence_polarity: str = SPIDER_UNSAT_EVIDENCE_POLARITY
    root_relation: str = SPIDER_UNSAT_ROOT_RELATION
    proofgraph_authorized: bool = False
    root_claim_established: bool = False
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="SpiderUnsatEvidenceManifest.schema_version"
        )
        constants = {
            "manifest_profile": SPIDER_UNSAT_COMPOUND_PROFILE,
            "authority_profile": SPIDER_UNSAT_AUTHORITY_PROFILE,
            "candidate_conclusion": SPIDER_UNSAT_CANDIDATE_CONCLUSION,
            "evidence_polarity": SPIDER_UNSAT_EVIDENCE_POLARITY,
            "root_relation": SPIDER_UNSAT_ROOT_RELATION,
        }
        for field_name, expected in constants.items():
            _require_exact_string(
                getattr(self, field_name),
                expected=expected,
                label=f"SpiderUnsatEvidenceManifest.{field_name}",
            )
        if type(self.proofgraph_authorized) is not bool or self.proofgraph_authorized:
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest.proofgraph_authorized must be false"
            )
        if type(self.root_claim_established) is not bool or self.root_claim_established:
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest.root_claim_established must be false"
            )
        if type(self.root_scope) is not SpiderRootUniversalScope:
            raise SATSchemaError("SpiderUnsatEvidenceManifest.root_scope has wrong type")
        if type(self.singleton_scope) is not SpiderSingletonInstanceScope:
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest.singleton_scope has wrong type"
            )
        if type(self.claimed_lrat_facts) is not ClaimedLRATUnsatFacts:
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest.claimed_lrat_facts has wrong type"
            )
        self.root_scope.__post_init__()
        self.singleton_scope.__post_init__()
        self.claimed_lrat_facts.__post_init__()
        if type(self.components) is not tuple:
            raise SATSchemaError("SpiderUnsatEvidenceManifest.components must be a tuple")
        if len(self.components) != len(ROLE_ORDER):
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest must contain exactly five components"
            )
        if any(type(component) is not SpiderUnsatPayloadIdentity for component in self.components):
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest components have wrong type"
            )
        for component in self.components:
            component.__post_init__()
        roles = tuple(component.role for component in self.components)
        if roles != ROLE_ORDER:
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest components must exactly follow role order"
            )
        total = 0
        for component in self.components:
            if component.byte_count > MAX_SPIDER_UNSAT_TOTAL_COMPONENT_BYTES - total:
                raise SATSafetyLimitError(
                    "SpiderUnsatEvidenceManifest component byte total exceeds cap"
                )
            total += component.byte_count
        instance_identity = self.components[0]
        if (
            self.singleton_scope.instance_payload_digest
            != instance_identity.payload_digest
        ):
            raise SATSchemaError(
                "singleton scope must bind the exact instance component digest"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderUnsatEvidenceManifest":
        require_exact_keys(value, cls._FIELDS, label="SpiderUnsatEvidenceManifest")
        require_schema_version(
            value["schema_version"],
            label="SpiderUnsatEvidenceManifest.schema_version",
        )
        raw_components = value["components"]
        if type(raw_components) is not list:
            raise SATSchemaError(
                "SpiderUnsatEvidenceManifest.components must be an array"
            )
        return cls(
            components=tuple(
                SpiderUnsatPayloadIdentity.from_dict(component)
                for component in raw_components
            ),
            singleton_scope=SpiderSingletonInstanceScope.from_dict(
                value["singleton_scope"]
            ),
            claimed_lrat_facts=ClaimedLRATUnsatFacts.from_dict(
                value["claimed_lrat_facts"]
            ),
            root_scope=SpiderRootUniversalScope.from_dict(value["root_scope"]),
            manifest_profile=value["manifest_profile"],
            authority_profile=value["authority_profile"],
            candidate_conclusion=value["candidate_conclusion"],
            evidence_polarity=value["evidence_polarity"],
            root_relation=value["root_relation"],
            proofgraph_authorized=value["proofgraph_authorized"],
            root_claim_established=value["root_claim_established"],
            schema_version=value["schema_version"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderUnsatEvidenceManifest":
        value = decode_canonical_object(
            payload,
            label="SpiderUnsatEvidenceManifest",
            limits=_MANIFEST_JSON_LIMITS,
        )
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_profile": self.authority_profile,
            "candidate_conclusion": self.candidate_conclusion,
            "claimed_lrat_facts": self.claimed_lrat_facts.to_dict(),
            "components": [component.to_dict() for component in self.components],
            "evidence_polarity": self.evidence_polarity,
            "manifest_profile": self.manifest_profile,
            "proofgraph_authorized": self.proofgraph_authorized,
            "root_claim_established": self.root_claim_established,
            "root_relation": self.root_relation,
            "root_scope": self.root_scope.to_dict(),
            "schema_version": self.schema_version,
            "singleton_scope": self.singleton_scope.to_dict(),
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(),
            label="SpiderUnsatEvidenceManifest",
            limits=_MANIFEST_JSON_LIMITS,
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class LocallyVerifiedSpiderCNFUnsatFacts:
    """Facts returned after one local replay; never ProofGraph authority."""

    manifest_payload_digest: str
    instance_payload_digest: str
    graph_payload_digest: str
    encoding_manifest_payload_digest: str
    formula_payload_digest: str
    proof_payload_digest: str
    formula_variable_count: int
    formula_clause_count: int
    proof_step_count: int
    addition_count: int
    deletion_count: int
    final_empty_clause_id: int
    local_conclusion: str = SPIDER_UNSAT_LOCAL_CONCLUSION
    proofgraph_authorized: bool = False
    root_claim_established: bool = False

    def __post_init__(self) -> None:
        for field_name in (
            "manifest_payload_digest",
            "instance_payload_digest",
            "graph_payload_digest",
            "encoding_manifest_payload_digest",
            "formula_payload_digest",
            "proof_payload_digest",
        ):
            require_digest(
                getattr(self, field_name),
                label=f"LocallyVerifiedSpiderCNFUnsatFacts.{field_name}",
            )
        capped_fields = {
            "formula_variable_count": MAX_LRAT_VARIABLES,
            "formula_clause_count": MAX_LRAT_INITIAL_CLAUSES,
            "proof_step_count": MAX_LRAT_ACTIONS,
            "addition_count": MAX_LRAT_ADDITIONS,
            "deletion_count": MAX_LRAT_DELETIONS,
            "final_empty_clause_id": MAX_LRAT_CLAUSE_ID,
        }
        for field_name, maximum in capped_fields.items():
            require_exact_int(
                getattr(self, field_name),
                label=f"LocallyVerifiedSpiderCNFUnsatFacts.{field_name}",
                minimum=1 if field_name == "final_empty_clause_id" else 0,
                maximum=maximum,
            )
        if self.addition_count < 1:
            raise SATSchemaError(
                "LocallyVerifiedSpiderCNFUnsatFacts requires an addition"
            )
        if self.proof_step_count != self.addition_count + self.deletion_count:
            raise SATSchemaError(
                "LocallyVerifiedSpiderCNFUnsatFacts step accounting is inconsistent"
            )
        if self.final_empty_clause_id != self.formula_clause_count + self.addition_count:
            raise SATSchemaError(
                "LocallyVerifiedSpiderCNFUnsatFacts final id is not dense"
            )
        _require_exact_string(
            self.local_conclusion,
            expected=SPIDER_UNSAT_LOCAL_CONCLUSION,
            label="LocallyVerifiedSpiderCNFUnsatFacts.local_conclusion",
        )
        if type(self.proofgraph_authorized) is not bool or self.proofgraph_authorized:
            raise SATSchemaError(
                "LocallyVerifiedSpiderCNFUnsatFacts.proofgraph_authorized must be false"
            )
        if type(self.root_claim_established) is not bool or self.root_claim_established:
            raise SATSchemaError(
                "LocallyVerifiedSpiderCNFUnsatFacts.root_claim_established must be false"
            )


__all__ = [
    "ClaimedLRATUnsatFacts",
    "INITIAL_CLAUSE_ID_PROFILE",
    "LocallyVerifiedSpiderCNFUnsatFacts",
    "MAX_SPIDER_UNSAT_ENCODING_BYTES",
    "MAX_SPIDER_UNSAT_FORMULA_BYTES",
    "MAX_SPIDER_UNSAT_GRAPH_BYTES",
    "MAX_SPIDER_UNSAT_INSTANCE_BYTES",
    "MAX_SPIDER_UNSAT_MANIFEST_BYTES",
    "MAX_SPIDER_UNSAT_PROOF_BYTES",
    "MAX_SPIDER_UNSAT_TOTAL_COMPONENT_BYTES",
    "ROLE_ORDER",
    "ROLE_SPECS",
    "ROOT_ARM_ORDER",
    "ROOT_QUANTIFIER",
    "ROOT_SCOPE_PROFILE",
    "ROOT_STATEMENT_PROFILE",
    "SINGLETON_QUANTIFIER",
    "SINGLETON_SCOPE_PROFILE",
    "SPIDER_UNSAT_AUTHORITY_PROFILE",
    "SPIDER_UNSAT_CANDIDATE_CONCLUSION",
    "SPIDER_UNSAT_COMPOUND_PROFILE",
    "SPIDER_UNSAT_EVIDENCE_POLARITY",
    "SPIDER_UNSAT_LOCAL_CONCLUSION",
    "SPIDER_UNSAT_ROOT_RELATION",
    "SpiderRootUniversalScope",
    "SpiderSingletonInstanceScope",
    "SpiderUnsatEvidenceManifest",
    "SpiderUnsatPayloadIdentity",
]
