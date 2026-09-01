"""Generation-separated claim closure over production-verifier evidence.

This module is additive.  It does not widen :mod:`proofgraph.closure`, and its
records are deliberately rejected by the historical repository's exact-type
gates.  Semantic ``ValidationRecord``, ``AuditRecord``, and
``ReproductionRecord`` values are retained for compatibility, but none is
authoritative here without either its live factory-issued V3/V4 execution
snapshot or a distinct externally journaled, fully re-reviewed durable
snapshot, plus a historically resolvable verifier authority chain.

Reproduction V3 currently uses the historical ``ClosureRouteSubject`` as its
semantic carrier.  ``ClosureRouteSubjectV2`` therefore commits to the digest of
one deterministic carrier projection.  The carrier is never a V1 closure or a
generation bridge: all closure records, child references, recursion, and claim
status decisions in this module use exact generation-three closure types only.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
import re
from types import MappingProxyType
from typing import ClassVar, TypeVar

from .bundle import VerifiedReproductionBundle, verify_reproduction_bundle
from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import ClosureError, PolicyError
from .graph import ClaimGraph, DependencyClosure
from .models import (
    AcceptancePolicy,
    Artifact,
    AuditRecord,
    Claim,
    ClaimStatus,
    ClosureRouteSubject,
    EvidenceEdge,
    ProblemManifest,
    ReproducerEntry,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    StrictModel,
    TrustClassification,
    ValidationRecord,
    ValidatorEntry,
    ValidatorRegistry,
)
from .policy import (
    PolicyResolver,
    require_lean_artifact_verifier_output,
    required_reproduction_levels,
    resolve_required_validators,
)
from .reproduction_v2 import BundleCommandV2
from .reproduction_v3 import (
    REPRODUCTION_V3_COMMAND_PROVENANCE_KEY,
    REPRODUCTION_V3_GENERATION,
    ReproductionExecutionRecordV4,
    ReproductionExecutionSnapshotV4,
    require_reproduction_v3_eligible,
)
from .verification_authority import (
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierAuthorityResolverV2,
    VerifierOperatingSystem,
)
from .verification_execution_v2 import (
    AuditExecutionRecordV2,
    AuditExecutionSnapshotV2,
    ValidationExecutionSnapshotV2,
    ValidatorExecutionRecordV2,
)
from .verification_execution_archive_v2 import (
    DurableAuditExecutionSnapshotV2,
    DurableReproductionExecutionSnapshotV4,
    DurableValidationExecutionSnapshotV2,
    require_durable_reproduction_v3_eligible,
)


CLOSURE_V2_GENERATION = "proofgraph.closure/3"
CLOSURE_RECORD_V2_TYPE = "proofgraph.closure-record/3"
CLOSURE_ROUTE_SUBJECT_V2_TYPE = "proofgraph.closure-route-subject/3"
CLOSURE_EVIDENCE_BINDING_V2_TYPE = "proofgraph.closure-evidence-binding/3"

_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_ARCHITECTURE_RE = re.compile(r"\A[a-z0-9][a-z0-9._+-]{0,127}\Z")
_RecordT = TypeVar("_RecordT")


class ClosureEvidenceKindV2(str, Enum):
    """Closed roles accepted by a generation-three closure record."""

    VALIDATION = "validation-v3"
    COVERAGE_VALIDATION = "coverage-validation-v3"
    DEPENDENCY_AUDIT = "dependency-audit-v3"
    REPRODUCTION = "reproduction-v4"


def _closure_error(message: str, exc: Exception | None = None) -> ClosureError:
    error = ClosureError(message)
    if exc is not None:
        error.__cause__ = exc
    return error


def _schema_error(field_name: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field_name} {message}")


def _require_digest(value: object, *, field_name: str, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field_name, "must be a canonical SHA-256 digest") from exc


def _require_timestamp(value: object, *, field_name: str) -> datetime:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise _schema_error(field_name, "must be a canonical RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise _schema_error(field_name, "must be a valid UTC timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise _schema_error(field_name, "must use UTC")
    return parsed


def _require_exact_record(
    value: object,
    expected_type: type[_RecordT],
    *,
    label: str,
) -> _RecordT:
    if type(value) is not expected_type:
        raise ClosureError(f"{label} has the wrong exact record generation")
    try:
        require_valid = getattr(value, "require_valid_digest")
        require_valid()
        reparsed = expected_type.from_dict(value.to_dict())  # type: ignore[attr-defined]
    except Exception as exc:
        raise _closure_error(f"{label} is not one canonical digest-bearing record", exc)
    if reparsed != value:
        raise ClosureError(f"{label} changed during exact schema round-trip")
    return value  # type: ignore[return-value]


def _verified_index(
    records: Iterable[_RecordT],
    *,
    record_type: type[_RecordT],
    identity_field: str,
    label: str,
) -> tuple[tuple[_RecordT, ...], Mapping[str, _RecordT]]:
    if isinstance(records, (str, bytes, Mapping)):
        raise ClosureError(f"{label} repository collection must be an iterable")
    immutable = tuple(records)
    indexed: dict[str, _RecordT] = {}
    for record in immutable:
        checked = _require_exact_record(record, record_type, label=label)
        identity = getattr(checked, identity_field)
        if identity in indexed:
            raise ClosureError(f"duplicate {label} identity {identity}")
        indexed[identity] = checked
    return immutable, MappingProxyType(indexed)


def closure_v2_implementation_digest() -> str:
    """Identify the complete direct source closure used for V3 decisions."""

    module_root = Path(__file__).resolve().parent
    source_names = (
        "bundle.py",
        "canonical.py",
        "closure_v2.py",
        "errors.py",
        "graph.py",
        "models.py",
        "policy.py",
        "reproduction_v2.py",
        "reproduction_v3.py",
        "verification_authority.py",
        "verification_authority_state_v2.py",
        "verification_deployment_review_v2.py",
        "verification_native_darwin_deployment_v2.py",
        "verification_reproducer_binding_v2.py",
        "verification_execution_archive_v2.py",
        "verification_execution_v2.py",
        "verification_runtime_v2.py",
    )
    try:
        source_digests = {
            name: sha256_digest((module_root / name).read_bytes())
            for name in source_names
        }
    except OSError as exc:
        raise ClosureError(
            "closure V2 implementation source closure is unavailable"
        ) from exc
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "generation": CLOSURE_V2_GENERATION,
                "source_digests": source_digests,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ClosureRouteSubjectV2(StrictModel):
    """Generation-three route identity plus its reproduction/3 semantic carrier."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    record_type: str = CLOSURE_ROUTE_SUBJECT_V2_TYPE
    generation: str = CLOSURE_V2_GENERATION
    problem_manifest_digest: str
    claim_digest: str
    logical_scope: ScopeRef
    derived_status: ClaimStatus
    supporting_edge_digest: str
    dependency_closure_digest: str
    acceptance_policy_digest: str
    closure_validator_digest: str
    semantic_route_subject_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != CLOSURE_ROUTE_SUBJECT_V2_TYPE:
            raise _schema_error(f"{name}.record_type", "has the wrong record type")
        if self.generation != CLOSURE_V2_GENERATION:
            raise _schema_error(f"{name}.generation", "has the wrong generation")
        if self.derived_status not in {ClaimStatus.PROVED, ClaimStatus.DISPROVED}:
            raise _schema_error(f"{name}.derived_status", "must be proved or disproved")
        for field_name in (
            "digest",
            "problem_manifest_digest",
            "claim_digest",
            "supporting_edge_digest",
            "dependency_closure_digest",
            "acceptance_policy_digest",
            "closure_validator_digest",
            "semantic_route_subject_digest",
        ):
            _require_digest(
                getattr(self, field_name),
                field_name=f"{name}.{field_name}",
                draft=field_name == "digest",
            )
        if self.semantic_carrier().digest != self.semantic_route_subject_digest:
            raise _schema_error(
                f"{name}.semantic_route_subject_digest",
                "does not identify the deterministic reproduction carrier projection",
            )

    def semantic_carrier(self) -> ClosureRouteSubject:
        """Reconstruct the exact legacy-shaped semantic carrier for V3 only."""

        return ClosureRouteSubject(
            problem_manifest_digest=self.problem_manifest_digest,
            claim_digest=self.claim_digest,
            logical_scope=self.logical_scope,
            derived_status=self.derived_status,
            supporting_edge_digest=self.supporting_edge_digest,
            dependency_closure_digest=self.dependency_closure_digest,
            acceptance_policy_digest=self.acceptance_policy_digest,
            closure_validator_digest=self.closure_validator_digest,
        ).with_digest()

    @classmethod
    def create(
        cls,
        *,
        problem_manifest_digest: str,
        claim_digest: str,
        logical_scope: ScopeRef,
        derived_status: ClaimStatus,
        supporting_edge_digest: str,
        dependency_closure_digest: str,
        acceptance_policy_digest: str,
        closure_validator_digest: str,
    ) -> "ClosureRouteSubjectV2":
        carrier = ClosureRouteSubject(
            problem_manifest_digest=problem_manifest_digest,
            claim_digest=claim_digest,
            logical_scope=logical_scope,
            derived_status=derived_status,
            supporting_edge_digest=supporting_edge_digest,
            dependency_closure_digest=dependency_closure_digest,
            acceptance_policy_digest=acceptance_policy_digest,
            closure_validator_digest=closure_validator_digest,
        ).with_digest()
        return cls(
            problem_manifest_digest=problem_manifest_digest,
            claim_digest=claim_digest,
            logical_scope=logical_scope,
            derived_status=derived_status,
            supporting_edge_digest=supporting_edge_digest,
            dependency_closure_digest=dependency_closure_digest,
            acceptance_policy_digest=acceptance_policy_digest,
            closure_validator_digest=closure_validator_digest,
            semantic_route_subject_digest=carrier.digest,
        ).with_digest()


@dataclass(frozen=True, slots=True, kw_only=True)
class VerifierExecutionAuthorityBindingV2(StrictModel):
    """Exact historical authority and deployment facts for one execution."""

    execution_digest: str
    profile_digest: str
    deployment_review_digest: str
    approval_digest: str
    certification_scope_digest: str
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    run_configuration_digest: str
    authority_timestamp: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        for field_name in (
            "execution_digest",
            "profile_digest",
            "deployment_review_digest",
            "approval_digest",
            "certification_scope_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "run_configuration_digest",
        ):
            _require_digest(getattr(self, field_name), field_name=f"{name}.{field_name}")
        if (
            type(self.architecture) is not str
            or _ARCHITECTURE_RE.fullmatch(self.architecture) is None
        ):
            raise _schema_error(f"{name}.architecture", "is not canonical")
        if (
            type(self.isolation_backend) is not str
            or not self.isolation_backend
            or self.isolation_backend != self.isolation_backend.strip()
        ):
            raise _schema_error(f"{name}.isolation_backend", "must be nonempty and trimmed")
        _require_timestamp(self.authority_timestamp, field_name=f"{name}.authority_timestamp")


@dataclass(frozen=True, slots=True, kw_only=True)
class ClosureEvidenceBindingV2(StrictModel):
    """Content-addressed semantic-to-execution binding used by one closure."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    record_type: str = CLOSURE_EVIDENCE_BINDING_V2_TYPE
    generation: str = CLOSURE_V2_GENERATION
    kind: ClosureEvidenceKindV2
    semantic_record_digest: str
    executions: tuple[VerifierExecutionAuthorityBindingV2, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != CLOSURE_EVIDENCE_BINDING_V2_TYPE:
            raise _schema_error(f"{name}.record_type", "has the wrong record type")
        if self.generation != CLOSURE_V2_GENERATION:
            raise _schema_error(f"{name}.generation", "has the wrong generation")
        _require_digest(self.digest, field_name=f"{name}.digest", draft=True)
        _require_digest(
            self.semantic_record_digest,
            field_name=f"{name}.semantic_record_digest",
        )
        if type(self.executions) is not tuple or not self.executions:
            raise _schema_error(f"{name}.executions", "must be a nonempty immutable array")
        if any(type(item) is not VerifierExecutionAuthorityBindingV2 for item in self.executions):
            raise _schema_error(f"{name}.executions", "contains a structural or wrong-generation value")
        execution_digests = tuple(item.execution_digest for item in self.executions)
        if len(execution_digests) != len(set(execution_digests)):
            raise _schema_error(f"{name}.executions", "contains duplicate execution identities")
        if self.kind in {
            ClosureEvidenceKindV2.DEPENDENCY_AUDIT,
            ClosureEvidenceKindV2.REPRODUCTION,
        } and len(self.executions) != 1:
            raise _schema_error(f"{name}.executions", "must contain exactly one execution")


@dataclass(frozen=True, slots=True, kw_only=True)
class ClosureRecordV2(StrictModel):
    """Content-addressed generation-three closure candidate."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    record_type: str = CLOSURE_RECORD_V2_TYPE
    generation: str = CLOSURE_V2_GENERATION
    route_subject_digest: str
    claim_digest: str
    logical_scope: ScopeRef
    acceptance_policy_digest: str
    derived_status: ClaimStatus
    supporting_edge_digest: str
    dependency_closure_digest: str
    closure_validator_digest: str
    validation_evidence: tuple[ClosureEvidenceBindingV2, ...]
    coverage_validation_evidence: tuple[ClosureEvidenceBindingV2, ...]
    audit_evidence: tuple[ClosureEvidenceBindingV2, ...]
    reproduction_evidence: tuple[ClosureEvidenceBindingV2, ...]
    timestamp: str

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != CLOSURE_RECORD_V2_TYPE:
            raise _schema_error(f"{name}.record_type", "has the wrong record type")
        if self.generation != CLOSURE_V2_GENERATION:
            raise _schema_error(f"{name}.generation", "has the wrong generation")
        if self.derived_status not in {ClaimStatus.PROVED, ClaimStatus.DISPROVED}:
            raise _schema_error(f"{name}.derived_status", "must be proved or disproved")
        for field_name in (
            "digest",
            "route_subject_digest",
            "claim_digest",
            "acceptance_policy_digest",
            "supporting_edge_digest",
            "dependency_closure_digest",
            "closure_validator_digest",
        ):
            _require_digest(
                getattr(self, field_name),
                field_name=f"{name}.{field_name}",
                draft=field_name == "digest",
            )
        expected_kinds = (
            (self.validation_evidence, ClosureEvidenceKindV2.VALIDATION, "validation_evidence"),
            (
                self.coverage_validation_evidence,
                ClosureEvidenceKindV2.COVERAGE_VALIDATION,
                "coverage_validation_evidence",
            ),
            (self.audit_evidence, ClosureEvidenceKindV2.DEPENDENCY_AUDIT, "audit_evidence"),
            (self.reproduction_evidence, ClosureEvidenceKindV2.REPRODUCTION, "reproduction_evidence"),
        )
        all_bindings: list[ClosureEvidenceBindingV2] = []
        for values, expected_kind, field_name in expected_kinds:
            if type(values) is not tuple:
                raise _schema_error(f"{name}.{field_name}", "must be immutable")
            for value in values:
                if type(value) is not ClosureEvidenceBindingV2:
                    raise _schema_error(f"{name}.{field_name}", "contains a wrong-generation binding")
                try:
                    value.require_valid_digest()
                except (TypeError, ValueError) as exc:
                    raise _schema_error(f"{name}.{field_name}", "contains an invalid binding") from exc
                if value.kind is not expected_kind:
                    raise _schema_error(f"{name}.{field_name}", "contains the wrong evidence kind")
                all_bindings.append(value)
        binding_digests = tuple(item.digest for item in all_bindings)
        semantic_digests = tuple(item.semantic_record_digest for item in all_bindings)
        execution_digests = tuple(
            execution.execution_digest
            for binding in all_bindings
            for execution in binding.executions
        )
        if len(binding_digests) != len(set(binding_digests)):
            raise _schema_error(name, "reuses one evidence binding")
        if len(semantic_digests) != len(set(semantic_digests)):
            raise _schema_error(name, "reuses one semantic record")
        if len(execution_digests) != len(set(execution_digests)):
            raise _schema_error(name, "reuses one execution across evidence")
        if len(self.audit_evidence) != 1:
            raise _schema_error(f"{name}.audit_evidence", "must contain exactly one dependency audit")
        _require_timestamp(self.timestamp, field_name=f"{name}.timestamp")


_TRUST_RANK: Mapping[TrustClassification, int] = MappingProxyType(
    {
        TrustClassification.UNVERIFIED: 0,
        TrustClassification.EXTERNAL_CHECKED: 1,
        TrustClassification.LEAN_NATIVE_VERIFIED: 2,
        TrustClassification.LEAN_KERNEL_VERIFIED: 3,
    }
)
_LEAN_TRUST = frozenset(
    {
        TrustClassification.LEAN_NATIVE_VERIFIED,
        TrustClassification.LEAN_KERNEL_VERIFIED,
    }
)


@dataclass(frozen=True, slots=True)
class ClosureRepositoryV2:
    """Immutable explicit repository for generation-three closure decisions."""

    claims: Sequence[Claim]
    edges: Sequence[EvidenceEdge]
    artifacts: Sequence[Artifact]
    dependency_closures: Sequence[DependencyClosure]
    validations: Sequence[ValidationRecord]
    audits: Sequence[AuditRecord]
    reproductions: Sequence[ReproductionRecord]
    closures: Sequence[ClosureRecordV2]
    route_subjects: Sequence[ClosureRouteSubjectV2]
    semantic_route_subjects: Sequence[ClosureRouteSubject]
    reproduction_bundles: Sequence[VerifiedReproductionBundle]
    reproduction_commands: Sequence[BundleCommandV2]
    problem_manifest: ProblemManifest
    problem_manifest_digest: str
    validation_execution_resolver: (
        ValidationExecutionSnapshotV2 | DurableValidationExecutionSnapshotV2
    )
    audit_execution_resolver: AuditExecutionSnapshotV2 | DurableAuditExecutionSnapshotV2
    reproduction_execution_resolver: (
        ReproductionExecutionSnapshotV4 | DurableReproductionExecutionSnapshotV4
    )
    authority_resolver: VerifierAuthorityResolverV2
    certification_scope_digest: str
    minimum_assurance_tier: VerifierAssuranceTier
    policy: AcceptancePolicy
    registry: ValidatorRegistry

    _claims: Mapping[str, Claim] = field(init=False, repr=False)
    _edges: Mapping[str, EvidenceEdge] = field(init=False, repr=False)
    _artifacts: Mapping[str, Artifact] = field(init=False, repr=False)
    _dependencies: Mapping[str, DependencyClosure] = field(init=False, repr=False)
    _validations: Mapping[str, ValidationRecord] = field(init=False, repr=False)
    _audits: Mapping[str, AuditRecord] = field(init=False, repr=False)
    _reproductions: Mapping[str, ReproductionRecord] = field(init=False, repr=False)
    _closures: Mapping[str, ClosureRecordV2] = field(init=False, repr=False)
    _route_subjects: Mapping[str, ClosureRouteSubjectV2] = field(init=False, repr=False)
    _semantic_routes: Mapping[str, ClosureRouteSubject] = field(init=False, repr=False)
    _commands: Mapping[str, BundleCommandV2] = field(init=False, repr=False)
    _bundles: Mapping[tuple[str, ReproductionLevel], VerifiedReproductionBundle] = field(
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        if type(self.validation_execution_resolver) not in (
            ValidationExecutionSnapshotV2,
            DurableValidationExecutionSnapshotV2,
        ):
            raise ClosureError(
                "repository requires an exact V2 validation snapshot, either "
                "live or journal-reviewed"
            )
        if type(self.audit_execution_resolver) not in (
            AuditExecutionSnapshotV2,
            DurableAuditExecutionSnapshotV2,
        ):
            raise ClosureError(
                "repository requires an exact V2 audit snapshot, either live or "
                "journal-reviewed"
            )
        if type(self.reproduction_execution_resolver) not in (
            ReproductionExecutionSnapshotV4,
            DurableReproductionExecutionSnapshotV4,
        ):
            raise ClosureError(
                "repository requires an exact live or journal-reviewed reproduction/3 "
                "snapshot"
            )
        if type(self.authority_resolver) is not VerifierAuthorityResolverV2:
            raise ClosureError("repository requires an exact V2 authority resolver")
        if type(self.minimum_assurance_tier) is not VerifierAssuranceTier:
            raise ClosureError("minimum assurance tier must be an exact closed enum value")
        try:
            validate_digest(self.certification_scope_digest)
        except (TypeError, ValueError) as exc:
            raise _closure_error("repository certification scope is invalid", exc)

        if type(self.policy) is not AcceptancePolicy or type(self.registry) is not ValidatorRegistry:
            raise ClosureError("repository policy and registry must have exact model types")
        try:
            self.policy.require_valid_digest()
            self.registry.require_valid_digest()
            PolicyResolver(self.policy, self.registry)
        except (PolicyError, TypeError, ValueError) as exc:
            raise _closure_error("repository policy/registry binding is invalid", exc)
        if type(self.problem_manifest) is not ProblemManifest:
            raise ClosureError("repository ProblemManifest must have the exact type")
        try:
            reparsed_manifest = ProblemManifest.from_dict(self.problem_manifest.to_dict())
        except Exception as exc:
            raise _closure_error("repository ProblemManifest is invalid", exc)
        if reparsed_manifest != self.problem_manifest:
            raise ClosureError("repository ProblemManifest is not canonical")
        expected_manifest_digest = sha256_digest(
            canonical_json_bytes(self.problem_manifest.to_dict())
        )
        if self.problem_manifest_digest != expected_manifest_digest:
            raise ClosureError("repository ProblemManifest envelope digest is inconsistent")
        if self.problem_manifest.acceptance_policy_digest != self.policy.digest:
            raise ClosureError("repository ProblemManifest is bound to another policy")

        collection_specs = (
            ("claims", Claim, "claim_digest", "claim", "_claims"),
            ("edges", EvidenceEdge, "edge_digest", "evidence edge", "_edges"),
            ("artifacts", Artifact, "artifact_digest", "artifact", "_artifacts"),
            (
                "dependency_closures",
                DependencyClosure,
                "digest",
                "dependency closure",
                "_dependencies",
            ),
            ("validations", ValidationRecord, "digest", "validation record", "_validations"),
            ("audits", AuditRecord, "digest", "audit record", "_audits"),
            (
                "reproductions",
                ReproductionRecord,
                "digest",
                "reproduction record",
                "_reproductions",
            ),
            ("closures", ClosureRecordV2, "digest", "closure V2 record", "_closures"),
            (
                "route_subjects",
                ClosureRouteSubjectV2,
                "digest",
                "closure route subject V2",
                "_route_subjects",
            ),
            (
                "semantic_route_subjects",
                ClosureRouteSubject,
                "digest",
                "reproduction semantic route carrier",
                "_semantic_routes",
            ),
            (
                "reproduction_commands",
                BundleCommandV2,
                "command_digest",
                "reproduction V3 command",
                "_commands",
            ),
        )
        for public, record_type, identity_field, label, private in collection_specs:
            immutable, indexed = _verified_index(
                getattr(self, public),
                record_type=record_type,
                identity_field=identity_field,
                label=label,
            )
            object.__setattr__(self, public, immutable)
            object.__setattr__(self, private, indexed)

        try:
            ClaimGraph(self.claims, self.edges)
        except Exception as exc:
            raise _closure_error("repository claim graph is invalid", exc)
        for claim in self.claims:
            if claim.problem_version != self.problem_manifest.version:
                raise ClosureError("repository claim belongs to another problem version")
        specification_hash = self.problem_manifest.formal_target.get("specification_hash")
        try:
            validate_digest(specification_hash)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise _closure_error("ProblemManifest lacks a valid specification hash", exc)

        route_by_semantic: dict[str, ClosureRouteSubjectV2] = {}
        for route in self.route_subjects:
            semantic = self._semantic_routes.get(route.semantic_route_subject_digest)
            if semantic is None:
                raise ClosureError("V2 route lacks its exact reproduction semantic carrier")
            if semantic != route.semantic_carrier():
                raise ClosureError("V2 route semantic carrier differs from its deterministic projection")
            if semantic.digest in route_by_semantic:
                raise ClosureError("one semantic route carrier maps to multiple V2 routes")
            route_by_semantic[semantic.digest] = route
        if set(self._semantic_routes) != set(route_by_semantic):
            raise ClosureError("repository contains an unreferenced semantic route carrier")

        closure_entries = tuple(
            entry
            for entry in self.registry.validator_entries
            if entry.capability == "core.closure.validate"
        )
        if len(closure_entries) != 1:
            raise ClosureError("core.closure.validate must resolve to exactly one entry")
        if closure_entries[0].implementation_digest != closure_v2_implementation_digest():
            raise ClosureError("registry does not bind the exact closure V2 implementation")

        required_levels = frozenset(required_reproduction_levels(self.policy))
        immutable_bundles = tuple(self.reproduction_bundles)
        bundles: dict[tuple[str, ReproductionLevel], VerifiedReproductionBundle] = {}
        used_commands: set[str] = set()
        for bundle in immutable_bundles:
            if type(bundle) is not VerifiedReproductionBundle:
                raise ClosureError("reproduction bundle has the wrong exact type")
            try:
                verified = verify_reproduction_bundle(bundle.archive_bytes)
            except Exception as exc:
                raise _closure_error("reproduction bundle failed exact-byte verification", exc)
            if verified != bundle:
                raise ClosureError("reproduction bundle changed during exact reverification")
            manifest = verified.manifest
            route = route_by_semantic.get(manifest.subject_digest)
            if route is None:
                raise ClosureError("reproduction bundle names an unknown semantic route")
            if (
                manifest.problem_manifest_digest != self.problem_manifest_digest
                or manifest.acceptance_policy_digest != self.policy.digest
                or manifest.problem_id != self.problem_manifest.id
            ):
                raise ClosureError("reproduction bundle is bound to another problem or policy")
            claim = self.claim(route.claim_digest)
            if (
                manifest.problem_version != claim.problem_version
                or manifest.problem_specification_hash != specification_hash
            ):
                raise ClosureError("reproduction bundle is bound to another problem specification")
            command_digest = manifest.provenance.get(REPRODUCTION_V3_COMMAND_PROVENANCE_KEY)
            command = self._commands.get(command_digest) if type(command_digest) is str else None
            if command is None:
                raise ClosureError("reproduction bundle lacks its exact BundleCommandV2")
            if command.level not in required_levels:
                raise ClosureError("bundle covers a non-required reproduction level")
            carriers = tuple(
                candidate
                for candidate in manifest.commands
                if candidate.command_digest == command.carrier_command_digest
                and candidate.level is command.level
            )
            if len(carriers) != 1:
                raise ClosureError("BundleCommandV2 does not select one exact carrier command")
            key = (route.digest, command.level)
            if key in bundles:
                raise ClosureError("multiple bundles cover one V2 route and reproduction level")
            # Reverification proves the bytes, while the factory-issued V3
            # snapshot deliberately seals the exact live bundle object.  Keep
            # that verified original identity rather than substituting the
            # equal object returned by the parser.
            bundles[key] = bundle
            used_commands.add(command.command_digest)
        if used_commands != set(self._commands):
            raise ClosureError("repository contains an unused reproduction V3 command")
        object.__setattr__(self, "reproduction_bundles", immutable_bundles)
        object.__setattr__(self, "_bundles", MappingProxyType(bundles))

    @property
    def claim_graph(self) -> ClaimGraph:
        return ClaimGraph(self.claims, self.edges)

    def _lookup(self, index: Mapping[str, _RecordT], digest: str, label: str) -> _RecordT:
        try:
            validate_digest(digest)
        except (TypeError, ValueError) as exc:
            raise _closure_error(f"invalid {label} identity", exc)
        try:
            return index[digest]
        except KeyError as exc:
            raise _closure_error(f"unknown {label} {digest}", exc)

    def claim(self, digest: str) -> Claim:
        return self._lookup(self._claims, digest, "claim")

    def edge(self, digest: str) -> EvidenceEdge:
        return self._lookup(self._edges, digest, "evidence edge")

    def artifact(self, digest: str) -> Artifact:
        return self._lookup(self._artifacts, digest, "artifact")

    def dependency(self, digest: str) -> DependencyClosure:
        return self._lookup(self._dependencies, digest, "dependency closure")

    def validation(self, digest: str) -> ValidationRecord:
        return self._lookup(self._validations, digest, "validation record")

    def audit(self, digest: str) -> AuditRecord:
        return self._lookup(self._audits, digest, "audit record")

    def reproduction(self, digest: str) -> ReproductionRecord:
        return self._lookup(self._reproductions, digest, "reproduction record")

    def closure(self, digest: str) -> ClosureRecordV2:
        return self._lookup(self._closures, digest, "closure V2 record")

    def route_subject(self, digest: str) -> ClosureRouteSubjectV2:
        return self._lookup(self._route_subjects, digest, "closure route subject V2")

    def semantic_route(self, digest: str) -> ClosureRouteSubject:
        return self._lookup(self._semantic_routes, digest, "reproduction semantic route")

    def bundle_for(
        self,
        route_subject_digest: str,
        level: ReproductionLevel,
    ) -> VerifiedReproductionBundle:
        try:
            return self._bundles[(validate_digest(route_subject_digest), level)]
        except (KeyError, TypeError, ValueError) as exc:
            raise _closure_error("no verified bundle covers the V2 route and level", exc)

    def command_for(self, bundle: VerifiedReproductionBundle) -> BundleCommandV2:
        if type(bundle) is not VerifiedReproductionBundle:
            raise ClosureError("bundle lookup requires an exact verified bundle")
        command_digest = bundle.manifest.provenance.get(REPRODUCTION_V3_COMMAND_PROVENANCE_KEY)
        if type(command_digest) is not str:
            raise ClosureError("bundle has no V3 command provenance")
        return self._lookup(self._commands, command_digest, "reproduction V3 command")

    def require_eligible(self, closure: str | ClosureRecordV2) -> ClosureRecordV2:
        return ClosureValidatorV2(self).require_eligible(closure)

    def claim_status(
        self,
        claim: Claim,
        scope: ScopeRef,
        policy: AcceptancePolicy,
    ) -> ClaimStatus:
        return ClosureValidatorV2(self).claim_status(claim, scope, policy)


@dataclass(frozen=True, slots=True)
class ClosureValidatorV2:
    """Deep resolver for one explicit generation-three repository snapshot."""

    repository: ClosureRepositoryV2

    def require_eligible(self, closure: str | ClosureRecordV2) -> ClosureRecordV2:
        if type(closure) is ClosureRecordV2:
            stored = self.repository.closure(closure.digest)
            if stored != closure:
                raise ClosureError("closure V2 differs from its repository object")
        elif type(closure) is str:
            stored = self.repository.closure(closure)
        else:
            raise ClosureError("closure must be a digest or exact ClosureRecordV2")
        return self._validate(stored, active=set(), cache={})[0]

    def claim_status(
        self,
        claim: Claim,
        scope: ScopeRef,
        policy: AcceptancePolicy,
    ) -> ClaimStatus:
        checked_claim = _require_exact_record(claim, Claim, label="claim status claim")
        checked_policy = _require_exact_record(
            policy,
            AcceptancePolicy,
            label="claim status policy",
        )
        if self.repository.claim(checked_claim.claim_digest) != checked_claim:
            raise ClosureError("claim differs from its repository object")
        if checked_policy != self.repository.policy:
            raise ClosureError("repository cannot evaluate another acceptance policy")
        if type(scope) is not ScopeRef or scope != checked_claim.logical_scope:
            raise ClosureError("requested logical scope does not match the claim")
        candidates = tuple(
            closure
            for closure in self.repository.closures
            if closure.claim_digest == checked_claim.claim_digest
            and closure.logical_scope == scope
            and closure.acceptance_policy_digest == checked_policy.digest
        )
        statuses: set[ClaimStatus] = set()
        cache: dict[str, tuple[ClosureRecordV2, ClaimStatus]] = {}
        for closure in candidates:
            try:
                _, status = self._validate(closure, active=set(), cache=cache)
            except ClosureError:
                continue
            statuses.add(status)
        if len(statuses) > 1:
            raise ClosureError("contradictory eligible generation-three closure statuses")
        return ClaimStatus.UNRESOLVED if not statuses else next(iter(statuses))

    def _validate(
        self,
        closure: ClosureRecordV2,
        *,
        active: set[str],
        cache: dict[str, tuple[ClosureRecordV2, ClaimStatus]],
    ) -> tuple[ClosureRecordV2, ClaimStatus]:
        if closure.digest in cache:
            return cache[closure.digest]
        if closure.digest in active:
            raise ClosureError("generation-three child closure reference cycle detected")
        active.add(closure.digest)
        try:
            result = self._validate_uncached(closure, active=active, cache=cache)
            cache[closure.digest] = result
            return result
        finally:
            active.remove(closure.digest)

    def _validate_uncached(
        self,
        closure: ClosureRecordV2,
        *,
        active: set[str],
        cache: dict[str, tuple[ClosureRecordV2, ClaimStatus]],
    ) -> tuple[ClosureRecordV2, ClaimStatus]:
        repository = self.repository
        stored = repository.closure(closure.digest)
        if stored != closure:
            raise ClosureError("closure is not the exact repository V2 record")
        try:
            closure.require_valid_digest()
        except (TypeError, ValueError) as exc:
            raise _closure_error("closure V2 record identity is invalid", exc)
        closure_time = _require_timestamp(closure.timestamp, field_name="closure.timestamp")

        claim = repository.claim(closure.claim_digest)
        if closure.logical_scope != claim.logical_scope:
            raise ClosureError("closure logical scope differs from its claim")
        if closure.acceptance_policy_digest != repository.policy.digest:
            raise ClosureError("closure is bound to another policy")
        closure_validator = self._resolve_closure_validator()
        if closure.closure_validator_digest != closure_validator.validator_digest:
            raise ClosureError("closure was not produced by the pinned V2 validator")

        edge = repository.edge(closure.supporting_edge_digest)
        if edge.parent_claim_digest != claim.claim_digest:
            raise ClosureError("supporting edge is bound to another parent claim")
        dependency = repository.dependency(closure.dependency_closure_digest)
        if dependency.root_claim_digest != claim.claim_digest:
            raise ClosureError("dependency closure is rooted at another claim")
        route = self._require_route(closure, claim, edge, dependency)

        child_mapping: dict[str, str] = {}
        child_statuses: dict[str, ClaimStatus] = {}
        for child_closure_digest in dependency.child_closure_digests:
            child_closure = repository.closure(child_closure_digest)
            if child_closure.claim_digest in child_mapping:
                raise ClosureError("multiple V2 child closures map to one claim")
            child_mapping[child_closure.claim_digest] = child_closure.digest
        if set(child_mapping) != set(edge.child_claim_digests):
            raise ClosureError("dependency closure does not name exactly the edge children")
        for child_claim_digest in edge.child_claim_digests:
            child = repository.closure(child_mapping[child_claim_digest])
            _, child_status = self._validate(child, active=active, cache=cache)
            child_statuses[child_claim_digest] = child_status
        try:
            recomputed = repository.claim_graph.dependency_closure(
                root_claim_digest=claim.claim_digest,
                selected_edges={claim.claim_digest: edge.edge_digest},
                child_closure_digests=child_mapping,
            )
        except Exception as exc:
            raise _closure_error("dependency closure could not be recomputed", exc)
        if recomputed != dependency:
            raise ClosureError("dependency closure differs from the exact selected V2 route")

        validated = self._validate_artifacts(
            closure=closure,
            claim=claim,
            edge=edge,
            dependency=dependency,
            closure_time=closure_time,
        )
        self._validate_audit(closure, dependency, closure_time=closure_time)
        self._validate_reproductions(
            closure,
            route,
            closure_time=closure_time,
        )

        evidence_valid = all(
            digest in validated for digest in edge.evidence_artifact_digests
        )
        assembly_valid = (
            edge.assembly_artifact_digest is None
            or edge.assembly_artifact_digest in validated
        )
        coverage_valid = (
            not edge.child_claim_digests
            or (
                edge.coverage_obligation_digest is not None
                and edge.coverage_obligation_digest in validated
            )
        )
        structural = repository.claim_graph.structural_closure(
            claim_digest=claim.claim_digest,
            supporting_edge_digest=edge.edge_digest,
            requested_status=closure.derived_status,
            child_statuses=child_statuses,
            evidence_valid=evidence_valid,
            assembly_valid=assembly_valid,
            coverage_valid=coverage_valid,
        )
        if not structural.eligible or structural.status is None:
            reasons = "; ".join(structural.reasons) or "unknown structural failure"
            raise ClosureError(f"claim graph closure rule rejected V2 record: {reasons}")
        return closure, structural.status

    def _resolve_closure_validator(self) -> ValidatorEntry:
        entries = tuple(
            entry
            for entry in self.repository.registry.validator_entries
            if entry.capability == "core.closure.validate"
        )
        if len(entries) != 1:
            raise ClosureError("core.closure.validate must resolve to exactly one entry")
        if entries[0].implementation_digest != closure_v2_implementation_digest():
            raise ClosureError("pinned closure validator is not this exact V2 implementation")
        return entries[0]

    def _require_route(
        self,
        closure: ClosureRecordV2,
        claim: Claim,
        edge: EvidenceEdge,
        dependency: DependencyClosure,
    ) -> ClosureRouteSubjectV2:
        expected = ClosureRouteSubjectV2.create(
            problem_manifest_digest=self.repository.problem_manifest_digest,
            claim_digest=claim.claim_digest,
            logical_scope=claim.logical_scope,
            derived_status=closure.derived_status,
            supporting_edge_digest=edge.edge_digest,
            dependency_closure_digest=dependency.digest,
            acceptance_policy_digest=self.repository.policy.digest,
            closure_validator_digest=closure.closure_validator_digest,
        )
        if closure.route_subject_digest != expected.digest:
            raise ClosureError("closure does not name its deterministic V2 route")
        stored = self.repository.route_subject(expected.digest)
        if stored != expected:
            raise ClosureError("stored V2 route differs from the selected route")
        carrier = self.repository.semantic_route(expected.semantic_route_subject_digest)
        if carrier != expected.semantic_carrier():
            raise ClosureError("stored reproduction carrier differs from V2 route projection")
        return stored

    def _expected_artifact_scopes(
        self,
        claim: Claim,
        edge: EvidenceEdge,
    ) -> Mapping[str, ScopeRef]:
        expected: dict[str, ScopeRef] = {}

        def add(digest: str, scope: ScopeRef) -> None:
            previous = expected.get(digest)
            if previous is not None and previous != scope:
                raise ClosureError("one artifact is reused across incompatible scopes")
            expected[digest] = scope

        add(claim.statement_artifact_digest, claim.logical_scope)
        for child_digest in edge.child_claim_digests:
            child = self.repository.claim(child_digest)
            add(child.statement_artifact_digest, child.logical_scope)
        for artifact_digest in edge.evidence_artifact_digests:
            add(artifact_digest, claim.logical_scope)
        if edge.assembly_artifact_digest is not None:
            add(edge.assembly_artifact_digest, claim.logical_scope)
        if edge.coverage_obligation_digest is not None:
            add(edge.coverage_obligation_digest, claim.logical_scope)
        return MappingProxyType(expected)

    def _validate_artifacts(
        self,
        *,
        closure: ClosureRecordV2,
        claim: Claim,
        edge: EvidenceEdge,
        dependency: DependencyClosure,
        closure_time: datetime,
    ) -> frozenset[str]:
        expected_scopes = self._expected_artifact_scopes(claim, edge)
        if set(expected_scopes) != set(dependency.artifact_digests):
            raise ClosureError("dependency closure has missing or extra artifacts")

        regular = closure.validation_evidence
        coverage = closure.coverage_validation_evidence
        coverage_artifact = edge.coverage_obligation_digest
        for binding in regular:
            if self.repository.validation(binding.semantic_record_digest).artifact_digest == coverage_artifact:
                raise ClosureError("coverage validation occurs in the ordinary V2 array")
        for binding in coverage:
            if self.repository.validation(binding.semantic_record_digest).artifact_digest != coverage_artifact:
                raise ClosureError("non-coverage validation occurs in the coverage V2 array")

        expected_regular: list[ClosureEvidenceBindingV2] = []
        expected_coverage: list[ClosureEvidenceBindingV2] = []
        validated: set[str] = set()
        pools = (regular, coverage)
        for artifact_digest in dependency.artifact_digests:
            artifact = self.repository.artifact(artifact_digest)
            if artifact.problem_version != claim.problem_version:
                raise ClosureError("closure artifact belongs to another problem version")
            if artifact.logical_scope != expected_scopes[artifact_digest]:
                raise ClosureError("closure artifact has an incompatible logical scope")
            is_coverage = artifact_digest == coverage_artifact
            pool = pools[1] if is_coverage else pools[0]
            try:
                entries = resolve_required_validators(
                    self.repository.policy,
                    self.repository.registry,
                    artifact.kind,
                )
            except PolicyError as exc:
                raise _closure_error(
                    "artifact validator requirements cannot be resolved",
                    exc,
                )
            selected: list[ClosureEvidenceBindingV2] = []
            for entry in entries:
                matches: list[ClosureEvidenceBindingV2] = []
                for binding in pool:
                    record = self.repository.validation(binding.semantic_record_digest)
                    if record.artifact_digest != artifact.artifact_digest:
                        continue
                    if record.validator_digest != entry.validator_digest:
                        continue
                    try:
                        self._require_validation_binding(
                            binding,
                            record,
                            artifact,
                            entry,
                            closure_time=closure_time,
                        )
                    except ClosureError:
                        continue
                    matches.append(binding)
                if len(matches) != 1:
                    raise ClosureError(
                        f"required capability {entry.capability!r} has {len(matches)} "
                        "eligible V2 validation executions; exactly one is required"
                    )
                selected.append(matches[0])
            aggregate_rank = max(
                (
                    _TRUST_RANK[
                        self.repository.validation(item.semantic_record_digest).supported_trust_classification
                    ]
                    for item in selected
                ),
                default=_TRUST_RANK[TrustClassification.UNVERIFIED],
            )
            if aggregate_rank < _TRUST_RANK[self.repository.policy.minimum_trust_classification]:
                raise ClosureError("artifact validation does not meet the policy trust minimum")
            if self.repository.policy.independent_second_check_required:
                selected_entries = tuple(
                    next(
                        item
                        for item in entries
                        if item.validator_digest
                        == self.repository.validation(binding.semantic_record_digest).validator_digest
                    )
                    for binding in selected
                )
                if (
                    len(selected) < 2
                    or len({item.validator_digest for item in selected_entries}) < 2
                    or len({item.implementation_digest for item in selected_entries}) < 2
                ):
                    raise ClosureError("independent second check lacks distinct V2 validators")
            (expected_coverage if is_coverage else expected_regular).extend(selected)
            validated.add(artifact_digest)

        if regular != tuple(expected_regular):
            raise ClosureError("validation_evidence does not exactly name the selected executions")
        if coverage != tuple(expected_coverage):
            raise ClosureError("coverage_validation_evidence is not the exact selected sequence")
        return frozenset(validated)

    def _require_validation_binding(
        self,
        binding: ClosureEvidenceBindingV2,
        record: ValidationRecord,
        artifact: Artifact,
        entry: ValidatorEntry,
        *,
        closure_time: datetime,
    ) -> None:
        if (
            record.acceptance_policy_digest != self.repository.policy.digest
            or record.logical_scope != artifact.logical_scope
            or record.toolchain_digest != entry.toolchain_digest
            or record.supported_trust_classification
            is not entry.supported_trust_classification
        ):
            raise ClosureError("validation semantic record differs from artifact policy or validator")
        if entry.supported_trust_classification in _LEAN_TRUST:
            try:
                require_lean_artifact_verifier_output(
                    record.result,
                    artifact=artifact,
                    entry=entry,
                    policy=self.repository.policy,
                )
            except PolicyError as exc:
                raise _closure_error("Lean validation result is not eligible", exc)
        expected_receipts = tuple(item.execution_digest for item in binding.executions)
        profiles = {item.profile_digest for item in binding.executions}
        if len(profiles) != 1:
            raise ClosureError("one validation workflow mixes verifier profiles")
        try:
            receipts = self.repository.validation_execution_resolver.require_chain(
                record,
                artifact=artifact,
                capability=entry.capability,
                policy=self.repository.policy,
                registry=self.repository.registry,
                expected_execution_digests=expected_receipts,
                profile_digest=next(iter(profiles)),
                approval_digests=tuple(
                    item.approval_digest for item in binding.executions
                ),
                run_configuration_digests=tuple(
                    item.run_configuration_digest for item in binding.executions
                ),
            )
        except Exception as exc:
            raise _closure_error(
                "validation lacks factory-bound exact Artifact execution evidence",
                exc,
            )
        if (
            type(receipts) is not tuple
            or not receipts
            or any(type(item) is not ValidatorExecutionRecordV2 for item in receipts)
        ):
            raise ClosureError("validation snapshot returned a wrong-generation receipt")
        if len(receipts) != len(binding.executions):
            raise ClosureError("validation binding length differs from resolved receipt chain")
        for receipt, authority in zip(receipts, binding.executions, strict=True):
            self._require_execution_authority(
                authority,
                receipt,
                closure_time=closure_time,
            )

    def _validate_audit(
        self,
        closure: ClosureRecordV2,
        dependency: DependencyClosure,
        *,
        closure_time: datetime,
    ) -> None:
        binding = closure.audit_evidence[0]
        audit = self.repository.audit(binding.semantic_record_digest)
        try:
            receipt = self.repository.audit_execution_resolver.require_execution(
                audit,
                audited_subject=dependency,
                capability="core.audit.dependency",
                policy=self.repository.policy,
                registry=self.repository.registry,
                expected_execution_digest=binding.executions[0].execution_digest,
                profile_digest=binding.executions[0].profile_digest,
                approval_digest=binding.executions[0].approval_digest,
                run_configuration_digest=binding.executions[0].run_configuration_digest,
            )
        except Exception as exc:
            raise _closure_error(
                "dependency audit lacks factory-bound exact subject execution evidence",
                exc,
            )
        if type(receipt) is not AuditExecutionRecordV2:
            raise ClosureError("audit snapshot returned a wrong-generation receipt")
        self._require_execution_authority(
            binding.executions[0],
            receipt,
            closure_time=closure_time,
        )

    def _validate_reproductions(
        self,
        closure: ClosureRecordV2,
        route: ClosureRouteSubjectV2,
        *,
        closure_time: datetime,
    ) -> None:
        required_levels = required_reproduction_levels(self.repository.policy)
        selected: list[ClosureEvidenceBindingV2] = []
        carrier = self.repository.semantic_route(route.semantic_route_subject_digest)
        for level in required_levels:
            matches: list[ClosureEvidenceBindingV2] = []
            bundle = self.repository.bundle_for(route.digest, level)
            command = self.repository.command_for(bundle)
            for binding in closure.reproduction_evidence:
                record = self.repository.reproduction(binding.semantic_record_digest)
                if record.level is not level:
                    continue
                try:
                    resolver = self.repository.reproduction_execution_resolver
                    if type(resolver) is DurableReproductionExecutionSnapshotV4:
                        entry = require_durable_reproduction_v3_eligible(
                            record,
                            route_subject=carrier,
                            problem_manifest_digest=(
                                self.repository.problem_manifest_digest
                            ),
                            bundle=bundle,
                            command=command,
                            policy=self.repository.policy,
                            registry=self.repository.registry,
                            execution_resolver=resolver,
                        )
                    else:
                        entry = require_reproduction_v3_eligible(
                            record,
                            route_subject=carrier,
                            problem_manifest_digest=(
                                self.repository.problem_manifest_digest
                            ),
                            bundle=bundle,
                            command=command,
                            policy=self.repository.policy,
                            registry=self.repository.registry,
                            execution_resolver=resolver,
                        )
                    receipt = self.repository.reproduction_execution_resolver.lookup(record.digest)
                    self._require_reproduction_binding(
                        binding,
                        receipt,
                        route,
                        entry,
                        closure_time=closure_time,
                    )
                except Exception:
                    continue
                matches.append(binding)
            if len(matches) != 1:
                raise ClosureError(
                    f"required reproduction level {level.value!r} has {len(matches)} "
                    "eligible reproduction/3 executions; exactly one is required"
                )
            selected.append(matches[0])
        if closure.reproduction_evidence != tuple(selected):
            raise ClosureError("reproduction_evidence is not the exact policy-required sequence")

    def _require_reproduction_binding(
        self,
        binding: ClosureEvidenceBindingV2,
        receipt: ReproductionExecutionRecordV4,
        route: ClosureRouteSubjectV2,
        entry: ReproducerEntry,
        *,
        closure_time: datetime,
    ) -> None:
        if type(receipt) is not ReproductionExecutionRecordV4:
            raise ClosureError("reproduction snapshot returned a wrong generation")
        authority = binding.executions[0]
        if (
            receipt.generation != REPRODUCTION_V3_GENERATION
            or receipt.route_subject_digest != route.semantic_route_subject_digest
            or receipt.problem_manifest_digest != self.repository.problem_manifest_digest
            or receipt.acceptance_policy_digest != self.repository.policy.digest
            or receipt.validator_registry_digest != self.repository.registry.digest
            or receipt.reproducer_entry_digest
            != sha256_digest(canonical_json_bytes(entry.to_dict()))
        ):
            raise ClosureError("reproduction/3 receipt differs from its exact V3 route context")
        self._require_execution_authority(authority, receipt, closure_time=closure_time)

    def _require_execution_authority(
        self,
        expected: VerifierExecutionAuthorityBindingV2,
        receipt: ValidatorExecutionRecordV2 | AuditExecutionRecordV2 | ReproductionExecutionRecordV4,
        *,
        closure_time: datetime,
    ) -> None:
        if type(expected) is not VerifierExecutionAuthorityBindingV2:
            raise ClosureError("closure evidence contains a structural authority binding")
        if type(receipt) in (ValidatorExecutionRecordV2, AuditExecutionRecordV2):
            run = receipt.run
            actual = {
                "execution_digest": receipt.execution_digest,
                "profile_digest": run.profile_digest,
                "deployment_review_digest": run.deployment_review_digest,
                "approval_digest": run.approval_digest,
                "certification_scope_digest": run.certification_scope_digest,
                "isolation_backend": run.isolation_backend,
                "deployment_configuration_digest": run.deployment_configuration_digest,
                "environment_manifest_digest": run.environment_manifest_digest,
                "run_configuration_digest": run.run_configuration_digest,
                "authority_timestamp": run.authority_timestamp,
            }
        elif type(receipt) is ReproductionExecutionRecordV4:
            actual = {
                "execution_digest": receipt.digest,
                "profile_digest": receipt.profile_digest,
                "deployment_review_digest": receipt.deployment_review_digest,
                "approval_digest": receipt.approval_digest,
                "certification_scope_digest": receipt.certification_scope_digest,
                "isolation_backend": receipt.isolation_backend,
                "deployment_configuration_digest": receipt.deployment_configuration_digest,
                "environment_manifest_digest": receipt.environment_manifest_digest,
                "run_configuration_digest": receipt.runtime_run_configuration_digest,
                "authority_timestamp": receipt.timestamp,
            }
        else:
            raise ClosureError("closure evidence contains a wrong-generation execution receipt")
        for field_name, observed in actual.items():
            if getattr(expected, field_name) != observed:
                raise ClosureError(f"execution {field_name} differs from ClosureRecordV2")
        if expected.certification_scope_digest != self.repository.certification_scope_digest:
            raise ClosureError("execution certification scope differs from repository scope")
        evidence_time = _require_timestamp(
            expected.authority_timestamp,
            field_name="execution authority timestamp",
        )
        if evidence_time > closure_time:
            raise ClosureError("closure predates one of its execution records")
        try:
            active = self.repository.authority_resolver.resolve_historical(
                expected.approval_digest,
                evidence_issued_at=expected.authority_timestamp,
                minimum_assurance_tier=self.repository.minimum_assurance_tier,
                certification_scope_digest=expected.certification_scope_digest,
                operating_system=expected.operating_system,
                architecture=expected.architecture,
                isolation_backend=expected.isolation_backend,
                deployment_configuration_digest=expected.deployment_configuration_digest,
                environment_manifest_digest=expected.environment_manifest_digest,
                run_configuration_digest=expected.run_configuration_digest,
            )
        except VerifierAuthorityError as exc:
            raise _closure_error("execution authority chain is not historically eligible", exc)
        if (
            active.profile.profile_digest != expected.profile_digest
            or active.deployment_review.deployment_review_digest
            != expected.deployment_review_digest
            or active.approval.approval_digest != expected.approval_digest
            or active.profile.validator_registry_digest != self.repository.registry.digest
            or active.profile.verification_policy_digest != self.repository.policy.digest
        ):
            raise ClosureError("resolved verifier authority differs from the exact closure binding")


def require_closure_v2_eligible(
    closure: str | ClosureRecordV2,
    repository: ClosureRepositoryV2,
) -> ClosureRecordV2:
    """Validate one exact generation-three closure against its repository."""

    if type(repository) is not ClosureRepositoryV2:
        raise ClosureError("V2 closure requires an exact ClosureRepositoryV2")
    return ClosureValidatorV2(repository).require_eligible(closure)


def claim_status_v2(
    claim: Claim,
    scope: ScopeRef,
    policy: AcceptancePolicy,
    repository: ClosureRepositoryV2,
) -> ClaimStatus:
    """Derive status solely from eligible generation-three closures."""

    if type(repository) is not ClosureRepositoryV2:
        raise ClosureError("V2 claim status requires an exact ClosureRepositoryV2")
    return ClosureValidatorV2(repository).claim_status(claim, scope, policy)


__all__ = [
    "CLOSURE_EVIDENCE_BINDING_V2_TYPE",
    "CLOSURE_RECORD_V2_TYPE",
    "CLOSURE_ROUTE_SUBJECT_V2_TYPE",
    "CLOSURE_V2_GENERATION",
    "ClosureEvidenceBindingV2",
    "ClosureEvidenceKindV2",
    "ClosureRecordV2",
    "ClosureRepositoryV2",
    "ClosureRouteSubjectV2",
    "ClosureValidatorV2",
    "VerifierExecutionAuthorityBindingV2",
    "claim_status_v2",
    "closure_v2_implementation_digest",
    "require_closure_v2_eligible",
]
