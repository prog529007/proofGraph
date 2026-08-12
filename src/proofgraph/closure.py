"""Policy-relative validation of immutable mathematical claim closures.

Closure is a derived view over an explicit repository snapshot.  This module
does not discover validators, artifacts, scopes, or child proofs from ambient
state: every referenced object must occur in the supplied repository and be
bound to its frozen acceptance policy.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, TypeVar

from .audit import require_audit_eligible
from .bundle import VerifiedReproductionBundle, verify_reproduction_bundle
from .canonical import canonical_json_bytes, sha256_digest, validate_digest
from .errors import ClosureError, PolicyError
from .graph import ClaimGraph, DependencyClosure
from .models import (
    AcceptancePolicy,
    Artifact,
    AuditRecord,
    Claim,
    ClaimStatus,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    ProblemManifest,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    ValidationRecord,
    ValidatorEntry,
    ValidatorRegistry,
)
from .policy import (
    PolicyResolver,
    ReproductionExecutionResolver,
    ValidationExecutionResolver,
    require_artifact_validations,
    require_reproductions,
    required_reproduction_levels,
)


_Record = TypeVar("_Record")


def _closure_error(message: str, exc: Exception | None = None) -> ClosureError:
    error = ClosureError(message)
    if exc is not None:
        error.__cause__ = exc
    return error


def _verified_index(
    records: Iterable[_Record],
    *,
    record_type: type[_Record],
    identity_field: str,
    label: str,
) -> tuple[tuple[_Record, ...], Mapping[str, _Record]]:
    immutable = tuple(records)
    result: dict[str, _Record] = {}
    for record in immutable:
        if type(record) is not record_type:
            raise ClosureError(f"{label} repository entry has the wrong record type")
        require_valid = getattr(record, "require_valid_digest", None)
        if not callable(require_valid):
            raise ClosureError(f"{label} is not a digest-bearing record")
        try:
            require_valid()
        except (TypeError, ValueError) as exc:
            raise _closure_error(f"{label} has an invalid record identity", exc)
        identity = getattr(record, identity_field, None)
        if identity in result:
            raise ClosureError(f"duplicate {label} identity {identity}")
        result[identity] = record
    return immutable, MappingProxyType(result)


@dataclass(frozen=True, slots=True)
class ClosureRepository:
    """An immutable, explicit repository snapshot used for closure decisions."""

    claims: Sequence[Claim]
    edges: Sequence[EvidenceEdge]
    artifacts: Sequence[Artifact]
    dependency_closures: Sequence[DependencyClosure]
    validations: Sequence[ValidationRecord]
    audits: Sequence[AuditRecord]
    reproductions: Sequence[ReproductionRecord]
    closures: Sequence[ClosureRecord]
    route_subjects: Sequence[ClosureRouteSubject]
    reproduction_bundles: Sequence[VerifiedReproductionBundle]
    problem_manifest: ProblemManifest
    problem_manifest_digest: str
    validation_execution_resolver: ValidationExecutionResolver
    reproduction_execution_resolver: ReproductionExecutionResolver
    policy: AcceptancePolicy
    registry: ValidatorRegistry

    _claims: Mapping[str, Claim] = field(init=False, repr=False)
    _edges: Mapping[str, EvidenceEdge] = field(init=False, repr=False)
    _artifacts: Mapping[str, Artifact] = field(init=False, repr=False)
    _dependencies: Mapping[str, DependencyClosure] = field(init=False, repr=False)
    _validations: Mapping[str, ValidationRecord] = field(init=False, repr=False)
    _audits: Mapping[str, AuditRecord] = field(init=False, repr=False)
    _reproductions: Mapping[str, ReproductionRecord] = field(init=False, repr=False)
    _closures: Mapping[str, ClosureRecord] = field(init=False, repr=False)
    _route_subjects: Mapping[str, ClosureRouteSubject] = field(
        init=False, repr=False
    )
    _bundles: Mapping[
        tuple[str, ReproductionLevel], VerifiedReproductionBundle
    ] = field(
        init=False, repr=False
    )

    def __post_init__(self) -> None:
        # Policy functions are transport-neutral, but accepted claim closure
        # deliberately narrows authority to the core's immutable runtime
        # snapshot.  A caller-provided object that merely implements the
        # resolver protocol cannot mint mathematical evidence.
        from .reproduction import ReproductionExecutionSnapshot
        from .runtime import ValidationExecutionSnapshot

        if type(self.validation_execution_resolver) is not ValidationExecutionSnapshot:
            raise ClosureError(
                "repository requires an exact immutable ValidationExecutionSnapshot"
            )
        if type(self.reproduction_execution_resolver) is not ReproductionExecutionSnapshot:
            raise ClosureError(
                "repository requires an exact immutable ReproductionExecutionSnapshot"
            )
        try:
            PolicyResolver(self.policy, self.registry)
        except (PolicyError, TypeError, ValueError) as exc:
            raise _closure_error("repository policy/registry binding is invalid", exc)
        if type(self.problem_manifest) is not ProblemManifest:
            raise ClosureError("repository problem manifest must have the exact type")
        try:
            reparsed_manifest = ProblemManifest.from_dict(
                self.problem_manifest.to_dict()
            )
        except Exception as exc:
            raise _closure_error("repository problem manifest is invalid", exc)
        if reparsed_manifest != self.problem_manifest:
            raise ClosureError("repository problem manifest is not canonical")
        expected_manifest_digest = sha256_digest(
            canonical_json_bytes(self.problem_manifest.to_dict())
        )
        if self.problem_manifest_digest != expected_manifest_digest:
            raise ClosureError(
                "repository problem manifest envelope digest is inconsistent"
            )
        if self.problem_manifest.acceptance_policy_digest != self.policy.digest:
            raise ClosureError(
                "repository problem manifest is bound to a different acceptance policy"
            )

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
            ("closures", ClosureRecord, "digest", "closure record", "_closures"),
            (
                "route_subjects",
                ClosureRouteSubject,
                "digest",
                "closure route subject",
                "_route_subjects",
            ),
        )
        for (
            public_name,
            record_type,
            identity_field,
            label,
            private_name,
        ) in collection_specs:
            immutable, index = _verified_index(
                getattr(self, public_name),
                record_type=record_type,
                identity_field=identity_field,
                label=label,
            )
            object.__setattr__(self, public_name, immutable)
            object.__setattr__(self, private_name, index)

        try:
            ClaimGraph(self.claims, self.edges)
        except Exception as exc:
            raise _closure_error("repository claim graph is invalid", exc)
        for claim in self.claims:
            if claim.problem_version != self.problem_manifest.version:
                raise ClosureError(
                    "repository claim belongs to a different problem version"
                )

        specification_hash = self.problem_manifest.formal_target.get(
            "specification_hash"
        )
        try:
            validate_digest(specification_hash)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise _closure_error(
                "repository problem manifest lacks a valid specification hash", exc
            )

        required_levels = frozenset(required_reproduction_levels(self.policy))
        immutable_bundles = tuple(self.reproduction_bundles)
        bundles: dict[
            tuple[str, ReproductionLevel], VerifiedReproductionBundle
        ] = {}
        for bundle in immutable_bundles:
            if type(bundle) is not VerifiedReproductionBundle:
                raise ClosureError(
                    "reproduction bundle repository entry has the wrong type"
                )
            try:
                # Do not dispatch through ``bundle.reverify()`` here.  This is
                # an authority boundary, and a hostile subclass could override
                # that method without parsing a single archive byte.
                verified = verify_reproduction_bundle(bundle.archive_bytes)
            except Exception as exc:
                raise _closure_error(
                    "reproduction bundle failed exact-byte reverification", exc
                )
            if verified != bundle:
                raise ClosureError("reproduction bundle snapshot changed on reverify")
            manifest = verified.manifest
            try:
                route = self.route_subject(manifest.subject_digest)
            except ClosureError as exc:
                raise _closure_error(
                    "reproduction bundle names an unknown closure route subject", exc
                )
            if manifest.acceptance_policy_digest != self.policy.digest:
                raise ClosureError(
                    "reproduction bundle is bound to a different acceptance policy"
                )
            if manifest.problem_manifest_digest != self.problem_manifest_digest:
                raise ClosureError(
                    "reproduction bundle is bound to a different ProblemManifest"
                )
            claim = self.claim(route.claim_digest)
            if (
                manifest.problem_id != self.problem_manifest.id
                or manifest.problem_version != claim.problem_version
                or manifest.problem_specification_hash != specification_hash
            ):
                raise ClosureError(
                    "reproduction bundle is bound to a different problem specification"
                )
            for command in manifest.commands:
                level = command.level
                if level not in required_levels:
                    raise ClosureError(
                        f"unexpected bundle command for non-required reproduction level {level.value}"
                    )
                matching_reproducers = tuple(
                    entry
                    for entry in self.registry.reproducer_entries
                    if entry.level is level
                    and command.command_digest in entry.allowed_command_digests
                    and entry.toolchain_digest == manifest.toolchain_digest
                )
                if len(matching_reproducers) != 1:
                    raise ClosureError(
                        "reproduction bundle command/toolchain does not resolve to "
                        "exactly one frozen reproducer"
                    )
                key = (route.digest, level)
                if key in bundles:
                    raise ClosureError(
                        "multiple reproduction bundles cover one route and level"
                    )
                bundles[key] = verified
        object.__setattr__(self, "reproduction_bundles", immutable_bundles)
        object.__setattr__(self, "_bundles", MappingProxyType(bundles))

    @property
    def claim_graph(self) -> ClaimGraph:
        # ClaimGraph currently exposes dict-backed read views.  Reconstructing
        # it prevents a caller from mutating the repository through that view.
        return ClaimGraph(self.claims, self.edges)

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

    def closure(self, digest: str) -> ClosureRecord:
        return self._lookup(self._closures, digest, "closure record")

    def route_subject(self, digest: str) -> ClosureRouteSubject:
        return self._lookup(
            self._route_subjects, digest, "closure route subject"
        )

    @staticmethod
    def _lookup(index: Mapping[str, _Record], digest: str, label: str) -> _Record:
        try:
            validate_digest(digest)
        except ValueError as exc:
            raise _closure_error(f"invalid {label} identity", exc)
        try:
            return index[digest]
        except KeyError as exc:
            raise _closure_error(f"unknown {label} {digest}", exc)

    def bundles_for(self, route_subject_digest: str) -> Mapping[ReproductionLevel, str]:
        return MappingProxyType(
            {
                level: bundle.bundle_digest
                for (subject, level), bundle in self._bundles.items()
                if subject == route_subject_digest
            }
        )

    def verified_bundles_for(
        self, route_subject_digest: str
    ) -> Mapping[ReproductionLevel, VerifiedReproductionBundle]:
        return MappingProxyType(
            {
                level: bundle
                for (subject, level), bundle in self._bundles.items()
                if subject == route_subject_digest
            }
        )

    def bundle_for(
        self, route_subject_digest: str, level: ReproductionLevel
    ) -> VerifiedReproductionBundle:
        try:
            validate_digest(route_subject_digest)
        except ValueError as exc:
            raise _closure_error("invalid closure route subject identity", exc)
        try:
            return self._bundles[(route_subject_digest, level)]
        except KeyError as exc:
            raise _closure_error(
                "no verified reproduction bundle covers the route and level", exc
            )

    def require_eligible(self, closure: str | ClosureRecord) -> ClosureRecord:
        return ClosureValidator(self).require_eligible(closure)

    def claim_status(
        self, claim: Claim, scope: ScopeRef, policy: AcceptancePolicy
    ) -> ClaimStatus:
        return ClosureValidator(self).claim_status(claim, scope, policy)


@dataclass(frozen=True, slots=True)
class ClosureValidator:
    repository: ClosureRepository

    def require_eligible(self, closure: str | ClosureRecord) -> ClosureRecord:
        if isinstance(closure, ClosureRecord):
            stored = self.repository.closure(closure.digest)
            if stored != closure:
                raise ClosureError("closure record differs from its repository object")
        elif isinstance(closure, str):
            stored = self.repository.closure(closure)
        else:
            raise ClosureError("closure must be a digest or ClosureRecord")
        return self._validate(stored, active=set(), cache={})[0]

    def claim_status(
        self, claim: Claim, scope: ScopeRef, policy: AcceptancePolicy
    ) -> ClaimStatus:
        try:
            claim.require_valid_digest()
            policy.require_valid_digest()
        except (TypeError, ValueError) as exc:
            raise _closure_error("claim status input has an invalid identity", exc)
        stored_claim = self.repository.claim(claim.claim_digest)
        if stored_claim != claim:
            raise ClosureError("claim differs from its repository object")
        if policy.digest != self.repository.policy.digest:
            raise ClosureError("repository cannot evaluate a different acceptance policy")
        if scope != claim.logical_scope:
            raise ClosureError("requested logical scope does not match the claim")

        candidates = tuple(
            closure
            for closure in self.repository.closures
            if closure.claim_digest == claim.claim_digest
            and closure.logical_scope == scope
            and closure.acceptance_policy_digest == policy.digest
        )
        statuses: set[ClaimStatus] = set()
        cache: dict[str, tuple[ClosureRecord, ClaimStatus]] = {}
        for closure in candidates:
            try:
                _, status = self._validate(closure, active=set(), cache=cache)
            except ClosureError:
                # Status is derived only from eligible closure records.
                continue
            statuses.add(status)
        if len(statuses) > 1:
            raise ClosureError("contradictory eligible closure statuses")
        if not statuses:
            return ClaimStatus.UNRESOLVED
        return next(iter(statuses))

    def _validate(
        self,
        closure: ClosureRecord,
        *,
        active: set[str],
        cache: dict[str, tuple[ClosureRecord, ClaimStatus]],
    ) -> tuple[ClosureRecord, ClaimStatus]:
        if closure.digest in cache:
            return cache[closure.digest]
        if closure.digest in active:
            raise ClosureError("child closure reference cycle detected")
        active.add(closure.digest)
        try:
            result = self._validate_uncached(closure, active=active, cache=cache)
            cache[closure.digest] = result
            return result
        finally:
            active.remove(closure.digest)

    def _validate_uncached(
        self,
        closure: ClosureRecord,
        *,
        active: set[str],
        cache: dict[str, tuple[ClosureRecord, ClaimStatus]],
    ) -> tuple[ClosureRecord, ClaimStatus]:
        repository = self.repository
        stored = repository.closure(closure.digest)
        if stored != closure:
            raise ClosureError("closure is not the exact repository record")
        try:
            closure.require_valid_digest()
        except (TypeError, ValueError) as exc:
            raise _closure_error("closure record identity is invalid", exc)

        claim = repository.claim(closure.claim_digest)
        if closure.logical_scope != claim.logical_scope:
            raise ClosureError("closure logical scope does not exactly match its claim")
        if closure.acceptance_policy_digest != repository.policy.digest:
            raise ClosureError("closure is bound to a different acceptance policy")

        closure_validator = self._resolve_closure_validator()
        if closure.closure_validator_digest != closure_validator.validator_digest:
            raise ClosureError("closure was not produced by the pinned closure validator")

        edge = repository.edge(closure.supporting_edge_digest)
        if edge.parent_claim_digest != claim.claim_digest:
            raise ClosureError("supporting edge is bound to a different claim")
        dependency = repository.dependency(closure.dependency_closure_digest)
        if dependency.root_claim_digest != claim.claim_digest:
            raise ClosureError("dependency closure is rooted at a different claim")

        child_mapping: dict[str, str] = {}
        child_statuses: dict[str, ClaimStatus] = {}
        for child_closure_digest in dependency.child_closure_digests:
            child_closure = repository.closure(child_closure_digest)
            if child_closure.claim_digest in child_mapping:
                raise ClosureError("multiple child closures map to the same claim")
            child_mapping[child_closure.claim_digest] = child_closure.digest
        if set(child_mapping) != set(edge.child_claim_digests):
            raise ClosureError("dependency closure does not name exactly the edge children")
        for child_claim_digest in edge.child_claim_digests:
            child_closure = repository.closure(child_mapping[child_claim_digest])
            _, child_status = self._validate(
                child_closure, active=active, cache=cache
            )
            child_statuses[child_claim_digest] = child_status

        try:
            recomputed = repository.claim_graph.dependency_closure(
                root_claim_digest=claim.claim_digest,
                selected_edges={claim.claim_digest: edge.edge_digest},
                child_closure_digests=child_mapping,
            )
        except Exception as exc:
            raise _closure_error("dependency closure could not be recomputed", exc)
        if dependency != recomputed:
            raise ClosureError(
                "stored dependency closure does not exactly match the selected route"
            )

        validated_artifacts = self._validate_artifacts(
            closure=closure,
            claim=claim,
            edge=edge,
            dependency=dependency,
        )
        self._validate_audit(closure, dependency)
        self._validate_reproductions(
            closure=closure,
            claim=claim,
            edge=edge,
            dependency=dependency,
        )

        evidence_valid = all(
            digest in validated_artifacts for digest in edge.evidence_artifact_digests
        )
        assembly_valid = (
            edge.assembly_artifact_digest is None
            or edge.assembly_artifact_digest in validated_artifacts
        )
        coverage_valid = (
            not edge.child_claim_digests
            or (
                edge.coverage_obligation_digest is not None
                and edge.coverage_obligation_digest in validated_artifacts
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
            raise ClosureError(f"claim graph closure rule rejected the record: {reasons}")
        return closure, structural.status

    def _resolve_closure_validator(self) -> ValidatorEntry:
        entries = tuple(
            entry
            for entry in self.repository.registry.validator_entries
            if entry.capability == "core.closure.validate"
        )
        if len(entries) != 1:
            raise ClosureError(
                "capability 'core.closure.validate' must resolve to exactly one entry"
            )
        return entries[0]

    def _expected_artifact_scopes(
        self, claim: Claim, edge: EvidenceEdge
    ) -> Mapping[str, ScopeRef]:
        expected: dict[str, ScopeRef] = {}

        def add(digest: str, scope: ScopeRef) -> None:
            previous = expected.get(digest)
            if previous is not None and previous != scope:
                raise ClosureError(
                    "one artifact is reused across incompatible logical scopes"
                )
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
        closure: ClosureRecord,
        claim: Claim,
        edge: EvidenceEdge,
        dependency: DependencyClosure,
    ) -> frozenset[str]:
        expected_scopes = self._expected_artifact_scopes(claim, edge)
        if set(expected_scopes) != set(dependency.artifact_digests):
            raise ClosureError("dependency closure has missing or extra artifacts")

        regular_ids = closure.validation_record_digests
        coverage_ids = closure.coverage_validation_record_digests
        all_ids = (*regular_ids, *coverage_ids)
        if len(all_ids) != len(set(all_ids)):
            raise ClosureError("closure validation arrays contain duplicate records")
        regular_records = tuple(
            self.repository.validation(digest) for digest in regular_ids
        )
        coverage_records = tuple(
            self.repository.validation(digest) for digest in coverage_ids
        )
        coverage_artifact = edge.coverage_obligation_digest
        for record in regular_records:
            if record.artifact_digest == coverage_artifact:
                raise ClosureError("coverage validation is in the ordinary validation array")
        for record in coverage_records:
            if record.artifact_digest != coverage_artifact:
                raise ClosureError("non-coverage validation is in the coverage array")

        expected_regular: list[str] = []
        expected_coverage: list[str] = []
        validated: set[str] = set()
        for artifact_digest in dependency.artifact_digests:
            artifact = self.repository.artifact(artifact_digest)
            if artifact.problem_version != claim.problem_version:
                raise ClosureError("closure artifact belongs to another problem version")
            if artifact.logical_scope != expected_scopes[artifact_digest]:
                raise ClosureError("closure artifact has an incompatible logical scope")
            is_coverage = artifact_digest == coverage_artifact
            pool = coverage_records if is_coverage else regular_records
            candidates = tuple(
                record for record in pool if record.artifact_digest == artifact_digest
            )
            try:
                selected = require_artifact_validations(
                    artifact,
                    candidates,
                    policy=self.repository.policy,
                    registry=self.repository.registry,
                    execution_resolver=self.repository.validation_execution_resolver,
                    problem_manifest_digest=self.repository.problem_manifest_digest,
                )
            except PolicyError as exc:
                raise _closure_error(
                    f"artifact {artifact_digest} lacks complete eligible validation", exc
                )
            target = expected_coverage if is_coverage else expected_regular
            target.extend(record.digest for record in selected)
            validated.add(artifact_digest)

        if regular_ids != tuple(expected_regular):
            raise ClosureError(
                "validation_record_digests do not exactly name the records used"
            )
        if coverage_ids != tuple(expected_coverage):
            raise ClosureError(
                "coverage_validation_record_digests do not exactly name coverage checks"
            )
        return frozenset(validated)

    def _validate_audit(
        self, closure: ClosureRecord, dependency: DependencyClosure
    ) -> None:
        if len(closure.audit_record_digests) != 1:
            raise ClosureError("closure requires exactly one dependency audit record")
        audit = self.repository.audit(closure.audit_record_digests[0])
        try:
            require_audit_eligible(
                audit,
                subject_digest=dependency.digest,
                policy=self.repository.policy,
                registry=self.repository.registry,
                capability="core.audit.dependency",
            )
        except PolicyError as exc:
            raise _closure_error("dependency audit is not eligible", exc)

    def _validate_reproductions(
        self,
        *,
        closure: ClosureRecord,
        claim: Claim,
        edge: EvidenceEdge,
        dependency: DependencyClosure,
    ) -> None:
        recomputed_route = ClosureRouteSubject(
            problem_manifest_digest=self.repository.problem_manifest_digest,
            claim_digest=claim.claim_digest,
            logical_scope=claim.logical_scope,
            derived_status=closure.derived_status,
            supporting_edge_digest=edge.edge_digest,
            dependency_closure_digest=dependency.digest,
            acceptance_policy_digest=self.repository.policy.digest,
            closure_validator_digest=closure.closure_validator_digest,
        ).with_digest()
        route = self.repository.route_subject(recomputed_route.digest)
        if route != recomputed_route:
            raise ClosureError(
                "stored closure route subject differs from the exact selected route"
            )

        reproduction_ids = closure.reproduction_record_digests
        if len(reproduction_ids) != len(set(reproduction_ids)):
            raise ClosureError("closure reproduction array contains duplicates")
        records = tuple(
            self.repository.reproduction(digest) for digest in reproduction_ids
        )
        try:
            selected = require_reproductions(
                records,
                route_subject=route,
                problem_manifest_digest=self.repository.problem_manifest_digest,
                bundles=self.repository.verified_bundles_for(route.digest),
                policy=self.repository.policy,
                registry=self.repository.registry,
                execution_resolver=self.repository.reproduction_execution_resolver,
            )
        except PolicyError as exc:
            raise _closure_error("required claim reproduction is not eligible", exc)
        if reproduction_ids != tuple(record.digest for record in selected):
            raise ClosureError(
                "reproduction_record_digests do not exactly name required reproductions"
            )
        for record in selected:
            bundle = self.repository.bundle_for(route.digest, record.level)
            if bundle.manifest.toolchain_digest != record.toolchain_digest:
                raise ClosureError(
                    "reproduction bundle toolchain differs from its execution record"
                )
            commands = tuple(
                command
                for command in bundle.manifest.commands
                if command.level is record.level
                and command.command_digest == record.command_digest
            )
            if len(commands) != 1:
                raise ClosureError(
                    "eligible reproduction command is not present exactly once in the verified bundle"
                )
            if commands[0].expected_exit_code != record.exit_code:
                raise ClosureError(
                    "reproduction record exit code differs from its frozen bundle command"
                )


def require_closure_eligible(
    closure: str | ClosureRecord, repository: ClosureRepository
) -> ClosureRecord:
    """Validate one closure record against an explicit repository snapshot."""

    return ClosureValidator(repository).require_eligible(closure)


def claim_status(
    claim: Claim,
    scope: ScopeRef,
    policy: AcceptancePolicy,
    repository: ClosureRepository,
) -> ClaimStatus:
    """Derive policy-relative truth status from eligible closure records."""

    return ClosureValidator(repository).claim_status(claim, scope, policy)


__all__ = [
    "ClosureRepository",
    "ClosureValidator",
    "claim_status",
    "require_closure_eligible",
]
