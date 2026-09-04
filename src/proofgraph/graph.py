"""Integrity and structural derivation for the immutable claim graph.

This module knows the generic AND/OR closure rules but no mathematical domain
semantics. Coverage, artifact validation, trust, audit, and reproduction are
separate gates; callers must supply their checked outcomes before a structural
route can be considered closable.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import Enum

from .canonical import SCHEMA_VERSION, SchemaValidationError, validate_digest
from .errors import ClosureError, IntegrityError
from .models import Claim, ClaimStatus, EvidenceEdge, StrictModel


class EvidenceEdgeKind(str, Enum):
    DECOMPOSES_INTO = "decomposes_into"
    ALTERNATIVE_ROUTE = "alternative_route"
    DEPENDS_ON = "depends_on"
    COVERS = "covers"
    TESTS = "tests"
    REFUTES = "refutes"
    GENERALIZES = "generalizes"
    VERIFIED_BY = "verified_by"
    FORMALIZES = "formalizes"
    EQUIVALENT_TO = "equivalent_to"
    DERIVED_FROM = "derived_from"
    FORKS = "forks"
    SUPERSEDES = "supersedes"
    RETRACTS = "retracts"


_DEPENDENCY_KINDS = {
    EvidenceEdgeKind.DECOMPOSES_INTO,
    EvidenceEdgeKind.ALTERNATIVE_ROUTE,
    EvidenceEdgeKind.DEPENDS_ON,
    EvidenceEdgeKind.FORMALIZES,
}
_CLOSING_PROOF_KINDS = {
    EvidenceEdgeKind.DECOMPOSES_INTO,
    EvidenceEdgeKind.ALTERNATIVE_ROUTE,
    EvidenceEdgeKind.VERIFIED_BY,
    EvidenceEdgeKind.FORMALIZES,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class DependencyClosure(StrictModel):
    """Canonical, explicitly sorted transitive closure of one proof route."""

    IDENTITY_FIELD = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    root_claim_digest: str
    claim_digests: tuple[str, ...]
    edge_digests: tuple[str, ...]
    artifact_digests: tuple[str, ...]
    child_closure_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "digest",
            "root_claim_digest",
            "claim_digests",
            "edge_digests",
            "artifact_digests",
            "child_closure_digests",
        ):
            value = getattr(self, name)
            if name == "digest" and value == "":
                continue
            values = value if isinstance(value, tuple) else (value,)
            for item in values:
                validate_digest(item)
        for name in (
            "claim_digests",
            "edge_digests",
            "artifact_digests",
            "child_closure_digests",
        ):
            values = getattr(self, name)
            if values != tuple(sorted(set(values))):
                raise SchemaValidationError(
                    f"DependencyClosure.{name} must be sorted and duplicate-free"
                )
        if self.root_claim_digest not in self.claim_digests:
            raise SchemaValidationError(
                "DependencyClosure.claim_digests must contain root_claim_digest"
            )


@dataclass(frozen=True, slots=True)
class StructuralClosureResult:
    eligible: bool
    status: ClaimStatus | None
    reasons: tuple[str, ...]


class ClaimGraph:
    """Read-only validated view of claims and evidence edges."""

    interface_version = "core.claim-graph/1"

    def __init__(self, claims: Iterable[Claim], edges: Iterable[EvidenceEdge]):
        self._claims = self._index_claims(claims)
        self._edges = self._index_edges(edges)
        self._validate_references()
        self._validate_closing_shapes()
        self._reject_dependency_cycles()

    @staticmethod
    def _index_claims(claims: Iterable[Claim]) -> dict[str, Claim]:
        result: dict[str, Claim] = {}
        for claim in claims:
            claim.require_valid_digest()
            previous = result.get(claim.claim_digest)
            if previous is not None and previous != claim:
                raise IntegrityError(f"conflicting claim identity {claim.claim_digest}")
            result[claim.claim_digest] = claim
        return result

    @staticmethod
    def _index_edges(edges: Iterable[EvidenceEdge]) -> dict[str, EvidenceEdge]:
        result: dict[str, EvidenceEdge] = {}
        for edge in edges:
            edge.require_valid_digest()
            try:
                EvidenceEdgeKind(edge.kind)
            except ValueError as exc:
                raise SchemaValidationError(f"unknown evidence edge kind {edge.kind!r}") from exc
            previous = result.get(edge.edge_digest)
            if previous is not None and previous != edge:
                raise IntegrityError(f"conflicting edge identity {edge.edge_digest}")
            result[edge.edge_digest] = edge
        return result

    @property
    def claims(self) -> Mapping[str, Claim]:
        return self._claims

    @property
    def edges(self) -> Mapping[str, EvidenceEdge]:
        return self._edges

    def claim(self, digest: str) -> Claim:
        try:
            return self._claims[digest]
        except KeyError as exc:
            raise IntegrityError(f"unknown claim {digest}") from exc

    def edge(self, digest: str) -> EvidenceEdge:
        try:
            return self._edges[digest]
        except KeyError as exc:
            raise IntegrityError(f"unknown evidence edge {digest}") from exc

    def routes_for(self, claim_digest: str) -> tuple[EvidenceEdge, ...]:
        self.claim(claim_digest)
        return tuple(
            sorted(
                (
                    edge
                    for edge in self._edges.values()
                    if edge.parent_claim_digest == claim_digest
                ),
                key=lambda edge: edge.edge_digest,
            )
        )

    def _validate_references(self) -> None:
        for edge in self._edges.values():
            parent = self._claims.get(edge.parent_claim_digest)
            if parent is None:
                raise IntegrityError(
                    f"edge {edge.edge_digest} has missing parent {edge.parent_claim_digest}"
                )
            if len(edge.child_claim_digests) != len(set(edge.child_claim_digests)):
                raise IntegrityError(f"edge {edge.edge_digest} repeats a child claim")
            for child_digest in edge.child_claim_digests:
                child = self._claims.get(child_digest)
                if child is None:
                    raise IntegrityError(
                        f"edge {edge.edge_digest} has missing child {child_digest}"
                    )
                if child.claim_digest == parent.claim_digest:
                    raise IntegrityError(f"edge {edge.edge_digest} is self-dependent")
                if child.problem_version != parent.problem_version:
                    raise IntegrityError(
                        f"edge {edge.edge_digest} crosses problem versions without transport"
                    )

    def _validate_closing_shapes(self) -> None:
        for edge in self._edges.values():
            kind = EvidenceEdgeKind(edge.kind)
            if kind in {
                EvidenceEdgeKind.DECOMPOSES_INTO,
                EvidenceEdgeKind.ALTERNATIVE_ROUTE,
            } or (kind is EvidenceEdgeKind.FORMALIZES and edge.child_claim_digests):
                if not edge.child_claim_digests:
                    raise IntegrityError(f"{kind.value} edge requires child claims")
                if edge.assembly_artifact_digest is None:
                    raise IntegrityError(f"{kind.value} edge requires an assembly artifact")
                if edge.coverage_obligation_digest is None:
                    raise IntegrityError(f"{kind.value} edge requires a coverage obligation")
            if kind in {EvidenceEdgeKind.VERIFIED_BY, EvidenceEdgeKind.REFUTES}:
                if edge.child_claim_digests:
                    raise IntegrityError(f"{kind.value} edge must be a leaf route")
                if not edge.evidence_artifact_digests:
                    raise IntegrityError(f"{kind.value} edge requires evidence artifacts")
            if kind is EvidenceEdgeKind.FORMALIZES:
                if not edge.evidence_artifact_digests:
                    raise IntegrityError("formalizes edge requires formal evidence")

    def _reject_dependency_cycles(self) -> None:
        adjacency: dict[str, set[str]] = {digest: set() for digest in self._claims}
        for edge in self._edges.values():
            if EvidenceEdgeKind(edge.kind) in _DEPENDENCY_KINDS:
                adjacency[edge.parent_claim_digest].update(edge.child_claim_digests)
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(digest: str) -> None:
            if digest in visiting:
                raise IntegrityError(f"claim dependency cycle contains {digest}")
            if digest in visited:
                return
            visiting.add(digest)
            for child in sorted(adjacency[digest]):
                visit(child)
            visiting.remove(digest)
            visited.add(digest)

        for digest in sorted(adjacency):
            visit(digest)

    def structural_closure(
        self,
        *,
        claim_digest: str,
        supporting_edge_digest: str,
        requested_status: ClaimStatus,
        child_statuses: Mapping[str, ClaimStatus],
        evidence_valid: bool,
        assembly_valid: bool,
        coverage_valid: bool,
    ) -> StructuralClosureResult:
        """Apply only the generic AND/OR/refutation closure rule."""

        claim = self.claim(claim_digest)
        edge = self.edge(supporting_edge_digest)
        reasons: list[str] = []
        if edge.parent_claim_digest != claim.claim_digest:
            reasons.append("supporting edge targets a different claim")
        kind = EvidenceEdgeKind(edge.kind)
        derived: ClaimStatus | None = None
        if kind is EvidenceEdgeKind.REFUTES:
            derived = ClaimStatus.DISPROVED
            if not evidence_valid:
                reasons.append("counterexample evidence is not valid")
        elif kind in _CLOSING_PROOF_KINDS:
            derived = ClaimStatus.PROVED
            if not evidence_valid:
                reasons.append("proof evidence is not valid")
            if kind in {
                EvidenceEdgeKind.DECOMPOSES_INTO,
                EvidenceEdgeKind.ALTERNATIVE_ROUTE,
                EvidenceEdgeKind.FORMALIZES,
            } and edge.assembly_artifact_digest is not None and not assembly_valid:
                reasons.append("assembly evidence is not valid")
            if edge.child_claim_digests:
                missing = [
                    child
                    for child in edge.child_claim_digests
                    if child_statuses.get(child) is not ClaimStatus.PROVED
                ]
                if missing:
                    reasons.append("not every required child claim is proved")
                if not coverage_valid:
                    reasons.append("child scopes do not have accepted exact coverage")
        else:
            reasons.append(f"edge kind {kind.value} cannot close a claim")
        if derived is not requested_status:
            reasons.append(
                f"requested status {requested_status.value} does not match route status "
                f"{derived.value if derived else 'none'}"
            )
        return StructuralClosureResult(
            eligible=not reasons,
            status=derived if not reasons else None,
            reasons=tuple(reasons),
        )

    def dependency_closure(
        self,
        *,
        root_claim_digest: str,
        selected_edges: Mapping[str, str],
        child_closure_digests: Mapping[str, str] | None = None,
    ) -> DependencyClosure:
        """Build the exact route closure selected by immutable edge identity."""

        child_closures = child_closure_digests or {}
        claims: set[str] = set()
        edges: set[str] = set()
        artifacts: set[str] = set()
        closure_records: set[str] = set()
        active: set[str] = set()

        def collect(claim_digest: str) -> None:
            if claim_digest in active:
                raise ClosureError("selected proof route is cyclic")
            if claim_digest in claims:
                return
            active.add(claim_digest)
            claim = self.claim(claim_digest)
            claims.add(claim_digest)
            artifacts.add(claim.statement_artifact_digest)
            edge_digest = selected_edges.get(claim_digest)
            if edge_digest is None:
                raise ClosureError(f"selected route omits claim {claim_digest}")
            edge = self.edge(edge_digest)
            if edge.parent_claim_digest != claim_digest:
                raise ClosureError(f"selected edge {edge_digest} targets another claim")
            edges.add(edge_digest)
            artifacts.update(edge.evidence_artifact_digests)
            if edge.assembly_artifact_digest is not None:
                artifacts.add(edge.assembly_artifact_digest)
            if edge.coverage_obligation_digest is not None:
                artifacts.add(edge.coverage_obligation_digest)
            for child_digest in edge.child_claim_digests:
                child_closure = child_closures.get(child_digest)
                if child_closure is None:
                    collect(child_digest)
                else:
                    validate_digest(child_closure)
                    closure_records.add(child_closure)
                    claims.add(child_digest)
                    artifacts.add(self.claim(child_digest).statement_artifact_digest)
            active.remove(claim_digest)

        collect(root_claim_digest)
        return DependencyClosure(
            root_claim_digest=root_claim_digest,
            claim_digests=tuple(sorted(claims)),
            edge_digests=tuple(sorted(edges)),
            artifact_digests=tuple(sorted(artifacts)),
            child_closure_digests=tuple(sorted(closure_records)),
        ).with_digest()


__all__ = [
    "ClaimGraph",
    "DependencyClosure",
    "EvidenceEdgeKind",
    "StructuralClosureResult",
]
