"""Reuse-first proof architecture for empirically supported spider patterns.

This module does not prove a pattern and does not run a solver.  It projects a
pattern synthesis onto the proof routes already present in the universal
spider work, groups repeated obligations, and emits ordinary ProofGraph claim
and dependency records inside an authority-inert research seed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.research import ResearchOutputBlob
from proofgraph_research.journal import ResearchInitialGraph
from proofgraph_spider_universal_round8.frontier import (
    FiveArmProfile,
    classify_profile,
)

from .patterns import (
    EdgeCountSuffixPattern,
    FixedFiveArmTailRayPattern,
    SpiderPatternCandidate,
    SpiderPatternSynthesis,
)


class SpiderProofArchitectureError(ValueError):
    """A pattern synthesis cannot be mapped to the retained route catalog."""


ARCHITECTURE_PROFILE: Final[str] = "proofgraph.spiders.research.proof-architecture/2"
ARCHITECTURE_DOMAIN: Final[str] = "proofgraph.spiders.research.proof-architecture@2"
ARCHITECTURE_PROBLEM: Final[str] = "proofgraph.spiders.research.proof-architecture/2"
STATEMENT_KIND: Final[str] = "core/FormalStatement@1"
STATEMENT_MEDIA_TYPE: Final[str] = "text/plain; charset=utf-8"

LEAN_ROUTE: Final[str] = "lean-route-available"
PAPER_ROUTE: Final[str] = "paper-route-needs-formalization"
EMPIRICAL_ROUTE: Final[str] = "empirical-only-needs-structural-explanation"
REUSED_BRIDGE: Final[str] = "reused-lean-bridge"

SAFE_ZONE_TASK_ID: Final[str] = "reuse-safe-zone-assembly"
FOUR_TWOS_TASK_ID: Final[str] = "formalize-four-twos-hub-zero"
NEAR_UNIFORM_TASK_ID: Final[str] = "formalize-near-uniform-hub-zero"
EDGE_SUFFIX_TASK_ID: Final[str] = "explain-empirical-edge-suffix"
EMPIRICAL_PREFIX_TASK_ID_PREFIX: Final[str] = "explain-empirical-prefix"

SAFE_ZONE_SOURCE: Final[str] = (
    "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
    "SafeZoneParityCompletion.lean"
)
SAFE_ZONE_THEOREM: Final[str] = (
    "ProofGraphSpiderUniversal.safeZoneAssemblyObligation_closed"
)
LITERATURE_REVIEW_SOURCE: Final[str] = (
    "problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/"
    "spider_universal_round2/five_arm_literature_verification.md"
)


def _require_digest(value: object, label: str) -> None:
    if (
        type(value) is not str
        or len(value) != 71
        or not value.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in value[7:])
    ):
        raise SpiderProofArchitectureError(f"{label} must be a canonical digest")


def _require_string_tuple(value: object, label: str) -> None:
    if type(value) is not tuple or any(
        type(item) is not str or not item for item in value
    ):
        raise SpiderProofArchitectureError(f"{label} must be an exact string tuple")


@dataclass(frozen=True, slots=True)
class _CatalogEntry:
    task_id: str
    status: str
    prefixes: tuple[tuple[int, int, int, int, int], ...]
    statement: str
    source_refs: tuple[str, ...]
    theorem_refs: tuple[str, ...]


_CATALOG: Final[tuple[_CatalogEntry, ...]] = (
    _CatalogEntry(
        "reuse-uniform-two-ground",
        LEAN_ROUTE,
        ((2, 2, 2, 2, 2),),
        "The five-arm spider S(2,2,2,2,2) has a hub-zero graceful labeling.",
        (
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "UniformTwoRoute.lean",
        ),
        ("ProofGraphSpiderUniversal.s22222_hubZero_isGraceful",),
    ),
    _CatalogEntry(
        "reuse-endpoint-ten-s2223q",
        LEAN_ROUTE,
        ((2, 2, 2, 3, 3), (2, 2, 2, 3, 4)),
        "Every five-arm spider S(2,2,2,3,q), q>=3, has a hub-zero graceful labeling.",
        (
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "EndpointTenFamily.lean",
        ),
        ("ProofGraphSpiderUniversal.endpointTen_all_s2223q_hubZero",),
    ),
    _CatalogEntry(
        "reuse-two-three-three-three",
        LEAN_ROUTE,
        ((2, 3, 3, 3, 3),),
        "Every five-arm spider S(2,3,3,3,e), e>=3, has a hub-zero graceful labeling.",
        (
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "ShiftedThreeThreeCompletion.lean",
        ),
        ("ProofGraphSpiderUniversal.twoThreeThreeThree_hubZero_all",),
    ),
    _CatalogEntry(
        "reuse-endpoint-twelve-s2224q",
        LEAN_ROUTE,
        ((2, 2, 2, 4, 4),),
        "Every five-arm spider S(2,2,2,4,q), q>=4, has a hub-zero graceful labeling.",
        (
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "EndpointTwelveFamily.lean",
        ),
        ("ProofGraphSpiderUniversal.endpointTwelve_all_s2224q_hubZero",),
    ),
    _CatalogEntry(
        "reuse-terminal-boundary-long-tail",
        LEAN_ROUTE,
        ((2, 2, 3, 3, 4),),
        "Every five-arm spider S(2,2,3,3,n), n>=4, has a hub-zero graceful labeling.",
        (
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "TerminalBoundaryLongTail.lean",
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "TopFivePathCover.lean",
        ),
        (
            "ProofGraphSpiderUniversal.terminalBoundaryLongTail_hubZero",
            "ProofGraphSpiderUniversal.topFiveCoreCover14_hubZeroGraceful",
        ),
    ),
    _CatalogEntry(
        "reuse-diagonal-three",
        LEAN_ROUTE,
        ((3, 3, 3, 3, 3),),
        "Every five-arm spider S(3,3,n,n,n), n>=3, has a hub-zero graceful labeling.",
        (
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "ShiftedThreeEqualAmalgamation.lean",
        ),
        ("ProofGraphSpiderUniversal.diagonalThree_hubZero_all",),
    ),
    _CatalogEntry(
        FOUR_TWOS_TASK_ID,
        PAPER_ROUTE,
        ((2, 2, 2, 2, 3), (2, 2, 2, 2, 4), (2, 2, 2, 2, 5)),
        "Every five-arm spider S(2,2,2,2,L), L>=2, has a hub-zero graceful labeling.",
        (LITERATURE_REVIEW_SOURCE,),
        ("Shan-Zhong Theorem 4",),
    ),
    _CatalogEntry(
        NEAR_UNIFORM_TASK_ID,
        PAPER_ROUTE,
        ((2, 2, 3, 3, 3),),
        "Every sorted near-uniform five-arm spider has a hub-zero graceful labeling.",
        (LITERATURE_REVIEW_SOURCE,),
        ("Bahls-Lake-Wertheim Theorem 1, odd-five-leg construction",),
    ),
)

_BY_PREFIX: Final[dict[tuple[int, int, int, int, int], _CatalogEntry]] = {
    prefix: entry for entry in _CATALOG for prefix in entry.prefixes
}
_BY_TASK_ID: Final[dict[str, _CatalogEntry]] = {
    entry.task_id: entry for entry in _CATALOG
}
_ALTERNATE_TASK_IDS_BY_PREFIX: Final[
    dict[tuple[int, int, int, int, int], tuple[str, ...]]
] = {
    # S(2,2,2,2,3) lies in both retained paper constructions.  Preserve the
    # alternate because neither route has yet been formalized locally.
    (2, 2, 2, 2, 3): (NEAR_UNIFORM_TASK_ID,),
}


def _catalog_routes(
    prefix: tuple[int, int, int, int, int],
) -> tuple[_CatalogEntry, ...]:
    primary = _BY_PREFIX.get(prefix)
    if primary is None:
        return ()
    return (
        primary,
        *(
            _BY_TASK_ID[task_id]
            for task_id in _ALTERNATE_TASK_IDS_BY_PREFIX.get(prefix, ())
        ),
    )


def _empirical_prefix_entry(
    prefix: tuple[int, int, int, int, int],
) -> _CatalogEntry:
    """Represent a newly synthesized prefix as an explicit open obligation."""

    profile = "-".join(str(value) for value in prefix)
    rendered = ",".join(str(value) for value in prefix)
    return _CatalogEntry(
        f"{EMPIRICAL_PREFIX_TASK_ID_PREFIX}-{profile}",
        EMPIRICAL_ROUTE,
        (prefix,),
        (
            f"Establish a hub-zero graceful labeling for the five-arm residual "
            f"S({rendered}), supplying the retained Safe-Zone tail-ray route."
        ),
        ("src/proofgraph_spider_research/patterns.py",),
        (),
    )


@dataclass(frozen=True, slots=True)
class SpiderArchitectureRoute:
    candidate_payload_digest: str
    candidate_claim_digest: str
    catalog_status: str
    task_id: str
    task_claim_digest: str
    safe_zone_claim_digest: str | None
    fixed_prefix: tuple[int, int, int, int, int] | None
    round8_classification: str | None
    source_refs: tuple[str, ...]
    theorem_refs: tuple[str, ...]

    def __post_init__(self) -> None:
        _require_digest(
            self.candidate_payload_digest, "route candidate payload digest"
        )
        _require_digest(self.candidate_claim_digest, "route candidate claim digest")
        _require_digest(self.task_claim_digest, "route task claim digest")
        if self.safe_zone_claim_digest is not None:
            _require_digest(self.safe_zone_claim_digest, "route Safe-Zone digest")
        if (
            type(self.catalog_status) is not str
            or self.catalog_status
            not in {LEAN_ROUTE, PAPER_ROUTE, EMPIRICAL_ROUTE}
            or type(self.task_id) is not str
            or not self.task_id
        ):
            raise SpiderProofArchitectureError("route catalog metadata is invalid")
        if self.fixed_prefix is not None and (
            type(self.fixed_prefix) is not tuple
            or len(self.fixed_prefix) != 5
            or any(type(item) is not int or item < 2 for item in self.fixed_prefix)
            or tuple(sorted(self.fixed_prefix)) != self.fixed_prefix
        ):
            raise SpiderProofArchitectureError("route fixed prefix is invalid")
        if self.round8_classification is not None and (
            type(self.round8_classification) is not str
            or not self.round8_classification
        ):
            raise SpiderProofArchitectureError("route annotation is invalid")
        _require_string_tuple(self.source_refs, "route source refs")
        _require_string_tuple(self.theorem_refs, "route theorem refs")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": "none",
            "candidate_claim_digest": self.candidate_claim_digest,
            "candidate_payload_digest": self.candidate_payload_digest,
            "catalog_status": self.catalog_status,
            "fixed_prefix": None if self.fixed_prefix is None else list(self.fixed_prefix),
            "round8_classification": self.round8_classification,
            "safe_zone_claim_digest": self.safe_zone_claim_digest,
            "source_refs": list(self.source_refs),
            "task_claim_digest": self.task_claim_digest,
            "task_id": self.task_id,
            "theorem_refs": list(self.theorem_refs),
        }


@dataclass(frozen=True, slots=True)
class SpiderLemmaTask:
    task_id: str
    status: str
    claim_digest: str
    covered_candidate_payload_digests: tuple[str, ...]
    source_refs: tuple[str, ...]
    theorem_refs: tuple[str, ...]
    selection_eligible: bool

    def __post_init__(self) -> None:
        if (
            type(self.task_id) is not str
            or not self.task_id
            or type(self.status) is not str
            or self.status
            not in {LEAN_ROUTE, PAPER_ROUTE, EMPIRICAL_ROUTE, REUSED_BRIDGE}
            or type(self.selection_eligible) is not bool
        ):
            raise SpiderProofArchitectureError("lemma task metadata is invalid")
        _require_digest(self.claim_digest, "lemma task claim digest")
        covered = self.covered_candidate_payload_digests
        if type(covered) is not tuple:
            raise SpiderProofArchitectureError("lemma task coverage must be a tuple")
        for digest in covered:
            _require_digest(digest, "lemma task covered candidate digest")
        if covered != tuple(sorted(set(covered))):
            raise SpiderProofArchitectureError(
                "lemma task coverage must be sorted and unique"
            )
        _require_string_tuple(self.source_refs, "lemma task source refs")
        _require_string_tuple(self.theorem_refs, "lemma task theorem refs")

    @property
    def leverage(self) -> int:
        return len(self.covered_candidate_payload_digests)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": "none",
            "claim_digest": self.claim_digest,
            "covered_candidate_payload_digests": list(
                self.covered_candidate_payload_digests
            ),
            "leverage": self.leverage,
            "selection_eligible": self.selection_eligible,
            "source_refs": list(self.source_refs),
            "status": self.status,
            "task_id": self.task_id,
            "theorem_refs": list(self.theorem_refs),
        }


@dataclass(frozen=True, slots=True)
class _ArchitectureParts:
    synthesis_payload_digest: str
    routes: tuple[SpiderArchitectureRoute, ...]
    tasks: tuple[SpiderLemmaTask, ...]
    ranked_open_task_ids: tuple[str, ...]
    selected_task_id: str | None
    initial_graph: ResearchInitialGraph
    blobs: tuple[ResearchOutputBlob, ...]


@dataclass(frozen=True, slots=True)
class SpiderProofArchitecture:
    synthesis_payload_digest: str
    routes: tuple[SpiderArchitectureRoute, ...]
    tasks: tuple[SpiderLemmaTask, ...]
    ranked_open_task_ids: tuple[str, ...]
    selected_task_id: str | None
    initial_graph: ResearchInitialGraph
    blobs: tuple[ResearchOutputBlob, ...]

    def __post_init__(self) -> None:
        _require_digest(self.synthesis_payload_digest, "architecture synthesis digest")
        if (
            type(self.routes) is not tuple
            or any(type(route) is not SpiderArchitectureRoute for route in self.routes)
            or type(self.tasks) is not tuple
            or any(type(task) is not SpiderLemmaTask for task in self.tasks)
            or type(self.ranked_open_task_ids) is not tuple
            or any(type(task_id) is not str for task_id in self.ranked_open_task_ids)
            or (
                self.selected_task_id is not None
                and type(self.selected_task_id) is not str
            )
            or type(self.initial_graph) is not ResearchInitialGraph
        ):
            raise SpiderProofArchitectureError(
                "architecture fields must use their exact record types"
            )
        for route in self.routes:
            route.__post_init__()
        for task in self.tasks:
            task.__post_init__()
        self.initial_graph.__post_init__()
        self.initial_graph.require_valid_digest()
        if type(self.blobs) is not tuple or any(
            type(blob) is not ResearchOutputBlob for blob in self.blobs
        ):
            raise SpiderProofArchitectureError(
                "architecture blobs must be an exact tuple"
            )
        for blob in self.blobs:
            blob.__post_init__()
        synthesis_blobs = tuple(
            blob
            for blob in self.blobs
            if blob.payload_digest == self.synthesis_payload_digest
        )
        if (
            len(synthesis_blobs) != 1
            or synthesis_blobs[0].media_type
            != "application/vnd.proofgraph.spider-pattern-synthesis+json"
        ):
            raise SpiderProofArchitectureError(
                "architecture must carry its exact pattern synthesis"
            )
        try:
            synthesis = SpiderPatternSynthesis.from_bytes(synthesis_blobs[0].payload)
        except (TypeError, ValueError) as exc:
            raise SpiderProofArchitectureError(
                "architecture pattern synthesis is invalid"
            ) from exc
        expected = _assemble_spider_proof_architecture(synthesis)
        actual_fields = (
            self.synthesis_payload_digest,
            self.routes,
            self.tasks,
            self.ranked_open_task_ids,
            self.selected_task_id,
            self.initial_graph,
            self.blobs,
        )
        expected_fields = (
            expected.synthesis_payload_digest,
            expected.routes,
            expected.tasks,
            expected.ranked_open_task_ids,
            expected.selected_task_id,
            expected.initial_graph,
            expected.blobs,
        )
        if actual_fields != expected_fields:
            raise SpiderProofArchitectureError(
                "architecture differs from the canonical synthesis projection"
            )
        ClaimGraph(self.initial_graph.claims, self.initial_graph.edges)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": "none",
            "authoritative_status_created": False,
            "closure_created": False,
            "edge_count": len(self.initial_graph.edges),
            "initial_graph": self.initial_graph.to_dict(),
            "initial_state_digest": self.initial_graph.initial_state_digest,
            "mathematical_result_created": False,
            "profile": ARCHITECTURE_PROFILE,
            "ranked_open_task_ids": list(self.ranked_open_task_ids),
            "routes": [route.to_dict() for route in self.routes],
            "schema_version": 1,
            "selected_task_id": self.selected_task_id,
            "synthesis_payload_digest": self.synthesis_payload_digest,
            "tasks": [task.to_dict() for task in self.tasks],
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _statement_record(
    statement: str,
    *,
    kind: str,
    scope: ScopeRef,
) -> tuple[ResearchOutputBlob, Artifact, Claim]:
    payload = (statement.rstrip("\n") + "\n").encode("utf-8")
    blob = ResearchOutputBlob.capture(STATEMENT_MEDIA_TYPE, payload)
    artifact = Artifact(
        payload_digest=blob.payload_digest,
        kind=STATEMENT_KIND,
        problem_version=ARCHITECTURE_PROBLEM,
        domain_pack_and_version=ARCHITECTURE_DOMAIN,
        logical_scope=scope,
        producer_attempt="proof-architecture-static-mapper-v1",
        parent_artifact_digests=(),
        declared_trust_requirements={"authority_effect": "none"},
        provenance={"profile": ARCHITECTURE_PROFILE},
        media_type=STATEMENT_MEDIA_TYPE,
    ).with_digest()
    claim = Claim(
        problem_version=ARCHITECTURE_PROBLEM,
        kind=kind,
        statement_artifact_digest=artifact.artifact_digest,
        logical_scope=scope,
    ).with_digest()
    return blob, artifact, claim


def _candidate_statement(candidate: SpiderPatternCandidate) -> str:
    if type(candidate.pattern) is EdgeCountSuffixPattern:
        return (
            "Empirical candidate: every scoped six-arm spider with at least "
            f"{candidate.pattern.minimum_edge_count} edges is graceful."
        )
    pattern = candidate.pattern
    profile = ",".join(str(value) for value in pattern.fixed_prefix)
    return (
        f"Empirical candidate: every S({profile},n) with "
        f"n>={pattern.minimum_tail_length} is graceful."
    )


def _open_rank(task: SpiderLemmaTask) -> tuple[int, int, str]:
    priority = 0 if task.status == PAPER_ROUTE else 1
    return (priority, -task.leverage, task.task_id)


def _assemble_spider_proof_architecture(
    synthesis: SpiderPatternSynthesis,
) -> _ArchitectureParts:

    if type(synthesis) is not SpiderPatternSynthesis:
        raise SpiderProofArchitectureError("architecture requires exact synthesis")
    synthesis.__post_init__()
    scope_payload = {
        "profile": ARCHITECTURE_PROFILE,
        "synthesis_payload_digest": synthesis.payload_digest,
    }
    scope = ScopeRef(
        domain_pack_and_version=ARCHITECTURE_DOMAIN,
        normalized_scope_digest=sha256_digest(canonical_json_bytes(scope_payload)),
        scope_payload=scope_payload,
    )

    blobs: list[ResearchOutputBlob] = [
        ResearchOutputBlob.capture(
            "application/vnd.proofgraph.spider-pattern-synthesis+json",
            synthesis.to_bytes(),
        )
    ]
    artifacts: list[Artifact] = []
    claims: list[Claim] = []
    root_blob, root_artifact, root_claim = _statement_record(
        "Which reusable lemma would explain the empirical spider candidates with the most leverage?",
        kind="research_question",
        scope=scope,
    )
    blobs.append(root_blob)
    artifacts.append(root_artifact)
    claims.append(root_claim)

    unknown_prefix_entries = {
        prefix: _empirical_prefix_entry(prefix)
        for prefix in sorted(
            {
                candidate.pattern.fixed_prefix
                for candidate in synthesis.candidates
                if type(candidate.pattern) is FixedFiveArmTailRayPattern
                and not _catalog_routes(candidate.pattern.fixed_prefix)
            }
        )
    }
    task_entries = [
        _CatalogEntry(
            SAFE_ZONE_TASK_ID,
            REUSED_BRIDGE,
            (),
            "A hub-zero graceful five-arm residual supplies the retained Safe-Zone six-arm assembly.",
            (SAFE_ZONE_SOURCE,),
            (SAFE_ZONE_THEOREM,),
        ),
        *_CATALOG,
        *unknown_prefix_entries.values(),
        _CatalogEntry(
            EDGE_SUFFIX_TASK_ID,
            EMPIRICAL_ROUTE,
            (),
            "Find a structural explanation or checked refutation for the empirical edge-count suffix.",
            ("src/proofgraph_spider_research/patterns.py",),
            (),
        ),
    ]
    task_claims: dict[str, Claim] = {}
    task_records: list[SpiderLemmaTask] = []
    candidate_ids_by_task: dict[str, list[str]] = {
        entry.task_id: [] for entry in task_entries
    }
    candidate_entries: list[
        tuple[SpiderPatternCandidate, Claim, tuple[_CatalogEntry, ...]]
    ] = []

    for candidate in synthesis.candidates:
        blob, artifact, claim = _statement_record(
            _candidate_statement(candidate), kind="candidate_conjecture", scope=scope
        )
        blobs.append(blob)
        artifacts.append(artifact)
        claims.append(claim)
        if type(candidate.pattern) is EdgeCountSuffixPattern:
            entries: tuple[_CatalogEntry, ...] = ()
            candidate_ids_by_task[EDGE_SUFFIX_TASK_ID].append(candidate.payload_digest)
        elif type(candidate.pattern) is FixedFiveArmTailRayPattern:
            entries = _catalog_routes(candidate.pattern.fixed_prefix)
            if not entries:
                entries = (unknown_prefix_entries[candidate.pattern.fixed_prefix],)
            for entry in entries:
                candidate_ids_by_task[entry.task_id].append(candidate.payload_digest)
        else:
            raise SpiderProofArchitectureError("unsupported pattern type")
        candidate_entries.append((candidate, claim, entries))

    for entry in task_entries:
        blob, artifact, claim = _statement_record(
            entry.statement, kind="lemma_obligation", scope=scope
        )
        blobs.append(blob)
        artifacts.append(artifact)
        claims.append(claim)
        task_claims[entry.task_id] = claim
        covered = tuple(sorted(candidate_ids_by_task[entry.task_id]))
        task_records.append(
            SpiderLemmaTask(
                task_id=entry.task_id,
                status=entry.status,
                claim_digest=claim.claim_digest,
                covered_candidate_payload_digests=covered,
                source_refs=entry.source_refs,
                theorem_refs=entry.theorem_refs,
                selection_eligible=(
                    bool(covered)
                    and entry.status in {PAPER_ROUTE, EMPIRICAL_ROUTE}
                ),
            )
        )

    edges: list[EvidenceEdge] = []
    routes: list[SpiderArchitectureRoute] = []
    safe_zone_claim = task_claims[SAFE_ZONE_TASK_ID]
    for candidate, candidate_claim, entries in candidate_entries:
        if not entries:
            task_id = EDGE_SUFFIX_TASK_ID
            task_claim = task_claims[task_id]
            child_claims = (task_claim.claim_digest,)
            route = SpiderArchitectureRoute(
                candidate.payload_digest,
                candidate_claim.claim_digest,
                EMPIRICAL_ROUTE,
                task_id,
                task_claim.claim_digest,
                None,
                None,
                None,
                ("src/proofgraph_spider_research/patterns.py",),
                (),
            )
            edges.append(
                EvidenceEdge(
                    kind="depends_on",
                    parent_claim_digest=candidate_claim.claim_digest,
                    child_claim_digests=child_claims,
                    evidence_artifact_digests=(),
                ).with_digest()
            )
            routes.append(route)
            continue
        for entry in entries:
            task_claim = task_claims[entry.task_id]
            child_claims = tuple(
                sorted((task_claim.claim_digest, safe_zone_claim.claim_digest))
            )
            prefix = candidate.pattern.fixed_prefix
            round8 = classify_profile(FiveArmProfile(prefix)).classification
            route = SpiderArchitectureRoute(
                candidate.payload_digest,
                candidate_claim.claim_digest,
                entry.status,
                entry.task_id,
                task_claim.claim_digest,
                safe_zone_claim.claim_digest,
                prefix,
                round8,
                entry.source_refs,
                entry.theorem_refs,
            )
            edges.append(
                EvidenceEdge(
                    kind="depends_on",
                    parent_claim_digest=candidate_claim.claim_digest,
                    child_claim_digests=child_claims,
                    evidence_artifact_digests=(),
                ).with_digest()
            )
            routes.append(route)

    tasks = tuple(sorted(task_records, key=lambda task: task.task_id))
    open_tasks = tuple(
        task.task_id
        for task in sorted(
            (task for task in tasks if task.selection_eligible), key=_open_rank
        )
    )
    graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=tuple(sorted(artifacts, key=lambda item: item.artifact_digest)),
        claims=tuple(sorted(claims, key=lambda item: item.claim_digest)),
        edges=tuple(sorted(edges, key=lambda item: item.edge_digest)),
        assessments=(),
        opaque_observation_digests=(synthesis.payload_digest,),
    ).with_digest()
    return _ArchitectureParts(
        synthesis_payload_digest=synthesis.payload_digest,
        routes=tuple(routes),
        tasks=tasks,
        ranked_open_task_ids=open_tasks,
        selected_task_id=open_tasks[0] if open_tasks else None,
        initial_graph=graph,
        blobs=tuple(
            sorted(
                {blob.payload_digest: blob for blob in blobs}.values(),
                key=lambda blob: blob.payload_digest,
            )
        ),
    )


def build_spider_proof_architecture(
    synthesis: SpiderPatternSynthesis,
) -> SpiderProofArchitecture:
    """Map empirical candidates to shared retained proof obligations."""

    parts = _assemble_spider_proof_architecture(synthesis)
    result = SpiderProofArchitecture(
        synthesis_payload_digest=parts.synthesis_payload_digest,
        routes=parts.routes,
        tasks=parts.tasks,
        ranked_open_task_ids=parts.ranked_open_task_ids,
        selected_task_id=parts.selected_task_id,
        initial_graph=parts.initial_graph,
        blobs=parts.blobs,
    )
    result.__post_init__()
    return result


__all__ = [
    "ARCHITECTURE_PROFILE",
    "EDGE_SUFFIX_TASK_ID",
    "EMPIRICAL_ROUTE",
    "FOUR_TWOS_TASK_ID",
    "LEAN_ROUTE",
    "NEAR_UNIFORM_TASK_ID",
    "PAPER_ROUTE",
    "REUSED_BRIDGE",
    "SAFE_ZONE_TASK_ID",
    "SpiderArchitectureRoute",
    "SpiderLemmaTask",
    "SpiderProofArchitecture",
    "SpiderProofArchitectureError",
    "build_spider_proof_architecture",
]
