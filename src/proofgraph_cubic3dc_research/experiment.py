"""Minimal campaign graph for the exact cubic 3-decomposition experiment.

The module intentionally contains only result-free campaign identity and the
seed graph.  Runtime discoveries, generated Lean sources, and check receipts
are added by the adapter as ordinary research steps; none are embedded here.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Final, Mapping

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.research import ResearchOutputBlob
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.journal import ResearchCampaignSpec, ResearchInitialGraph
from proofgraph_research.models import ResearchCampaignLimits

from .problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
)


class Cubic3DCExperimentError(ValueError):
    """The exact cubic 3DC campaign identity or seed graph is malformed."""


CUBIC3DC_ADAPTER_ID: Final[str] = (
    "proofgraph.cubic3dc.research.exact-hog-44-batch2.v2"
)
CUBIC3DC_EXPERIMENT_ID: Final[str] = (
    "proofgraph.cubic3dc.research.exact-hog-44-batch2/1"
)
CUBIC3DC_DOMAIN_PACK: Final[str] = "proofgraph.cubic3dc@1"
CUBIC3DC_PLAN_TYPE: Final[str] = "proofgraph.cubic3dc.research/CampaignPlan@1"
CUBIC3DC_PLAN_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-campaign-plan+json"
)
CUBIC3DC_MANIFEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-instance-manifest+json"
)
CUBIC3DC_GRAPH_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.simple-graph+json"
)
CUBIC3DC_STATEMENT_MEDIA_TYPE: Final[str] = "text/plain; charset=utf-8"

ROOT_STATEMENT_ARTIFACT_KIND: Final[str] = "core/FormalStatement@1"
INSTANCE_STATEMENT_ARTIFACT_KIND: Final[str] = "core/FormalStatement@1"
MANIFEST_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/Cubic3DCExactInstanceManifest@1"
)
GRAPH_ARTIFACT_KIND: Final[str] = "proofgraph.research/Cubic3DCExactGraph@1"

_PLAN_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authority_effect",
        "classification",
        "closure_created",
        "codex_boundary_manifest_digest",
        "experiment_id",
        "exploration_implementation_digest",
        "finder_implementation_digest",
        "lean_implementation_digest",
        "model",
        "manifest_payload_digest",
        "problem_package_identity_digest",
        "repository_snapshot_digest",
        "schema_version",
        "skeptic_implementation_digest",
        "type",
        "universal_claim_created",
    }
)
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_MODEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,127}\Z")
_SEED_PRODUCER_PREFIX: Final[bytes] = b"proofgraph.cubic3dc.research.seed/1;"
_DEFAULT_PROBLEM_PACKAGE: Final[Cubic3DCProblemPackage] = (
    default_cubic3dc_problem_package()
)


def _fail(message: str) -> None:
    raise Cubic3DCExperimentError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise Cubic3DCExperimentError(
            f"{label} must be a canonical digest"
        ) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCCampaignPlan:
    """Result-free identities for one live or fixture campaign."""

    classification: str
    model: str
    repository_snapshot_digest: str
    codex_boundary_manifest_digest: str
    exploration_implementation_digest: str
    finder_implementation_digest: str
    lean_implementation_digest: str
    skeptic_implementation_digest: str
    manifest_payload_digest: str = _DEFAULT_PROBLEM_PACKAGE.manifest_payload_digest
    problem_package_identity_digest: str = (
        _DEFAULT_PROBLEM_PACKAGE.package_identity_digest
    )
    experiment_id: str = CUBIC3DC_EXPERIMENT_ID
    schema_version: int = 1

    def __post_init__(self) -> None:
        for value, label in (
            (self.experiment_id, "campaign plan experiment id"),
            (self.classification, "campaign plan classification"),
        ):
            if type(value) is not str or _TOKEN.fullmatch(value) is None:
                _fail(f"{label} must be a lowercase research token")
        if type(self.model) is not str or _MODEL.fullmatch(self.model) is None:
            _fail("campaign plan model is malformed")
        for value, label in (
            (self.repository_snapshot_digest, "repository snapshot"),
            (self.manifest_payload_digest, "problem manifest"),
            (self.problem_package_identity_digest, "problem package identity"),
            (self.codex_boundary_manifest_digest, "Codex boundary manifest"),
            (self.exploration_implementation_digest, "exploration implementation"),
            (self.finder_implementation_digest, "finder implementation"),
            (self.lean_implementation_digest, "Lean implementation"),
            (self.skeptic_implementation_digest, "skeptic implementation"),
        ):
            _digest(value, label=label)
        if type(self.schema_version) is not int or self.schema_version != 1:
            _fail("campaign plan schema version is unsupported")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": "none",
            "classification": self.classification,
            "closure_created": False,
            "codex_boundary_manifest_digest": (
                self.codex_boundary_manifest_digest
            ),
            "experiment_id": self.experiment_id,
            "exploration_implementation_digest": (
                self.exploration_implementation_digest
            ),
            "finder_implementation_digest": self.finder_implementation_digest,
            "lean_implementation_digest": self.lean_implementation_digest,
            "model": self.model,
            "manifest_payload_digest": self.manifest_payload_digest,
            "problem_package_identity_digest": (
                self.problem_package_identity_digest
            ),
            "repository_snapshot_digest": self.repository_snapshot_digest,
            "schema_version": self.schema_version,
            "skeptic_implementation_digest": self.skeptic_implementation_digest,
            "type": CUBIC3DC_PLAN_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCCampaignPlan":
        if type(payload) is not bytes or not 0 < len(payload) <= 64 * 1024:
            _fail("campaign plan bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="cubic 3DC campaign plan")
            require_exact_keys(
                value, _PLAN_FIELDS, label="cubic 3DC campaign plan"
            )
        except (TypeError, ValueError) as exc:
            raise Cubic3DCExperimentError(str(exc)) from exc
        if (
            value["authority_effect"] != "none"
            or type(value["closure_created"]) is not bool
            or value["closure_created"]
            or type(value["universal_claim_created"]) is not bool
            or value["universal_claim_created"]
            or value["type"] != CUBIC3DC_PLAN_TYPE
        ):
            _fail("campaign plan constants changed")
        try:
            result = cls(
                classification=value["classification"],
                model=value["model"],
                manifest_payload_digest=value["manifest_payload_digest"],
                problem_package_identity_digest=value[
                    "problem_package_identity_digest"
                ],
                repository_snapshot_digest=value["repository_snapshot_digest"],
                codex_boundary_manifest_digest=value[
                    "codex_boundary_manifest_digest"
                ],
                exploration_implementation_digest=value[
                    "exploration_implementation_digest"
                ],
                finder_implementation_digest=value[
                    "finder_implementation_digest"
                ],
                lean_implementation_digest=value["lean_implementation_digest"],
                skeptic_implementation_digest=value[
                    "skeptic_implementation_digest"
                ],
                experiment_id=value["experiment_id"],
                schema_version=value["schema_version"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise Cubic3DCExperimentError(
                "campaign plan has malformed fields"
            ) from exc
        if result.to_bytes() != payload:
            _fail("campaign plan is not canonical")
        return result


@dataclass(frozen=True, slots=True)
class Cubic3DCSeed:
    """The exact result-free graph and records used by the adapter."""

    initial_graph: ResearchInitialGraph
    spec: ResearchCampaignSpec
    root_statement: Artifact
    root_claim: Claim
    manifest_artifact: Artifact
    graph_artifacts: Mapping[int, Artifact]
    instance_statements: Mapping[int, Artifact]
    instance_claims: Mapping[int, Claim]
    plan_payload: bytes
    problem_package: Cubic3DCProblemPackage = _DEFAULT_PROBLEM_PACKAGE

    def __post_init__(self) -> None:
        if type(self.initial_graph) is not ResearchInitialGraph:
            _fail("cubic 3DC seed initial graph has wrong type")
        if type(self.spec) is not ResearchCampaignSpec:
            _fail("cubic 3DC seed campaign spec has wrong type")
        if type(self.root_statement) is not Artifact or type(self.root_claim) is not Claim:
            _fail("cubic 3DC seed root records have wrong type")
        if type(self.manifest_artifact) is not Artifact:
            _fail("cubic 3DC seed manifest artifact has wrong type")
        if type(self.problem_package) is not Cubic3DCProblemPackage:
            _fail("cubic 3DC seed problem package has wrong type")
        self.problem_package.__post_init__()
        expected_ids = set(self.problem_package.house_of_graphs_ids)
        if set(self.graph_artifacts) != expected_ids:
            _fail("cubic 3DC seed graph artifact inventory changed")
        if set(self.instance_statements) != expected_ids:
            _fail("cubic 3DC seed statement inventory changed")
        if set(self.instance_claims) != expected_ids:
            _fail("cubic 3DC seed claim inventory changed")
        if type(self.plan_payload) is not bytes:
            _fail("cubic 3DC seed plan payload has wrong type")


def _campaign_scope(problem_package: Cubic3DCProblemPackage) -> ScopeRef:
    return ScopeRef(
        domain_pack_and_version=CUBIC3DC_DOMAIN_PACK,
        normalized_scope_digest=problem_package.manifest_payload_digest,
        scope_payload={
            "house_of_graphs_ids": list(problem_package.house_of_graphs_ids),
            "problem_id": problem_package.problem_id,
            "scope": "exact-frozen-campaign",
        },
    )


def _instance_scope(
    problem_package: Cubic3DCProblemPackage,
    house_of_graphs_id: int,
) -> ScopeRef:
    graph = problem_package.graph_for_house_of_graphs_id(house_of_graphs_id)
    return ScopeRef(
        domain_pack_and_version=CUBIC3DC_DOMAIN_PACK,
        normalized_scope_digest=graph.payload_digest,
        scope_payload={
            "graph_payload_digest": graph.payload_digest,
            "house_of_graphs_id": house_of_graphs_id,
            "problem_id": problem_package.problem_id,
            "scope": "exact-labeled-graph",
        },
    )


def _root_statement_bytes(problem_package: Cubic3DCProblemPackage) -> bytes:
    first, second, third = problem_package.house_of_graphs_ids
    vertex_count = problem_package.graphs[0].vertex_count
    return (
        f"For each frozen labeled order-{vertex_count} cubic graph "
        f"House of Graphs {first}, {second}, and {third}, there is an edge "
        "partition into a spanning tree, a "
        "2-regular subgraph, and a matching.\n"
    ).encode("utf-8")


def _instance_statement_bytes(
    problem_package: Cubic3DCProblemPackage,
    house_of_graphs_id: int,
) -> bytes:
    vertex_count = problem_package.graph_for_house_of_graphs_id(
        house_of_graphs_id
    ).vertex_count
    return (
        f"The exact frozen labeled order-{vertex_count} cubic graph "
        f"House of Graphs {house_of_graphs_id} has a 3-decomposition: green "
        "spanning tree, red cycle union, and blue matching.\n"
    ).encode("utf-8")


def _artifact(
    *,
    payload_digest: str,
    kind: str,
    plan: Cubic3DCCampaignPlan,
    scope: ScopeRef,
    producer: str,
    parents: tuple[str, ...],
    media_type: str,
    source: str,
    provenance: Mapping[str, Any] | None = None,
) -> Artifact:
    return Artifact(
        payload_digest=payload_digest,
        kind=kind,
        problem_version=plan.experiment_id,
        domain_pack_and_version=CUBIC3DC_DOMAIN_PACK,
        logical_scope=scope,
        producer_attempt=producer,
        parent_artifact_digests=parents,
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "result-free-research-seed",
        },
        provenance={
            "plan_payload_digest": plan.payload_digest,
            "source": source,
            **({} if provenance is None else dict(provenance)),
        },
        media_type=media_type,
    ).with_digest()


def prepare_cubic3dc_seed(
    plan: Cubic3DCCampaignPlan,
    store: ContentAddressedStore,
    *,
    problem_package: Cubic3DCProblemPackage | None = None,
    max_steps: int = 32,
    max_failures: int = 8,
    max_wall_time_ms: int = 24 * 60 * 60 * 1000,
    max_total_output_bytes: int = 256 * 1024 * 1024,
) -> Cubic3DCSeed:
    """Persist immutable inputs and construct the exact campaign seed."""

    if type(plan) is not Cubic3DCCampaignPlan:
        _fail("cubic 3DC preparation requires an exact campaign plan")
    if not isinstance(store, ContentAddressedStore):
        _fail("cubic 3DC preparation requires a content-addressed store")
    plan.__post_init__()
    package = (
        _DEFAULT_PROBLEM_PACKAGE
        if problem_package is None
        else problem_package
    )
    if type(package) is not Cubic3DCProblemPackage:
        _fail("cubic 3DC preparation requires an exact problem package")
    package.__post_init__()
    if (
        plan.manifest_payload_digest != package.manifest_payload_digest
        or plan.problem_package_identity_digest
        != package.package_identity_digest
    ):
        _fail("cubic 3DC campaign plan names another problem package")
    plan_payload = plan.to_bytes()
    manifest_payload = package.manifest_payload
    payloads: dict[str, bytes] = {
        plan.payload_digest: plan_payload,
        package.manifest_payload_digest: manifest_payload,
    }
    for house_of_graphs_id, graph in zip(
        package.house_of_graphs_ids, package.graphs, strict=True
    ):
        payloads[graph.payload_digest] = graph.to_bytes()
    root_statement_payload = _root_statement_bytes(package)
    payloads[sha256_digest(root_statement_payload)] = root_statement_payload
    for house_of_graphs_id in package.house_of_graphs_ids:
        payload = _instance_statement_bytes(package, house_of_graphs_id)
        payloads[sha256_digest(payload)] = payload
    for digest_value, payload in payloads.items():
        observed = store.put(payload)
        if observed != digest_value:
            _fail("cubic 3DC seed CAS changed a payload identity")

    producer = sha256_digest(
        _SEED_PRODUCER_PREFIX + plan.payload_digest.encode("ascii")
    )
    campaign_scope = _campaign_scope(package)
    manifest_artifact = _artifact(
        payload_digest=package.manifest_payload_digest,
        kind=MANIFEST_ARTIFACT_KIND,
        plan=plan,
        scope=campaign_scope,
        producer=producer,
        parents=(),
        media_type=CUBIC3DC_MANIFEST_MEDIA_TYPE,
        source="frozen-house-of-graphs-manifest",
    )
    root_statement = _artifact(
        payload_digest=sha256_digest(root_statement_payload),
        kind=ROOT_STATEMENT_ARTIFACT_KIND,
        plan=plan,
        scope=campaign_scope,
        producer=producer,
        parents=(manifest_artifact.artifact_digest,),
        media_type=CUBIC3DC_STATEMENT_MEDIA_TYPE,
        source="exact-campaign-statement",
    )
    root_claim = Claim(
        problem_version=plan.experiment_id,
        kind="finite-conjunction",
        statement_artifact_digest=root_statement.artifact_digest,
        logical_scope=campaign_scope,
    ).with_digest()

    graph_artifacts: dict[int, Artifact] = {}
    instance_statements: dict[int, Artifact] = {}
    instance_claims: dict[int, Claim] = {}
    for instance, graph in zip(
        package.manifest.instances, package.graphs, strict=True
    ):
        house_of_graphs_id = instance.house_of_graphs_id
        scope = _instance_scope(package, house_of_graphs_id)
        graph_artifact = _artifact(
            payload_digest=graph.payload_digest,
            kind=GRAPH_ARTIFACT_KIND,
            plan=plan,
            scope=scope,
            producer=producer,
            parents=(manifest_artifact.artifact_digest,),
            media_type=CUBIC3DC_GRAPH_MEDIA_TYPE,
            source="frozen-graph6-decoding",
            provenance={"house_of_graphs_id": house_of_graphs_id},
        )
        statement_payload = _instance_statement_bytes(
            package, house_of_graphs_id
        )
        statement = _artifact(
            payload_digest=sha256_digest(statement_payload),
            kind=INSTANCE_STATEMENT_ARTIFACT_KIND,
            plan=plan,
            scope=scope,
            producer=producer,
            parents=(graph_artifact.artifact_digest,),
            media_type=CUBIC3DC_STATEMENT_MEDIA_TYPE,
            source="exact-instance-statement",
            provenance={"house_of_graphs_id": house_of_graphs_id},
        )
        claim = Claim(
            problem_version=plan.experiment_id,
            kind="existence",
            statement_artifact_digest=statement.artifact_digest,
            logical_scope=scope,
        ).with_digest()
        graph_artifacts[house_of_graphs_id] = graph_artifact
        instance_statements[house_of_graphs_id] = statement
        instance_claims[house_of_graphs_id] = claim

    decomposition = EvidenceEdge(
        # This result-free seed records dependency structure only.  A closing
        # ``decomposes_into`` edge would already require an assembly and a
        # coverage certificate, which are outcomes of the live campaign.
        kind="depends_on",
        parent_claim_digest=root_claim.claim_digest,
        child_claim_digests=tuple(
            sorted(claim.claim_digest for claim in instance_claims.values())
        ),
        evidence_artifact_digests=(),
    ).with_digest()
    artifacts = tuple(
        sorted(
            (
                manifest_artifact,
                root_statement,
                *graph_artifacts.values(),
                *instance_statements.values(),
            ),
            key=lambda item: item.artifact_digest,
        )
    )
    claims = tuple(
        sorted(
            (root_claim, *instance_claims.values()),
            key=lambda item: item.claim_digest,
        )
    )
    initial_graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=artifacts,
        claims=claims,
        edges=(decomposition,),
        assessments=(),
        opaque_observation_digests=(plan.payload_digest,),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=root_claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=CUBIC3DC_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=max_steps,
            max_failures=max_failures,
            max_wall_time_ms=max_wall_time_ms,
            max_total_output_bytes=max_total_output_bytes,
        ),
    ).with_digest()
    return Cubic3DCSeed(
        initial_graph=initial_graph,
        spec=spec,
        root_statement=root_statement,
        root_claim=root_claim,
        manifest_artifact=manifest_artifact,
        graph_artifacts=graph_artifacts,
        instance_statements=instance_statements,
        instance_claims=instance_claims,
        plan_payload=plan_payload,
        problem_package=package,
    )


__all__ = [
    "CUBIC3DC_ADAPTER_ID",
    "CUBIC3DC_DOMAIN_PACK",
    "CUBIC3DC_EXPERIMENT_ID",
    "CUBIC3DC_GRAPH_MEDIA_TYPE",
    "CUBIC3DC_MANIFEST_MEDIA_TYPE",
    "CUBIC3DC_PLAN_MEDIA_TYPE",
    "CUBIC3DC_PLAN_TYPE",
    "CUBIC3DC_STATEMENT_MEDIA_TYPE",
    "Cubic3DCCampaignPlan",
    "Cubic3DCExperimentError",
    "Cubic3DCSeed",
    "prepare_cubic3dc_seed",
]
