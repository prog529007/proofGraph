"""Result-free campaign identity for one frozen exact-spider batch.

The package/seed layer intentionally stops before constructing a campaign: a
live boundary, a repository snapshot, and the execution implementations do not
exist at package-freeze time.  This module joins those immutable identities in
one inert plan, then adds the plan digest to the campaign's opaque seed
observations.  No search, candidate rendering, Lean rendering, or model call is
performed here.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.journal import ResearchCampaignSpec, ResearchInitialGraph
from proofgraph_research.models import ResearchCampaignLimits

from .package import ExactSpiderFrozenPackage
from .seed import EXACT_SPIDER_BATCH_ADAPTER_ID, ExactSpiderBatchSeed


class ExactSpiderBatchExperimentError(ValueError):
    """The exact-spider plan or campaign seed is inconsistent."""


EXACT_SPIDER_BATCH_CAMPAIGN_PLAN_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/CampaignPlan@1"
)
EXACT_SPIDER_BATCH_CAMPAIGN_PLAN_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-campaign-plan+json"
)
EXACT_SPIDER_BATCH_CAMPAIGN_PROFILE: Final[str] = (
    "proofgraph.spiders.exact-batch/result-free-campaign-seed/1"
)
DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS: Final[int] = 6 * 60 * 60 * 1000
MAX_EXACT_SPIDER_DFS_WALL_TIME_MS: Final[int] = 7 * 24 * 60 * 60 * 1000

_MODEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,127}\Z")
_CLASSIFICATION = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")


def _fail(message: str) -> None:
    raise ExactSpiderBatchExperimentError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ExactSpiderBatchExperimentError(
            f"{label} must be a canonical digest"
        ) from exc


def _package_directory(value: object) -> str:
    if type(value) is not str or not value or "\\" in value or "\0" in value:
        _fail("frozen package directory must be a repository-relative POSIX path")
    selected = PurePosixPath(value)
    if (
        selected.is_absolute()
        or selected.as_posix() != value
        or any(part in {"", ".", ".."} for part in selected.parts)
        or len(value.encode("utf-8")) > 1024
    ):
        _fail("frozen package directory must be a canonical relative POSIX path")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderBatchCampaignPlan:
    """All result-free identities that distinguish one executable campaign."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "authoritative_status_created",
            "classification",
            "closure_created",
            "codex_boundary_manifest_digest",
            "coordinator_derivation_identity_digest",
            "exploration_implementation_digest",
            "finder_implementation_digest",
            "frozen_package_directory",
            "lean_base_project_payload_digest",
            "lean_implementation_digest",
            "manifest_payload_digest",
            "max_codex_network_requests",
            "max_codex_tool_calls",
            "max_codex_wall_time_ms",
            "max_dfs_wall_time_ms",
            "model",
            "profile",
            "repository_snapshot_digest",
            "schema_version",
            "selection_payload_digest",
            "selection_pool_payload_digest",
            "skeptic_implementation_digest",
            "type",
            "universal_claim_created",
            "workflow_payload_digest",
        }
    )

    classification: str
    model: str
    frozen_package_directory: str
    selection_pool_payload_digest: str
    selection_payload_digest: str
    manifest_payload_digest: str
    workflow_payload_digest: str
    coordinator_derivation_identity_digest: str
    repository_snapshot_digest: str
    lean_base_project_payload_digest: str
    codex_boundary_manifest_digest: str
    exploration_implementation_digest: str
    finder_implementation_digest: str
    lean_implementation_digest: str
    skeptic_implementation_digest: str
    max_codex_wall_time_ms: int
    max_codex_tool_calls: int
    max_codex_network_requests: int
    max_dfs_wall_time_ms: int = DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_BATCH_CAMPAIGN_PLAN_TYPE
    profile: str = EXACT_SPIDER_BATCH_CAMPAIGN_PROFILE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("campaign plan schema version is unsupported")
        if self.type != EXACT_SPIDER_BATCH_CAMPAIGN_PLAN_TYPE:
            _fail("campaign plan type is unsupported")
        if self.profile != EXACT_SPIDER_BATCH_CAMPAIGN_PROFILE:
            _fail("campaign plan profile is unsupported")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("campaign plan cannot create authority or a universal claim")
        if (
            type(self.classification) is not str
            or _CLASSIFICATION.fullmatch(self.classification) is None
        ):
            _fail("campaign plan classification is malformed")
        if type(self.model) is not str or _MODEL.fullmatch(self.model) is None:
            _fail("campaign plan model is malformed")
        _package_directory(self.frozen_package_directory)
        for value, label in (
            (self.selection_pool_payload_digest, "selection pool"),
            (self.selection_payload_digest, "selection ancestry"),
            (self.manifest_payload_digest, "batch manifest"),
            (self.workflow_payload_digest, "batch workflow"),
            (
                self.coordinator_derivation_identity_digest,
                "coordinator derivation identity",
            ),
            (self.repository_snapshot_digest, "repository snapshot"),
            (self.lean_base_project_payload_digest, "Lean base project"),
            (self.codex_boundary_manifest_digest, "Codex boundary manifest"),
            (self.exploration_implementation_digest, "exploration implementation"),
            (self.finder_implementation_digest, "bounded DFS implementation"),
            (self.lean_implementation_digest, "Lean implementation"),
            (self.skeptic_implementation_digest, "skeptic implementation"),
        ):
            _digest(value, label=label)
        for value, minimum, maximum, label in (
            (
                self.max_codex_wall_time_ms,
                1,
                24 * 60 * 60 * 1000,
                "Codex wall-time budget",
            ),
            (self.max_codex_tool_calls, 1, 100_000, "Codex tool-call budget"),
            (
                self.max_codex_network_requests,
                1,
                100_000,
                "Codex network-request budget",
            ),
            (
                self.max_dfs_wall_time_ms,
                1,
                MAX_EXACT_SPIDER_DFS_WALL_TIME_MS,
                "bounded DFS wall-time budget",
            ),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                _fail(f"campaign plan {label} is outside its bound")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "classification": self.classification,
            "closure_created": self.closure_created,
            "codex_boundary_manifest_digest": self.codex_boundary_manifest_digest,
            "coordinator_derivation_identity_digest": (
                self.coordinator_derivation_identity_digest
            ),
            "exploration_implementation_digest": (
                self.exploration_implementation_digest
            ),
            "finder_implementation_digest": self.finder_implementation_digest,
            "frozen_package_directory": self.frozen_package_directory,
            "lean_base_project_payload_digest": (
                self.lean_base_project_payload_digest
            ),
            "lean_implementation_digest": self.lean_implementation_digest,
            "manifest_payload_digest": self.manifest_payload_digest,
            "max_codex_network_requests": self.max_codex_network_requests,
            "max_codex_tool_calls": self.max_codex_tool_calls,
            "max_codex_wall_time_ms": self.max_codex_wall_time_ms,
            "max_dfs_wall_time_ms": self.max_dfs_wall_time_ms,
            "model": self.model,
            "profile": self.profile,
            "repository_snapshot_digest": self.repository_snapshot_digest,
            "schema_version": self.schema_version,
            "selection_payload_digest": self.selection_payload_digest,
            "selection_pool_payload_digest": self.selection_pool_payload_digest,
            "skeptic_implementation_digest": self.skeptic_implementation_digest,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderBatchCampaignPlan":
        if type(payload) is not bytes or not 0 < len(payload) <= 128 * 1024:
            _fail("campaign plan bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="exact spider campaign plan")
            require_exact_keys(value, cls._FIELDS, label="exact spider campaign plan")
            result = cls(
                classification=value["classification"],
                model=value["model"],
                frozen_package_directory=value["frozen_package_directory"],
                selection_pool_payload_digest=value[
                    "selection_pool_payload_digest"
                ],
                selection_payload_digest=value["selection_payload_digest"],
                manifest_payload_digest=value["manifest_payload_digest"],
                max_codex_network_requests=value[
                    "max_codex_network_requests"
                ],
                max_codex_tool_calls=value["max_codex_tool_calls"],
                max_codex_wall_time_ms=value["max_codex_wall_time_ms"],
                max_dfs_wall_time_ms=value["max_dfs_wall_time_ms"],
                workflow_payload_digest=value["workflow_payload_digest"],
                coordinator_derivation_identity_digest=value[
                    "coordinator_derivation_identity_digest"
                ],
                repository_snapshot_digest=value["repository_snapshot_digest"],
                lean_base_project_payload_digest=value[
                    "lean_base_project_payload_digest"
                ],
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
                schema_version=value["schema_version"],
                type=value["type"],
                profile=value["profile"],
                authority_effect=value["authority_effect"],
                authoritative_status_created=value[
                    "authoritative_status_created"
                ],
                closure_created=value["closure_created"],
                universal_claim_created=value["universal_claim_created"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchExperimentError):
                raise
            raise ExactSpiderBatchExperimentError(
                "campaign plan fields are malformed"
            ) from exc
        if result.to_bytes() != payload:
            _fail("campaign plan is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderBatchCampaignSeed:
    """The package seed plus the plan-bound graph and campaign spec."""

    frozen_package: ExactSpiderFrozenPackage
    domain_seed: ExactSpiderBatchSeed
    plan: ExactSpiderBatchCampaignPlan
    initial_graph: ResearchInitialGraph
    spec: ResearchCampaignSpec

    def __post_init__(self) -> None:
        if type(self.frozen_package) is not ExactSpiderFrozenPackage:
            _fail("campaign seed frozen package has the wrong type")
        if type(self.domain_seed) is not ExactSpiderBatchSeed:
            _fail("campaign seed domain seed has the wrong type")
        if type(self.plan) is not ExactSpiderBatchCampaignPlan:
            _fail("campaign seed plan has the wrong type")
        if type(self.initial_graph) is not ResearchInitialGraph:
            _fail("campaign seed initial graph has the wrong type")
        if type(self.spec) is not ResearchCampaignSpec:
            _fail("campaign seed spec has the wrong type")
        self.frozen_package.__post_init__()
        self.domain_seed.__post_init__()
        self.plan.__post_init__()
        self.initial_graph.require_valid_digest()
        self.spec.require_valid_digest()
        package = self.frozen_package
        seed = self.domain_seed
        if (
            seed.pool != package.pool
            or seed.selection != package.selection
            or seed.manifest != package.manifest
        ):
            _fail("campaign seed names another frozen package")
        if (
            self.plan.selection_pool_payload_digest != package.pool.payload_digest
            or self.plan.selection_payload_digest != package.selection.payload_digest
            or self.plan.manifest_payload_digest != package.manifest.payload_digest
            or self.plan.workflow_payload_digest != seed.workflow.payload_digest
            or self.plan.coordinator_derivation_identity_digest
            != seed.workflow.coordinator_derivation_identity_digest
        ):
            _fail("campaign plan differs from its package or workflow")
        expected_graph = ResearchInitialGraph(
            root_question_digest=seed.initial_graph.root_question_digest,
            artifacts=seed.initial_graph.artifacts,
            claims=seed.initial_graph.claims,
            edges=seed.initial_graph.edges,
            assessments=seed.initial_graph.assessments,
            opaque_observation_digests=tuple(
                sorted(
                    {
                        *seed.initial_graph.opaque_observation_digests,
                        self.plan.payload_digest,
                    }
                )
            ),
        ).with_digest()
        if self.initial_graph != expected_graph:
            _fail("campaign initial graph is not the exact plan-bound seed")
        if (
            self.spec.root_question_digest != self.initial_graph.root_question_digest
            or self.spec.initial_state_digest
            != self.initial_graph.initial_state_digest
            or self.spec.initial_frontier_digest
            != self.initial_graph.initial_state_digest
            or self.spec.adapter_id != EXACT_SPIDER_BATCH_ADAPTER_ID
        ):
            _fail("campaign spec differs from its exact plan-bound seed")

    @property
    def workflow(self):
        return self.domain_seed.workflow

    @property
    def manifest(self):
        return self.domain_seed.manifest


def prepare_exact_spider_batch_campaign_seed(
    *,
    frozen_package: ExactSpiderFrozenPackage,
    domain_seed: ExactSpiderBatchSeed,
    plan: ExactSpiderBatchCampaignPlan,
    store: ContentAddressedStore,
    max_steps: int = 32,
    max_failures: int = 8,
    max_wall_time_ms: int = 24 * 60 * 60 * 1000,
    max_total_output_bytes: int = 256 * 1024 * 1024,
) -> ExactSpiderBatchCampaignSeed:
    """Retain the inert plan and construct its campaign-bound seed graph."""

    if not isinstance(store, ContentAddressedStore):
        _fail("campaign preparation requires a content-addressed store")
    if type(frozen_package) is not ExactSpiderFrozenPackage:
        _fail("campaign preparation requires an exact frozen package")
    if type(domain_seed) is not ExactSpiderBatchSeed:
        _fail("campaign preparation requires an exact domain seed")
    if type(plan) is not ExactSpiderBatchCampaignPlan:
        _fail("campaign preparation requires an exact plan")
    frozen_package.__post_init__()
    domain_seed.__post_init__()
    plan.__post_init__()
    limits = ResearchCampaignLimits(
        max_steps=max_steps,
        max_failures=max_failures,
        max_wall_time_ms=max_wall_time_ms,
        max_total_output_bytes=max_total_output_bytes,
    )
    if plan.max_dfs_wall_time_ms >= limits.max_wall_time_ms:
        _fail("bounded DFS wall-time budget must be below campaign wall time")
    for digest, payload in domain_seed.payloads.items():
        if store.put(payload, expected_id=digest) != digest:
            _fail("campaign seed CAS changed an input payload identity")
    if store.put(plan.to_bytes(), expected_id=plan.payload_digest) != plan.payload_digest:
        _fail("campaign seed CAS changed the plan payload identity")
    initial_graph = ResearchInitialGraph(
        root_question_digest=domain_seed.initial_graph.root_question_digest,
        artifacts=domain_seed.initial_graph.artifacts,
        claims=domain_seed.initial_graph.claims,
        edges=domain_seed.initial_graph.edges,
        assessments=domain_seed.initial_graph.assessments,
        opaque_observation_digests=tuple(
            sorted(
                {
                    *domain_seed.initial_graph.opaque_observation_digests,
                    plan.payload_digest,
                }
            )
        ),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=initial_graph.root_question_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=EXACT_SPIDER_BATCH_ADAPTER_ID,
        limits=limits,
    ).with_digest()
    return ExactSpiderBatchCampaignSeed(
        frozen_package=frozen_package,
        domain_seed=domain_seed,
        plan=plan,
        initial_graph=initial_graph,
        spec=spec,
    )


__all__ = [
    "DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS",
    "EXACT_SPIDER_BATCH_CAMPAIGN_PLAN_MEDIA_TYPE",
    "EXACT_SPIDER_BATCH_CAMPAIGN_PLAN_TYPE",
    "EXACT_SPIDER_BATCH_CAMPAIGN_PROFILE",
    "ExactSpiderBatchCampaignPlan",
    "ExactSpiderBatchCampaignSeed",
    "ExactSpiderBatchExperimentError",
    "MAX_EXACT_SPIDER_DFS_WALL_TIME_MS",
    "prepare_exact_spider_batch_campaign_seed",
]
