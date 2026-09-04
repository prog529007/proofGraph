"""Target-owned execution composition for the frozen theorem-scale plan.

The module turns one verified plan resolution into ordinary generic campaign
fleet slots.  It deliberately does not duplicate the HTTP, mTLS, broker,
fencing, or process-supervisor layers.  A pinned driver can publish the slots
to the existing fleet and build its worker router from the exact route
descriptors exposed here.  A no-model in-process fixture exercises the same
slots, adapters, checkers, CAS bindings, reports, and promotion metrics.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
import json
import time
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.campaign import (
    ResearchAttemptExecutor,
    ResearchCampaignResult,
    ResearchCampaignRunner,
)
from proofgraph_research.distributed_campaign_fleet import DistributedCampaignSlot
from proofgraph_research.journal import ResearchJournal, ResearchStopReason
from proofgraph_research.routing import ResearchAttemptExecutorRouter

from .campaign import (
    TOTAL_COLORING_CANDIDATE_ACTION_KIND,
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TotalColoringCampaignExecutor,
    TotalColoringCandidateRoute,
    TotalColoringHandoffExecutor,
    fixture_total_coloring_candidate_route,
    total_coloring_candidate_checker_identity,
    total_coloring_handoff_checker_identity,
    total_coloring_handoff_worker_identity,
)
from .research import (
    TotalColoringLocalConfiguration,
    TotalColoringPartialColoringProjection,
    TotalColoringRecoloringHandoff,
)
from .synthesis import (
    SYNTHESIS_CRITIC1_STAGE,
    SYNTHESIS_CRITIC2_STAGE,
    SYNTHESIS_PROPOSAL_STAGE,
    SYNTHESIS_REVISION_STAGE,
    SYNTHESIS_STAGES,
    TOTAL_COLORING_SYNTHESIS_ADAPTER_ID,
    DeterministicTotalColoringSynthesisFixtureExecutor,
    TotalColoringSynthesisCampaignAdapter,
    TotalColoringSynthesisCritique,
    TotalColoringSynthesisPlan,
    TotalColoringSynthesisRevision,
    TotalColoringSynthesisRouteTemplate,
    fixture_total_coloring_synthesis_route_template,
    prepare_total_coloring_synthesis_campaign_seed,
    total_coloring_synthesis_checker_identity,
    total_coloring_synthesis_output_media_type,
    total_coloring_synthesis_output_role_specs,
)
from .theorem import (
    LEMMA_STAGE,
    SKEPTIC_STAGE,
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringSkepticReport,
    TotalColoringTheoremRouteTemplate,
    fixture_total_coloring_theorem_route_template,
    total_coloring_theorem_checker_identity,
    total_coloring_theorem_output_role_specs,
)
from .theorem_scale_local import (
    DeterministicTotalColoringLocalFixtureExecutor,
    PreparedTotalColoringLocalExtensionCampaign,
    prepare_total_coloring_local_extension_campaign,
)
from .theorem_scale_plan import (
    ATTEMPT_WALL_TIME_MS,
    MAX_MODEL_ACTIONS,
    MAX_NETWORK_REQUESTS_PER_MODEL_ACTION,
    MAX_TOOL_CALLS_PER_MODEL_ACTION,
    WAVE_A,
    WAVE_B,
    WAVE_C,
    TotalColoringCampaignBlueprint,
    TotalColoringPromotionDecision,
    TotalColoringTheoremScalePlan,
    TotalColoringWaveResolution,
    build_total_coloring_theorem_scale_plan,
    evaluate_total_coloring_promotion,
    materialize_total_coloring_wave_runner_payload,
    verify_total_coloring_wave_runner_payload,
)


THEOREM_SCALE_REPORT_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleWaveReport@1"
)
MAX_THEOREM_SCALE_REPORT_BYTES: Final[int] = 8 * 1024 * 1024
_MODEL_ACTION_KINDS = frozenset(
    {
        TOTAL_COLORING_LEMMA_ACTION_KIND,
        TOTAL_COLORING_SKEPTIC_ACTION_KIND,
        *(f"total-coloring-synthesis-{stage}" for stage in SYNTHESIS_STAGES),
    }
)


class TotalColoringTheoremScaleRunnerError(RuntimeError):
    """A resolved wave cannot be safely materialized or reported."""


def _fail(message: str) -> None:
    raise TotalColoringTheoremScaleRunnerError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringTheoremScaleRunnerError(
            f"{label} is not a canonical digest"
        ) from exc


def _route_identity(resolution_digest: str, label: str) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "label": label,
                "profile": "proofgraph.targets/TotalColoringTheoremScaleRoute@1",
                "wave_resolution_digest": resolution_digest,
            }
        )
    )


def _canonical_object(payload: bytes, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > MAX_THEOREM_SCALE_REPORT_BYTES:
        _fail(f"{label} bytes are empty or oversized")

    def pairs(rows: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in rows:
            if key in result:
                _fail(f"{label} contains a duplicate key")
            result[key] = value
        return result

    try:
        raw = json.loads(payload.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TotalColoringTheoremScaleRunnerError(f"{label} is not JSON") from exc
    if type(raw) is not dict or canonical_json_bytes(raw) != payload:
        _fail(f"{label} is not one canonical JSON object")
    return raw


def _read_binding_payloads(
    resolution: TotalColoringWaveResolution,
    store: ContentAddressedStore,
) -> dict[tuple[str, str, str], bytes]:
    if not isinstance(store, ContentAddressedStore):
        raise TypeError("theorem-scale runner requires a content-addressed store")
    result: dict[tuple[str, str, str], bytes] = {}
    for source_wave, campaign, role, _media, digest in resolution.bindings:
        key = (source_wave, campaign, role)
        if not store.contains(digest):
            _fail(f"bound CAS object is absent for {campaign}/{role}")
        payload = store.get(digest)
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            _fail(f"bound CAS object changed for {campaign}/{role}")
        result[key] = payload
    if len(result) != len(resolution.bindings):
        _fail("bound CAS inventory contains duplicate source keys")
    return result


@dataclass(frozen=True, slots=True)
class TotalColoringTheoremScaleRouteDescriptor:
    stage_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    strategy_ids: tuple[str, ...]
    output_roles: tuple[tuple[str, str], ...]
    deterministic: bool

    def __post_init__(self) -> None:
        if type(self.stage_id) is not str or not self.stage_id:
            _fail("route descriptor stage is empty")
        _digest(self.worker_identity_digest, "route worker")
        _digest(self.checker_identity_digest, "route checker")
        if (
            type(self.strategy_ids) is not tuple
            or not self.strategy_ids
            or len(self.strategy_ids) != len(set(self.strategy_ids))
            or any(type(item) is not str or not item for item in self.strategy_ids)
        ):
            _fail("route strategies are malformed")
        if type(self.output_roles) is not tuple or not self.output_roles:
            _fail("route output contract is empty")
        if any(
            type(item) is not tuple
            or len(item) != 2
            or type(item[0]) is not str
            or type(item[1]) is not str
            or not item[0]
            or not item[1]
            for item in self.output_roles
        ):
            _fail("route output contract is malformed")
        if type(self.deterministic) is not bool:
            _fail("route deterministic flag is malformed")

    @property
    def route(self) -> tuple[str, str]:
        return self.worker_identity_digest, self.checker_identity_digest


@dataclass(frozen=True, slots=True)
class PreparedTotalColoringTheoremScaleWave:
    plan: TotalColoringTheoremScalePlan
    resolution: TotalColoringWaveResolution
    runner_payload: bytes
    slots: tuple[DistributedCampaignSlot, ...]
    campaign_ids_by_digest: tuple[tuple[str, str], ...]
    route_descriptors: tuple[TotalColoringTheoremScaleRouteDescriptor, ...]
    deterministic_executors: tuple[tuple[str, ResearchAttemptExecutor], ...]
    fixture_model_executors: tuple[tuple[str, ResearchAttemptExecutor], ...]
    local_campaigns: tuple[PreparedTotalColoringLocalExtensionCampaign, ...]
    store: ContentAddressedStore
    prior_model_actions: int
    fixture: bool
    model: str | None
    model_boundary_manifest_digest: str | None
    live_launch_permit_digest: str | None
    live_readiness_report_digest: str | None

    def __post_init__(self) -> None:
        if type(self.plan) is not TotalColoringTheoremScalePlan:
            _fail("prepared wave plan has another type")
        if type(self.resolution) is not TotalColoringWaveResolution:
            _fail("prepared wave resolution has another type")
        self.plan.__post_init__()
        self.resolution.__post_init__()
        verify_total_coloring_wave_runner_payload(
            self.plan, self.resolution, self.runner_payload
        )
        wave = self.plan.wave(self.resolution.wave_id)
        if (
            type(self.slots) is not tuple
            or len(self.slots) != len(wave.campaigns)
            or any(type(item) is not DistributedCampaignSlot for item in self.slots)
        ):
            _fail("prepared wave slots differ from the frozen campaign count")
        for slot in self.slots:
            slot.__post_init__()
        slot_digests = tuple(sorted(item.campaign_digest for item in self.slots))
        if slot_digests != tuple(item[0] for item in self.campaign_ids_by_digest):
            _fail("prepared campaign ID index differs from its slots")
        if tuple(item[0] for item in self.campaign_ids_by_digest) != tuple(
            sorted(set(item[0] for item in self.campaign_ids_by_digest))
        ):
            _fail("prepared campaign digest index is not sorted and unique")
        for descriptor in self.route_descriptors:
            descriptor.__post_init__()
        routes = tuple(item.route for item in self.route_descriptors)
        if routes != tuple(sorted(set(routes))):
            _fail("prepared route descriptors are not route-sorted and unique")
        deterministic = tuple(identity for identity, _executor in self.deterministic_executors)
        fixture_models = tuple(identity for identity, _executor in self.fixture_model_executors)
        if deterministic != tuple(sorted(set(deterministic))) or fixture_models != tuple(sorted(set(fixture_models))):
            _fail("prepared executor identities are not sorted and unique")
        route_workers = {item.worker_identity_digest for item in self.route_descriptors}
        if not set(deterministic).issubset(route_workers) or not set(fixture_models).issubset(route_workers):
            _fail("prepared executor identity is outside the route inventory")
        if self.fixture and set(deterministic).union(fixture_models) != route_workers:
            _fail("fixture wave does not provide every exact route executor")
        if type(self.prior_model_actions) is not int or self.prior_model_actions < 0:
            _fail("prior model-action count is invalid")
        if self.prior_model_actions + wave.maximum_model_actions > MAX_MODEL_ACTIONS:
            _fail("wave reservation would exceed the 64-action campaign cap")
        if type(self.fixture) is not bool or not isinstance(self.store, ContentAddressedStore):
            _fail("prepared fixture/store fields are malformed")
        for value, label in (
            (self.live_launch_permit_digest, "live launch permit"),
            (self.live_readiness_report_digest, "live readiness report"),
        ):
            if value is not None:
                _digest(value, label)
        if self.fixture:
            if self.model is not None or self.model_boundary_manifest_digest is not None:
                _fail("fixture bootstrap cannot bind live model evidence")
        elif (
            type(self.model) is not str
            or not self.model
            or self.model_boundary_manifest_digest is None
        ):
            _fail("live wave requires model and boundary manifest identity")
        if self.model_boundary_manifest_digest is not None:
            _digest(self.model_boundary_manifest_digest, "model boundary manifest")

    @property
    def wave_id(self) -> str:
        return self.resolution.wave_id

    @property
    def route_inventory(self) -> tuple[tuple[str, str], ...]:
        return tuple(item.route for item in self.route_descriptors)

    @property
    def worker_capability_partition(
        self,
    ) -> tuple[tuple[int, tuple[tuple[str, str], ...]], ...]:
        # Every physical worker can lease every current-wave route.  Logical
        # author/critic identities remain distinct in the action binding, while
        # no single-role worker can starve an otherwise parallel campaign.
        return tuple((slot, self.route_inventory) for slot in range(4))

    def bootstrap_payload(self) -> bytes:
        """Canonical process/archive anchor for this exact prepared wave."""

        self.__post_init__()
        wave = self.plan.wave(self.wave_id)
        return canonical_json_bytes(
            {
                "authority_effect": "none",
                "campaign_index": [
                    {"campaign_digest": digest, "campaign_id": campaign_id}
                    for digest, campaign_id in self.campaign_ids_by_digest
                ],
                "fixture": self.fixture,
                "mathematical_authority": False,
                "maximum_active_leases": wave.maximum_active_leases,
                "maximum_model_actions": wave.maximum_model_actions,
                "model": self.model,
                "model_boundary_manifest_digest": self.model_boundary_manifest_digest,
                "prior_model_actions": self.prior_model_actions,
                "profile": "proofgraph.targets/TotalColoringTheoremScaleWaveBootstrap@1",
                "route_descriptors": [
                    {
                        "checker_identity_digest": item.checker_identity_digest,
                        "deterministic": item.deterministic,
                        "output_roles": [
                            {"media_type": media, "role": role}
                            for role, media in item.output_roles
                        ],
                        "stage_id": item.stage_id,
                        "strategy_ids": list(item.strategy_ids),
                        "worker_identity_digest": item.worker_identity_digest,
                    }
                    for item in self.route_descriptors
                ],
                "runner_payload_digest": sha256_digest(self.runner_payload),
                "schema_version": 1,
                "theorem_scale_plan_digest": self.plan.payload_digest,
                "wall_time_ms": wave.wall_time_ms,
                "wave_id": self.wave_id,
                "wave_resolution_digest": self.resolution.payload_digest,
                "worker_capability_partition": [
                    {
                        "routes": [
                            {
                                "checker_identity_digest": checker,
                                "worker_identity_digest": worker,
                            }
                            for worker, checker in routes
                        ],
                        "worker_slot": slot,
                    }
                    for slot, routes in self.worker_capability_partition
                ],
                "worker_count": 4,
            }
        )

    @property
    def bootstrap_manifest_digest(self) -> str:
        return sha256_digest(self.bootstrap_payload())

    def verify_bootstrap_payload(self, payload: bytes) -> None:
        _canonical_object(payload, "theorem-scale wave bootstrap")
        if payload != self.bootstrap_payload():
            _fail("theorem-scale wave bootstrap differs from its prepared wave")

    def bind_live_launch_evidence(
        self,
        *,
        live_launch_permit_digest: str,
        live_readiness_report_digest: str,
    ) -> "PreparedTotalColoringTheoremScaleWave":
        """Bind post-bootstrap launch evidence without changing bootstrap identity."""

        if self.fixture:
            _fail("fixture wave cannot bind live launch evidence")
        permit = _digest(live_launch_permit_digest, "live launch permit")
        readiness = _digest(live_readiness_report_digest, "live readiness report")
        if self.live_launch_permit_digest not in (None, permit) or self.live_readiness_report_digest not in (None, readiness):
            _fail("prepared wave already binds different live launch evidence")
        result = replace(
            self,
            live_launch_permit_digest=permit,
            live_readiness_report_digest=readiness,
        )
        if result.bootstrap_manifest_digest != self.bootstrap_manifest_digest:
            _fail("post-bootstrap evidence changed the result-free bootstrap")
        return result

    def build_executor_router(
        self,
        model_executor_factory: Callable[
            [TotalColoringTheoremScaleRouteDescriptor], ResearchAttemptExecutor
        ],
    ) -> ResearchAttemptExecutorRouter:
        if not callable(model_executor_factory):
            raise TypeError("model executor factory must be callable")
        executors = dict(self.deterministic_executors)
        for descriptor in self.route_descriptors:
            if descriptor.deterministic:
                continue
            executor = model_executor_factory(descriptor)
            if not isinstance(executor, ResearchAttemptExecutor):
                _fail("model executor factory returned another type")
            executors[descriptor.worker_identity_digest] = executor
        if set(executors) != {
            item.worker_identity_digest for item in self.route_descriptors
        }:
            _fail("executor router does not cover the exact route inventory")
        return ResearchAttemptExecutorRouter(executors)

    def fixture_executor_router(self) -> ResearchAttemptExecutorRouter:
        if not self.fixture:
            _fail("live prepared wave has no no-model executor router")
        executors = dict(self.deterministic_executors)
        executors.update(self.fixture_model_executors)
        return ResearchAttemptExecutorRouter(executors)

    def budget_allows(self, *, elapsed_wall_time_ms: int, model_actions: int) -> bool:
        wave = self.plan.wave(self.wave_id)
        return (
            type(elapsed_wall_time_ms) is int
            and type(model_actions) is int
            and 0 <= elapsed_wall_time_ms <= wave.wall_time_ms
            and 0 <= model_actions <= wave.maximum_model_actions
            and self.prior_model_actions + model_actions <= MAX_MODEL_ACTIONS
        )


def _local_route_descriptors(
    *,
    candidate_worker: str,
    candidate_strategies: tuple[str, ...],
    lemma_worker: str,
    lemma_strategies: tuple[str, ...],
    skeptic_worker: str,
    skeptic_strategies: tuple[str, ...],
) -> tuple[TotalColoringTheoremScaleRouteDescriptor, ...]:
    values = (
        TotalColoringTheoremScaleRouteDescriptor(
            "deterministic-positive-candidate",
            candidate_worker,
            total_coloring_candidate_checker_identity(),
            candidate_strategies,
            (("total_coloring_certificate", TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE),),
            True,
        ),
        TotalColoringTheoremScaleRouteDescriptor(
            "rich-local-handoff",
            total_coloring_handoff_worker_identity(),
            total_coloring_handoff_checker_identity(),
            ("deterministic-local-extension-handoff-v2",),
            (("rich-local-handoff", TOTAL_COLORING_HANDOFF_MEDIA_TYPE),),
            True,
        ),
        TotalColoringTheoremScaleRouteDescriptor(
            "lemma-proposal",
            lemma_worker,
            total_coloring_theorem_checker_identity(LEMMA_STAGE),
            lemma_strategies,
            tuple(
                (spec.role, spec.media_types[0])
                for spec in total_coloring_theorem_output_role_specs(LEMMA_STAGE)
            ),
            False,
        ),
        TotalColoringTheoremScaleRouteDescriptor(
            "skeptic-review",
            skeptic_worker,
            total_coloring_theorem_checker_identity(SKEPTIC_STAGE),
            skeptic_strategies,
            tuple(
                (spec.role, spec.media_types[0])
                for spec in total_coloring_theorem_output_role_specs(SKEPTIC_STAGE)
            ),
            False,
        ),
    )
    return tuple(sorted(values, key=lambda item: item.route))


def _synthesis_stage_for_plan(stage_id: str) -> str:
    try:
        return {
            "synthesis-proposal": SYNTHESIS_PROPOSAL_STAGE,
            "reduction-architecture": SYNTHESIS_PROPOSAL_STAGE,
            "critic-one": SYNTHESIS_CRITIC1_STAGE,
            "revision": SYNTHESIS_REVISION_STAGE,
            "critic-two": SYNTHESIS_CRITIC2_STAGE,
        }[stage_id]
    except KeyError as exc:
        raise TotalColoringTheoremScaleRunnerError(
            "runner payload contains an unsupported synthesis stage"
        ) from exc


def _make_theorem_templates(
    *,
    fixture: bool,
    boundary_manifest_digest: str | None,
    lemma_worker: str,
    skeptic_worker: str,
) -> tuple[
    tuple[TotalColoringTheoremRouteTemplate, ...],
    tuple[TotalColoringTheoremRouteTemplate, ...],
]:
    if fixture:
        return (
            (
                fixture_total_coloring_theorem_route_template(
                    stage=LEMMA_STAGE, worker_identity_digest=lemma_worker
                ),
            ),
            (
                fixture_total_coloring_theorem_route_template(
                    stage=SKEPTIC_STAGE, worker_identity_digest=skeptic_worker
                ),
            ),
        )
    if boundary_manifest_digest is None:
        _fail("live theorem-scale preparation requires a boundary manifest")
    lemma = tuple(
        TotalColoringTheoremRouteTemplate.live_codex(
            stage=LEMMA_STAGE,
            worker_identity_digest=lemma_worker,
            strategy_id=strategy,
            boundary_manifest_digest=boundary_manifest_digest,
            max_wall_time_ms=ATTEMPT_WALL_TIME_MS,
            max_tool_calls=MAX_TOOL_CALLS_PER_MODEL_ACTION,
            max_network_requests=MAX_NETWORK_REQUESTS_PER_MODEL_ACTION,
        )
        for strategy in ("codex-local-lemma-v1", "codex-local-lemma-independent-v1")
    )
    skeptic = tuple(
        TotalColoringTheoremRouteTemplate.live_codex(
            stage=SKEPTIC_STAGE,
            worker_identity_digest=skeptic_worker,
            strategy_id=strategy,
            boundary_manifest_digest=boundary_manifest_digest,
            max_wall_time_ms=ATTEMPT_WALL_TIME_MS,
            max_tool_calls=MAX_TOOL_CALLS_PER_MODEL_ACTION,
            max_network_requests=MAX_NETWORK_REQUESTS_PER_MODEL_ACTION,
        )
        for strategy in ("codex-local-skeptic-v1", "codex-local-skeptic-independent-v1")
    )
    return lemma, skeptic


def _make_synthesis_templates(
    *,
    fixture: bool,
    boundary_manifest_digest: str | None,
    workers: Mapping[str, str],
    stage_ids: tuple[str, ...],
    recipe_id: str,
) -> dict[str, tuple[TotalColoringSynthesisRouteTemplate, ...]]:
    result: dict[str, tuple[TotalColoringSynthesisRouteTemplate, ...]] = {}
    for stage_id in stage_ids:
        stage = _synthesis_stage_for_plan(stage_id)
        worker = workers[stage]
        if fixture:
            template = fixture_total_coloring_synthesis_route_template(
                stage=stage, worker_identity_digest=worker
            )
        else:
            if boundary_manifest_digest is None:
                _fail("live synthesis preparation requires a boundary manifest")
            template = TotalColoringSynthesisRouteTemplate.live_codex(
                stage=stage,
                worker_identity_digest=worker,
                strategy_id=f"{recipe_id}:{stage_id}",
                boundary_manifest_digest=boundary_manifest_digest,
                max_wall_time_ms=ATTEMPT_WALL_TIME_MS,
                max_tool_calls=MAX_TOOL_CALLS_PER_MODEL_ACTION,
                max_network_requests=MAX_NETWORK_REQUESTS_PER_MODEL_ACTION,
            )
        result[stage] = (template,)
    if set(result) != set(SYNTHESIS_STAGES):
        _fail("synthesis runner recipe does not map all four exact stages")
    return result


def _synthesis_source_questions(
    *,
    plan: TotalColoringTheoremScalePlan,
    resolution: TotalColoringWaveResolution,
    campaign: TotalColoringCampaignBlueprint,
    bound: Mapping[tuple[str, str, str], bytes],
) -> tuple[str, ...]:
    """Expose exact predecessor labels through the existing synthesis plan."""

    wave = plan.wave(resolution.wave_id)
    predecessor = wave.predecessor_wave_id
    if predecessor is None or resolution.wave_id not in {WAVE_B, WAVE_C}:
        _fail("only synthesis waves have labeled predecessor sources")
    binding_by_requirement = {
        (source_wave, source_campaign, role, media): digest
        for source_wave, source_campaign, role, media, digest in resolution.bindings
    }
    if len(binding_by_requirement) != len(resolution.bindings):
        _fail("synthesis resolution contains duplicate typed requirements")
    prior_campaigns = {
        item.campaign_id: item for item in plan.wave(predecessor).campaigns
    }
    obligations = {item.obligation_id: item for item in plan.obligations}
    rows: list[str] = []
    represented: set[tuple[str, str, str, str]] = set()
    for source_campaign_id in campaign.source_campaign_ids:
        try:
            source_campaign = prior_campaigns[source_campaign_id]
        except KeyError as exc:
            raise TotalColoringTheoremScaleRunnerError(
                "synthesis source campaign is absent from its predecessor wave"
            ) from exc
        requirements = tuple(
            item
            for item in campaign.required_artifacts
            if item[0] == predecessor and item[1] == source_campaign_id
        )
        if not requirements:
            _fail("synthesis source campaign has no exact imported roles")
        imports = []
        for requirement in requirements:
            try:
                digest = binding_by_requirement[requirement]
            except KeyError as exc:
                raise TotalColoringTheoremScaleRunnerError(
                    "synthesis source label lacks its exact resolved digest"
                ) from exc
            represented.add(requirement)
            imports.append(
                {
                    "media_type": requirement[3],
                    "payload_digest": digest,
                    "role": requirement[2],
                }
            )
        source_map: dict[str, Any] = {
            "imports": imports,
            "source_campaign_id": source_campaign_id,
            "source_kind": source_campaign.campaign_kind,
            "source_objective": source_campaign.objective,
            "source_wave_id": predecessor,
        }
        if resolution.wave_id == WAVE_B:
            try:
                obligation = obligations[source_campaign_id]
            except KeyError as exc:
                raise TotalColoringTheoremScaleRunnerError(
                    "grouped synthesis source lacks its local obligation"
                ) from exc
            if obligation.objective != source_campaign.objective:
                _fail("local source objective differs from its obligation")
            source_map["configuration_kind"] = obligation.configuration_kind
            try:
                handoff_digest = next(
                    item["payload_digest"]
                    for item in imports
                    if item["role"] == "rich-local-handoff"
                )
                lemma_payload = bound[
                    (predecessor, source_campaign_id, "lemma-candidate")
                ]
                skeptic_payload = bound[
                    (predecessor, source_campaign_id, "skeptic-report")
                ]
                lemma = TotalColoringLemmaCandidate.from_bytes(lemma_payload)
                skeptic = TotalColoringSkepticReport.from_bytes(skeptic_payload)
            except (KeyError, StopIteration, TypeError, ValueError) as exc:
                raise TotalColoringTheoremScaleRunnerError(
                    "grouped synthesis source triple is malformed"
                ) from exc
            if (
                lemma.source_handoff_payload_digests != (handoff_digest,)
                or skeptic.lemma_candidate_payload_digest
                != sha256_digest(lemma_payload)
            ):
                _fail("grouped synthesis source roles are causally cross-wired")
        else:
            try:
                revision_payload = bound[
                    (predecessor, source_campaign_id, "revised-synthesis")
                ]
                critique_payload = bound[
                    (predecessor, source_campaign_id, "critic-two-report")
                ]
                revision = TotalColoringSynthesisRevision.from_bytes(
                    revision_payload
                )
                critique = TotalColoringSynthesisCritique.from_bytes(
                    critique_payload
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise TotalColoringTheoremScaleRunnerError(
                    "global synthesis source pair is malformed"
                ) from exc
            if (
                critique.critic_round != 2
                or critique.subject_payload_digest != revision.payload_digest
            ):
                _fail("global synthesis source roles are causally cross-wired")
        rows.append(
            "Analyze this exact predecessor source map without changing any "
            "identity: "
            + canonical_json_bytes(source_map).decode("utf-8")
        )
    if represented != set(campaign.required_artifacts):
        _fail("synthesis labels do not cover the exact imported source inventory")
    return tuple(rows) + (
        "Which exact source mechanisms survive both critic rounds?",
        "Which explicit coverage, descent, and falsification obligations remain?",
    )


def prepare_total_coloring_theorem_scale_wave(
    *,
    plan: TotalColoringTheoremScalePlan,
    resolution: TotalColoringWaveResolution,
    runner_payload: bytes,
    store: ContentAddressedStore,
    fixture: bool,
    model: str | None = None,
    boundary_manifest_digest: str | None = None,
    prior_model_actions: int = 0,
) -> PreparedTotalColoringTheoremScaleWave:
    """Verify CAS bindings and materialize the exact current-wave fleet slots."""

    if type(plan) is not TotalColoringTheoremScalePlan or type(resolution) is not TotalColoringWaveResolution:
        raise TypeError("plan and resolution have the wrong type")
    if type(fixture) is not bool:
        raise TypeError("fixture must be a bool")
    plan.__post_init__()
    resolution.__post_init__()
    verify_total_coloring_wave_runner_payload(plan, resolution, runner_payload)
    if runner_payload != materialize_total_coloring_wave_runner_payload(plan, resolution):
        _fail("runner payload changed after strict materialization")
    bound = _read_binding_payloads(resolution, store)
    wave = plan.wave(resolution.wave_id)
    resolution_digest = resolution.payload_digest
    slots: list[DistributedCampaignSlot] = []
    campaign_ids: list[tuple[str, str]] = []
    local_campaigns: list[PreparedTotalColoringLocalExtensionCampaign] = []
    descriptors: tuple[TotalColoringTheoremScaleRouteDescriptor, ...]
    deterministic_executors: dict[str, ResearchAttemptExecutor] = {}
    fixture_model_executors: dict[str, ResearchAttemptExecutor] = {}

    if wave.wave_id == WAVE_A:
        obligation_by_id = {
            obligation.obligation_id: obligation for obligation in plan.obligations
        }
        candidate_worker = _route_identity(resolution_digest, "local-candidate")
        lemma_worker = _route_identity(resolution_digest, "local-lemma")
        skeptic_worker = _route_identity(resolution_digest, "local-skeptic")
        lemma_templates, skeptic_templates = _make_theorem_templates(
            fixture=fixture,
            boundary_manifest_digest=boundary_manifest_digest,
            lemma_worker=lemma_worker,
            skeptic_worker=skeptic_worker,
        )
        certificates_by_strategy = {}
        candidate_strategies: list[str] = []
        for campaign in wave.campaigns:
            try:
                obligation = obligation_by_id[campaign.campaign_id]
            except KeyError as exc:
                raise TotalColoringTheoremScaleRunnerError(
                    "Wave A campaign has no frozen obligation focus"
                ) from exc
            if obligation.objective != campaign.objective:
                _fail("Wave A campaign objective differs from its obligation")
            external = "external-frozen-inputs"
            target = bound[(external, campaign.campaign_id, "target-snapshot")]
            if build_total_coloring_theorem_scale_plan(target) != plan:
                _fail("Wave A target binding differs from the frozen plan")
            graph_payload = bound[(external, campaign.campaign_id, "graph")]
            projection_payload = bound[
                (external, campaign.campaign_id, "partial-total-coloring")
            ]
            configuration_payload = bound[
                (external, campaign.campaign_id, "distinguished-configuration")
            ]
            # Parse here as the media-type check, before any seed mutates CAS.
            SimpleGraph.from_bytes(graph_payload)
            TotalColoringPartialColoringProjection.from_bytes(projection_payload)
            TotalColoringLocalConfiguration.from_bytes(configuration_payload)
            strategy = f"fixture-local-{campaign.campaign_id}" if fixture else f"deterministic-local-{campaign.campaign_id}"
            candidate_route = fixture_total_coloring_candidate_route(
                worker_identity_digest=candidate_worker,
                strategy_id=strategy,
            )
            prepared = prepare_total_coloring_local_extension_campaign(
                campaign_id=campaign.campaign_id,
                objective=campaign.objective,
                configuration_kind_focus=obligation.configuration_kind,
                target_snapshot_payload=target,
                graph_payload=graph_payload,
                projection_payload=projection_payload,
                configuration_payload=configuration_payload,
                store=store,
                candidate_route=candidate_route,
                lemma_route_templates=lemma_templates,
                skeptic_route_templates=skeptic_templates,
                max_wall_time_ms=wave.wall_time_ms,
            )
            local_campaigns.append(prepared)
            slots.append(prepared.slot)
            campaign_ids.append((prepared.slot.campaign_digest, campaign.campaign_id))
            certificates_by_strategy[strategy] = prepared.certificate
            candidate_strategies.append(strategy)
        local_fixture = DeterministicTotalColoringLocalFixtureExecutor(
            certificates_by_strategy
        )
        deterministic_executors[candidate_worker] = local_fixture
        deterministic_executors[
            total_coloring_handoff_worker_identity()
        ] = TotalColoringHandoffExecutor()
        if fixture:
            fixture_model_executors[lemma_worker] = local_fixture
            fixture_model_executors[skeptic_worker] = local_fixture
        descriptors = _local_route_descriptors(
            candidate_worker=candidate_worker,
            candidate_strategies=tuple(candidate_strategies),
            lemma_worker=lemma_worker,
            lemma_strategies=tuple(item.strategy_id for item in lemma_templates),
            skeptic_worker=skeptic_worker,
            skeptic_strategies=tuple(item.strategy_id for item in skeptic_templates),
        )
    else:
        first_campaign = wave.campaigns[0]
        stage_ids = tuple(stage for stage, _limit in first_campaign.stage_limits)
        workers = {
            stage: _route_identity(resolution_digest, f"synthesis-{stage}")
            for stage in SYNTHESIS_STAGES
        }
        templates = _make_synthesis_templates(
            fixture=fixture,
            boundary_manifest_digest=boundary_manifest_digest,
            workers=workers,
            stage_ids=stage_ids,
            recipe_id=first_campaign.runner_recipe_id,
        )
        for campaign in wave.campaigns:
            source_payloads = tuple(
                bound[(source_wave, source_campaign, source_role)]
                for source_wave, source_campaign, source_role, _media
                in campaign.required_artifacts
            )
            synthesis_plan = TotalColoringSynthesisPlan(
                campaign_id=campaign.campaign_id,
                root_claim_digest=sha256_digest(
                    canonical_json_bytes(
                        {
                            "campaign_id": campaign.campaign_id,
                            "objective": campaign.objective,
                            "profile": "proofgraph.targets/TotalColoringSynthesisQuestion@1",
                            "target_snapshot_digest": plan.target_snapshot_digest,
                            "wave_resolution_digest": resolution_digest,
                        }
                    )
                ),
                target_snapshot_digest=plan.target_snapshot_digest,
                objective=campaign.objective,
                required_synthesis_questions=_synthesis_source_questions(
                    plan=plan,
                    resolution=resolution,
                    campaign=campaign,
                    bound=bound,
                ),
                required_nonclaims=(
                    "Finite checked evidence is not a universal proof.",
                    "Structured synthesis and critic agreement create no theorem authority.",
                ),
            )
            seed = prepare_total_coloring_synthesis_campaign_seed(
                objective_plan_payload=synthesis_plan.to_bytes(),
                source_payloads=source_payloads,
                store=store,
                # Four successful actions followed by one no-actions probe.
                max_steps=5,
                max_failures=0,
                max_wall_time_ms=wave.wall_time_ms,
                max_total_output_bytes=32 * 1024 * 1024,
            )
            adapter = TotalColoringSynthesisCampaignAdapter(
                seed,
                proposal_route_templates=templates[SYNTHESIS_PROPOSAL_STAGE],
                critic1_route_templates=templates[SYNTHESIS_CRITIC1_STAGE],
                revision_route_templates=templates[SYNTHESIS_REVISION_STAGE],
                critic2_route_templates=templates[SYNTHESIS_CRITIC2_STAGE],
            )
            slot = DistributedCampaignSlot(
                spec=seed.spec, initial_graph=seed.initial_graph, adapter=adapter
            )
            slots.append(slot)
            campaign_ids.append((slot.campaign_digest, campaign.campaign_id))
        synthesis_fixture = DeterministicTotalColoringSynthesisFixtureExecutor()
        if fixture:
            for worker in workers.values():
                fixture_model_executors[worker] = synthesis_fixture
        descriptors = tuple(
            sorted(
                (
                    TotalColoringTheoremScaleRouteDescriptor(
                        stage_id=stage,
                        worker_identity_digest=workers[stage],
                        checker_identity_digest=total_coloring_synthesis_checker_identity(stage),
                        strategy_ids=tuple(item.strategy_id for item in templates[stage]),
                        output_roles=tuple(
                            (spec.role, spec.media_types[0])
                            for spec in total_coloring_synthesis_output_role_specs(stage)
                        ),
                        deterministic=False,
                    )
                    for stage in SYNTHESIS_STAGES
                ),
                key=lambda item: item.route,
            )
        )

    return PreparedTotalColoringTheoremScaleWave(
        plan=plan,
        resolution=resolution,
        runner_payload=runner_payload,
        slots=tuple(sorted(slots, key=lambda item: item.campaign_digest)),
        campaign_ids_by_digest=tuple(sorted(campaign_ids)),
        route_descriptors=descriptors,
        deterministic_executors=tuple(sorted(deterministic_executors.items())),
        fixture_model_executors=tuple(sorted(fixture_model_executors.items())),
        local_campaigns=tuple(
            sorted(local_campaigns, key=lambda item: item.campaign_id)
        ),
        store=store,
        prior_model_actions=prior_model_actions,
        fixture=fixture,
        model=model,
        model_boundary_manifest_digest=boundary_manifest_digest,
        live_launch_permit_digest=None,
        live_readiness_report_digest=None,
    )


@dataclass(frozen=True, slots=True)
class TotalColoringTheoremScaleWaveReport:
    theorem_scale_plan_digest: str
    wave_resolution_digest: str
    bootstrap_manifest_digest: str
    live_launch_permit_digest: str | None
    live_readiness_report_digest: str | None
    wave_id: str
    outcome: str
    elapsed_wall_time_ms: int
    model_actions: int
    aggregate_model_actions: int
    campaign_rows: tuple[tuple[str, str, str, int, int], ...]
    output_index: tuple[tuple[str, str, str, str], ...]
    promotion_metrics: tuple[tuple[str, int], ...]
    promotion_passed: bool
    stop_rules: tuple[str, ...]
    failure_reasons: tuple[str, ...]
    profile: str = THEOREM_SCALE_REPORT_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    closure_created: bool = False
    universal_coverage_claimed: bool = False

    def __post_init__(self) -> None:
        _digest(self.theorem_scale_plan_digest, "report plan")
        _digest(self.wave_resolution_digest, "report resolution")
        _digest(self.bootstrap_manifest_digest, "report bootstrap")
        for value, label in (
            (self.live_launch_permit_digest, "report live permit"),
            (self.live_readiness_report_digest, "report readiness"),
        ):
            if value is not None:
                _digest(value, label)
        if self.wave_id not in {WAVE_A, WAVE_B, WAVE_C} or self.outcome not in {"success", "partial"}:
            _fail("wave report identity/outcome is invalid")
        if any(type(item) is not int or item < 0 for item in (self.elapsed_wall_time_ms, self.model_actions, self.aggregate_model_actions)):
            _fail("wave report budget observation is invalid")
        campaign_ids = tuple(item[0] for item in self.campaign_rows)
        for item in self.campaign_rows:
            if (
                type(item) is not tuple
                or len(item) != 5
                or any(type(value) is not str for value in item[:3])
                or any(type(value) is not int or value < 0 for value in item[3:])
            ):
                _fail("wave report campaign row is malformed")
            _digest(item[1], "report campaign")
        if campaign_ids != tuple(sorted(set(campaign_ids))):
            _fail("wave report campaigns are not sorted and unique")
        for item in self.output_index:
            if (
                type(item) is not tuple
                or len(item) != 4
                or any(type(value) is not str or not value for value in item[:3])
            ):
                _fail("wave report output row is malformed")
            _digest(item[3], "report output")
        output_keys = tuple(item[:2] for item in self.output_index)
        if output_keys != tuple(sorted(set(output_keys))):
            _fail("wave report output index is not sorted and unique")
        metric_ids = tuple(item[0] for item in self.promotion_metrics)
        if any(
            type(item) is not tuple
            or len(item) != 2
            or type(item[0]) is not str
            or type(item[1]) is not int
            or item[1] < 0
            for item in self.promotion_metrics
        ):
            _fail("wave report metric row is malformed")
        if metric_ids != tuple(sorted(set(metric_ids))):
            _fail("wave report metrics are not sorted and unique")
        if self.stop_rules != tuple(sorted(set(self.stop_rules))) or self.failure_reasons != tuple(sorted(set(self.failure_reasons))):
            _fail("wave report stop/failure rows are not sorted and unique")
        if self.outcome == "success" and self.failure_reasons:
            _fail("successful wave report contains execution failures")
        if (
            self.profile != THEOREM_SCALE_REPORT_PROFILE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
            or self.closure_created is not False
            or self.universal_coverage_claimed is not False
        ):
            _fail("wave report authority boundary changed")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "aggregate_model_actions": self.aggregate_model_actions,
            "authority_effect": self.authority_effect,
            "bootstrap_manifest_digest": self.bootstrap_manifest_digest,
            "campaigns": [
                {
                    "campaign_digest": digest,
                    "campaign_id": campaign_id,
                    "completed_steps": completed,
                    "failed_steps": failed,
                    "stop_reason": stop_reason,
                }
                for campaign_id, digest, stop_reason, completed, failed in self.campaign_rows
            ],
            "closure_created": self.closure_created,
            "elapsed_wall_time_ms": self.elapsed_wall_time_ms,
            "failure_reasons": list(self.failure_reasons),
            "mathematical_authority": self.mathematical_authority,
            "live_launch_permit_digest": self.live_launch_permit_digest,
            "live_readiness_report_digest": self.live_readiness_report_digest,
            "model_actions": self.model_actions,
            "outcome": self.outcome,
            "output_index": [
                {
                    "campaign_id": campaign_id,
                    "media_type": media_type,
                    "payload_digest": digest,
                    "role": role,
                }
                for campaign_id, role, media_type, digest in self.output_index
            ],
            "profile": self.profile,
            "promotion_metrics": [
                {"metric_id": metric_id, "observed": observed}
                for metric_id, observed in self.promotion_metrics
            ],
            "promotion_passed": self.promotion_passed,
            "schema_version": self.schema_version,
            "stop_rules": list(self.stop_rules),
            "theorem_scale_plan_digest": self.theorem_scale_plan_digest,
            "universal_coverage_claimed": self.universal_coverage_claimed,
            "wave_id": self.wave_id,
            "wave_resolution_digest": self.wave_resolution_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringTheoremScaleWaveReport":
        raw = _canonical_object(payload, "theorem-scale wave report")
        fields = frozenset(
            {
                "aggregate_model_actions",
                "authority_effect",
                "bootstrap_manifest_digest",
                "campaigns",
                "closure_created",
                "elapsed_wall_time_ms",
                "failure_reasons",
                "live_launch_permit_digest",
                "live_readiness_report_digest",
                "mathematical_authority",
                "model_actions",
                "outcome",
                "output_index",
                "profile",
                "promotion_metrics",
                "promotion_passed",
                "schema_version",
                "stop_rules",
                "theorem_scale_plan_digest",
                "universal_coverage_claimed",
                "wave_id",
                "wave_resolution_digest",
            }
        )
        if frozenset(raw) != fields:
            _fail("theorem-scale wave report has inexact fields")
        campaigns = raw["campaigns"]
        outputs = raw["output_index"]
        metrics = raw["promotion_metrics"]
        string_arrays = (raw["failure_reasons"], raw["stop_rules"])
        if (
            type(campaigns) is not list
            or type(outputs) is not list
            or type(metrics) is not list
            or any(type(item) is not list for item in string_arrays)
        ):
            _fail("theorem-scale wave report arrays are malformed")
        campaign_rows = []
        for row in campaigns:
            if type(row) is not dict or frozenset(row) != frozenset(
                {
                    "campaign_digest",
                    "campaign_id",
                    "completed_steps",
                    "failed_steps",
                    "stop_reason",
                }
            ):
                _fail("theorem-scale campaign report row has inexact fields")
            campaign_rows.append(
                (
                    row["campaign_id"],
                    row["campaign_digest"],
                    row["stop_reason"],
                    row["completed_steps"],
                    row["failed_steps"],
                )
            )
        output_rows = []
        for row in outputs:
            if type(row) is not dict or frozenset(row) != frozenset(
                {"campaign_id", "media_type", "payload_digest", "role"}
            ):
                _fail("theorem-scale output index row has inexact fields")
            output_rows.append(
                (
                    row["campaign_id"],
                    row["role"],
                    row["media_type"],
                    row["payload_digest"],
                )
            )
        metric_rows = []
        for row in metrics:
            if type(row) is not dict or frozenset(row) != frozenset(
                {"metric_id", "observed"}
            ):
                _fail("theorem-scale metric row has inexact fields")
            metric_rows.append((row["metric_id"], row["observed"]))
        result = cls(
            theorem_scale_plan_digest=raw["theorem_scale_plan_digest"],
            wave_resolution_digest=raw["wave_resolution_digest"],
            bootstrap_manifest_digest=raw["bootstrap_manifest_digest"],
            live_launch_permit_digest=raw["live_launch_permit_digest"],
            live_readiness_report_digest=raw["live_readiness_report_digest"],
            wave_id=raw["wave_id"],
            outcome=raw["outcome"],
            elapsed_wall_time_ms=raw["elapsed_wall_time_ms"],
            model_actions=raw["model_actions"],
            aggregate_model_actions=raw["aggregate_model_actions"],
            campaign_rows=tuple(campaign_rows),
            output_index=tuple(output_rows),
            promotion_metrics=tuple(metric_rows),
            promotion_passed=raw["promotion_passed"],
            stop_rules=tuple(raw["stop_rules"]),
            failure_reasons=tuple(raw["failure_reasons"]),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            mathematical_authority=raw["mathematical_authority"],
            closure_created=raw["closure_created"],
            universal_coverage_claimed=raw["universal_coverage_claimed"],
        )
        if result.to_bytes() != payload:
            _fail("theorem-scale wave report changed during parse")
        return result


def _artifact_payload_for_media(
    result: ResearchCampaignResult,
    store: ContentAddressedStore,
    media_type: str,
    *,
    stage: str | None = None,
) -> tuple[str, bytes]:
    matches = tuple(
        item
        for item in result.state.artifacts
        if item.media_type == media_type
        and (stage is None or item.provenance.get("stage") == stage)
    )
    if len(matches) != 1:
        _fail("terminal campaign does not contain one exact expected output")
    payload = store.get(matches[0].payload_digest)
    if sha256_digest(payload) != matches[0].payload_digest:
        _fail("terminal output CAS bytes changed")
    return matches[0].payload_digest, payload


def _collect_outputs(
    prepared: PreparedTotalColoringTheoremScaleWave,
    result_by_id: Mapping[str, ResearchCampaignResult],
) -> tuple[tuple[str, str, str, str], ...]:
    outputs: list[tuple[str, str, str, str]] = []
    if prepared.wave_id == WAVE_A:
        local_by_id = {item.campaign_id: item for item in prepared.local_campaigns}
        media_by_role = {
            "rich-local-handoff": TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
            "lemma-candidate": TOTAL_COLORING_LEMMA_MEDIA_TYPE,
            "skeptic-report": TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
        }
        for campaign_id, result in sorted(result_by_id.items()):
            local = local_by_id[campaign_id]
            extension_payload = local.extension.to_bytes()
            extension_digest = prepared.store.put(extension_payload)
            if extension_digest != local.extension.payload_digest:
                _fail("content store changed checked local extension bytes")
            extension_media = next(
                media
                for campaign in prepared.plan.wave(WAVE_A).campaigns
                if campaign.campaign_id == campaign_id
                for role, media in campaign.outputs
                if role == "checked-extension-certificate"
            )
            outputs.append(
                (
                    campaign_id,
                    "checked-extension-certificate",
                    extension_media,
                    extension_digest,
                )
            )
            for role, media in media_by_role.items():
                digest, payload = _artifact_payload_for_media(
                    result, prepared.store, media
                )
                if role == "rich-local-handoff":
                    handoff = TotalColoringRecoloringHandoff.from_bytes(payload)
                    if local.extension.payload_digest not in {
                        item.payload_digest for item in handoff.local_extension_obligations
                    }:
                        _fail("rich handoff lost the exact local extension")
                outputs.append((campaign_id, role, media, digest))
    else:
        role_by_stage = (
            {
                SYNTHESIS_PROPOSAL_STAGE: "synthesis-proposal",
                SYNTHESIS_CRITIC1_STAGE: "critic-one-report",
                SYNTHESIS_REVISION_STAGE: "revised-synthesis",
                SYNTHESIS_CRITIC2_STAGE: "critic-two-report",
            }
            if prepared.wave_id == WAVE_B
            else {
                SYNTHESIS_PROPOSAL_STAGE: "reduction-architecture",
                SYNTHESIS_CRITIC1_STAGE: "critic-one-report",
                SYNTHESIS_REVISION_STAGE: "revised-reduction-architecture",
                SYNTHESIS_CRITIC2_STAGE: "critic-two-report",
            }
        )
        for campaign_id, result in sorted(result_by_id.items()):
            for stage in SYNTHESIS_STAGES:
                media = total_coloring_synthesis_output_media_type(stage)
                digest, _payload = _artifact_payload_for_media(
                    result, prepared.store, media, stage=stage
                )
                outputs.append((campaign_id, role_by_stage[stage], media, digest))
    return tuple(sorted(outputs))


def finalize_total_coloring_theorem_scale_wave(
    prepared: PreparedTotalColoringTheoremScaleWave,
    results: tuple[ResearchCampaignResult, ...],
    *,
    elapsed_wall_time_ms: int,
    maximum_overlapping_distinct_campaign_leases: int,
    infrastructure_integrity_failures: int = 0,
    archive_replay_failures: int = 0,
    human_reviewed_credible_architectures: int = 0,
    extra_failure_reasons: tuple[str, ...] = (),
) -> TotalColoringTheoremScaleWaveReport:
    """Validate terminal results and emit one canonical success/partial report."""

    if type(prepared) is not PreparedTotalColoringTheoremScaleWave:
        raise TypeError("prepared wave has another type")
    prepared.__post_init__()
    if not prepared.fixture and (
        prepared.live_launch_permit_digest is None
        or prepared.live_readiness_report_digest is None
    ):
        _fail("live wave cannot finalize before launch evidence is bound")
    if type(results) is not tuple or any(type(item) is not ResearchCampaignResult for item in results):
        raise TypeError("results must be an exact tuple of campaign results")
    index = dict(prepared.campaign_ids_by_digest)
    result_by_id: dict[str, ResearchCampaignResult] = {}
    campaign_rows: list[tuple[str, str, str, int, int]] = []
    failures = list(extra_failure_reasons)
    model_actions = 0
    for result in results:
        result.__post_init__()
        try:
            campaign_id = index[result.spec.campaign_digest]
        except KeyError:
            _fail("terminal result is outside the prepared wave")
        if campaign_id in result_by_id:
            _fail("terminal results contain a duplicate campaign")
        result_by_id[campaign_id] = result
        stop_reason = result.terminal.stop_reason.value
        campaign_rows.append(
            (
                campaign_id,
                result.spec.campaign_digest,
                stop_reason,
                result.state.completed_steps,
                result.state.failed_steps,
            )
        )
        campaign_model_actions = sum(
            item.action_kind in _MODEL_ACTION_KINDS
            for item in result.state.completed_actions
        )
        model_actions += campaign_model_actions
        blueprint = next(
            item
            for item in prepared.plan.wave(prepared.wave_id).campaigns
            if item.campaign_id == campaign_id
        )
        if campaign_model_actions > blueprint.maximum_model_actions:
            failures.append(f"campaign-model-action-cap:{campaign_id}")
        if result.terminal.stop_reason is not ResearchStopReason.NO_ACTIONS:
            failures.append(f"campaign-not-exhausted:{campaign_id}")
    expected_ids = {item.campaign_id for item in prepared.plan.wave(prepared.wave_id).campaigns}
    for campaign_id in sorted(expected_ids.difference(result_by_id)):
        failures.append(f"missing-terminal-result:{campaign_id}")
    if not prepared.budget_allows(
        elapsed_wall_time_ms=elapsed_wall_time_ms, model_actions=model_actions
    ):
        failures.append("wave-or-global-budget-exceeded")
    outputs: tuple[tuple[str, str, str, str], ...] = ()
    if set(result_by_id) == expected_ids:
        try:
            outputs = _collect_outputs(prepared, result_by_id)
        except (KeyError, TypeError, ValueError, TotalColoringTheoremScaleRunnerError) as exc:
            failures.append(f"output-index-incomplete:{type(exc).__name__}")
    expected_output_count = sum(
        len(campaign.outputs)
        for campaign in prepared.plan.wave(prepared.wave_id).campaigns
    )
    if len(outputs) != expected_output_count:
        failures.append("output-index-count-mismatch")

    complete_campaigns = len(result_by_id) if len(outputs) == expected_output_count else 0
    if prepared.wave_id == WAVE_A:
        handoffs = {digest for _campaign, role, _media, digest in outputs if role == "rich-local-handoff"}
        metrics = {
            "archive-replay-failures": archive_replay_failures,
            "completed-local-obligations": complete_campaigns,
            "infrastructure-integrity-failures": infrastructure_integrity_failures,
            "maximum-overlapping-distinct-campaign-leases": maximum_overlapping_distinct_campaign_leases,
            "unique-checked-rich-handoffs": len(handoffs),
        }
    elif prepared.wave_id == WAVE_B:
        complete_chains = sum(
            all(
                any(row[0] == campaign and row[1] == role for row in outputs)
                for role in ("synthesis-proposal", "critic-one-report", "revised-synthesis", "critic-two-report")
            )
            for campaign in expected_ids
        )
        metrics = {
            "archive-replay-failures": archive_replay_failures,
            "exact-cross-campaign-artifact-reuses": len(prepared.resolution.bindings),
            "infrastructure-integrity-failures": infrastructure_integrity_failures,
            "revised-syntheses-with-two-critic-chain": complete_chains,
        }
    else:
        complete_chain = int(
            len(outputs) == 4
            and {row[1] for row in outputs}
            == {"reduction-architecture", "critic-one-report", "revised-reduction-architecture", "critic-two-report"}
        )
        metrics = {
            "archive-replay-failures": archive_replay_failures,
            "human-reviewed-credible-architectures": human_reviewed_credible_architectures,
            "infrastructure-integrity-failures": infrastructure_integrity_failures,
            "revised-architectures-with-two-critic-chain": complete_chain,
        }
    decision: TotalColoringPromotionDecision = evaluate_total_coloring_promotion(
        prepared.plan, prepared.wave_id, metrics
    )
    report = TotalColoringTheoremScaleWaveReport(
        theorem_scale_plan_digest=prepared.plan.payload_digest,
        wave_resolution_digest=prepared.resolution.payload_digest,
        bootstrap_manifest_digest=prepared.bootstrap_manifest_digest,
        live_launch_permit_digest=prepared.live_launch_permit_digest,
        live_readiness_report_digest=prepared.live_readiness_report_digest,
        wave_id=prepared.wave_id,
        outcome="partial" if failures else "success",
        elapsed_wall_time_ms=elapsed_wall_time_ms,
        model_actions=model_actions,
        aggregate_model_actions=prepared.prior_model_actions + model_actions,
        campaign_rows=tuple(sorted(campaign_rows)),
        output_index=outputs,
        promotion_metrics=decision.observed_metrics,
        promotion_passed=decision.promotion_passed,
        stop_rules=decision.stop_rules,
        failure_reasons=tuple(sorted(set(failures))),
    )
    if prepared.store.put(report.to_bytes()) != report.payload_digest:
        _fail("content store changed the canonical wave report")
    return report


def run_total_coloring_theorem_scale_fixture_wave(
    prepared: PreparedTotalColoringTheoremScaleWave,
    journal: ResearchJournal,
    *,
    maximum_overlapping_distinct_campaign_leases: int = 2,
    human_reviewed_credible_architectures: int = 1,
) -> tuple[TotalColoringTheoremScaleWaveReport, tuple[ResearchCampaignResult, ...]]:
    """Run the prepared slots locally with deterministic zero-model outputs."""

    if type(prepared) is not PreparedTotalColoringTheoremScaleWave or not prepared.fixture:
        raise TypeError("fixture runner requires a fixture prepared wave")
    if type(journal) is not ResearchJournal:
        raise TypeError("fixture runner requires an exact ResearchJournal")
    runner = ResearchCampaignRunner(journal, prepared.fixture_executor_router())
    start = time.monotonic_ns()
    results: list[ResearchCampaignResult] = []
    failures: list[str] = []
    for slot in prepared.slots:
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        if elapsed > prepared.plan.wave(prepared.wave_id).wall_time_ms:
            failures.append("wave-wall-deadline-before-next-campaign")
            break
        try:
            results.append(runner.run(slot.spec, slot.initial_graph, slot.adapter))
        except Exception as exc:  # fixture must still preserve a partial report
            failures.append(f"campaign-execution-error:{type(exc).__name__}")
            break
    elapsed_ms = (time.monotonic_ns() - start) // 1_000_000
    report = finalize_total_coloring_theorem_scale_wave(
        prepared,
        tuple(results),
        elapsed_wall_time_ms=elapsed_ms,
        maximum_overlapping_distinct_campaign_leases=(
            maximum_overlapping_distinct_campaign_leases
        ),
        human_reviewed_credible_architectures=(
            human_reviewed_credible_architectures
        ),
        extra_failure_reasons=tuple(failures),
    )
    return report, tuple(results)


__all__ = [
    "MAX_THEOREM_SCALE_REPORT_BYTES",
    "PreparedTotalColoringTheoremScaleWave",
    "THEOREM_SCALE_REPORT_PROFILE",
    "TotalColoringTheoremScaleRouteDescriptor",
    "TotalColoringTheoremScaleRunnerError",
    "TotalColoringTheoremScaleWaveReport",
    "finalize_total_coloring_theorem_scale_wave",
    "prepare_total_coloring_theorem_scale_wave",
    "run_total_coloring_theorem_scale_fixture_wave",
]
