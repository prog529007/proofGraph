"""Exact local-extension campaign recipe used by the theorem-scale runner.

This is target composition, not a new generic campaign abstraction.  It binds
one graph, one full partial-coloring projection, and one distinguished
vertex-star configuration into the existing Total Coloring
candidate/handoff/lemma/skeptic adapter.  The candidate is recovered
deterministically from the exact certificate digest carried by the projection;
only lemma and skeptic stages may consume model actions.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.models import Artifact, Claim
from proofgraph.research import wrap_worker_outputs
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.distributed_campaign_fleet import DistributedCampaignSlot
from proofgraph_research.journal import ResearchCampaignSpec, ResearchInitialGraph
from proofgraph_research.models import ResearchCampaignLimits

from .campaign import (
    TOTAL_COLORING_ADAPTER_ID,
    TOTAL_COLORING_CANDIDATE_ACTION_KIND,
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TotalColoringCampaignSeed,
    TotalColoringCandidateChecker,
    TotalColoringCandidateRoute,
    TotalColoringResearchCampaignAdapter,
    prepare_total_coloring_campaign_seed,
)
from .independent import verify_total_coloring_independent
from .models import TotalColoringCertificate
from .predicates import verify_total_coloring
from .research import (
    TotalColoringLocalConfiguration,
    TotalColoringPartialColoringProjection,
    TotalColoringPartialExtensionObligation,
    derive_total_coloring_local_extension,
    verify_total_coloring_local_extension,
    verify_total_coloring_local_extension_independent,
    verify_total_coloring_partial_coloring_projection,
    verify_total_coloring_partial_coloring_projection_independent,
)
from .theorem import (
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaChecker,
    TotalColoringLemmaTask,
    TotalColoringSkepticChecker,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
    TotalColoringTheoremRouteTemplate,
)


LOCAL_PROJECTION_MEDIA_TYPE = (
    "application/vnd.proofgraph.total-coloring-partial-coloring+json"
)
LOCAL_CONFIGURATION_MEDIA_TYPE = (
    "application/vnd.proofgraph.total-coloring-distinguished-configuration+json"
)
_LOCAL_PROJECTION_KIND = (
    "proofgraph.research/TotalColoringPartialColoringImport@1"
)
_LOCAL_CONFIGURATION_KIND = (
    "proofgraph.research/TotalColoringDistinguishedConfigurationImport@1"
)
_LOCAL_STATEMENT_KIND = "proofgraph.research/TotalColoringLocalStatement@1"


class TotalColoringTheoremScaleLocalError(ValueError):
    """The exact local corpus row cannot form a checked campaign."""


def _put(store: ContentAddressedStore, payload: bytes) -> str:
    observed = store.put(payload)
    expected = sha256_digest(payload)
    if observed != expected or store.get(expected) != payload:
        raise TotalColoringTheoremScaleLocalError(
            "content store changed a local campaign input"
        )
    return expected


def _conflict(
    graph: SimpleGraph, left: tuple[str, int], right: tuple[str, int]
) -> bool:
    left_kind, left_index = left
    right_kind, right_index = right
    if left_kind == "v" and right_kind == "v":
        return tuple(sorted((left_index, right_index))) in set(graph.edges)
    if left_kind == "e" and right_kind == "e":
        return bool(set(graph.edges[left_index]).intersection(graph.edges[right_index]))
    vertex = left_index if left_kind == "v" else right_index
    edge_index = right_index if left_kind == "v" else left_index
    return vertex in graph.edges[edge_index]


def recover_total_coloring_extension_certificate(
    graph: SimpleGraph,
    projection: TotalColoringPartialColoringProjection,
    configuration: TotalColoringLocalConfiguration,
) -> TotalColoringCertificate:
    """Recover the unique digest-bound completion of one local projection."""

    if (
        type(graph) is not SimpleGraph
        or type(projection) is not TotalColoringPartialColoringProjection
        or type(configuration) is not TotalColoringLocalConfiguration
    ):
        raise TypeError("local extension inputs have the wrong type")
    graph.__post_init__()
    projection.__post_init__()
    configuration.__post_init__()
    if (
        projection.graph_payload_digest != graph.payload_digest
        or projection.uncolored_vertex_indices
        != configuration.local_vertex_indices
        or projection.uncolored_edge_indices != configuration.local_edge_indices
    ):
        raise TotalColoringTheoremScaleLocalError(
            "partial coloring and distinguished configuration differ"
        )

    vertex_colors: list[int | None] = [None] * graph.vertex_count
    edge_colors: list[int | None] = [None] * len(graph.edges)
    for index, color in projection.colored_vertex_colors:
        if index >= len(vertex_colors) or vertex_colors[index] is not None:
            raise TotalColoringTheoremScaleLocalError(
                "partial coloring has invalid vertex coverage"
            )
        vertex_colors[index] = color
    for index, color in projection.colored_edge_colors:
        if index >= len(edge_colors) or edge_colors[index] is not None:
            raise TotalColoringTheoremScaleLocalError(
                "partial coloring has invalid edge coverage"
            )
        edge_colors[index] = color
    if tuple(index for index, color in enumerate(vertex_colors) if color is None) != projection.uncolored_vertex_indices:
        raise TotalColoringTheoremScaleLocalError(
            "partial coloring vertex inventory is not exact"
        )
    if tuple(index for index, color in enumerate(edge_colors) if color is None) != projection.uncolored_edge_indices:
        raise TotalColoringTheoremScaleLocalError(
            "partial coloring edge inventory is not exact"
        )

    objects = tuple(
        [("v", index) for index in projection.uncolored_vertex_indices]
        + [("e", index) for index in projection.uncolored_edge_indices]
    )
    all_objects = tuple(
        [("v", index) for index in range(graph.vertex_count)]
        + [("e", index) for index in range(len(graph.edges))]
    )

    def assigned(item: tuple[str, int]) -> int | None:
        return (
            vertex_colors[item[1]]
            if item[0] == "v"
            else edge_colors[item[1]]
        )

    def place(item: tuple[str, int], color: int | None) -> None:
        if item[0] == "v":
            vertex_colors[item[1]] = color
        else:
            edge_colors[item[1]] = color

    answer: TotalColoringCertificate | None = None

    def search(position: int) -> None:
        nonlocal answer
        if answer is not None:
            return
        if position == len(objects):
            if any(color is None for color in (*vertex_colors, *edge_colors)):
                return
            candidate = TotalColoringCertificate(
                graph_payload_digest=graph.payload_digest,
                vertex_colors=tuple(vertex_colors),  # type: ignore[arg-type]
                edge_colors=tuple(edge_colors),  # type: ignore[arg-type]
            )
            if (
                candidate.payload_digest == projection.certificate_payload_digest
                and verify_total_coloring(graph, candidate)
                and verify_total_coloring_independent(graph, candidate)
            ):
                answer = candidate
            return
        item = objects[position]
        forbidden = {
            other_color
            for other in all_objects
            if other != item
            and _conflict(graph, item, other)
            and (other_color := assigned(other)) is not None
        }
        for color in range(8):
            if color in forbidden:
                continue
            place(item, color)
            search(position + 1)
            place(item, None)
            if answer is not None:
                return

    search(0)
    if answer is None:
        raise TotalColoringTheoremScaleLocalError(
            "no valid extension has the projection's exact certificate digest"
        )
    if not (
        verify_total_coloring_partial_coloring_projection(
            graph, answer, configuration, projection
        )
        and verify_total_coloring_partial_coloring_projection_independent(
            graph, answer, configuration, projection
        )
    ):
        raise TotalColoringTheoremScaleLocalError(
            "recovered certificate failed dual partial-coloring replay"
        )
    return answer


def _import_artifact(
    *,
    seed: TotalColoringCampaignSeed,
    campaign_id: str,
    payload_digest: str,
    media_type: str,
    kind: str,
    role: str,
) -> Artifact:
    return Artifact(
        payload_digest=payload_digest,
        kind=kind,
        problem_version=seed.root_claim.problem_version,
        domain_pack_and_version="proofgraph.total-coloring-pilot@1",
        logical_scope=seed.root_claim.logical_scope,
        producer_attempt=sha256_digest(
            f"theorem-scale-local-import/{campaign_id}/{role}".encode("ascii")
        ),
        parent_artifact_digests=(seed.graph_artifact.artifact_digest,),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "exact-research-input",
        },
        provenance={"campaign_id": campaign_id, "role": role},
        media_type=media_type,
    ).with_digest()


def _augment_seed(
    *,
    seed: TotalColoringCampaignSeed,
    campaign_id: str,
    objective: str,
    projection_payload: bytes,
    configuration_payload: bytes,
    store: ContentAddressedStore,
    max_steps: int,
    max_failures: int,
    max_wall_time_ms: int,
) -> TotalColoringCampaignSeed:
    projection_digest = _put(store, projection_payload)
    configuration_digest = _put(store, configuration_payload)
    projection_artifact = _import_artifact(
        seed=seed,
        campaign_id=campaign_id,
        payload_digest=projection_digest,
        media_type=LOCAL_PROJECTION_MEDIA_TYPE,
        kind=_LOCAL_PROJECTION_KIND,
        role="partial-total-coloring",
    )
    configuration_artifact = _import_artifact(
        seed=seed,
        campaign_id=campaign_id,
        payload_digest=configuration_digest,
        media_type=LOCAL_CONFIGURATION_MEDIA_TYPE,
        kind=_LOCAL_CONFIGURATION_KIND,
        role="distinguished-configuration",
    )
    statement_payload = canonical_json_bytes(
        {
            "authority_effect": "none",
            "campaign_id": campaign_id,
            "configuration_payload_digest": configuration_digest,
            "graph_payload_digest": seed.graph.payload_digest,
            "objective": objective,
            "partial_coloring_payload_digest": projection_digest,
            "profile": "proofgraph.targets/TotalColoringLocalCampaignStatement@1",
            "target_snapshot_digest": seed.task.target_snapshot_digest,
        }
    )
    statement_digest = _put(store, statement_payload)
    statement_artifact = Artifact(
        payload_digest=statement_digest,
        kind=_LOCAL_STATEMENT_KIND,
        problem_version=seed.root_claim.problem_version,
        domain_pack_and_version="proofgraph.total-coloring-pilot@1",
        logical_scope=seed.root_claim.logical_scope,
        producer_attempt=sha256_digest(
            f"theorem-scale-local-statement/{campaign_id}".encode("ascii")
        ),
        parent_artifact_digests=tuple(
            sorted(
                (
                    projection_artifact.artifact_digest,
                    configuration_artifact.artifact_digest,
                )
            )
        ),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "research-question-only",
        },
        provenance={"campaign_id": campaign_id, "role": "local-question"},
        media_type="application/json",
    ).with_digest()
    root_claim = Claim(
        problem_version=seed.root_claim.problem_version,
        kind="finite-local-extension-research-question",
        statement_artifact_digest=statement_artifact.artifact_digest,
        logical_scope=seed.root_claim.logical_scope,
    ).with_digest()
    initial_graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=tuple(
            sorted(
                (
                    *seed.initial_graph.artifacts,
                    projection_artifact,
                    configuration_artifact,
                    statement_artifact,
                ),
                key=lambda item: item.artifact_digest,
            )
        ),
        claims=(root_claim,),
        edges=(),
        assessments=(),
        opaque_observation_digests=tuple(
            sorted((projection_digest, configuration_digest))
        ),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=root_claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=TOTAL_COLORING_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=max_steps,
            max_failures=max_failures,
            max_wall_time_ms=max_wall_time_ms,
            max_total_output_bytes=32 * 1024 * 1024,
        ),
    ).with_digest()
    result = replace(
        seed,
        initial_graph=initial_graph,
        spec=spec,
        root_claim=root_claim,
    )
    result.__post_init__()
    return result


@dataclass(frozen=True, slots=True)
class PreparedTotalColoringLocalExtensionCampaign:
    campaign_id: str
    slot: DistributedCampaignSlot
    certificate: TotalColoringCertificate
    extension: TotalColoringPartialExtensionObligation
    candidate_strategy_id: str

    def __post_init__(self) -> None:
        if type(self.campaign_id) is not str or not self.campaign_id:
            raise TotalColoringTheoremScaleLocalError("local campaign ID is empty")
        self.slot.__post_init__()
        self.certificate.__post_init__()
        self.extension.__post_init__()
        if type(self.candidate_strategy_id) is not str or not self.candidate_strategy_id:
            raise TotalColoringTheoremScaleLocalError(
                "local campaign candidate strategy is empty"
            )


def prepare_total_coloring_local_extension_campaign(
    *,
    campaign_id: str,
    objective: str,
    configuration_kind_focus: str,
    target_snapshot_payload: bytes,
    graph_payload: bytes,
    projection_payload: bytes,
    configuration_payload: bytes,
    store: ContentAddressedStore,
    candidate_route: TotalColoringCandidateRoute,
    lemma_route_templates: tuple[TotalColoringTheoremRouteTemplate, ...],
    skeptic_route_templates: tuple[TotalColoringTheoremRouteTemplate, ...],
    max_wall_time_ms: int,
) -> PreparedTotalColoringLocalExtensionCampaign:
    """Prepare one exact generic campaign slot for a Wave A corpus row."""

    if not isinstance(store, ContentAddressedStore):
        raise TypeError("local campaign requires a content-addressed store")
    try:
        graph = SimpleGraph.from_bytes(graph_payload)
        projection = TotalColoringPartialColoringProjection.from_bytes(
            projection_payload
        )
        configuration = TotalColoringLocalConfiguration.from_bytes(
            configuration_payload
        )
    except (TypeError, ValueError) as exc:
        raise TotalColoringTheoremScaleLocalError(
            "local campaign input bytes are malformed"
        ) from exc
    certificate = recover_total_coloring_extension_certificate(
        graph, projection, configuration
    )
    extension = derive_total_coloring_local_extension(
        graph, certificate, center_vertex=configuration.center_vertex
    )
    if (
        extension.configuration != configuration
        or extension.partial_coloring_payload_digest != projection.payload_digest
        or not verify_total_coloring_local_extension(graph, certificate, extension)
        or not verify_total_coloring_local_extension_independent(
            graph, certificate, extension
        )
    ):
        raise TotalColoringTheoremScaleLocalError(
            "local extension differs from the exact projection/configuration"
        )
    base = prepare_total_coloring_campaign_seed(
        target_snapshot_payload=target_snapshot_payload,
        graph=graph,
        store=store,
        max_steps=6,
        max_failures=2,
        max_wall_time_ms=max_wall_time_ms,
        max_total_output_bytes=32 * 1024 * 1024,
    )
    seed = _augment_seed(
        seed=base,
        campaign_id=campaign_id,
        objective=objective,
        projection_payload=projection_payload,
        configuration_payload=configuration_payload,
        store=store,
        max_steps=6,
        max_failures=2,
        max_wall_time_ms=max_wall_time_ms,
    )
    adapter = TotalColoringResearchCampaignAdapter(
        seed,
        (candidate_route,),
        lemma_route_templates=lemma_route_templates,
        skeptic_route_templates=skeptic_route_templates,
        campaign_objective=objective,
        configuration_kind_focus=configuration_kind_focus,
    )
    return PreparedTotalColoringLocalExtensionCampaign(
        campaign_id=campaign_id,
        slot=DistributedCampaignSlot(
            spec=seed.spec,
            initial_graph=seed.initial_graph,
            adapter=adapter,
        ),
        certificate=certificate,
        extension=extension,
        candidate_strategy_id=candidate_route.strategy_id,
    )


class DeterministicTotalColoringLocalFixtureExecutor:
    """No-model candidate/lemma/skeptic executor for strict runner fixtures."""

    interface_version = "proofgraph.total-coloring/theorem-scale-local-fixture@1"

    def __init__(
        self,
        certificates_by_strategy_id: Mapping[str, TotalColoringCertificate],
    ) -> None:
        if not isinstance(certificates_by_strategy_id, Mapping) or not certificates_by_strategy_id:
            raise TotalColoringTheoremScaleLocalError(
                "fixture certificate inventory is empty"
            )
        self._certificates = dict(certificates_by_strategy_id)
        for strategy, certificate in self._certificates.items():
            if type(strategy) is not str or type(certificate) is not TotalColoringCertificate:
                raise TotalColoringTheoremScaleLocalError(
                    "fixture certificate inventory is malformed"
                )
            certificate.__post_init__()

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        if kind == TOTAL_COLORING_CANDIDATE_ACTION_KIND:
            try:
                certificate = self._certificates[action.binding.strategy_id]
            except KeyError as exc:
                raise TotalColoringTheoremScaleLocalError(
                    "fixture candidate strategy is outside the frozen wave"
                ) from exc
            payload = certificate.to_bytes()
            media_type = TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
            checker = TotalColoringCandidateChecker()
        elif kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
            task = TotalColoringLemmaTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringLemmaCandidate(
                task_payload_digest=task.payload_digest,
                source_handoff_payload_digests=task.source_handoff_payload_digests,
                candidate_id="fixture-theorem-scale-local-extension",
                hypotheses=(
                    "The exact checked local extension and boundary assignment are available.",
                ),
                conclusion=(
                    "A bounded recoloring step either extends this configuration or exposes an explicit obstruction."
                ),
                mechanism=(
                    "Fixture-only causal record retaining the exact local-extension handoff."
                ),
                proof_obligations=(
                    "Prove preservation of every total-color conflict.",
                    "Prove a well-founded obstruction measure decreases.",
                ),
            ).to_bytes()
            media_type = TOTAL_COLORING_LEMMA_MEDIA_TYPE
            checker = TotalColoringLemmaChecker()
        elif kind == TOTAL_COLORING_SKEPTIC_ACTION_KIND:
            task = TotalColoringSkepticTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringSkepticReport(
                task_payload_digest=task.payload_digest,
                lemma_candidate_payload_digest=task.lemma_candidate_payload_digest,
                disposition="blocked",
                blocking_obligations=(
                    "The fixture does not establish the universal reduction step.",
                ),
                generalization_risks=(
                    "Finite local extensions do not cover all maximum-degree-six graphs.",
                ),
                recommended_next_actions=(
                    "Use live synthesis to test the explicit obstruction measure.",
                ),
            ).to_bytes()
            media_type = TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
            checker = TotalColoringSkepticChecker()
        else:
            raise TotalColoringTheoremScaleLocalError(
                "local fixture received an unsupported action"
            )

        def worker(_envelope):  # type: ignore[no-untyped-def]
            return ((media_type, payload),)

        return InProcessResearchExecutor(
            ResearchComponentRegistry(
                workers={action.binding.worker_identity_digest: worker},
                checkers={action.binding.checker_identity_digest: checker},
            )
        ).execute(action, dict(resolved_inputs))


__all__ = [
    "DeterministicTotalColoringLocalFixtureExecutor",
    "LOCAL_CONFIGURATION_MEDIA_TYPE",
    "LOCAL_PROJECTION_MEDIA_TYPE",
    "PreparedTotalColoringLocalExtensionCampaign",
    "TotalColoringTheoremScaleLocalError",
    "prepare_total_coloring_local_extension_campaign",
    "recover_total_coloring_extension_certificate",
]
