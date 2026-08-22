"""One additive end-to-end campaign for the decomposed FourTwos v5 DAG.

The deterministic discovery front half is deliberately reused byte-for-byte
through falsification.  The successor is a separate cursor lineage: a static
decomposition, a checked finite handoff, four independently replayed leaves,
and a four-module assembly.  V4 remains a reconstructible campaign profile.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge
from proofgraph.research import ResearchOutputBlob
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.components import ResearchComponentRegistry
from proofgraph_research.journal import ResearchCampaignSpec, ResearchInitialGraph
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)

from . import end_to_end_experiment as v4
from .end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    CODEX_ROLE_SKEPTIC,
    LEAN_CANDIDATE_MEDIA_TYPE,
    MARKDOWN_MEDIA_TYPE,
)
from .end_to_end_components import (
    FALSIFY_FOUR_TWOS,
    MAP_PROOF_ARCHITECTURE,
    RECONSTRUCT_FOUR_TWOS,
    SYNTHESIZE_PATTERNS,
    DeterministicSpiderStageChecker,
    DeterministicSpiderStageWorker,
    deterministic_stage_checker_identity,
    deterministic_stage_worker_identity,
)
from .end_to_end_lean import (
    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
    LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
    LeanCheckObservation,
    LeanGoal,
    build_lean_source_archive,
)
from .end_to_end_runtime import FOUR_TWOS_AUDIT_SOURCE, SpiderLeanRuntimeConfig
from .end_to_end_search import (
    CANONICAL_RETAINED_SOURCE_MANIFEST,
    load_retained_spider_sources,
    load_retained_spider_sources_from_store,
)
from .end_to_end_v5_codex import (
    EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    FORMALIZE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    REPAIR_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    FourTwosV5CodexRoleTask,
    build_four_twos_v5_codex_role_action,
    four_twos_v5_codex_checker_identity,
)
from .end_to_end_v5_components import (
    V5_DECOMPOSE_ACTION_KIND,
    V5_DECOMPOSITION_REPORT_MEDIA_TYPE,
    V5_FINAL_AUDIT_ACTION_KIND,
    V5_FINAL_AUDIT_REPORT_MEDIA_TYPE,
    V5DecompositionReport,
    V5FinalAuditReport,
    V5FinalAuditRequest,
    V5StaticChecker,
    V5StaticWorker,
    build_v5_decomposition_action,
    build_v5_final_audit_action,
    v5_component_checker_identity,
    v5_component_worker_identity,
)
from .end_to_end_v5_lean import (
    V5_LEAN_ASSEMBLY_KIND,
    V5_LEAN_CHECK_ACTION_KIND,
    V5_LEAN_GOAL_MEDIA_TYPE,
    V5_LEAN_LEAF_KIND,
    V5_LEAN_ROOT_SOURCE_PATH,
    V5LeanGoal,
    V5DeterministicLeanChecker,
    V5DeterministicLeanWorker,
    build_v5_lean_root_source,
    deterministic_v5_lean_checker_identity,
    deterministic_v5_lean_worker_identity,
    reconstruct_v5_lean_check_action_from_cas,
    resolved_lean_toolchain_digest,
)
from .end_to_end_v5_runtime import (
    FOUR_TWOS_V5_FINITE_SOURCE,
    v5_audit_module_name,
    v5_audit_path,
    v5_audit_source,
)
from .end_to_end_v5_wire import (
    CHECKED_LEAN_MODULE_MANIFEST_MEDIA_TYPE,
    FOUR_TWOS_V5_ASSEMBLY_SPEC,
    FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC,
    FOUR_TWOS_V5_EVEN_LABELS_SPEC,
    FOUR_TWOS_V5_FINITE_HANDOFF_SPEC,
    FOUR_TWOS_V5_LEAF_SPECS,
    FOUR_TWOS_V5_OBLIGATION_BY_ID,
    FOUR_TWOS_V5_OBLIGATION_MANIFEST,
    FOUR_TWOS_V5_OBLIGATION_MANIFEST_MEDIA_TYPE,
    FOUR_TWOS_V5_OBLIGATION_SPECS,
    FOUR_TWOS_V5_ODD_DIFFERENCES_SPEC,
    FOUR_TWOS_V5_ODD_LABELS_SPEC,
    FOUR_TWOS_V5_PREASSEMBLY_SPECS,
    V5_CAMPAIGN_STATE_MEDIA_TYPE,
    V5_CAMPAIGN_STATE_TYPE,
    V5_OBLIGATION_ASSEMBLY,
    V5_OBLIGATION_FINITE_HANDOFF,
    V5_STAGE_AUDIT,
    V5_STAGE_CHECK_ASSEMBLY,
    V5_STAGE_CHECK_OBLIGATION,
    V5_STAGE_COMPLETE,
    V5_STAGE_EXPLORE_DIFFERENCES,
    V5_STAGE_EXPLORE_LABELS,
    V5_STAGE_FINITE_HANDOFF,
    V5_STAGE_FORMALIZE_ASSEMBLY,
    V5_STAGE_FORMALIZE_OBLIGATION,
    V5_STAGE_REPAIR_ASSEMBLY,
    V5_STAGE_REPAIR_OBLIGATION,
    V5_STAGE_SKEPTIC,
    V5_STAGE_STOPPED,
    CheckedLeanModuleManifest,
    FourTwosV5ObligationSpec,
    V5CampaignState,
)
from .end_to_end_wire import (
    CAMPAIGN_PHASE_EXPLORATION,
    SPIDER_CAMPAIGN_STATE_TYPE,
    SpiderCampaignState,
    lean_command_digest,
)
from .frontier_workbench import SpiderFrontierPlan
from .single_experiment import (
    SINGLE_EXPERIMENT_ACTION_KIND,
    InProcessSingleSpiderWorker,
    SingleSpiderChecker,
)


class SpiderV5ExperimentError(ValueError):
    """The additive v5 campaign cannot be reconstructed exactly."""


V5_ADAPTER_ID: Final[str] = "proofgraph.spiders.research.end-to-end.v5"
V5_CONFIG_TYPE: Final[str] = "proofgraph.spiders.research/FourTwosV5ExperimentConfig@1"
V5_CONFIG_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-experiment-config+json"
)
V5_CURSOR_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/FourTwosV5CampaignCursor@1"
)
V5_DECOMPOSITION_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/FourTwosV5Decomposition@1"
)
V5_CODEX_ARTIFACT_KIND: Final[str] = "proofgraph.research/FourTwosV5CodexOutput@1"
V5_CHECKED_MODULE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/FourTwosV5CheckedLeanModule@1"
)
V5_FINAL_AUDIT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/FourTwosV5FinalAudit@1"
)
V5_STABLE_RANGE_ID: Final[str] = "stable-range"
V5_STATIC_CLAIM_KIND: Final[str] = "lemma_obligation"
V5_CURSOR_DIAGNOSTIC: Final[str] = (
    "authority-inert FourTwos v5 campaign cursor transition"
)
V5_MAX_REPAIR_ROUNDS: Final[int] = 8

_V4_FRONT_ACTIONS: Final[frozenset[str]] = frozenset(
    {
        SINGLE_EXPERIMENT_ACTION_KIND,
        SYNTHESIZE_PATTERNS,
        MAP_PROOF_ARCHITECTURE,
        RECONSTRUCT_FOUR_TWOS,
        FALSIFY_FOUR_TWOS,
    }
)


def _fail(message: str) -> None:
    raise SpiderV5ExperimentError(message)


def _sorted_records(records: tuple[Any, ...], field: str) -> tuple[Any, ...]:
    return tuple(sorted(records, key=lambda item: getattr(item, field)))


def _sorted_blobs(blobs: tuple[ResearchOutputBlob, ...]) -> tuple[ResearchOutputBlob, ...]:
    by_digest: dict[str, ResearchOutputBlob] = {}
    for blob in blobs:
        prior = by_digest.get(blob.payload_digest)
        if prior is not None and prior != blob:
            _fail("v5 derived blobs conflict at one digest")
        by_digest[blob.payload_digest] = blob
    return tuple(by_digest[key] for key in sorted(by_digest))


def _same_action(actual: ProposedResearchAction, expected: ProposedResearchAction) -> bool:
    return actual.binding == expected.binding and actual.envelope == expected.envelope


def _statement_payload(obligation_id: str, summary: str) -> bytes:
    return f"FourTwos v5 obligation [{obligation_id}]: {summary}\n".encode("utf-8")


@dataclass(frozen=True, slots=True)
class SpiderV5ExperimentConfig(v4.SpiderEndToEndExperimentConfig):
    """Result-free identity for one full decomposed v5 schedule."""

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.terminal_stage != v4.FULL_TERMINAL_STAGE:
            _fail("v5 campaign must use the full terminal stage")
        if not 0 <= self.max_repair_rounds <= V5_MAX_REPAIR_ROUNDS:
            _fail("v5 repair bound is outside its closed schedule")

    def to_dict(self) -> dict[str, Any]:
        result = super().to_dict()
        result["type"] = V5_CONFIG_TYPE
        result["v5_obligation_manifest_digest"] = (
            FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
        )
        result["v5_profile"] = "proofgraph.spiders.research/four-twos-v5-full@1"
        return result

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())


def v5_schedule_max_steps(plan: SpiderFrontierPlan, max_repair_rounds: int) -> int:
    """Derive the cap from the exact installed action schedule."""

    if type(plan) is not SpiderFrontierPlan:
        _fail("v5 schedule requires an exact frontier plan")
    if type(max_repair_rounds) is not int or not 0 <= max_repair_rounds <= 8:
        _fail("v5 schedule repair bound is invalid")
    front_half = len(plan.targets) + 4
    decomposition_and_finite = 2
    branch_roles = 4
    leaf_formalize_and_check = 2 * len(FOUR_TWOS_V5_LEAF_SPECS)
    assembly_formalize_and_check = 2
    skeptic_and_audit = 2
    repair_actions = 2 * max_repair_rounds * (
        len(FOUR_TWOS_V5_LEAF_SPECS) + 1
    )
    action_count = (
        front_half
        + decomposition_and_finite
        + branch_roles
        + leaf_formalize_and_check
        + assembly_formalize_and_check
        + skeptic_and_audit
        + repair_actions
    )
    # ResearchCampaignRunner checks the step budget before asking the adapter
    # whether the completed cursor has no continuation.  Reserve one probe so
    # an exact-length success terminates as `no_actions`, not `step_limit`.
    return action_count + 1


def deterministic_v5_backend_manifest_digest(
    plan: SpiderFrontierPlan,
    *,
    model: str,
    lean_runtime: SpiderLeanRuntimeConfig,
    codex_boundary_profile: str,
) -> str:
    if type(plan) is not SpiderFrontierPlan or type(lean_runtime) is not SpiderLeanRuntimeConfig:
        _fail("v5 backend manifest requires exact plan and Lean runtime")
    plan.__post_init__()
    lean_runtime.__post_init__()
    if type(model) is not str or not model or type(codex_boundary_profile) is not str or not codex_boundary_profile:
        _fail("v5 backend manifest model or Codex profile is invalid")
    search = []
    for target in plan.targets:
        single = plan.config_for(target)
        search.append(
            {
                "target": target.payload_digest,
                "worker": single.worker_identity_digest(plan.payload_digest),
                "checker": single.checker_identity_digest(plan.payload_digest),
            }
        )
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_id": V5_ADAPTER_ID,
                "codex": {
                    "boundary_profile": codex_boundary_profile,
                    "checkers": {
                        role: four_twos_v5_codex_checker_identity(role)
                        for role in (
                            CODEX_ROLE_CONSTRUCTOR,
                            CODEX_ROLE_FALSIFIER,
                            CODEX_ROLE_FORMALIZER,
                            CODEX_ROLE_REPAIR,
                            CODEX_ROLE_SKEPTIC,
                        )
                    },
                    "model": model,
                },
                "front_stages": [
                    {
                        "stage": stage,
                        "worker": deterministic_stage_worker_identity(stage),
                        "checker": deterministic_stage_checker_identity(stage),
                    }
                    for stage in (
                        SYNTHESIZE_PATTERNS,
                        MAP_PROOF_ARCHITECTURE,
                        RECONSTRUCT_FOUR_TWOS,
                        FALSIFY_FOUR_TWOS,
                    )
                ],
                "lean": {
                    "runtime": lean_runtime.payload_digest,
                    "worker": deterministic_v5_lean_worker_identity(),
                    "checker": deterministic_v5_lean_checker_identity(),
                },
                "manifest": FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest,
                "plan": plan.payload_digest,
                "profile": "proofgraph.spiders.research/four-twos-v5-backends@1",
                "search": search,
                "static": {
                    kind: {
                        "worker": v5_component_worker_identity(kind),
                        "checker": v5_component_checker_identity(kind),
                    }
                    for kind in (V5_DECOMPOSE_ACTION_KIND, V5_FINAL_AUDIT_ACTION_KIND)
                },
            }
        )
    )


def _v5_cursor_artifact(
    cursor: V5CampaignState,
    *,
    config: SpiderV5ExperimentConfig,
    root_claim: Claim,
) -> Artifact:
    return Artifact(
        payload_digest=cursor.payload_digest,
        kind=V5_CURSOR_ARTIFACT_KIND,
        problem_version=config.experiment_id,
        domain_pack_and_version=root_claim.logical_scope.domain_pack_and_version,
        logical_scope=root_claim.logical_scope,
        producer_attempt=sha256_digest(
            b"proofgraph-four-twos-v5-genesis\x00" + config.payload_digest.encode("ascii")
        ),
        parent_artifact_digests=(),
        declared_trust_requirements={"authority_effect": "none", "cursor_only": True},
        provenance={
            "campaign_descriptor_digest": config.payload_digest,
            "ordinal": 0,
            "stage": cursor.stage,
            "source": "four-twos-v5-cursor-genesis",
        },
        media_type=V5_CAMPAIGN_STATE_MEDIA_TYPE,
    ).with_digest()


@dataclass(frozen=True, slots=True)
class PreparedSpiderV5Experiment:
    config: SpiderV5ExperimentConfig
    plan: SpiderFrontierPlan
    spec: ResearchCampaignSpec
    initial_graph: ResearchInitialGraph
    adapter: "SpiderV5Adapter"
    registry: ResearchComponentRegistry
    static_routes: Mapping[str, str]


class SpiderV5Adapter(v4.SpiderEndToEndAdapter):
    """Reuse the v4 prefix, then drive the decomposed v5 cursor."""

    adapter_id = V5_ADAPTER_ID
    __slots__ = ("v5_genesis_cursor_artifact",)

    def __init__(self, *args: Any, v5_genesis_cursor_artifact: Artifact, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if v5_genesis_cursor_artifact.kind != V5_CURSOR_ARTIFACT_KIND:
            _fail("v5 adapter requires its exact genesis cursor artifact")
        self.v5_genesis_cursor_artifact = v5_genesis_cursor_artifact

    @property
    def v5_config(self) -> SpiderV5ExperimentConfig:
        if type(self.config) is not SpiderV5ExperimentConfig:
            _fail("v5 adapter config changed type")
        return self.config

    def _v5_cursor_assessments(self, state: ResearchStateView) -> tuple[ResearchAssessment, ...]:
        return tuple(item for item in state.assessments if item.diagnostic == V5_CURSOR_DIAGNOSTIC)

    def _v4_terminal_cursor(self, state: ResearchStateView) -> SpiderCampaignState:
        marker = f'"type":"{SPIDER_CAMPAIGN_STATE_TYPE}"'.encode("ascii")
        found: list[SpiderCampaignState] = []
        for digest in state.opaque_observation_digests:
            payload = self.store.get(digest)
            if marker in payload:
                found.append(SpiderCampaignState.from_bytes(payload))
        if not found:
            _fail("v5 state lost its v4 prefix cursor")
        return max(found, key=lambda item: item.ordinal)

    def _v5_cursor(self, state: ResearchStateView) -> V5CampaignState:
        marker = f'"type":"{V5_CAMPAIGN_STATE_TYPE}"'.encode("ascii")
        cursors: dict[str, V5CampaignState] = {}
        for digest in state.opaque_observation_digests:
            payload = self.store.get(digest)
            if marker not in payload:
                continue
            cursor = V5CampaignState.from_bytes(payload)
            if cursor.campaign_descriptor_digest != self.config.payload_digest:
                _fail("v5 cursor belongs to another campaign")
            cursors[digest] = cursor
        genesis = self.v5_genesis_cursor_artifact.payload_digest
        if genesis not in cursors:
            _fail("v5 state lost its genesis cursor")
        children = {item.parent_state_digest for item in cursors.values() if item.parent_state_digest}
        leaves = set(cursors) - children
        if len(leaves) != 1:
            _fail("v5 cursor lineage is not a single chain")
        current = cursors[next(iter(leaves))]
        seen: set[str] = set()
        cursor = current
        while True:
            if cursor.payload_digest in seen:
                _fail("v5 cursor lineage is cyclic")
            seen.add(cursor.payload_digest)
            if cursor.ordinal == 0:
                if cursor.payload_digest != genesis:
                    _fail("v5 cursor lineage reaches another genesis")
                break
            parent = cursors.get(cursor.parent_state_digest)  # type: ignore[arg-type]
            if parent is None or parent.ordinal + 1 != cursor.ordinal:
                _fail("v5 cursor lineage skips an ordinal")
            cursor = parent
        if len(seen) != len(cursors):
            _fail("v5 cursor lineage has an orphan")
        if len(cursors) != len(self._v5_cursor_assessments(state)) + 1:
            _fail("v5 cursor assessments differ from its lineage")
        receipts = tuple(
            CheckedLeanModuleManifest.from_bytes(self.store.get(digest))
            for digest in current.completed_receipt_digests
        )
        assembly = (
            None
            if current.assembly_receipt_digest is None
            else CheckedLeanModuleManifest.from_bytes(
                self.store.get(current.assembly_receipt_digest)
            )
        )
        current.require_receipt_prefix(receipts, assembly_receipt=assembly)
        return current

    def _claim_for(self, state: ResearchStateView, obligation_id: str) -> tuple[Claim, Artifact]:
        if obligation_id == V5_OBLIGATION_ASSEMBLY:
            v4_cursor = self._v4_terminal_cursor(state)
            return self._task_claim_and_statement(
                state, v4_cursor.selected_task_claim_digest  # type: ignore[arg-type]
            )
        if obligation_id == V5_STABLE_RANGE_ID:
            summary = "All FourTwos instances with long arm L >= 6 reduce to four parity leaves."
        else:
            summary = FOUR_TWOS_V5_OBLIGATION_BY_ID[obligation_id].summary
        payload_digest = sha256_digest(_statement_payload(obligation_id, summary))
        artifact = next(
            (
                item
                for item in state.artifacts
                if item.kind == v4.STATEMENT_ARTIFACT_KIND
                and item.payload_digest == payload_digest
            ),
            None,
        )
        if artifact is None:
            _fail(f"v5 state lacks statement artifact for {obligation_id}")
        claim = next(
            (item for item in state.claims if item.statement_artifact_digest == artifact.artifact_digest),
            None,
        )
        if claim is None:
            _fail(f"v5 state lacks claim for {obligation_id}")
        return claim, artifact

    def _goal_material(
        self,
        *,
        spec: FourTwosV5ObligationSpec,
        task_claim_digest: str,
        candidate: bytes,
        supports: tuple[tuple[str, bytes], ...] = (),
    ) -> tuple[V5LeanGoal, tuple[ResearchOutputBlob, ...]]:
        runtime = self._lean_runtime()
        audit = v5_audit_source(spec)
        inner_stub = LeanGoal(
            task_claim_digest=task_claim_digest,
            module_name=spec.module_name,
            audit_module_name=v5_audit_module_name(spec),
            theorem_name=spec.theorem_name,
            expected_rendered_type=spec.expected_rendered_type,
            source_path=spec.source_path,
            audit_path=v5_audit_path(spec),
            base_project_payload_digest=runtime.base_project_payload_digest,
            source_payload_digest=sha256_digest(b"placeholder-v5-source-archive"),
            toolchain_digest=runtime.toolchain_digest,
            command=runtime.command,
            command_digest=lean_command_digest(runtime.command),
            allowed_axioms=runtime.allowed_axioms,
        )
        root = build_v5_lean_root_source(inner_stub)
        ordered_supports = tuple(sorted(supports))
        sources = {
            V5_LEAN_ROOT_SOURCE_PATH: root,
            spec.source_path: candidate,
            v5_audit_path(spec): audit,
            **dict(ordered_supports),
        }
        archive = build_lean_source_archive(sources)
        inner = replace(inner_stub, source_payload_digest=sha256_digest(archive))
        goal = V5LeanGoal(
            goal_kind=(V5_LEAN_ASSEMBLY_KIND if spec.kind == "assembly" else V5_LEAN_LEAF_KIND),
            lean_goal=inner,
            candidate_source_payload_digest=sha256_digest(candidate),
            audit_source_payload_digest=sha256_digest(audit),
            root_source_path=V5_LEAN_ROOT_SOURCE_PATH,
            root_source_payload_digest=sha256_digest(root),
            support_source_paths=tuple(path for path, _payload in ordered_supports),
            support_source_payload_digests=tuple(
                sha256_digest(payload) for _path, payload in ordered_supports
            ),
        )
        payloads = (candidate, audit, root, archive, goal.to_bytes())
        media = (
            LEAN_CANDIDATE_MEDIA_TYPE,
            "text/x-lean",
            "text/x-lean",
            LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
            V5_LEAN_GOAL_MEDIA_TYPE,
        )
        blobs = tuple(
            ResearchOutputBlob.capture(item_media, payload)
            for item_media, payload in zip(media, payloads, strict=True)
        )
        return goal, blobs

    def _preassembly_supports(
        self, cursor: V5CampaignState
    ) -> tuple[tuple[str, bytes], ...]:
        """Restore the checked finite handoff and all four checked leaves."""

        if len(cursor.completed_receipt_digests) != len(FOUR_TWOS_V5_PREASSEMBLY_SPECS):
            _fail("assembly support reconstruction requires all preassembly receipts")
        result = []
        for spec, receipt_digest in zip(
            FOUR_TWOS_V5_PREASSEMBLY_SPECS,
            cursor.completed_receipt_digests,
            strict=True,
        ):
            receipt = CheckedLeanModuleManifest.from_bytes(self.store.get(receipt_digest))
            if receipt.obligation_spec_digest != spec.payload_digest:
                _fail("assembly support receipt order changed")
            result.append((spec.source_path, self.store.get(receipt.source_payload_digest)))
        return tuple(sorted(result))

    def _completed_supports(
        self, cursor: V5CampaignState
    ) -> tuple[tuple[str, bytes], ...]:
        """Restore every earlier checked module at its runner-owned path."""

        count = len(cursor.completed_receipt_digests)
        if count > len(FOUR_TWOS_V5_PREASSEMBLY_SPECS):
            _fail("completed v5 receipt prefix exceeds the obligation manifest")
        result = []
        for spec, receipt_digest in zip(
            FOUR_TWOS_V5_PREASSEMBLY_SPECS[:count],
            cursor.completed_receipt_digests,
            strict=True,
        ):
            receipt = CheckedLeanModuleManifest.from_bytes(
                self.store.get(receipt_digest)
            )
            if receipt.obligation_spec_digest != spec.payload_digest:
                _fail("completed v5 support receipt order changed")
            result.append(
                (spec.source_path, self.store.get(receipt.source_payload_digest))
            )
        return tuple(sorted(result))

    def _expected_codex_action(
        self,
        state: ResearchStateView,
        cursor: V5CampaignState,
    ) -> ProposedResearchAction:
        v4_cursor = self._v4_terminal_cursor(state)
        snapshot = self.config.repository_snapshot_digest
        contexts: set[str] = {
            snapshot,
            FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest,
            v4_cursor.falsification_payload_digest,  # type: ignore[arg-type]
            v4_cursor.reconstruction_payload_digest,  # type: ignore[arg-type]
            *cursor.completed_receipt_digests,
            *cursor.label_role_payload_digests,
            *cursor.difference_role_payload_digests,
        }
        # A checked-module manifest binds the accepted source, but it does not
        # contain that source.  Downstream proof-search nodes need both so they
        # can inspect and reuse already checked lemmas instead of reproving
        # sibling obligations from scratch.
        for receipt_digest in cursor.completed_receipt_digests:
            receipt = CheckedLeanModuleManifest.from_bytes(
                self.store.get(receipt_digest)
            )
            contexts.add(receipt.source_payload_digest)
        repair_round = 0
        if cursor.stage == V5_STAGE_EXPLORE_LABELS:
            spec = FOUR_TWOS_V5_EVEN_LABELS_SPEC
            role = (
                CODEX_ROLE_CONSTRUCTOR
                if not cursor.label_role_payload_digests
                else CODEX_ROLE_FALSIFIER
            )
            subject = (
                spec.payload_digest
                if role == CODEX_ROLE_CONSTRUCTOR
                else cursor.label_role_payload_digests[-1]
            )
            contexts.update(
                {FOUR_TWOS_V5_EVEN_LABELS_SPEC.payload_digest, FOUR_TWOS_V5_ODD_LABELS_SPEC.payload_digest}
            )
        elif cursor.stage == V5_STAGE_EXPLORE_DIFFERENCES:
            spec = FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC
            role = (
                CODEX_ROLE_CONSTRUCTOR
                if not cursor.difference_role_payload_digests
                else CODEX_ROLE_FALSIFIER
            )
            subject = (
                spec.payload_digest
                if role == CODEX_ROLE_CONSTRUCTOR
                else cursor.difference_role_payload_digests[-1]
            )
            contexts.update(
                {
                    FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC.payload_digest,
                    FOUR_TWOS_V5_ODD_DIFFERENCES_SPEC.payload_digest,
                }
            )
        elif cursor.stage in {V5_STAGE_FORMALIZE_OBLIGATION, V5_STAGE_REPAIR_OBLIGATION}:
            spec = FOUR_TWOS_V5_OBLIGATION_BY_ID[cursor.active_obligation_id]  # type: ignore[index]
            role = CODEX_ROLE_FORMALIZER if cursor.stage == V5_STAGE_FORMALIZE_OBLIGATION else CODEX_ROLE_REPAIR
            # Check-result digests identify journal records, not CAS blobs.
            # Repair is instead targeted at the exact retained observation.
            subject = spec.payload_digest if role == CODEX_ROLE_FORMALIZER else cursor.active_observation_payload_digest
            if subject is None:
                _fail("v5 leaf repair lacks a check result")
            contexts.update({spec.payload_digest, self._lean_runtime().base_project_payload_digest, sha256_digest(v5_audit_source(spec))})
            if role == CODEX_ROLE_REPAIR:
                repair_round = cursor.active_repair_round
                contexts.update(
                    {
                        cursor.active_goal_payload_digest,
                        cursor.active_source_payload_digest,
                        cursor.active_source_archive_payload_digest,
                        cursor.active_observation_payload_digest,
                    }
                )
                observation = LeanCheckObservation.from_bytes(
                    self.store.get(cursor.active_observation_payload_digest)  # type: ignore[arg-type]
                )
                contexts.update({observation.stdout_digest, observation.stderr_digest})
        elif cursor.stage in {V5_STAGE_FORMALIZE_ASSEMBLY, V5_STAGE_REPAIR_ASSEMBLY}:
            spec = FOUR_TWOS_V5_ASSEMBLY_SPEC
            role = CODEX_ROLE_FORMALIZER if cursor.stage == V5_STAGE_FORMALIZE_ASSEMBLY else CODEX_ROLE_REPAIR
            subject = spec.payload_digest if role == CODEX_ROLE_FORMALIZER else cursor.assembly_observation_payload_digest
            if subject is None:
                _fail("v5 assembly repair lacks a check result")
            contexts.update({spec.payload_digest, self._lean_runtime().base_project_payload_digest, sha256_digest(v5_audit_source(spec))})
            for receipt_digest in cursor.completed_receipt_digests:
                receipt = CheckedLeanModuleManifest.from_bytes(self.store.get(receipt_digest))
                contexts.add(receipt.source_payload_digest)
            if role == CODEX_ROLE_REPAIR:
                repair_round = cursor.assembly_repair_round
                contexts.update(
                    {
                        cursor.assembly_goal_payload_digest,
                        cursor.assembly_source_payload_digest,
                        cursor.assembly_source_archive_payload_digest,
                        cursor.assembly_observation_payload_digest,
                    }
                )
                observation = LeanCheckObservation.from_bytes(
                    self.store.get(cursor.assembly_observation_payload_digest)  # type: ignore[arg-type]
                )
                contexts.update({observation.stdout_digest, observation.stderr_digest})
        elif cursor.stage == V5_STAGE_SKEPTIC:
            spec = FOUR_TWOS_V5_ASSEMBLY_SPEC
            role = CODEX_ROLE_SKEPTIC
            subject = cursor.assembly_receipt_digest
            if subject is None:
                _fail("v5 skeptic lacks the assembly receipt")
            contexts.update({subject, *cursor.completed_receipt_digests})
        else:
            _fail(f"v5 stage {cursor.stage!r} has no Codex action")
        contexts.add(subject)
        contexts.discard(None)  # type: ignore[arg-type]
        return build_four_twos_v5_codex_role_action(
            adapter_id=self.adapter_id,
            role=role,
            model=self.config.model,
            obligation_spec=spec,
            frontier_digest=state.frontier_digest,
            snapshot_payload_digest=snapshot,
            subject_payload_digest=subject,
            context_payload_digests=tuple(sorted(contexts)),
            repair_round=repair_round,
        )

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        if not self._v5_cursor_assessments(state):
            v4_cursor = super()._require_state(state, resolved_observations)
            if v4_cursor.phase != CAMPAIGN_PHASE_EXPLORATION:
                return super().propose_actions(state, resolved_observations)
            if v4_cursor.role_payload_digests:
                _fail("v5 handoff encountered v4 model-role output")
            return (
                build_v5_decomposition_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    falsification_payload_digest=v4_cursor.falsification_payload_digest,  # type: ignore[arg-type]
                    selected_task_claim_digest=v4_cursor.selected_task_claim_digest,  # type: ignore[arg-type]
                ),
            )
        cursor = self._v5_cursor(state)
        if cursor.stage in {V5_STAGE_COMPLETE, V5_STAGE_STOPPED}:
            return ()
        if cursor.stage == V5_STAGE_FINITE_HANDOFF:
            claim, _ = self._claim_for(state, V5_OBLIGATION_FINITE_HANDOFF)
            goal, _ = self._goal_material(
                spec=FOUR_TWOS_V5_FINITE_HANDOFF_SPEC,
                task_claim_digest=claim.claim_digest,
                candidate=FOUR_TWOS_V5_FINITE_SOURCE,
            )
            return (
                reconstruct_v5_lean_check_action_from_cas(
                    store=self.store,
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal_payload_digest=goal.payload_digest,
                    max_wall_time_ms=self._lean_runtime().max_wall_time_ms,
                    max_peak_memory_bytes=self._lean_runtime().max_peak_memory_bytes,
                ),
            )
        if cursor.stage in {
            V5_STAGE_EXPLORE_LABELS,
            V5_STAGE_EXPLORE_DIFFERENCES,
            V5_STAGE_FORMALIZE_OBLIGATION,
            V5_STAGE_REPAIR_OBLIGATION,
            V5_STAGE_FORMALIZE_ASSEMBLY,
            V5_STAGE_REPAIR_ASSEMBLY,
            V5_STAGE_SKEPTIC,
        }:
            return (self._expected_codex_action(state, cursor),)
        if cursor.stage in {V5_STAGE_CHECK_OBLIGATION, V5_STAGE_CHECK_ASSEMBLY}:
            digest = (
                cursor.active_goal_payload_digest
                if cursor.stage == V5_STAGE_CHECK_OBLIGATION
                else cursor.assembly_goal_payload_digest
            )
            return (
                reconstruct_v5_lean_check_action_from_cas(
                    store=self.store,
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal_payload_digest=digest,  # type: ignore[arg-type]
                    max_wall_time_ms=self._lean_runtime().max_wall_time_ms,
                    max_peak_memory_bytes=self._lean_runtime().max_peak_memory_bytes,
                ),
            )
        if cursor.stage == V5_STAGE_AUDIT:
            return (
                build_v5_final_audit_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    request=V5FinalAuditRequest(
                        campaign_descriptor_digest=self.config.payload_digest,
                        obligation_manifest_digest=(
                            FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
                        ),
                        preassembly_receipt_digests=cursor.completed_receipt_digests,
                        assembly_receipt_digest=cursor.assembly_receipt_digest,  # type: ignore[arg-type]
                        skeptic_payload_digest=cursor.skeptic_payload_digest,  # type: ignore[arg-type]
                    ),
                ),
            )
        _fail(f"v5 stage {cursor.stage!r} has no installed route")

    @staticmethod
    def _v5_cursor_blob(cursor: V5CampaignState) -> ResearchOutputBlob:
        return ResearchOutputBlob.capture(V5_CAMPAIGN_STATE_MEDIA_TYPE, cursor.to_bytes())

    def _v5_delta(
        self,
        attempt: CheckedResearchAttempt,
        cursor: V5CampaignState,
        *,
        artifacts: tuple[Artifact, ...] = (),
        claims: tuple[Claim, ...] = (),
        edges: tuple[EvidenceEdge, ...] = (),
        assessments: tuple[ResearchAssessment, ...] = (),
        observations: tuple[str, ...] = (),
        new_blobs: tuple[ResearchOutputBlob, ...] = (),
    ) -> DerivedResearchDelta:
        cursor_blob = self._v5_cursor_blob(cursor)
        check_digest = None if attempt.check_result is None else attempt.check_result.check_digest
        cursor_assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.root_claim.claim_digest,
            check_result_digest=check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=(cursor_blob.payload_digest,),
            diagnostic=V5_CURSOR_DIAGNOSTIC,
        ).with_digest()
        blobs = _sorted_blobs((*new_blobs, cursor_blob))
        return DerivedResearchDelta(
            ResearchGraphDelta(
                action_digest=attempt.action.binding.action_digest,
                check_result_digest=check_digest,
                artifacts=_sorted_records(artifacts, "artifact_digest"),
                claims=_sorted_records(claims, "claim_digest"),
                edges=_sorted_records(edges, "edge_digest"),
                assessments=_sorted_records((*assessments, cursor_assessment), "assessment_digest"),
                opaque_observation_digests=tuple(
                    sorted({*observations, *(blob.payload_digest for blob in blobs)})
                ),
            ).with_digest(),
            blobs,
        )

    def _stopped(
        self,
        current: V5CampaignState,
        attempt: CheckedResearchAttempt,
        blocker: str,
        subjects: tuple[str, ...],
    ) -> V5CampaignState:
        return replace(
            current,
            parent_state_digest=current.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=current.ordinal + 1,
            stage=V5_STAGE_STOPPED,
            outcome="stopped",
            blocker=blocker,
            stop_subject_payload_digests=tuple(sorted(set(subjects))),
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        kind = attempt.action.binding.action_kind
        if kind in _V4_FRONT_ACTIONS:
            if self._v5_cursor_assessments(state):
                _fail("v4 front-half action appeared after the v5 handoff")
            return super().derive_delta(state, attempt, resolved_inputs)
        if kind == V5_DECOMPOSE_ACTION_KIND:
            return self._derive_decomposition(state, attempt, resolved_inputs)
        current = self._v5_cursor(state)
        if kind in {
            EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
            FORMALIZE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
            REPAIR_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
        }:
            return self._derive_codex(state, current, attempt, resolved_inputs)
        if kind == V5_LEAN_CHECK_ACTION_KIND:
            return self._derive_lean(state, current, attempt, resolved_inputs)
        if kind == V5_FINAL_AUDIT_ACTION_KIND:
            return self._derive_audit(state, current, attempt, resolved_inputs)
        _fail(f"v5 action kind {kind!r} is unsupported")

    def _derive_decomposition(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if self._v5_cursor_assessments(state):
            _fail("v5 decomposition may run only once")
        v4_cursor = super()._require_state(state, None)
        if v4_cursor.phase != CAMPAIGN_PHASE_EXPLORATION or v4_cursor.role_payload_digests:
            _fail("v5 decomposition occurred outside the clean handoff")
        expected = build_v5_decomposition_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            falsification_payload_digest=v4_cursor.falsification_payload_digest,  # type: ignore[arg-type]
            selected_task_claim_digest=v4_cursor.selected_task_claim_digest,  # type: ignore[arg-type]
        )
        check = attempt.check_result
        submission = attempt.submission
        if not _same_action(attempt.action, expected):
            _fail("v5 decomposition attempt differs from its proposal")
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or len(submission.outputs) != 1
            or submission.outputs[0].media_type != V5_DECOMPOSITION_REPORT_MEDIA_TYPE
        ):
            _fail("v5 deterministic decomposition failed before its cursor existed")
        report_blob = submission.outputs[0]
        V5DecompositionReport.from_bytes(report_blob.payload)
        selected, parent_statement = self._task_claim_and_statement(
            state, v4_cursor.selected_task_claim_digest  # type: ignore[arg-type]
        )
        records: dict[str, tuple[ResearchOutputBlob, Artifact, Claim]] = {}
        summaries = {
            V5_STABLE_RANGE_ID: "All FourTwos instances with long arm L >= 6 reduce to four parity leaves.",
            **{spec.obligation_id: spec.summary for spec in FOUR_TWOS_V5_PREASSEMBLY_SPECS},
        }
        for obligation_id, summary in summaries.items():
            blob = ResearchOutputBlob.capture(
                "text/plain; charset=utf-8", _statement_payload(obligation_id, summary)
            )
            artifact = Artifact(
                payload_digest=blob.payload_digest,
                kind=v4.STATEMENT_ARTIFACT_KIND,
                problem_version=selected.problem_version,
                domain_pack_and_version=selected.logical_scope.domain_pack_and_version,
                logical_scope=selected.logical_scope,
                producer_attempt=attempt.action.binding.action_digest,
                parent_artifact_digests=(parent_statement.artifact_digest,),
                declared_trust_requirements={"authority_effect": "none", "obligation_only": True},
                provenance={
                    "obligation_id": obligation_id,
                    "summary": summary,
                    "source": "four-twos-v5-static-decomposition",
                },
                media_type=blob.media_type,
            ).with_digest()
            claim = Claim(
                problem_version=selected.problem_version,
                # The observer's compact node label is claim.kind.  Carry the
                # human theorem summary here so the four mathematical leaves
                # remain distinguishable even at a far zoom level.
                kind=f"{V5_STATIC_CLAIM_KIND}: {summary}",
                statement_artifact_digest=artifact.artifact_digest,
                logical_scope=selected.logical_scope,
            ).with_digest()
            records[obligation_id] = (blob, artifact, claim)
        finite_claim = records[V5_OBLIGATION_FINITE_HANDOFF][2]
        stable_claim = records[V5_STABLE_RANGE_ID][2]
        leaf_claims = tuple(records[spec.obligation_id][2] for spec in FOUR_TWOS_V5_LEAF_SPECS)
        edges = (
            EvidenceEdge(
                kind="depends_on",
                parent_claim_digest=selected.claim_digest,
                child_claim_digests=tuple(sorted((finite_claim.claim_digest, stable_claim.claim_digest))),
                evidence_artifact_digests=(),
            ).with_digest(),
            EvidenceEdge(
                kind="depends_on",
                parent_claim_digest=stable_claim.claim_digest,
                child_claim_digests=tuple(sorted(item.claim_digest for item in leaf_claims)),
                evidence_artifact_digests=(),
            ).with_digest(),
        )
        report_artifact = Artifact(
            payload_digest=report_blob.payload_digest,
            kind=V5_DECOMPOSITION_ARTIFACT_KIND,
            problem_version=selected.problem_version,
            domain_pack_and_version=selected.logical_scope.domain_pack_and_version,
            logical_scope=selected.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(parent_statement.artifact_digest,),
            declared_trust_requirements={"authority_effect": "none", "static_decomposition": True},
            provenance={"source": "four-twos-v5-decomposition", "summary": "finite + stable range + four parity leaves"},
            media_type=report_blob.media_type,
        ).with_digest()
        finite_goal, finite_blobs = self._goal_material(
            spec=FOUR_TWOS_V5_FINITE_HANDOFF_SPEC,
            task_claim_digest=finite_claim.claim_digest,
            candidate=FOUR_TWOS_V5_FINITE_SOURCE,
        )
        genesis = V5CampaignState.from_bytes(
            self.store.get(self.v5_genesis_cursor_artifact.payload_digest)
        )
        cursor = replace(
            genesis,
            parent_state_digest=genesis.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=1,
            outcome="advanced",
        )
        statement_blobs = tuple(item[0] for item in records.values())
        return self._v5_delta(
            attempt,
            cursor,
            artifacts=(report_artifact, *(item[1] for item in records.values())),
            claims=tuple(item[2] for item in records.values()),
            edges=edges,
            observations=(report_blob.payload_digest, finite_goal.payload_digest),
            new_blobs=(*statement_blobs, *finite_blobs),
        )

    def _semantic_codex_output(self, attempt: CheckedResearchAttempt, role: str) -> ResearchOutputBlob | None:
        if attempt.submission is None:
            return None
        media = LEAN_CANDIDATE_MEDIA_TYPE if role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR} else MARKDOWN_MEDIA_TYPE
        matches = tuple(item for item in attempt.submission.outputs if item.media_type == media)
        return matches[0] if len(matches) == 1 else None

    def _codex_artifact(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        task: FourTwosV5CodexRoleTask,
        output: ResearchOutputBlob,
    ) -> tuple[Artifact, ResearchAssessment]:
        claim, statement = self._claim_for(state, task.obligation_id)
        artifact = Artifact(
            payload_digest=output.payload_digest,
            kind=V5_CODEX_ARTIFACT_KIND,
            problem_version=claim.problem_version,
            domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={"authority_effect": "none", "model_output": True},
            provenance={"obligation_id": task.obligation_id, "role": task.role, "summary": task.theorem_summary},
            media_type=output.media_type,
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest if attempt.check_result else None,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=f"v5 {task.role} output retained for {task.obligation_id}; no authority created",
        ).with_digest()
        return artifact, assessment

    def _derive_codex(
        self,
        state: ResearchStateView,
        current: V5CampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        expected = self._expected_codex_action(state, current)
        if not _same_action(attempt.action, expected):
            _fail("v5 Codex attempt differs from its exact continuation")
        task = FourTwosV5CodexRoleTask.from_bytes(
            resolved_inputs[attempt.action.envelope.target_digest]
        )
        output = self._semantic_codex_output(attempt, task.role)
        check = attempt.check_result
        all_outputs = () if attempt.submission is None else attempt.submission.outputs
        observations = tuple(item.payload_digest for item in all_outputs)
        if check is None or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE or output is None:
            stopped = self._stopped(
                current,
                attempt,
                f"v5-{task.obligation_id}-{task.role}-failed",
                (attempt.action.envelope.target_digest, *observations),
            )
            return self._v5_delta(attempt, stopped, observations=observations)
        artifact, assessment = self._codex_artifact(state, attempt, task, output)
        parent_fields = {
            "parent_state_digest": current.payload_digest,
            "transition_action_digest": attempt.action.binding.action_digest,
            "ordinal": current.ordinal + 1,
            "outcome": "advanced",
            "blocker": None,
        }
        new_blobs: tuple[ResearchOutputBlob, ...] = ()
        if current.stage == V5_STAGE_EXPLORE_LABELS:
            history = (*current.label_role_payload_digests, output.payload_digest)
            if len(history) == 1:
                cursor = replace(current, **parent_fields, label_role_payload_digests=history)
            else:
                cursor = replace(
                    current,
                    **parent_fields,
                    stage=V5_STAGE_EXPLORE_DIFFERENCES,
                    label_role_payload_digests=history,
                )
        elif current.stage == V5_STAGE_EXPLORE_DIFFERENCES:
            history = (*current.difference_role_payload_digests, output.payload_digest)
            if len(history) == 1:
                cursor = replace(current, **parent_fields, difference_role_payload_digests=history)
            else:
                cursor = replace(
                    current,
                    **parent_fields,
                    stage=V5_STAGE_FORMALIZE_OBLIGATION,
                    difference_role_payload_digests=history,
                    active_obligation_id=FOUR_TWOS_V5_LEAF_SPECS[0].obligation_id,
                )
        elif current.stage in {V5_STAGE_FORMALIZE_OBLIGATION, V5_STAGE_REPAIR_OBLIGATION}:
            spec = FOUR_TWOS_V5_OBLIGATION_BY_ID[current.active_obligation_id]  # type: ignore[index]
            if current.stage == V5_STAGE_REPAIR_OBLIGATION and output.payload_digest == current.active_source_payload_digest:
                stopped = self._stopped(current, attempt, "v5-leaf-repair-made-no-change", (output.payload_digest,))
                return self._v5_delta(attempt, stopped, artifacts=(artifact,), assessments=(assessment,), observations=observations)
            claim, _ = self._claim_for(state, spec.obligation_id)
            goal, new_blobs = self._goal_material(
                spec=spec,
                task_claim_digest=claim.claim_digest,
                candidate=output.payload,
                supports=self._completed_supports(current),
            )
            cursor = replace(
                current,
                **parent_fields,
                stage=V5_STAGE_CHECK_OBLIGATION,
                active_goal_payload_digest=goal.payload_digest,
                active_source_payload_digest=output.payload_digest,
                active_source_archive_payload_digest=goal.lean_goal.source_payload_digest,
                active_observation_payload_digest=None,
                active_check_result_digest=None,
            )
        elif current.stage in {V5_STAGE_FORMALIZE_ASSEMBLY, V5_STAGE_REPAIR_ASSEMBLY}:
            if current.stage == V5_STAGE_REPAIR_ASSEMBLY and output.payload_digest == current.assembly_source_payload_digest:
                stopped = self._stopped(current, attempt, "v5-assembly-repair-made-no-change", (output.payload_digest,))
                return self._v5_delta(attempt, stopped, artifacts=(artifact,), assessments=(assessment,), observations=observations)
            claim, _ = self._claim_for(state, V5_OBLIGATION_ASSEMBLY)
            goal, new_blobs = self._goal_material(
                spec=FOUR_TWOS_V5_ASSEMBLY_SPEC,
                task_claim_digest=claim.claim_digest,
                candidate=output.payload,
                supports=self._preassembly_supports(current),
            )
            cursor = replace(
                current,
                **parent_fields,
                stage=V5_STAGE_CHECK_ASSEMBLY,
                assembly_goal_payload_digest=goal.payload_digest,
                assembly_source_payload_digest=output.payload_digest,
                assembly_source_archive_payload_digest=goal.lean_goal.source_payload_digest,
                assembly_observation_payload_digest=None,
                assembly_check_result_digest=None,
            )
        elif current.stage == V5_STAGE_SKEPTIC:
            cursor = replace(
                current,
                **parent_fields,
                stage=V5_STAGE_AUDIT,
                skeptic_payload_digest=output.payload_digest,
            )
        else:
            _fail("v5 Codex result occurred outside a Codex stage")
        return self._v5_delta(
            attempt,
            cursor,
            artifacts=(artifact,),
            assessments=(assessment,),
            observations=observations,
            new_blobs=new_blobs,
        )

    @staticmethod
    def _lean_observation(attempt: CheckedResearchAttempt) -> LeanCheckObservation | None:
        if attempt.submission is None:
            return None
        matches = tuple(
            item
            for item in attempt.submission.outputs
            if item.media_type == LEAN_CHECK_OBSERVATION_MEDIA_TYPE
        )
        if len(matches) != 1:
            return None
        try:
            return LeanCheckObservation.from_bytes(matches[0].payload)
        except (TypeError, ValueError):
            return None

    def _derive_lean(
        self,
        state: ResearchStateView,
        current: V5CampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.stage == V5_STAGE_FINITE_HANDOFF:
            spec = FOUR_TWOS_V5_FINITE_HANDOFF_SPEC
        elif current.stage == V5_STAGE_CHECK_OBLIGATION:
            spec = FOUR_TWOS_V5_OBLIGATION_BY_ID[current.active_obligation_id]  # type: ignore[index]
        elif current.stage == V5_STAGE_CHECK_ASSEMBLY:
            spec = FOUR_TWOS_V5_ASSEMBLY_SPEC
        else:
            _fail("v5 Lean action occurred outside a check stage")
        goal = V5LeanGoal.from_bytes(resolved_inputs[attempt.action.envelope.target_digest])
        expected = reconstruct_v5_lean_check_action_from_cas(
            store=self.store,
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            goal_payload_digest=goal.payload_digest,
            max_wall_time_ms=self._lean_runtime().max_wall_time_ms,
            max_peak_memory_bytes=self._lean_runtime().max_peak_memory_bytes,
        )
        if not _same_action(attempt.action, expected):
            _fail("v5 Lean attempt differs from its exact replay")
        observation = self._lean_observation(attempt)
        check = attempt.check_result
        output_digests = () if attempt.submission is None else tuple(
            item.payload_digest for item in attempt.submission.outputs
        )
        passed = (
            check is not None
            and check.verdict is ResearchCheckVerdict.VALID_CANDIDATE
            and observation is not None
            and observation.result == "pass"
        )
        parent_fields = {
            "parent_state_digest": current.payload_digest,
            "transition_action_digest": attempt.action.binding.action_digest,
            "ordinal": current.ordinal + 1,
        }
        if not passed:
            observation_digest = None if observation is None else observation.payload_digest
            check_digest = None if check is None else check.check_digest
            failed_claim, _failed_statement = self._claim_for(
                state, spec.obligation_id
            )
            failed_assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=failed_claim.claim_digest,
                check_result_digest=check_digest,
                kind=ResearchAssessmentKind.INCONCLUSIVE,
                evidence_artifact_digests=(),
                observation_payload_digests=tuple(sorted(set(output_digests))),
                diagnostic=(
                    f"v5 Lean replay did not pass for {spec.obligation_id}; "
                    f"result={None if observation is None else observation.result}; "
                    "repair remains leaf-local"
                ),
            ).with_digest()
            if current.stage == V5_STAGE_FINITE_HANDOFF:
                stopped = self._stopped(
                    current,
                    attempt,
                    "v5-finite-handoff-lean-failed",
                    (goal.payload_digest, *output_digests),
                )
                return self._v5_delta(
                    attempt,
                    stopped,
                    assessments=(failed_assessment,),
                    observations=output_digests,
                )
            if current.stage == V5_STAGE_CHECK_OBLIGATION:
                next_round = current.active_repair_round + 1
                if next_round > self.config.max_repair_rounds or observation_digest is None or check_digest is None:
                    stopped = self._stopped(current, attempt, "v5-leaf-repair-budget-exhausted", (goal.payload_digest, *output_digests))
                    return self._v5_delta(
                        attempt,
                        stopped,
                        assessments=(failed_assessment,),
                        observations=output_digests,
                    )
                cursor = replace(
                    current,
                    **parent_fields,
                    stage=V5_STAGE_REPAIR_OBLIGATION,
                    outcome="inconclusive",
                    blocker="v5-leaf-lean-repair-pending",
                    active_repair_round=next_round,
                    active_observation_payload_digest=observation_digest,
                    active_check_result_digest=check_digest,
                )
            else:
                next_round = current.assembly_repair_round + 1
                if next_round > self.config.max_repair_rounds or observation_digest is None or check_digest is None:
                    stopped = self._stopped(current, attempt, "v5-assembly-repair-budget-exhausted", (goal.payload_digest, *output_digests))
                    return self._v5_delta(
                        attempt,
                        stopped,
                        assessments=(failed_assessment,),
                        observations=output_digests,
                    )
                cursor = replace(
                    current,
                    **parent_fields,
                    stage=V5_STAGE_REPAIR_ASSEMBLY,
                    outcome="inconclusive",
                    blocker="v5-assembly-lean-repair-pending",
                    assembly_repair_round=next_round,
                    assembly_observation_payload_digest=observation_digest,
                    assembly_check_result_digest=check_digest,
                )
            return self._v5_delta(
                attempt,
                cursor,
                assessments=(failed_assessment,),
                observations=output_digests,
            )
        assert check is not None and observation is not None
        receipt = CheckedLeanModuleManifest(
            obligation_spec_digest=spec.payload_digest,
            source_payload_digest=goal.candidate_source_payload_digest,
            source_archive_payload_digest=goal.lean_goal.source_payload_digest,
            v5_goal_payload_digest=goal.payload_digest,
            lean_observation_payload_digest=observation.payload_digest,
            lean_check_result_digest=check.check_digest,
            toolchain_digest=goal.lean_goal.toolchain_digest,
            base_project_payload_digest=goal.lean_goal.base_project_payload_digest,
        )
        receipt.require_for(
            spec=spec,
            source_payload_digest=goal.candidate_source_payload_digest,
            source_archive_payload_digest=goal.lean_goal.source_payload_digest,
            v5_goal=goal,
            observation=observation,
            lean_check_result_digest=check.check_digest,
        )
        receipt_blob = ResearchOutputBlob.capture(
            CHECKED_LEAN_MODULE_MANIFEST_MEDIA_TYPE, receipt.to_bytes()
        )
        claim, statement = self._claim_for(state, spec.obligation_id)
        artifact = Artifact(
            # Evidence artifacts consumed by ResearchAssessment must point at
            # checker outputs.  The independently derived receipt remains a
            # CAS observation and is bound explicitly in provenance/state.
            payload_digest=observation.payload_digest,
            kind=V5_CHECKED_MODULE_ARTIFACT_KIND,
            problem_version=claim.problem_version,
            domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={"authority_effect": "none", "independent_lean_replay": True},
            provenance={"obligation_id": spec.obligation_id, "summary": spec.summary, "v5_goal_payload_digest": goal.payload_digest, "checked_module_receipt_digest": receipt.payload_digest},
            media_type=LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.EMPIRICALLY_SUPPORTED,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=tuple(
                sorted((observation.payload_digest, receipt.payload_digest))
            ),
            diagnostic=f"exact independent Lean replay passed for v5 obligation {spec.obligation_id}; certification remains separate",
        ).with_digest()
        if current.stage == V5_STAGE_FINITE_HANDOFF:
            cursor = replace(
                current,
                **parent_fields,
                stage=V5_STAGE_EXPLORE_LABELS,
                outcome="advanced",
                blocker=None,
                completed_receipt_digests=(receipt.payload_digest,),
                active_obligation_id=None,
            )
        elif current.stage == V5_STAGE_CHECK_OBLIGATION:
            completed = (*current.completed_receipt_digests, receipt.payload_digest)
            if len(completed) == len(FOUR_TWOS_V5_PREASSEMBLY_SPECS):
                stage = V5_STAGE_FORMALIZE_ASSEMBLY
                active = V5_OBLIGATION_ASSEMBLY
            else:
                stage = V5_STAGE_FORMALIZE_OBLIGATION
                active = FOUR_TWOS_V5_PREASSEMBLY_SPECS[len(completed)].obligation_id
            cursor = replace(
                current,
                **parent_fields,
                stage=stage,
                outcome="advanced",
                blocker=None,
                completed_receipt_digests=completed,
                active_obligation_id=active,
                active_repair_round=0,
                active_goal_payload_digest=None,
                active_source_payload_digest=None,
                active_source_archive_payload_digest=None,
                active_observation_payload_digest=None,
                active_check_result_digest=None,
            )
        else:
            cursor = replace(
                current,
                **parent_fields,
                stage=V5_STAGE_SKEPTIC,
                outcome="advanced",
                blocker=None,
                assembly_observation_payload_digest=observation.payload_digest,
                assembly_check_result_digest=check.check_digest,
                assembly_receipt_digest=receipt.payload_digest,
            )
        return self._v5_delta(
            attempt,
            cursor,
            artifacts=(artifact,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(*output_digests, receipt.payload_digest),
            new_blobs=(receipt_blob,),
        )

    def _derive_audit(
        self,
        state: ResearchStateView,
        current: V5CampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.stage != V5_STAGE_AUDIT:
            _fail("v5 final audit occurred outside its stage")
        request = V5FinalAuditRequest(
            campaign_descriptor_digest=self.config.payload_digest,
            obligation_manifest_digest=(
                FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
            ),
            preassembly_receipt_digests=current.completed_receipt_digests,
            assembly_receipt_digest=current.assembly_receipt_digest,  # type: ignore[arg-type]
            skeptic_payload_digest=current.skeptic_payload_digest,  # type: ignore[arg-type]
        )
        expected = build_v5_final_audit_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            request=request,
        )
        if not _same_action(attempt.action, expected):
            _fail("v5 final audit differs from its exact request")
        check = attempt.check_result
        submission = attempt.submission
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or len(submission.outputs) != 1
            or submission.outputs[0].media_type != V5_FINAL_AUDIT_REPORT_MEDIA_TYPE
        ):
            stopped = self._stopped(current, attempt, "v5-final-audit-failed", (request.payload_digest,))
            return self._v5_delta(attempt, stopped)
        output = submission.outputs[0]
        report = V5FinalAuditReport.from_bytes(output.payload)
        claim, statement = self._claim_for(state, V5_OBLIGATION_ASSEMBLY)
        artifact = Artifact(
            payload_digest=output.payload_digest,
            kind=V5_FINAL_AUDIT_ARTIFACT_KIND,
            problem_version=claim.problem_version,
            domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={"authority_effect": "none", "ready_for_certification": True},
            provenance={"request_payload_digest": report.request_payload_digest, "checked_receipt_count": 6, "source": "four-twos-v5-aggregate-audit"},
            media_type=V5_FINAL_AUDIT_REPORT_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.READY_FOR_CERTIFICATION,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic="v5 finite handoff, four leaf modules, assembly, skeptic, and aggregate audit passed; certification remains separate",
        ).with_digest()
        cursor = replace(
            current,
            parent_state_digest=current.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=current.ordinal + 1,
            stage=V5_STAGE_COMPLETE,
            outcome="succeeded",
            blocker=None,
            audit_payload_digest=output.payload_digest,
        )
        return self._v5_delta(
            attempt,
            cursor,
            artifacts=(artifact,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest,),
        )


def prepare_spider_v5_experiment(
    repository_root: str | Path,
    store: ContentAddressedStore,
    config: SpiderV5ExperimentConfig,
    plan: SpiderFrontierPlan,
    *,
    lean_runtime: SpiderLeanRuntimeConfig,
    codex_boundary_profile: str,
) -> PreparedSpiderV5Experiment:
    """Persist the two genesis cursors and assemble every deterministic route."""

    if not isinstance(store, ContentAddressedStore) or type(config) is not SpiderV5ExperimentConfig or type(plan) is not SpiderFrontierPlan:
        _fail("v5 preparation received a wrong core input type")
    config.__post_init__()
    plan.__post_init__()
    lean_runtime.__post_init__()
    if plan.payload_digest != config.plan_payload_digest or plan.experiment_id != config.experiment_id or plan.classification != config.classification:
        _fail("v5 config and frontier plan differ")
    expected_manifest = deterministic_v5_backend_manifest_digest(
        plan,
        model=config.model,
        lean_runtime=lean_runtime,
        codex_boundary_profile=codex_boundary_profile,
    )
    if config.backend_manifest_digest != expected_manifest:
        _fail("v5 backend manifest differs from its installed routes")
    store.get(config.repository_snapshot_digest)
    store.get(lean_runtime.base_project_payload_digest)
    retained_digest = CANONICAL_RETAINED_SOURCE_MANIFEST.payload_digest
    retained_sources = (
        load_retained_spider_sources_from_store(store)
        if store.contains(retained_digest)
        else load_retained_spider_sources(repository_root)
    )
    root_blob, root_statement, root_claim = v4._root_question(config)
    statements_by_target: dict[str, Artifact] = {}
    claims_by_target: dict[str, Claim] = {}
    statement_blobs = [root_blob]
    for target in plan.targets:
        single = plan.config_for(target)
        blob, artifact, claim = v4._seed_question(single)
        statements_by_target[target.payload_digest] = artifact
        claims_by_target[target.payload_digest] = claim
        statement_blobs.append(blob)
        store.put(target.to_bytes(), expected_id=target.payload_digest)
    v4_genesis = SpiderCampaignState(
        campaign_descriptor_digest=config.payload_digest,
        ordinal=0,
        phase=v4.CAMPAIGN_PHASE_BOUNDED_SEARCH,
        round=0,
        outcome="pending",
        blocker=None,
        plan_payload_digest=plan.payload_digest,
        ordered_target_payload_digests=tuple(item.payload_digest for item in plan.ordered_targets),
        completed_target_payload_digests=(),
        observation_payload_digests=(),
    )
    v4_genesis_artifact = v4._campaign_cursor_artifact(
        v4_genesis,
        config=config,
        root_claim=root_claim,
        producer_attempt=sha256_digest(b"proofgraph-v5-v4-prefix-genesis\x00" + config.payload_digest.encode("ascii")),
        parent_artifact_digest=None,
    )
    v5_genesis = V5CampaignState(
        campaign_descriptor_digest=config.payload_digest,
        obligation_manifest_digest=FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest,
        ordinal=0,
        stage=V5_STAGE_FINITE_HANDOFF,
        outcome="pending",
        blocker=None,
        active_obligation_id=V5_OBLIGATION_FINITE_HANDOFF,
    )
    v5_genesis_artifact = _v5_cursor_artifact(v5_genesis, config=config, root_claim=root_claim)
    control_blobs = (
        ResearchOutputBlob.capture(V5_CONFIG_MEDIA_TYPE, config.to_bytes()),
        ResearchOutputBlob.capture("application/vnd.proofgraph.spider-frontier-plan+json", plan.to_bytes()),
        ResearchOutputBlob.capture("application/vnd.proofgraph.spider-retained-source-manifest+json", CANONICAL_RETAINED_SOURCE_MANIFEST.to_bytes()),
        ResearchOutputBlob.capture(v4.SPIDER_CAMPAIGN_STATE_MEDIA_TYPE, v4_genesis.to_bytes()),
        ResearchOutputBlob.capture(V5_CAMPAIGN_STATE_MEDIA_TYPE, v5_genesis.to_bytes()),
        ResearchOutputBlob.capture(v4.SPIDER_LEAN_RUNTIME_MEDIA_TYPE, lean_runtime.to_bytes()),
        ResearchOutputBlob.capture("text/x-lean", FOUR_TWOS_AUDIT_SOURCE),
        ResearchOutputBlob.capture(FOUR_TWOS_V5_OBLIGATION_MANIFEST_MEDIA_TYPE, FOUR_TWOS_V5_OBLIGATION_MANIFEST.to_bytes()),
        *(ResearchOutputBlob.capture("application/vnd.proofgraph.four-twos-v5-obligation+json", spec.to_bytes()) for spec in FOUR_TWOS_V5_OBLIGATION_SPECS),
        *(ResearchOutputBlob.capture("text/x-lean", v5_audit_source(spec)) for spec in FOUR_TWOS_V5_OBLIGATION_SPECS),
    )
    retained_blobs: list[ResearchOutputBlob] = []
    for source in retained_sources:
        retained_blobs.extend(
            (
                ResearchOutputBlob.capture("application/vnd.proofgraph.spider-frontier-plan+json", source.plan.to_bytes()),
                ResearchOutputBlob.capture(v4.FRESH_FRONTIER_REPORT_MEDIA_TYPE, source.report_payload),
            )
        )
    for blob in _sorted_blobs(tuple((*statement_blobs, *control_blobs, *retained_blobs))):
        store.put(blob.payload, expected_id=blob.payload_digest)
    adapter = SpiderV5Adapter(
        config,
        plan,
        retained_sources,
        store,
        root_statement=root_statement,
        root_claim=root_claim,
        genesis_cursor_artifact=v4_genesis_artifact,
        statements_by_target=statements_by_target,
        claims_by_target=claims_by_target,
        lean_runtime=lean_runtime,
        v5_genesis_cursor_artifact=v5_genesis_artifact,
    )
    initial_graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=tuple(sorted((*adapter.seed_artifacts, v5_genesis_artifact), key=lambda item: item.artifact_digest)),
        claims=adapter.seed_claims,
        edges=(
            EvidenceEdge(
                kind="depends_on",
                parent_claim_digest=root_claim.claim_digest,
                child_claim_digests=tuple(sorted(item.claim_digest for item in claims_by_target.values())),
                evidence_artifact_digests=(),
            ).with_digest(),
        ),
        assessments=(),
        opaque_observation_digests=tuple(
            sorted(
                {
                    *(blob.payload_digest for blob in control_blobs),
                    *(blob.payload_digest for blob in retained_blobs),
                    config.repository_snapshot_digest,
                    lean_runtime.base_project_payload_digest,
                }
            )
        ),
    ).with_digest()
    max_steps = v5_schedule_max_steps(plan, config.max_repair_rounds)
    spec = ResearchCampaignSpec(
        root_question_digest=root_claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=V5_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=max_steps,
            max_failures=max_steps,
            max_wall_time_ms=(12 + 10 * config.max_repair_rounds) * 60 * 60 * 1000,
            max_total_output_bytes=256 * 1024 * 1024,
        ),
    ).with_digest()
    workers: dict[str, Any] = {}
    checkers: dict[str, Any] = {}
    routes: dict[str, str] = {}
    for target in plan.targets:
        single = plan.config_for(target)
        worker_id = single.worker_identity_digest(plan.payload_digest)
        checker_id = single.checker_identity_digest(plan.payload_digest)
        workers[worker_id] = InProcessSingleSpiderWorker(single, store, plan_payload_digest=plan.payload_digest)
        checkers[checker_id] = SingleSpiderChecker(single, plan_payload_digest=plan.payload_digest)
        routes[worker_id] = checker_id
    for stage in (SYNTHESIZE_PATTERNS, MAP_PROOF_ARCHITECTURE, RECONSTRUCT_FOUR_TWOS, FALSIFY_FOUR_TWOS):
        worker_id = deterministic_stage_worker_identity(stage)
        checker_id = deterministic_stage_checker_identity(stage)
        workers[worker_id] = DeterministicSpiderStageWorker(stage, store)
        checkers[checker_id] = DeterministicSpiderStageChecker(stage)
        routes[worker_id] = checker_id
    for kind in (V5_DECOMPOSE_ACTION_KIND, V5_FINAL_AUDIT_ACTION_KIND):
        worker_id = v5_component_worker_identity(kind)
        checker_id = v5_component_checker_identity(kind)
        workers[worker_id] = V5StaticWorker(kind, store)
        checkers[checker_id] = V5StaticChecker(kind)
        routes[worker_id] = checker_id
    registry = ResearchComponentRegistry(workers=workers, checkers=checkers)
    return PreparedSpiderV5Experiment(config, plan, spec, initial_graph, adapter, registry, routes)


__all__ = [
    "PreparedSpiderV5Experiment",
    "SpiderV5Adapter",
    "SpiderV5ExperimentConfig",
    "SpiderV5ExperimentError",
    "V5_ADAPTER_ID",
    "V5_CHECKED_MODULE_ARTIFACT_KIND",
    "V5_CONFIG_MEDIA_TYPE",
    "V5_CONFIG_TYPE",
    "V5_FINAL_AUDIT_ARTIFACT_KIND",
    "deterministic_v5_backend_manifest_digest",
    "prepare_spider_v5_experiment",
    "v5_schedule_max_steps",
]
