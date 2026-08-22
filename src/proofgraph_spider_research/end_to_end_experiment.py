"""One durable heterogeneous ProofGraph spider research experiment.

This module is the orchestration layer that the narrower retained components
deliberately do not provide.  It keeps one campaign journal from the exact
bounded frontier through deterministic synthesis and the selected FourTwos
proof obligation.  Later model and Lean phases plug into the same adapter;
they are never imported as offline results.

All records produced here are authority-inert.  In particular, a checked
finite construction, a clean falsification battery, or a successful research
run does not create a core claim status or certification record.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
import re
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.research import ResearchOutputBlob
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchInitialGraph,
    ResearchStopReason,
)
from proofgraph_research.components import ResearchComponentRegistry
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CodexRunObservation,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)
from proofgraph_spiders.discovery_domain import (
    DOMAIN_PACK_AND_VERSION,
    GRACEFUL_LABELING_ARTIFACT_KIND,
)
from proofgraph_spiders.models import GracefulLabelingCertificate

from .adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_NODE_LIMIT,
)
from .end_to_end_components import (
    ARCHITECTURE_MEDIA_TYPE,
    CORPUS_MEDIA_TYPE,
    FALSIFICATION_MEDIA_TYPE,
    FALSIFY_FOUR_TWOS,
    MAP_PROOF_ARCHITECTURE,
    RECONSTRUCTION_MEDIA_TYPE,
    RECONSTRUCT_FOUR_TWOS,
    SYNTHESIS_MEDIA_TYPE,
    SYNTHESIZE_PATTERNS,
    FourTwosFalsificationReport,
    DeterministicSpiderStageChecker,
    DeterministicSpiderStageWorker,
    build_deterministic_stage_action,
    build_four_twos_falsification,
    deterministic_stage_checker_identity,
    deterministic_stage_worker_identity,
)
from .end_to_end_audit import (
    AUDIT_FOUR_TWOS,
    FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE,
    DeterministicFourTwosAuditChecker,
    DeterministicFourTwosAuditWorker,
    FourTwosFinalAuditReport,
    build_four_twos_audit_action,
    deterministic_four_twos_audit_checker_identity,
    deterministic_four_twos_audit_worker_identity,
)
from .end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    CODEX_ROLE_SKEPTIC,
    EXPLORE_FOUR_TWOS_ACTION_KIND,
    FORMALIZE_FOUR_TWOS_ACTION_KIND,
    LEAN_CANDIDATE_MEDIA_TYPE,
    MARKDOWN_MEDIA_TYPE,
    REPAIR_FOUR_TWOS_ACTION_KIND,
    SPIDER_CODEX_PROMPT_PROFILE,
    SPIDER_CODEX_WORKER_PROFILE,
    SpiderCodexRoleTask,
    SpiderCodexRoleChecker,
    build_spider_codex_role_action,
    spider_codex_checker_identity,
)
from .end_to_end_lean import (
    LEAN_CHECK_ACTION_KIND,
    LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
    LEAN_STDERR_MEDIA_TYPE,
    LEAN_STDOUT_MEDIA_TYPE,
    LEAN_TRANSIENT_PROCESS_FAILURE_REASON,
    DeterministicLeanChecker,
    DeterministicLeanWorker,
    build_lean_check_action,
    build_lean_source_archive,
    deterministic_lean_checker_identity,
    deterministic_lean_worker_identity,
    is_exact_transient_lean_submission,
)
from .end_to_end_search import (
    CANONICAL_RETAINED_SOURCE_MANIFEST,
    RetainedSpiderSourceManifest,
    SpiderFoundEvidenceMetadata,
    build_spider_frontier_report,
    compose_spider_sweep_and_patterns,
    load_retained_spider_sources,
    load_retained_spider_sources_from_store,
)
from .end_to_end_wire import (
    CAMPAIGN_PHASE_ARCHITECTURE,
    CAMPAIGN_PHASE_AUDIT,
    CAMPAIGN_PHASE_BOUNDED_SEARCH,
    CAMPAIGN_PHASE_COMPLETE,
    CAMPAIGN_PHASE_EXPLORATION,
    CAMPAIGN_PHASE_FALSIFICATION,
    CAMPAIGN_PHASE_FORMALIZATION,
    CAMPAIGN_PHASE_LEAN_CHECK,
    CAMPAIGN_PHASE_RECONSTRUCTION,
    CAMPAIGN_PHASE_REPAIR,
    CAMPAIGN_PHASE_STOPPED,
    CAMPAIGN_PHASE_SYNTHESIS,
    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
    LEAN_GOAL_MEDIA_TYPE,
    SPIDER_CAMPAIGN_STATE_MEDIA_TYPE,
    SPIDER_CAMPAIGN_STATE_TYPE,
    LeanCheckObservation,
    LeanGoal,
    SpiderCampaignState,
)
from .end_to_end_runtime import (
    FOUR_TWOS_AUDIT_MODULE_NAME,
    FOUR_TWOS_AUDIT_PATH,
    FOUR_TWOS_AUDIT_SOURCE,
    FOUR_TWOS_EXPECTED_RENDERED_TYPE,
    FOUR_TWOS_MODULE_NAME,
    FOUR_TWOS_SOURCE_PATH,
    FOUR_TWOS_THEOREM_NAME,
    SPIDER_LEAN_RUNTIME_MEDIA_TYPE,
    SpiderLeanRuntimeConfig,
)
from .experiment import (
    CERTIFICATE_MEDIA_TYPE,
    CHECKER_CAPABILITY,
    INSTANCE_MEDIA_TYPE,
    STATEMENT_ARTIFACT_KIND,
    STATEMENT_MEDIA_TYPE,
)
from .four_twos import (
    FourTwosReconstructionReport,
    build_four_twos_reconstruction,
)
from .frontier_workbench import SpiderFrontierPlan
from .patterns import SpiderPatternSynthesis
from .proof_architecture import (
    ARCHITECTURE_DOMAIN,
    ARCHITECTURE_PROBLEM,
    FOUR_TWOS_TASK_ID,
    SpiderProofArchitecture,
    build_spider_proof_architecture,
)
from .single_experiment import (
    SINGLE_EXPERIMENT_ACTION_KIND,
    InProcessSingleSpiderWorker,
    SingleSpiderChecker,
    SingleSpiderExperimentConfig,
    _certificate_is_valid,
    _proposal,
    _require_observation,
    _seed_question,
    _submission_observation,
)
from .single_wire import (
    IN_PROCESS_SPIDER_SEARCH_OBSERVATION_SCHEMA,
    InProcessSpiderSearchObservation,
)
from .sweep import SpiderSweepSource


class SpiderEndToEndExperimentError(ValueError):
    """The heterogeneous spider campaign cannot be replayed exactly."""


END_TO_END_ADAPTER_ID: Final[str] = (
    "proofgraph.spiders.research.end-to-end.v3"
)
END_TO_END_CONFIG_TYPE: Final[str] = (
    "proofgraph.spiders.research/EndToEndExperimentConfig@1"
)
END_TO_END_CONFIG_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-end-to-end-config+json"
)
FRESH_FRONTIER_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-frontier-report+json"
)
RECONSTRUCTION_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/FourTwosReconstruction@1"
)
FALSIFICATION_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/FourTwosFalsification@1"
)
CAMPAIGN_CURSOR_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/SpiderCampaignCursor@1"
)
CODEX_RESEARCH_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/CodexRoleOutput@1"
)
LEAN_SOURCE_ARCHIVE_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/LeanSourceArchive@1"
)
LEAN_CHECK_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/LeanCheckObservation@1"
)
_DETERMINISTIC_LEAN_AUDIT_SOURCE_MEDIA_TYPE: Final[str] = (
    "text/x-lean; charset=utf-8; role=deterministic-audit"
)
FINAL_AUDIT_ARTIFACT_KIND: Final[str] = (
    "proofgraph.research/FourTwosFinalAudit@1"
)
MAX_END_TO_END_FRONTIER_TARGETS: Final[int] = 26
MAX_CODEX_RETRIES_PER_ROLE_OCCURRENCE: Final[int] = 1
MAX_LEAN_TRANSIENT_RETRIES_PER_CHECK: Final[int] = 1
_LEAN_TRANSIENT_RETRY_BLOCKER: Final[str] = "lean-transient-retry-pending"

# These statuses describe a failed model transport or a syntactically unusable
# response.  A fresh isolated session may repair them without changing the
# mathematical route.  Policy, tamper, unsafe-output, and resource-budget
# failures are deliberately absent: repeating those would hide a fail-closed
# boundary decision rather than recover transient work.
_RETRYABLE_CODEX_WORKER_STATUSES: Final[frozenset[str]] = frozenset(
    {
        "invalid_events",
        "invalid_manifest",
        "invalid_schema",
        "launch_failed",
        "process_failed",
        "timed_out",
    }
)

SYSTEMS_REHEARSAL: Final[str] = "systems-rehearsal"
KNOWLEDGE_CONTROLLED: Final[str] = "knowledge-controlled"
FULL_TERMINAL_STAGE: Final[str] = "full"
FALSIFICATION_TERMINAL_STAGE: Final[str] = "falsification"

_MODES: Final[frozenset[str]] = frozenset(
    {SYSTEMS_REHEARSAL, KNOWLEDGE_CONTROLLED}
)
_TERMINAL_STAGES: Final[frozenset[str]] = frozenset(
    {FULL_TERMINAL_STAGE, FALSIFICATION_TERMINAL_STAGE}
)
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_CONFIG_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "backend_manifest_digest",
        "classification",
        "closure_created",
        "experiment_id",
        "max_repair_rounds",
        "model",
        "mode",
        "plan_payload_digest",
        "repository_snapshot_digest",
        "retained_source_manifest_digest",
        "schema_version",
        "terminal_stage",
        "type",
        "universal_claim_created",
    }
)
_ROOT_SCOPE_PROFILE: Final[str] = (
    "heterogeneous-proofgraph-spider-research-question-v1"
)
_MODEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,127}\Z")
_ROOT_SEED_PREFIX: Final[bytes] = (
    b"proofgraph.spiders.research.end-to-end-root-seed/1;"
)
_CURSOR_SEED_PREFIX: Final[bytes] = (
    b"proofgraph.spiders.research.end-to-end-cursor-seed/1;"
)
_CURSOR_ASSESSMENT_DIAGNOSTIC: Final[str] = (
    "Campaign-owned cursor transition; coordination metadata only."
)


def _fail(message: str) -> None:
    raise SpiderEndToEndExperimentError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndExperimentError(
            f"{label} must be a canonical digest"
        ) from exc


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a bounded lowercase token")
    return value


def _pending_codex_role(cursor: SpiderCampaignState) -> str | None:
    """Return the single model role encoded by a nonterminal cursor."""

    if cursor.phase == CAMPAIGN_PHASE_EXPLORATION:
        if cursor.role == CODEX_ROLE_CONSTRUCTOR and not cursor.role_payload_digests:
            return CODEX_ROLE_CONSTRUCTOR
        if cursor.role == CODEX_ROLE_FALSIFIER:
            if len(cursor.role_payload_digests) == 1:
                return CODEX_ROLE_FALSIFIER
            if len(cursor.role_payload_digests) == 2:
                return CODEX_ROLE_FORMALIZER
        return None
    if cursor.phase == CAMPAIGN_PHASE_LEAN_CHECK:
        return CODEX_ROLE_SKEPTIC
    if cursor.phase == CAMPAIGN_PHASE_REPAIR:
        return CODEX_ROLE_REPAIR
    return None


def _codex_action_kind(role: str) -> str:
    if role in {
        CODEX_ROLE_CONSTRUCTOR,
        CODEX_ROLE_FALSIFIER,
        CODEX_ROLE_SKEPTIC,
    }:
        return EXPLORE_FOUR_TWOS_ACTION_KIND
    if role == CODEX_ROLE_FORMALIZER:
        return FORMALIZE_FOUR_TWOS_ACTION_KIND
    if role == CODEX_ROLE_REPAIR:
        return REPAIR_FOUR_TWOS_ACTION_KIND
    _fail("unsupported Codex retry role")


def _codex_retry_blocker(role: str) -> str:
    return f"codex-{role}-retry-pending"


@dataclass(frozen=True, slots=True)
class SpiderEndToEndExperimentConfig:
    """Result-free identity for one complete or deliberately staged run."""

    experiment_id: str
    classification: str
    mode: str
    plan_payload_digest: str
    repository_snapshot_digest: str
    backend_manifest_digest: str
    model: str = "gpt-5.6-sol"
    max_repair_rounds: int = 3
    terminal_stage: str = FULL_TERMINAL_STAGE
    retained_source_manifest_digest: str = (
        CANONICAL_RETAINED_SOURCE_MANIFEST.payload_digest
    )
    schema_version: int = 1

    def __post_init__(self) -> None:
        _token(self.experiment_id, "end-to-end experiment_id")
        _token(self.classification, "end-to-end classification")
        if self.mode not in _MODES:
            _fail("end-to-end mode is unsupported")
        if self.terminal_stage not in _TERMINAL_STAGES:
            _fail("end-to-end terminal stage is unsupported")
        if type(self.model) is not str or _MODEL.fullmatch(self.model) is None:
            _fail("end-to-end model is not a bounded identifier")
        for value, label in (
            (self.plan_payload_digest, "end-to-end plan payload"),
            (self.repository_snapshot_digest, "repository snapshot"),
            (self.backend_manifest_digest, "backend manifest"),
            (self.retained_source_manifest_digest, "retained source manifest"),
        ):
            _digest(value, label)
        if (
            self.retained_source_manifest_digest
            != CANONICAL_RETAINED_SOURCE_MANIFEST.payload_digest
        ):
            _fail("end-to-end retained source manifest differs from the canonical inventory")
        if (
            type(self.max_repair_rounds) is not int
            or not 0 <= self.max_repair_rounds <= 16
        ):
            _fail("end-to-end repair round count is outside its bound")
        if type(self.schema_version) is not int or self.schema_version != 1:
            _fail("end-to-end config schema version is unsupported")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "backend_manifest_digest": self.backend_manifest_digest,
            "classification": self.classification,
            "closure_created": False,
            "experiment_id": self.experiment_id,
            "max_repair_rounds": self.max_repair_rounds,
            "model": self.model,
            "mode": self.mode,
            "plan_payload_digest": self.plan_payload_digest,
            "repository_snapshot_digest": self.repository_snapshot_digest,
            "retained_source_manifest_digest": self.retained_source_manifest_digest,
            "schema_version": self.schema_version,
            "terminal_stage": self.terminal_stage,
            "type": END_TO_END_CONFIG_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderEndToEndExperimentConfig":
        if type(payload) is not bytes or not payload or len(payload) > 64 * 1024:
            _fail("end-to-end config bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="end-to-end config")
            require_exact_keys(value, _CONFIG_FIELDS, label="end-to-end config")
        except ValueError as exc:
            raise SpiderEndToEndExperimentError(str(exc)) from exc
        assert type(value) is dict
        fixed = {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "closure_created": False,
            "schema_version": 1,
            "type": END_TO_END_CONFIG_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(key)) is not type(expected)
            or value.get(key) != expected
            for key, expected in fixed.items()
        ):
            _fail("end-to-end config constants changed")
        result = cls(
            experiment_id=value["experiment_id"],
            classification=value["classification"],
            mode=value["mode"],
            plan_payload_digest=value["plan_payload_digest"],
            repository_snapshot_digest=value["repository_snapshot_digest"],
            backend_manifest_digest=value["backend_manifest_digest"],
            max_repair_rounds=value["max_repair_rounds"],
            model=value["model"],
            terminal_stage=value["terminal_stage"],
            retained_source_manifest_digest=value[
                "retained_source_manifest_digest"
            ],
            schema_version=value["schema_version"],
        )
        if result.to_bytes() != payload:
            _fail("end-to-end config is not canonical")
        return result


def _root_question(
    config: SpiderEndToEndExperimentConfig,
) -> tuple[ResearchOutputBlob, Artifact, Claim]:
    scope_payload = {
        "config_payload_digest": config.payload_digest,
        "mode": config.mode,
        "profile": _ROOT_SCOPE_PROFILE,
        "repository_snapshot_digest": config.repository_snapshot_digest,
    }
    scope = ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=sha256_digest(canonical_json_bytes(scope_payload)),
        scope_payload=scope_payload,
    )
    statement_blob = ResearchOutputBlob.capture(
        STATEMENT_MEDIA_TYPE,
        (
            "Research question: can the declared ProofGraph campaign turn its "
            "checked finite spider frontier into a kernel-checked formal "
            "FourTwos family candidate, or retain an exact honest blocker?\n"
        ).encode("ascii"),
    )
    statement = Artifact(
        payload_digest=statement_blob.payload_digest,
        kind=STATEMENT_ARTIFACT_KIND,
        problem_version=config.experiment_id,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt=sha256_digest(
            _ROOT_SEED_PREFIX + config.payload_digest.encode("ascii")
        ),
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "result-free-heterogeneous-research-question",
        },
        provenance={
            "config_payload_digest": config.payload_digest,
            "source": "end-to-end-spider-campaign-seed-v1",
        },
        media_type=STATEMENT_MEDIA_TYPE,
    ).with_digest()
    claim = Claim(
        problem_version=config.experiment_id,
        kind="research_question",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=scope,
    ).with_digest()
    return statement_blob, statement, claim


def _rebind_search_action(
    config: SingleSpiderExperimentConfig,
    frontier_digest: str,
    plan_payload_digest: str,
    *,
    adapter_id: str = END_TO_END_ADAPTER_ID,
) -> ProposedResearchAction:
    base = _proposal(config, frontier_digest, plan_payload_digest)
    binding = ResearchActionBinding(
        node_envelope_digest=base.binding.node_envelope_digest,
        adapter_id=adapter_id,
        action_kind=base.binding.action_kind,
        strategy_id=base.binding.strategy_id,
        worker_identity_digest=base.binding.worker_identity_digest,
        checker_capability=base.binding.checker_capability,
        checker_identity_digest=base.binding.checker_identity_digest,
    ).with_digest()
    return ProposedResearchAction(binding, base.envelope, base.new_input_blobs)


def _sorted_blobs(
    blobs: tuple[ResearchOutputBlob, ...] | list[ResearchOutputBlob],
) -> tuple[ResearchOutputBlob, ...]:
    by_digest: dict[str, ResearchOutputBlob] = {}
    for blob in blobs:
        previous = by_digest.get(blob.payload_digest)
        if previous is not None and previous != blob:
            _fail("derived blobs conflict at one payload digest")
        by_digest[blob.payload_digest] = blob
    return tuple(by_digest[key] for key in sorted(by_digest))


def _sorted_records(records: tuple[Any, ...], identity_field: str) -> tuple[Any, ...]:
    return tuple(sorted(records, key=lambda item: getattr(item, identity_field)))


def _same_action_route(
    actual: ProposedResearchAction, expected: ProposedResearchAction
) -> bool:
    """Compare the persisted action identity, excluding proposal-only blobs."""

    return (
        actual.binding == expected.binding
        and actual.envelope == expected.envelope
    )


def _campaign_cursor_artifact(
    cursor: SpiderCampaignState,
    *,
    config: SpiderEndToEndExperimentConfig,
    root_claim: Claim,
    producer_attempt: str,
    parent_artifact_digest: str | None,
) -> Artifact:
    """Bind a campaign-owned typed index to one exact cursor payload."""

    cursor.__post_init__()
    parents = () if parent_artifact_digest is None else (parent_artifact_digest,)
    return Artifact(
        payload_digest=cursor.payload_digest,
        kind=CAMPAIGN_CURSOR_ARTIFACT_KIND,
        problem_version=config.experiment_id,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=root_claim.logical_scope,
        producer_attempt=producer_attempt,
        parent_artifact_digests=parents,
        declared_trust_requirements={
            "authority_effect": "none",
            "campaign_cursor_only": True,
        },
        provenance={
            "campaign_descriptor_digest": config.payload_digest,
            "ordinal": cursor.ordinal,
            "phase": cursor.phase,
            "source": "end-to-end-campaign-cursor-index-v1",
        },
        media_type=SPIDER_CAMPAIGN_STATE_MEDIA_TYPE,
    ).with_digest()


class SpiderEndToEndAdapter:
    """Drive the deterministic front half of one heterogeneous campaign."""

    interface_version = "research.domain-adapter/1"
    adapter_id = END_TO_END_ADAPTER_ID

    __slots__ = (
        "config",
        "plan",
        "retained_manifest",
        "retained_sources",
        "store",
        "lean_runtime",
        "root_statement",
        "root_claim",
        "genesis_cursor_artifact",
        "statements_by_target",
        "claims_by_target",
        "configs_by_target",
        "targets_by_worker",
        "seed_artifacts",
        "seed_claims",
    )

    def __init__(
        self,
        config: SpiderEndToEndExperimentConfig,
        plan: SpiderFrontierPlan,
        retained_sources: tuple[SpiderSweepSource, ...],
        store: ContentAddressedStore,
        *,
        root_statement: Artifact,
        root_claim: Claim,
        genesis_cursor_artifact: Artifact,
        statements_by_target: Mapping[str, Artifact],
        claims_by_target: Mapping[str, Claim],
        lean_runtime: SpiderLeanRuntimeConfig | None = None,
        retained_manifest: RetainedSpiderSourceManifest = (
            CANONICAL_RETAINED_SOURCE_MANIFEST
        ),
    ) -> None:
        if not isinstance(config, SpiderEndToEndExperimentConfig):
            _fail("end-to-end adapter config has wrong type")
        if type(plan) is not SpiderFrontierPlan:
            _fail("end-to-end adapter plan has wrong type")
        config.__post_init__()
        plan.__post_init__()
        if (
            plan.payload_digest != config.plan_payload_digest
            or plan.experiment_id != config.experiment_id
            or plan.classification != config.classification
        ):
            _fail("end-to-end config and frontier plan differ")
        if (
            type(retained_manifest) is not RetainedSpiderSourceManifest
            or retained_manifest.payload_digest
            != config.retained_source_manifest_digest
        ):
            _fail("end-to-end retained manifest differs from its config")
        if (
            type(retained_sources) is not tuple
            or not retained_sources
            or any(type(item) is not SpiderSweepSource for item in retained_sources)
        ):
            _fail("end-to-end adapter requires exact retained sources")
        retained_identities = tuple(
            (item.plan.payload_digest, item.report_payload_digest)
            for item in retained_sources
        )
        manifest_identities = tuple(
            (item.plan_payload_digest, item.report_payload_digest)
            for item in retained_manifest.sources
        )
        if retained_identities != manifest_identities:
            _fail("end-to-end retained source identities differ from the manifest")
        if (
            type(root_statement) is not Artifact
            or type(root_claim) is not Claim
            or type(genesis_cursor_artifact) is not Artifact
            or genesis_cursor_artifact.kind != CAMPAIGN_CURSOR_ARTIFACT_KIND
        ):
            _fail("end-to-end adapter root records have wrong type")
        if not isinstance(store, ContentAddressedStore):
            _fail("end-to-end adapter requires a content-addressed store")
        if config.terminal_stage == FULL_TERMINAL_STAGE:
            if type(lean_runtime) is not SpiderLeanRuntimeConfig:
                _fail("full end-to-end adapter requires an exact Lean runtime")
            lean_runtime.__post_init__()
        elif lean_runtime is not None:
            _fail("staged end-to-end adapter cannot receive a Lean runtime")
        target_digests = {item.payload_digest for item in plan.targets}
        if (
            not isinstance(statements_by_target, Mapping)
            or not isinstance(claims_by_target, Mapping)
            or set(statements_by_target) != target_digests
            or set(claims_by_target) != target_digests
            or any(type(item) is not Artifact for item in statements_by_target.values())
            or any(type(item) is not Claim for item in claims_by_target.values())
        ):
            _fail("end-to-end target seed maps differ from the plan")
        self.config = config
        self.plan = plan
        self.retained_manifest = retained_manifest
        self.retained_sources = retained_sources
        self.store = store
        self.lean_runtime = lean_runtime
        self.root_statement = root_statement
        self.root_claim = root_claim
        self.genesis_cursor_artifact = genesis_cursor_artifact
        self.statements_by_target = dict(statements_by_target)
        self.claims_by_target = dict(claims_by_target)
        self.configs_by_target = {
            target.payload_digest: plan.config_for(target) for target in plan.targets
        }
        self.targets_by_worker = {
            single.worker_identity_digest(plan.payload_digest): target_digest
            for target_digest, single in self.configs_by_target.items()
        }
        if len(self.targets_by_worker) != len(plan.targets):
            _fail("end-to-end search worker identities are not target-unique")
        self.seed_artifacts = _sorted_records(
            (
                root_statement,
                genesis_cursor_artifact,
                *self.statements_by_target.values(),
            ),
            "artifact_digest",
        )
        self.seed_claims = _sorted_records(
            (root_claim, *self.claims_by_target.values()), "claim_digest"
        )

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        cursor = self._require_state(state, resolved_observations)
        if cursor.phase == CAMPAIGN_PHASE_STOPPED:
            return ()
        if cursor.phase == CAMPAIGN_PHASE_BOUNDED_SEARCH:
            ordinal = len(cursor.completed_target_payload_digests)
            if ordinal >= len(self.plan.ordered_targets):
                _fail("completed search cursor did not transition to synthesis")
            target = self.plan.ordered_targets[ordinal]
            config = self.configs_by_target[target.payload_digest]
            return (
                _rebind_search_action(
                    config,
                    state.frontier_digest,
                    self.plan.payload_digest,
                    adapter_id=self.adapter_id,
                ),
            )
        if cursor.phase == CAMPAIGN_PHASE_SYNTHESIS:
            action, _composition, _fresh = self._synthesis_proposal(
                state, resolved_observations
            )
            return (action,)
        if cursor.phase == CAMPAIGN_PHASE_ARCHITECTURE:
            return (
                build_deterministic_stage_action(
                    adapter_id=self.adapter_id,
                    stage=MAP_PROOF_ARCHITECTURE,
                    frontier_digest=state.frontier_digest,
                    target_digest=cursor.synthesis_payload_digest,  # type: ignore[arg-type]
                ),
            )
        if cursor.phase == CAMPAIGN_PHASE_RECONSTRUCTION:
            synthesis = self._synthesis(resolved_observations)
            return (
                build_deterministic_stage_action(
                    adapter_id=self.adapter_id,
                    stage=RECONSTRUCT_FOUR_TWOS,
                    frontier_digest=state.frontier_digest,
                    target_digest=synthesis.payload_digest,
                    context_digests=(cursor.architecture_payload_digest,),  # type: ignore[arg-type]
                ),
            )
        if cursor.phase == CAMPAIGN_PHASE_FALSIFICATION:
            synthesis = self._synthesis(resolved_observations)
            return (
                build_deterministic_stage_action(
                    adapter_id=self.adapter_id,
                    stage=FALSIFY_FOUR_TWOS,
                    frontier_digest=state.frontier_digest,
                    target_digest=cursor.reconstruction_payload_digest,  # type: ignore[arg-type]
                    context_digests=(synthesis.payload_digest,),
                ),
            )
        if cursor.phase == CAMPAIGN_PHASE_EXPLORATION:
            role = _pending_codex_role(cursor)
            if role is None:
                _fail("exploration cursor has no canonical Codex continuation")
            return (self._codex_role_action(state, cursor, role),)
        if cursor.phase == CAMPAIGN_PHASE_FORMALIZATION:
            goal = LeanGoal.from_bytes(
                self.store.get(cursor.lean_goal_payload_digest)  # type: ignore[arg-type]
            )
            if goal.source_payload_digest != cursor.lean_source_payload_digest:
                _fail("formalization cursor and Lean goal source differ")
            return (
                build_lean_check_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal=goal,
                    max_wall_time_ms=self._lean_runtime().max_wall_time_ms,
                    max_peak_memory_bytes=(
                        self._lean_runtime().max_peak_memory_bytes
                    ),
                ),
            )
        if cursor.phase == CAMPAIGN_PHASE_LEAN_CHECK:
            role = _pending_codex_role(cursor)
            if role != CODEX_ROLE_SKEPTIC:
                _fail("Lean-check cursor has no canonical Codex continuation")
            return (self._codex_role_action(state, cursor, role),)
        if cursor.phase == CAMPAIGN_PHASE_REPAIR:
            role = _pending_codex_role(cursor)
            if role != CODEX_ROLE_REPAIR:
                _fail("repair cursor has no canonical Codex continuation")
            return (self._codex_role_action(state, cursor, role),)
        if cursor.phase == CAMPAIGN_PHASE_AUDIT:
            goal = LeanGoal.from_bytes(
                self.store.get(cursor.lean_goal_payload_digest)  # type: ignore[arg-type]
            )
            observation = self._lean_observation(
                cursor.lean_check_payload_digest  # type: ignore[arg-type]
            )
            return (
                build_four_twos_audit_action(
                    adapter_id=self.adapter_id,
                    frontier_digest=state.frontier_digest,
                    goal=goal,
                    observation=observation,
                    source_archive_payload_digest=(
                        cursor.lean_source_payload_digest  # type: ignore[arg-type]
                    ),
                    skeptic_review_payload_digest=(
                        cursor.review_payload_digest  # type: ignore[arg-type]
                    ),
                ),
            )
        if cursor.phase == CAMPAIGN_PHASE_COMPLETE:
            return ()
        _fail(f"end-to-end phase {cursor.phase!r} has no installed action route")

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        cursor = self._require_state(state, None)
        if type(attempt) is not CheckedResearchAttempt:
            _fail("end-to-end checked attempt has wrong type")
        attempt.__post_init__()
        if attempt.action.binding.adapter_id != self.adapter_id:
            _fail("end-to-end attempt is routed to another adapter")
        kind = attempt.action.binding.action_kind
        if kind == SINGLE_EXPERIMENT_ACTION_KIND:
            return self._derive_search(state, cursor, attempt, resolved_inputs)
        if kind == SYNTHESIZE_PATTERNS:
            return self._derive_synthesis(state, cursor, attempt, resolved_inputs)
        if kind == MAP_PROOF_ARCHITECTURE:
            return self._derive_architecture(state, cursor, attempt, resolved_inputs)
        if kind == RECONSTRUCT_FOUR_TWOS:
            return self._derive_reconstruction(state, cursor, attempt, resolved_inputs)
        if kind == FALSIFY_FOUR_TWOS:
            return self._derive_falsification(state, cursor, attempt, resolved_inputs)
        if kind in {
            EXPLORE_FOUR_TWOS_ACTION_KIND,
            FORMALIZE_FOUR_TWOS_ACTION_KIND,
            REPAIR_FOUR_TWOS_ACTION_KIND,
        }:
            return self._derive_codex_role(state, cursor, attempt, resolved_inputs)
        if kind == LEAN_CHECK_ACTION_KIND:
            return self._derive_lean_check(state, cursor, attempt, resolved_inputs)
        if kind == AUDIT_FOUR_TWOS:
            return self._derive_final_audit(state, cursor, attempt, resolved_inputs)
        _fail(f"end-to-end action kind {kind!r} is unsupported")

    def _require_state(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes] | None,
    ) -> SpiderCampaignState:
        if type(state) is not ResearchStateView:
            _fail("end-to-end state has wrong type")
        state.__post_init__()
        if (
            state.root_question_digest != self.root_claim.claim_digest
            or self.root_claim not in state.claims
            or self.root_statement not in state.artifacts
            or self.config.payload_digest not in state.opaque_observation_digests
            or self.plan.payload_digest not in state.opaque_observation_digests
            or self.retained_manifest.payload_digest
            not in state.opaque_observation_digests
            or len(state.completed_actions) != state.completed_steps
        ):
            _fail("end-to-end state differs from its immutable seed")
        if self.config.terminal_stage == FULL_TERMINAL_STAGE:
            runtime = self._lean_runtime()
            if not {
                self.config.repository_snapshot_digest,
                runtime.base_project_payload_digest,
                runtime.payload_digest,
                sha256_digest(FOUR_TWOS_AUDIT_SOURCE),
            }.issubset(state.opaque_observation_digests):
                _fail("full end-to-end state lost an immutable backend input")
        artifact_map = {item.artifact_digest: item for item in state.artifacts}
        claim_map = {item.claim_digest: item for item in state.claims}
        if any(
            artifact_map.get(item.artifact_digest) != item
            for item in self.seed_artifacts
        ) or any(claim_map.get(item.claim_digest) != item for item in self.seed_claims):
            _fail("end-to-end state lost an exact seed record")
        if resolved_observations is None:
            return self._cursor_from_storeless_state(state)
        if (
            not isinstance(resolved_observations, Mapping)
            or set(resolved_observations) != set(state.opaque_observation_digests)
        ):
            _fail("end-to-end resolved observations differ from state")
        if (
            resolved_observations.get(self.config.payload_digest)
            != self.config.to_bytes()
            or resolved_observations.get(self.plan.payload_digest)
            != self.plan.to_bytes()
            or resolved_observations.get(self.retained_manifest.payload_digest)
            != self.retained_manifest.to_bytes()
        ):
            _fail("end-to-end result-free control bytes changed")
        if self.config.terminal_stage == FULL_TERMINAL_STAGE:
            runtime = self._lean_runtime()
            if (
                resolved_observations.get(runtime.payload_digest)
                != runtime.to_bytes()
                or resolved_observations.get(
                    sha256_digest(FOUR_TWOS_AUDIT_SOURCE)
                )
                != FOUR_TWOS_AUDIT_SOURCE
            ):
                _fail("end-to-end Lean runtime or deterministic audit bytes changed")
        return self._cursor_from_payloads(state, resolved_observations)

    def _cursor_from_storeless_state(
        self, state: ResearchStateView
    ) -> SpiderCampaignState:
        payloads = {
            digest_value: self.store.get(digest_value)
            for digest_value in state.opaque_observation_digests
        }
        return self._cursor_from_payloads(state, payloads)

    def _cursor_from_payloads(
        self,
        state: ResearchStateView,
        payloads: Mapping[str, bytes],
    ) -> SpiderCampaignState:
        cursors: dict[str, SpiderCampaignState] = {}
        cursor_artifacts = tuple(
            item
            for item in state.artifacts
            if item.kind == CAMPAIGN_CURSOR_ARTIFACT_KIND
        )
        if cursor_artifacts != (self.genesis_cursor_artifact,):
            _fail("end-to-end state must contain its exact genesis cursor artifact")
        cursor_assessments = tuple(
            item
            for item in state.assessments
            if item.diagnostic == _CURSOR_ASSESSMENT_DIAGNOSTIC
        )
        if (
            len(cursor_assessments) != state.completed_steps
            or any(
                item.subject_claim_digest != self.root_claim.claim_digest
                or item.kind is not ResearchAssessmentKind.INCONCLUSIVE
                or item.evidence_artifact_digests
                or len(item.observation_payload_digests) != 1
                for item in cursor_assessments
            )
        ):
            _fail("end-to-end state must contain one typed cursor assessment per step")
        cursor_digests = {
            self.genesis_cursor_artifact.payload_digest,
            *(item.observation_payload_digests[0] for item in cursor_assessments),
        }
        if len(cursor_digests) != state.completed_steps + 1:
            _fail("end-to-end cursor assessments repeat a payload identity")
        for digest_value in cursor_digests:
            try:
                payload = payloads[digest_value]
            except KeyError as exc:
                raise SpiderEndToEndExperimentError(
                    "end-to-end cursor artifact lacks its exact payload"
                ) from exc
            try:
                cursor = SpiderCampaignState.from_bytes(payload)
            except (TypeError, ValueError) as exc:
                raise SpiderEndToEndExperimentError(
                    "end-to-end state contains a malformed campaign cursor"
                ) from exc
            if (
                cursor.payload_digest != digest_value
                or cursor.campaign_descriptor_digest != self.config.payload_digest
            ):
                _fail("end-to-end campaign cursor binding changed")
            cursors[digest_value] = cursor
        children = {
            item.parent_state_digest
            for item in cursors.values()
            if item.parent_state_digest is not None
        }
        leaves = set(cursors) - children
        if len(leaves) != 1:
            _fail("end-to-end campaign cursor lineage is not a single chain")
        current_digest = next(iter(leaves))
        current = cursors[current_digest]
        action_digests = {item.action_digest for item in state.completed_actions}
        transition_digests = {
            item.transition_action_digest
            for item in cursors.values()
            if item.transition_action_digest is not None
        }
        if (
            len(transition_digests) != state.completed_steps
            or transition_digests != action_digests
            or {item.action_digest for item in cursor_assessments}
            != action_digests
            or any(
                cursors[item.observation_payload_digests[0]].transition_action_digest
                != item.action_digest
                for item in cursor_assessments
            )
        ):
            _fail("end-to-end cursor transitions differ from completed actions")
        seen: set[str] = set()
        cursor = current
        expected_ordinal = state.completed_steps
        while True:
            digest_value = cursor.payload_digest
            if digest_value in seen or cursor.ordinal != expected_ordinal:
                _fail("end-to-end campaign cursor lineage is cyclic or skips an ordinal")
            seen.add(digest_value)
            if expected_ordinal == 0:
                if cursor.parent_state_digest is not None:
                    _fail("end-to-end genesis cursor unexpectedly has a parent")
                if digest_value != self.genesis_cursor_artifact.payload_digest:
                    _fail("end-to-end genesis cursor artifact changed")
                break
            if cursor.transition_action_digest not in action_digests:
                _fail("end-to-end cursor names an absent completed action")
            parent_digest = cursor.parent_state_digest
            if parent_digest not in cursors:
                _fail("end-to-end cursor parent is absent")
            cursor = cursors[parent_digest]
            expected_ordinal -= 1
        if len(seen) != len(cursors):
            _fail("end-to-end state contains an orphan campaign cursor")
        action_map = {
            item.action_digest: item for item in state.completed_actions
        }
        by_ordinal = {
            item.ordinal: item for item in cursors.values()
        }
        if set(by_ordinal) != set(range(state.completed_steps + 1)):
            _fail("end-to-end campaign cursor ordinals are not contiguous")
        for ordinal in range(1, state.completed_steps + 1):
            parent = by_ordinal[ordinal - 1]
            child = by_ordinal[ordinal]
            action = action_map[child.transition_action_digest]  # type: ignore[index]
            self._require_cursor_transition(parent, child, action.action_kind)
        return current

    @staticmethod
    def _require_cursor_transition(
        parent: SpiderCampaignState,
        child: SpiderCampaignState,
        action_kind: str,
    ) -> None:
        """Reject phase/history splices even when every digest is well formed."""

        pending_role = _pending_codex_role(parent)
        if pending_role is not None:
            retry_blocker = _codex_retry_blocker(pending_role)
            if child.phase == parent.phase and child.blocker == retry_blocker:
                expected_retry = replace(
                    parent,
                    parent_state_digest=parent.payload_digest,
                    transition_action_digest=child.transition_action_digest,
                    ordinal=parent.ordinal + 1,
                    outcome="inconclusive",
                    blocker=retry_blocker,
                )
                if (
                    MAX_CODEX_RETRIES_PER_ROLE_OCCURRENCE != 1
                    or parent.blocker == retry_blocker
                    or action_kind != _codex_action_kind(pending_role)
                    or child != expected_retry
                ):
                    _fail("end-to-end cursor contains an illegal Codex retry")
                return

        if (
            parent.phase == CAMPAIGN_PHASE_FORMALIZATION
            and child.phase == CAMPAIGN_PHASE_FORMALIZATION
            and child.blocker == _LEAN_TRANSIENT_RETRY_BLOCKER
        ):
            expected_retry = replace(
                parent,
                parent_state_digest=parent.payload_digest,
                transition_action_digest=child.transition_action_digest,
                ordinal=parent.ordinal + 1,
                outcome="inconclusive",
                blocker=_LEAN_TRANSIENT_RETRY_BLOCKER,
            )
            if (
                MAX_LEAN_TRANSIENT_RETRIES_PER_CHECK != 1
                or parent.blocker == _LEAN_TRANSIENT_RETRY_BLOCKER
                or action_kind != LEAN_CHECK_ACTION_KIND
                or child != expected_retry
            ):
                _fail("end-to-end cursor contains an illegal Lean retry")
            return

        allowed: dict[str, tuple[str, frozenset[str]]] = {
            CAMPAIGN_PHASE_BOUNDED_SEARCH: (
                SINGLE_EXPERIMENT_ACTION_KIND,
                frozenset(
                    {
                        CAMPAIGN_PHASE_BOUNDED_SEARCH,
                        CAMPAIGN_PHASE_SYNTHESIS,
                        CAMPAIGN_PHASE_STOPPED,
                    }
                ),
            ),
            CAMPAIGN_PHASE_SYNTHESIS: (
                SYNTHESIZE_PATTERNS,
                frozenset({CAMPAIGN_PHASE_ARCHITECTURE, CAMPAIGN_PHASE_STOPPED}),
            ),
            CAMPAIGN_PHASE_ARCHITECTURE: (
                MAP_PROOF_ARCHITECTURE,
                frozenset({CAMPAIGN_PHASE_RECONSTRUCTION, CAMPAIGN_PHASE_STOPPED}),
            ),
            CAMPAIGN_PHASE_RECONSTRUCTION: (
                RECONSTRUCT_FOUR_TWOS,
                frozenset({CAMPAIGN_PHASE_FALSIFICATION, CAMPAIGN_PHASE_STOPPED}),
            ),
            CAMPAIGN_PHASE_FALSIFICATION: (
                FALSIFY_FOUR_TWOS,
                frozenset({CAMPAIGN_PHASE_EXPLORATION, CAMPAIGN_PHASE_STOPPED}),
            ),
            CAMPAIGN_PHASE_EXPLORATION: (
                (
                    _codex_action_kind(pending_role)
                    if pending_role is not None
                    else EXPLORE_FOUR_TWOS_ACTION_KIND
                ),
                frozenset(
                    {
                        CAMPAIGN_PHASE_EXPLORATION,
                        CAMPAIGN_PHASE_FORMALIZATION,
                        CAMPAIGN_PHASE_STOPPED,
                    }
                ),
            ),
            CAMPAIGN_PHASE_FORMALIZATION: (
                LEAN_CHECK_ACTION_KIND,
                frozenset(
                    {
                        CAMPAIGN_PHASE_LEAN_CHECK,
                        CAMPAIGN_PHASE_REPAIR,
                        CAMPAIGN_PHASE_STOPPED,
                    }
                ),
            ),
            CAMPAIGN_PHASE_LEAN_CHECK: (
                EXPLORE_FOUR_TWOS_ACTION_KIND,
                frozenset({CAMPAIGN_PHASE_AUDIT, CAMPAIGN_PHASE_STOPPED}),
            ),
            CAMPAIGN_PHASE_REPAIR: (
                REPAIR_FOUR_TWOS_ACTION_KIND,
                frozenset({CAMPAIGN_PHASE_FORMALIZATION, CAMPAIGN_PHASE_STOPPED}),
            ),
            CAMPAIGN_PHASE_AUDIT: (
                AUDIT_FOUR_TWOS,
                frozenset({CAMPAIGN_PHASE_COMPLETE, CAMPAIGN_PHASE_STOPPED}),
            ),
        }
        route = allowed.get(parent.phase)
        if (
            route is None
            or action_kind != route[0]
            or child.phase not in route[1]
            or child.parent_state_digest != parent.payload_digest
            or child.ordinal != parent.ordinal + 1
        ):
            _fail("end-to-end cursor contains an illegal phase transition")
        if child.phase == CAMPAIGN_PHASE_STOPPED:
            return
        if parent.phase == CAMPAIGN_PHASE_BOUNDED_SEARCH:
            if child.phase == CAMPAIGN_PHASE_BOUNDED_SEARCH:
                if (
                    child.plan_payload_digest != parent.plan_payload_digest
                    or child.ordered_target_payload_digests
                    != parent.ordered_target_payload_digests
                    or child.completed_target_payload_digests[:-1]
                    != parent.completed_target_payload_digests
                    or child.observation_payload_digests[:-1]
                    != parent.observation_payload_digests
                    or len(child.completed_target_payload_digests)
                    != len(parent.completed_target_payload_digests) + 1
                    or len(child.observation_payload_digests)
                    != len(parent.observation_payload_digests) + 1
                ):
                    _fail("bounded-search cursor accumulators changed illegally")
            elif len(parent.completed_target_payload_digests) + 1 != len(
                parent.ordered_target_payload_digests
            ):
                _fail("bounded search transitioned before its final target")
            return
        if parent.phase == CAMPAIGN_PHASE_RECONSTRUCTION:
            if (
                child.architecture_payload_digest
                != parent.architecture_payload_digest
                or child.selected_task_claim_digest
                != parent.selected_task_claim_digest
            ):
                _fail("reconstruction transition changed its selected task")
            return
        if parent.phase == CAMPAIGN_PHASE_FALSIFICATION:
            if (
                child.architecture_payload_digest
                != parent.architecture_payload_digest
                or child.reconstruction_payload_digest
                != parent.reconstruction_payload_digest
                or child.selected_task_claim_digest
                != parent.selected_task_claim_digest
            ):
                _fail("falsification transition changed its selected task")
            return
        if parent.phase == CAMPAIGN_PHASE_EXPLORATION:
            if child.selected_task_claim_digest != parent.selected_task_claim_digest:
                _fail("exploration transition changed its selected task")
            if child.phase == CAMPAIGN_PHASE_EXPLORATION:
                if (
                    child.outcome != "advanced"
                    or child.blocker is not None
                    or child.architecture_payload_digest
                    != parent.architecture_payload_digest
                    or child.reconstruction_payload_digest
                    != parent.reconstruction_payload_digest
                    or child.falsification_payload_digest
                    != parent.falsification_payload_digest
                    or len(child.role_payload_digests)
                    != len(parent.role_payload_digests) + 1
                    or child.role_payload_digests[:-1] != parent.role_payload_digests
                ):
                    _fail("exploration role history changed illegally")
            elif (
                child.outcome != "advanced"
                or child.blocker is not None
                or len(child.role_payload_digests)
                != len(parent.role_payload_digests) + 1
                or child.role_payload_digests[:-1] != parent.role_payload_digests
            ):
                _fail("formalization did not extend the role history by one candidate")
            return
        if parent.phase == CAMPAIGN_PHASE_FORMALIZATION:
            if child.phase in {CAMPAIGN_PHASE_LEAN_CHECK, CAMPAIGN_PHASE_REPAIR} and (
                child.selected_task_claim_digest != parent.selected_task_claim_digest
                or child.lean_goal_payload_digest != parent.lean_goal_payload_digest
                or child.lean_source_payload_digest != parent.lean_source_payload_digest
                or child.role_payload_digests != parent.role_payload_digests
                or child.round
                != parent.round + (1 if child.phase == CAMPAIGN_PHASE_REPAIR else 0)
            ):
                _fail("Lean transition changed its formalization binding")
            if (
                parent.blocker == _LEAN_TRANSIENT_RETRY_BLOCKER
                and child.blocker == _LEAN_TRANSIENT_RETRY_BLOCKER
            ):
                _fail("Lean transition retained a consumed retry marker")
            return
        if parent.phase == CAMPAIGN_PHASE_REPAIR:
            role_history_extended = (
                len(child.role_payload_digests)
                == len(parent.role_payload_digests) + 1
                and child.role_payload_digests[:-1]
                == parent.role_payload_digests
            )
            lean_binding_changed = (
                child.lean_source_payload_digest
                != parent.lean_source_payload_digest
                and child.lean_goal_payload_digest
                != parent.lean_goal_payload_digest
            )
            idempotent_repair = (
                child.role_payload_digests == parent.role_payload_digests
                and child.lean_source_payload_digest
                == parent.lean_source_payload_digest
                and child.lean_goal_payload_digest
                == parent.lean_goal_payload_digest
            )
            if (
                child.outcome != "advanced"
                or child.blocker is not None
                or child.selected_task_claim_digest != parent.selected_task_claim_digest
                or child.round != parent.round
                or not (
                    (role_history_extended and lean_binding_changed)
                    or idempotent_repair
                )
            ):
                _fail("repair transition changed its role history")
            return
        if parent.phase == CAMPAIGN_PHASE_LEAN_CHECK:
            if (
                child.outcome != "advanced"
                or child.blocker is not None
                or child.selected_task_claim_digest != parent.selected_task_claim_digest
                or child.lean_goal_payload_digest != parent.lean_goal_payload_digest
                or child.lean_source_payload_digest != parent.lean_source_payload_digest
                or child.lean_check_payload_digest != parent.lean_check_payload_digest
                or len(child.role_payload_digests)
                != len(parent.role_payload_digests) + 1
                or child.role_payload_digests[:-1]
                != parent.role_payload_digests
                or child.round != parent.round
            ):
                _fail("skeptic transition changed its checked Lean binding")
            return
        if parent.phase == CAMPAIGN_PHASE_AUDIT and child.phase == CAMPAIGN_PHASE_COMPLETE:
            if (
                child.selected_task_claim_digest != parent.selected_task_claim_digest
                or child.lean_goal_payload_digest != parent.lean_goal_payload_digest
                or child.lean_source_payload_digest != parent.lean_source_payload_digest
                or child.round != parent.round
            ):
                _fail("audit completion changed its checked Lean binding")

    def _observations(
        self, resolved_observations: Mapping[str, bytes]
    ) -> dict[str, InProcessSpiderSearchObservation]:
        result: dict[str, InProcessSpiderSearchObservation] = {}
        for digest_value, payload in resolved_observations.items():
            # This retained wire predates an explicit top-level type field.
            # Canonical key sorting nevertheless gives it one of these two
            # unique prefixes, depending on whether a certificate is present.
            if not payload.startswith(
                (b'{"certificate_payload_digest":', b'{"instance_payload_digest":')
            ):
                continue
            try:
                observation = InProcessSpiderSearchObservation.from_bytes(payload)
            except (TypeError, ValueError) as exc:
                raise SpiderEndToEndExperimentError(
                    "end-to-end state contains a malformed search observation"
                ) from exc
            single = self.configs_by_target.get(
                observation.instance_payload_digest
            )
            if single is None:
                _fail("end-to-end search observation names another frontier")
            _require_observation(single, observation)
            if observation.payload_digest != digest_value:
                _fail("end-to-end search observation bytes changed")
            if observation.instance_payload_digest in result:
                _fail("end-to-end state repeats a search target observation")
            result[observation.instance_payload_digest] = observation
        return result

    def _synthesis(
        self, resolved_observations: Mapping[str, bytes]
    ) -> SpiderPatternSynthesis:
        values: list[SpiderPatternSynthesis] = []
        for payload in resolved_observations.values():
            try:
                synthesis = SpiderPatternSynthesis.from_bytes(payload)
            except (TypeError, ValueError):
                continue
            values.append(synthesis)
        if len(values) != 1:
            _fail("end-to-end state must contain exactly one pattern synthesis")
        return values[0]

    def _fresh_source(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> SpiderSweepSource:
        observations = self._observations(resolved_observations)
        if set(observations) != {
            target.payload_digest for target in self.plan.targets
        }:
            _fail("end-to-end synthesis requires one observation per frontier target")
        artifact_map = {item.artifact_digest: item for item in state.artifacts}
        evidence: dict[str, SpiderFoundEvidenceMetadata] = {}
        for target_digest, observation in observations.items():
            if observation.status != SPIDER_SEARCH_FOUND:
                continue
            claim = self.claims_by_target[target_digest]
            edges = tuple(
                item
                for item in state.edges
                if item.kind == "tests"
                and item.parent_claim_digest == claim.claim_digest
                and not item.child_claim_digests
                and len(item.evidence_artifact_digests) == 1
            )
            if len(edges) != 1:
                _fail("end-to-end found observation lacks one checked tests edge")
            edge = edges[0]
            artifact = artifact_map.get(edge.evidence_artifact_digests[0])
            if (
                artifact is None
                or artifact.kind != GRACEFUL_LABELING_ARTIFACT_KIND
                or artifact.payload_digest
                != observation.certificate_payload_digest
            ):
                _fail("end-to-end found observation evidence binding changed")
            evidence[target_digest] = SpiderFoundEvidenceMetadata(
                artifact_digest=artifact.artifact_digest,
                certificate_payload_digest=artifact.payload_digest,
                edge_digest=edge.edge_digest,
            )
        report = build_spider_frontier_report(
            self.plan,
            root_question_digest=self.root_claim.claim_digest,
            target_claim_digests={
                key: value.claim_digest for key, value in self.claims_by_target.items()
            },
            observations=tuple(
                observations[target.payload_digest]
                for target in self.plan.ordered_targets
            ),
            found_evidence=evidence,
            stop_reason=ResearchStopReason.NO_ACTIONS,
        )
        return SpiderSweepSource.from_report(self.plan, report)

    def _synthesis_proposal(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, Any, SpiderSweepSource]:
        fresh = self._fresh_source(state, resolved_observations)
        composition = compose_spider_sweep_and_patterns(
            self.retained_sources, fresh
        )
        corpus_blob = ResearchOutputBlob.capture(
            CORPUS_MEDIA_TYPE, composition.corpus.payload
        )
        action = build_deterministic_stage_action(
            adapter_id=self.adapter_id,
            stage=SYNTHESIZE_PATTERNS,
            frontier_digest=state.frontier_digest,
            target_digest=corpus_blob.payload_digest,
            new_input_blobs=(corpus_blob,),
        )
        return action, composition, fresh

    def _lean_runtime(self) -> SpiderLeanRuntimeConfig:
        runtime = self.lean_runtime
        if type(runtime) is not SpiderLeanRuntimeConfig:
            _fail("end-to-end phase requires an absent Lean runtime")
        runtime.__post_init__()
        return runtime

    def _lean_observation(self, digest_value: str) -> LeanCheckObservation:
        try:
            observation = LeanCheckObservation.from_bytes(
                self.store.get(digest_value)
            )
        except (TypeError, ValueError) as exc:
            raise SpiderEndToEndExperimentError(
                "campaign cursor names a malformed Lean observation"
            ) from exc
        if observation.payload_digest != digest_value:
            _fail("campaign Lean observation digest changed")
        return observation

    def _codex_role_action(
        self,
        state: ResearchStateView,
        cursor: SpiderCampaignState,
        role: str,
    ) -> ProposedResearchAction:
        claim, statement = self._task_claim_and_statement(
            state, cursor.selected_task_claim_digest  # type: ignore[arg-type]
        )
        snapshot = self.config.repository_snapshot_digest
        common = {
            snapshot,
            statement.payload_digest,
            *cursor.role_payload_digests,
        }
        if role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}:
            # Give proof-producing roles the same immutable, prebuilt project
            # that the deterministic Lean boundary consumes.  The role works
            # on an extracted copy; the checker still resolves the original
            # digest independently after the model returns a candidate.
            common.add(self._lean_runtime().base_project_payload_digest)
            common.add(sha256_digest(FOUR_TWOS_AUDIT_SOURCE))
        source_path: str | None = None
        audit_path: str | None = None
        repair_round = 0

        if cursor.phase == CAMPAIGN_PHASE_EXPLORATION:
            common.update(
                {
                    cursor.architecture_payload_digest,
                    cursor.reconstruction_payload_digest,
                    cursor.falsification_payload_digest,
                }
            )
            if role == CODEX_ROLE_FALSIFIER:
                subject = cursor.role_payload_digests[-1]
            else:
                subject = statement.payload_digest
            if role == CODEX_ROLE_FORMALIZER:
                source_path = FOUR_TWOS_SOURCE_PATH
                audit_path = FOUR_TWOS_AUDIT_PATH
        elif cursor.phase == CAMPAIGN_PHASE_LEAN_CHECK:
            if role != CODEX_ROLE_SKEPTIC:
                _fail("Lean-pass cursor may only route to the skeptic")
            observation = self._lean_observation(
                cursor.lean_check_payload_digest  # type: ignore[arg-type]
            )
            common.update(
                {
                    cursor.lean_goal_payload_digest,
                    cursor.lean_source_payload_digest,
                    cursor.lean_check_payload_digest,
                    observation.stdout_digest,
                    observation.stderr_digest,
                }
            )
            subject = cursor.lean_source_payload_digest
        elif cursor.phase == CAMPAIGN_PHASE_REPAIR:
            if role != CODEX_ROLE_REPAIR:
                _fail("repair cursor may only route to the repair role")
            observation = self._lean_observation(
                cursor.lean_check_payload_digest  # type: ignore[arg-type]
            )
            common.update(
                {
                    cursor.lean_goal_payload_digest,
                    cursor.lean_source_payload_digest,
                    cursor.lean_check_payload_digest,
                    observation.stdout_digest,
                    observation.stderr_digest,
                }
            )
            subject = cursor.lean_check_payload_digest
            source_path = FOUR_TWOS_SOURCE_PATH
            audit_path = FOUR_TWOS_AUDIT_PATH
            repair_round = cursor.round
        else:
            _fail("Codex role was requested outside its campaign phase")

        contexts = tuple(sorted(item for item in common if item is not None))
        if subject is None or claim.claim_digest != cursor.selected_task_claim_digest:
            _fail("Codex role subject claim binding changed")
        return build_spider_codex_role_action(
            adapter_id=self.adapter_id,
            role=role,
            model=self.config.model,
            frontier_digest=state.frontier_digest,
            snapshot_payload_digest=snapshot,
            subject_payload_digest=subject,
            context_payload_digests=contexts,
            source_path=source_path,
            audit_path=audit_path,
            repair_round=repair_round,
        )

    @staticmethod
    def _cursor_blob(cursor: SpiderCampaignState) -> ResearchOutputBlob:
        return ResearchOutputBlob.capture(
            SPIDER_CAMPAIGN_STATE_MEDIA_TYPE, cursor.to_bytes()
        )

    def _delta(
        self,
        attempt: CheckedResearchAttempt,
        *,
        artifacts: tuple[Artifact, ...] = (),
        claims: tuple[Claim, ...] = (),
        edges: tuple[EvidenceEdge, ...] = (),
        assessments: tuple[ResearchAssessment, ...] = (),
        observations: tuple[str, ...] = (),
        new_blobs: tuple[ResearchOutputBlob, ...] = (),
    ) -> DerivedResearchDelta:
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        cursor_blobs = tuple(
            item
            for item in new_blobs
            if item.media_type == SPIDER_CAMPAIGN_STATE_MEDIA_TYPE
        )
        if len(cursor_blobs) != 1:
            _fail("every end-to-end transition must derive exactly one cursor")
        cursor_assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=self.root_claim.claim_digest,
            check_result_digest=check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=(cursor_blobs[0].payload_digest,),
            diagnostic=_CURSOR_ASSESSMENT_DIAGNOSTIC,
        ).with_digest()
        return DerivedResearchDelta(
            ResearchGraphDelta(
                action_digest=attempt.action.binding.action_digest,
                check_result_digest=check_digest,
                artifacts=_sorted_records(artifacts, "artifact_digest"),
                claims=_sorted_records(claims, "claim_digest"),
                edges=_sorted_records(edges, "edge_digest"),
                assessments=_sorted_records(
                    (*assessments, cursor_assessment), "assessment_digest"
                ),
                opaque_observation_digests=tuple(sorted(set(observations))),
            ).with_digest(),
            _sorted_blobs(new_blobs),
        )

    def _stopped_cursor(
        self,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        *,
        blocker: str,
        subjects: tuple[str, ...],
    ) -> SpiderCampaignState:
        return SpiderCampaignState(
            campaign_descriptor_digest=self.config.payload_digest,
            parent_state_digest=current.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=current.ordinal + 1,
            phase=CAMPAIGN_PHASE_STOPPED,
            round=current.round,
            outcome="stopped",
            blocker=blocker,
            subject_payload_digests=tuple(sorted(set(subjects))),
        )

    def _failed_stage_delta(
        self,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        *,
        blocker: str,
        subjects: tuple[str, ...],
        observations: tuple[str, ...] = (),
    ) -> DerivedResearchDelta:
        cursor = self._stopped_cursor(
            current, attempt, blocker=blocker, subjects=subjects
        )
        blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            observations=(*observations, blob.payload_digest),
            new_blobs=(blob,),
        )

    def _derive_search(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.phase != CAMPAIGN_PHASE_BOUNDED_SEARCH:
            _fail("end-to-end search action occurred outside the search phase")
        target_digest = self.targets_by_worker.get(
            attempt.action.binding.worker_identity_digest
        )
        ordinal = len(current.completed_target_payload_digests)
        if ordinal >= len(self.plan.ordered_targets):
            _fail("end-to-end search attempted beyond its frontier")
        target = self.plan.ordered_targets[ordinal]
        if target_digest != target.payload_digest:
            _fail("end-to-end search action violated the ordered frontier")
        single = self.configs_by_target[target_digest]
        expected = _rebind_search_action(
            single,
            state.frontier_digest,
            self.plan.payload_digest,
            adapter_id=self.adapter_id,
        )
        if not _same_action_route(attempt.action, expected):
            _fail("end-to-end search attempt differs from its exact proposal")
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            target_digest: single.instance.to_bytes(),
            self.plan.payload_digest: self.plan.to_bytes(),
        }:
            _fail("end-to-end search resolved inputs changed")

        check = attempt.check_result
        submission = attempt.submission
        if check is None or submission is None:
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="bounded-search-worker-failed",
                subjects=(target_digest,),
            )

        if check.verdict not in {
            ResearchCheckVerdict.VALID_CANDIDATE,
            ResearchCheckVerdict.INCONCLUSIVE,
        }:
            # Invalid bytes are checker facts, not a typed search observation.
            # Do not parse them in the adapter or leave an unreplayable open
            # decision behind.
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="bounded-search-check-invalid",
                subjects=(target_digest,),
            )

        try:
            observation = _submission_observation(submission)
            _require_observation(single, observation)
        except (TypeError, ValueError) as exc:
            raise SpiderEndToEndExperimentError(
                "checked search attempt lacks its exact typed observation"
            ) from exc
        observation_output = submission.outputs[0]
        artifacts: tuple[Artifact, ...] = ()
        edges: tuple[EvidenceEdge, ...] = ()
        assessments: tuple[ResearchAssessment, ...]
        claim = self.claims_by_target[target_digest]
        if check.verdict is ResearchCheckVerdict.INCONCLUSIVE:
            if (
                len(submission.outputs) != 1
                or check.checked_output_digests
                != (observation_output.payload_digest,)
                or observation.status
                not in {SPIDER_SEARCH_NODE_LIMIT, SPIDER_SEARCH_EXHAUSTED}
            ):
                _fail("end-to-end inconclusive search binding changed")
            assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=claim.claim_digest,
                check_result_digest=check.check_digest,
                kind=ResearchAssessmentKind.INCONCLUSIVE,
                evidence_artifact_digests=(),
                observation_payload_digests=(observation_output.payload_digest,),
                diagnostic=(
                    "Bounded DFS ended without positive evidence; no negative "
                    "mathematical conclusion is inferred."
                ),
            ).with_digest()
            assessments = (assessment,)
            outcome = "inconclusive"
            blocker = f"bounded-search-{observation.status}"
        else:
            if len(submission.outputs) != 2:
                _fail("end-to-end valid search lacks observation and certificate")
            certificate_output = submission.outputs[1]
            if (
                observation.status != SPIDER_SEARCH_FOUND
                or certificate_output.media_type != CERTIFICATE_MEDIA_TYPE
                or observation.certificate_payload_digest
                != certificate_output.payload_digest
                or check.checked_output_digests
                != tuple(
                    sorted(
                        (
                            observation_output.payload_digest,
                            certificate_output.payload_digest,
                        )
                    )
                )
            ):
                _fail("end-to-end valid search output binding changed")
            certificate = GracefulLabelingCertificate.from_bytes(
                certificate_output.payload
            )
            if not _certificate_is_valid(single.instance, certificate):
                _fail("end-to-end adapter refused an invalid search certificate")
            statement = self.statements_by_target[target_digest]
            evidence = Artifact(
                payload_digest=certificate_output.payload_digest,
                kind=GRACEFUL_LABELING_ARTIFACT_KIND,
                problem_version=self.plan.experiment_id,
                domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
                logical_scope=claim.logical_scope,
                producer_attempt=attempt.action.binding.action_digest,
                parent_artifact_digests=(statement.artifact_digest,),
                declared_trust_requirements={
                    "checker_capability": CHECKER_CAPABILITY,
                    "independent_checker_required": True,
                },
                provenance={
                    "action_digest": attempt.action.binding.action_digest,
                    "config_payload_digest": single.payload_digest,
                    "plan_payload_digest": self.plan.payload_digest,
                    "source": "end-to-end-in-process-dfs-double-checked",
                },
                media_type=CERTIFICATE_MEDIA_TYPE,
            ).with_digest()
            edge = EvidenceEdge(
                kind="tests",
                parent_claim_digest=claim.claim_digest,
                child_claim_digests=(),
                evidence_artifact_digests=(evidence.artifact_digest,),
            ).with_digest()
            assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=claim.claim_digest,
                check_result_digest=check.check_digest,
                kind=ResearchAssessmentKind.CHECKED_INSTANCE,
                evidence_artifact_digests=(evidence.artifact_digest,),
                observation_payload_digests=(observation_output.payload_digest,),
                diagnostic=(
                    "One exact-instance witness passed both retained verifiers; "
                    "no family result is inferred."
                ),
            ).with_digest()
            artifacts = (evidence,)
            edges = (edge,)
            assessments = (assessment,)
            outcome = "advanced"
            blocker = None

        completed = (
            *current.completed_target_payload_digests,
            target_digest,
        )
        observation_digests = (
            *current.observation_payload_digests,
            observation_output.payload_digest,
        )
        if len(completed) == len(self.plan.ordered_targets):
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_SYNTHESIS,
                round=0,
                outcome=outcome,
                blocker=blocker,
                source_payload_digests=tuple(
                    sorted(
                        {
                            *(item.report_payload_digest for item in self.retained_sources),
                            *observation_digests,
                        }
                    )
                ),
            )
        else:
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_BOUNDED_SEARCH,
                round=0,
                outcome=outcome,
                blocker=blocker,
                plan_payload_digest=self.plan.payload_digest,
                ordered_target_payload_digests=current.ordered_target_payload_digests,
                completed_target_payload_digests=completed,
                observation_payload_digests=observation_digests,
            )
        cursor_blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            artifacts=artifacts,
            edges=edges,
            assessments=assessments,
            observations=(observation_output.payload_digest, cursor_blob.payload_digest),
            new_blobs=(cursor_blob,),
        )


    def _derive_synthesis(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.phase != CAMPAIGN_PHASE_SYNTHESIS:
            _fail("pattern synthesis action occurred outside its phase")
        observations = {
            digest_value: self.store.get(digest_value)
            for digest_value in state.opaque_observation_digests
        }
        expected, composition, fresh = self._synthesis_proposal(
            state, observations
        )
        if not _same_action_route(attempt.action, expected):
            _fail("pattern synthesis attempt differs from its exact proposal")
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            composition.corpus.payload_digest: composition.corpus.payload
        }:
            _fail("pattern synthesis corpus input changed")
        check = attempt.check_result
        submission = attempt.submission
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or len(submission.outputs) != 1
            or submission.outputs[0].media_type != SYNTHESIS_MEDIA_TYPE
            or submission.outputs[0].payload != composition.synthesis.to_bytes()
            or check.checked_output_digests
            != (submission.outputs[0].payload_digest,)
        ):
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="pattern-synthesis-failed",
                subjects=(composition.corpus.payload_digest,),
            )
        synthesis_output = submission.outputs[0]
        cursor = SpiderCampaignState(
            campaign_descriptor_digest=self.config.payload_digest,
            parent_state_digest=current.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=current.ordinal + 1,
            phase=CAMPAIGN_PHASE_ARCHITECTURE,
            round=0,
            outcome="advanced",
            blocker=None,
            corpus_payload_digest=composition.corpus.payload_digest,
            synthesis_payload_digest=synthesis_output.payload_digest,
        )
        cursor_blob = self._cursor_blob(cursor)
        report_blob = ResearchOutputBlob.capture(
            FRESH_FRONTIER_REPORT_MEDIA_TYPE, fresh.report_payload
        )
        return self._delta(
            attempt,
            observations=(
                composition.corpus.payload_digest,
                fresh.report_payload_digest,
                synthesis_output.payload_digest,
                cursor_blob.payload_digest,
            ),
            new_blobs=(report_blob, cursor_blob),
        )

    def _derive_architecture(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.phase != CAMPAIGN_PHASE_ARCHITECTURE:
            _fail("proof architecture action occurred outside its phase")
        synthesis_payload = self.store.get(current.synthesis_payload_digest)  # type: ignore[arg-type]
        synthesis = SpiderPatternSynthesis.from_bytes(synthesis_payload)
        architecture = build_spider_proof_architecture(synthesis)
        expected = build_deterministic_stage_action(
            adapter_id=self.adapter_id,
            stage=MAP_PROOF_ARCHITECTURE,
            frontier_digest=state.frontier_digest,
            target_digest=synthesis.payload_digest,
        )
        if not _same_action_route(attempt.action, expected):
            _fail("proof architecture attempt differs from its exact proposal")
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            synthesis.payload_digest: synthesis.to_bytes()
        }:
            _fail("proof architecture synthesis input changed")
        check = attempt.check_result
        submission = attempt.submission
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or len(submission.outputs) != 1
            or submission.outputs[0].media_type != ARCHITECTURE_MEDIA_TYPE
            or submission.outputs[0].payload != architecture.to_bytes()
            or check.checked_output_digests
            != (submission.outputs[0].payload_digest,)
        ):
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="proof-architecture-failed",
                subjects=(synthesis.payload_digest,),
            )
        architecture_output = submission.outputs[0]
        selected = next(
            (
                item
                for item in architecture.tasks
                if item.task_id == architecture.selected_task_id
            ),
            None,
        )
        if selected is None or architecture.selected_task_id != FOUR_TWOS_TASK_ID:
            cursor = self._stopped_cursor(
                current,
                attempt,
                blocker="unsupported-selected-proof-task",
                subjects=(architecture_output.payload_digest,),
            )
        else:
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_RECONSTRUCTION,
                round=0,
                outcome="advanced",
                blocker=None,
                architecture_payload_digest=architecture_output.payload_digest,
                selected_task_claim_digest=selected.claim_digest,
            )
        cursor_blob = self._cursor_blob(cursor)
        available = {
            *(item.payload_digest for item in state.artifacts),
            *state.opaque_observation_digests,
            *(item.payload_digest for item in submission.outputs),
            *resolved_inputs,
        }
        architecture_blobs = tuple(
            item for item in architecture.blobs if item.payload_digest not in available
        )
        architecture_candidate_claims = tuple(
            sorted(
                item.claim_digest
                for item in architecture.initial_graph.claims
                if item.kind == "candidate_conjecture"
            )
        )
        architecture_links = (
            EvidenceEdge(
                kind="depends_on",
                parent_claim_digest=architecture.initial_graph.root_question_digest,
                child_claim_digests=architecture_candidate_claims,
                evidence_artifact_digests=(),
            ).with_digest(),
        )
        return self._delta(
            attempt,
            artifacts=architecture.initial_graph.artifacts,
            claims=architecture.initial_graph.claims,
            edges=(*architecture.initial_graph.edges, *architecture_links),
            observations=(architecture_output.payload_digest, cursor_blob.payload_digest),
            new_blobs=(*architecture_blobs, cursor_blob),
        )

    @staticmethod
    def _task_claim_and_statement(
        state: ResearchStateView, claim_digest: str
    ) -> tuple[Claim, Artifact]:
        claim = next(
            (item for item in state.claims if item.claim_digest == claim_digest),
            None,
        )
        if claim is None:
            _fail("selected FourTwos task claim is absent from state")
        statement = next(
            (
                item
                for item in state.artifacts
                if item.artifact_digest == claim.statement_artifact_digest
            ),
            None,
        )
        if statement is None:
            _fail("selected FourTwos task statement is absent from state")
        return claim, statement

    def _derive_reconstruction(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.phase != CAMPAIGN_PHASE_RECONSTRUCTION:
            _fail("FourTwos reconstruction action occurred outside its phase")
        all_observations = {
            digest_value: self.store.get(digest_value)
            for digest_value in state.opaque_observation_digests
        }
        synthesis = self._synthesis(all_observations)
        architecture = build_spider_proof_architecture(synthesis)
        reconstruction = build_four_twos_reconstruction(architecture)
        if (
            architecture.payload_digest != current.architecture_payload_digest
            or reconstruction.task_claim_digest
            != current.selected_task_claim_digest
        ):
            _fail("FourTwos reconstruction cursor binding changed")
        expected = build_deterministic_stage_action(
            adapter_id=self.adapter_id,
            stage=RECONSTRUCT_FOUR_TWOS,
            frontier_digest=state.frontier_digest,
            target_digest=synthesis.payload_digest,
            context_digests=(architecture.payload_digest,),
        )
        if not _same_action_route(attempt.action, expected):
            _fail("FourTwos reconstruction attempt differs from its exact proposal")
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            synthesis.payload_digest: synthesis.to_bytes(),
            architecture.payload_digest: architecture.to_bytes(),
        }:
            _fail("FourTwos reconstruction inputs changed")
        check = attempt.check_result
        submission = attempt.submission
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or len(submission.outputs) != 1
            or submission.outputs[0].media_type != RECONSTRUCTION_MEDIA_TYPE
            or submission.outputs[0].payload != reconstruction.to_bytes()
            or check.checked_output_digests
            != (submission.outputs[0].payload_digest,)
        ):
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="four-twos-reconstruction-failed",
                subjects=(architecture.payload_digest,),
            )
        output = submission.outputs[0]
        claim, statement = self._task_claim_and_statement(
            state, reconstruction.task_claim_digest
        )
        evidence = Artifact(
            payload_digest=output.payload_digest,
            kind=RECONSTRUCTION_ARTIFACT_KIND,
            problem_version=claim.problem_version,
            domain_pack_and_version=ARCHITECTURE_DOMAIN,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={
                "authority_effect": "none",
                "finite_reconstruction_only": True,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "architecture_payload_digest": architecture.payload_digest,
                "source": "deterministic-four-twos-reconstruction",
            },
            media_type=RECONSTRUCTION_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(evidence.artifact_digest,),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.EMPIRICALLY_SUPPORTED,
            evidence_artifact_digests=(evidence.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                "The literal FourTwos formula was reconstructed and checked on "
                "its declared finite rows; this is not a quantified proof."
            ),
        ).with_digest()
        cursor = SpiderCampaignState(
            campaign_descriptor_digest=self.config.payload_digest,
            parent_state_digest=current.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=current.ordinal + 1,
            phase=CAMPAIGN_PHASE_FALSIFICATION,
            round=0,
            outcome="advanced",
            blocker=None,
            architecture_payload_digest=architecture.payload_digest,
            reconstruction_payload_digest=output.payload_digest,
            selected_task_claim_digest=claim.claim_digest,
        )
        cursor_blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            artifacts=(evidence,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest, cursor_blob.payload_digest),
            new_blobs=(cursor_blob,),
        )

    def _derive_falsification(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.phase != CAMPAIGN_PHASE_FALSIFICATION:
            _fail("FourTwos falsification action occurred outside its phase")
        observations = {
            digest_value: self.store.get(digest_value)
            for digest_value in state.opaque_observation_digests
        }
        synthesis = self._synthesis(observations)
        architecture = build_spider_proof_architecture(synthesis)
        reconstruction = build_four_twos_reconstruction(architecture)
        falsification = build_four_twos_falsification(reconstruction)
        if (
            architecture.payload_digest != current.architecture_payload_digest
            or reconstruction.payload_digest
            != current.reconstruction_payload_digest
            or reconstruction.task_claim_digest
            != current.selected_task_claim_digest
        ):
            _fail("FourTwos falsification cursor binding changed")
        expected = build_deterministic_stage_action(
            adapter_id=self.adapter_id,
            stage=FALSIFY_FOUR_TWOS,
            frontier_digest=state.frontier_digest,
            target_digest=reconstruction.payload_digest,
            context_digests=(synthesis.payload_digest,),
        )
        if not _same_action_route(attempt.action, expected):
            _fail("FourTwos falsification attempt differs from its exact proposal")
        if not isinstance(resolved_inputs, Mapping) or dict(resolved_inputs) != {
            reconstruction.payload_digest: reconstruction.to_bytes(),
            synthesis.payload_digest: synthesis.to_bytes(),
        }:
            _fail("FourTwos falsification inputs changed")
        check = attempt.check_result
        submission = attempt.submission
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or len(submission.outputs) != 1
            or submission.outputs[0].media_type != FALSIFICATION_MEDIA_TYPE
            or submission.outputs[0].payload != falsification.to_bytes()
            or check.checked_output_digests
            != (submission.outputs[0].payload_digest,)
        ):
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="four-twos-falsification-failed",
                subjects=(reconstruction.payload_digest,),
            )
        output = submission.outputs[0]
        report = FourTwosFalsificationReport.from_bytes(output.payload)
        claim, _statement = self._task_claim_and_statement(
            state, reconstruction.task_claim_digest
        )
        reconstruction_artifact = next(
            (
                item
                for item in state.artifacts
                if item.kind == RECONSTRUCTION_ARTIFACT_KIND
                and item.payload_digest == reconstruction.payload_digest
            ),
            None,
        )
        if reconstruction_artifact is None:
            _fail("FourTwos falsification lacks its reconstruction artifact")
        evidence = Artifact(
            payload_digest=output.payload_digest,
            kind=FALSIFICATION_ARTIFACT_KIND,
            problem_version=claim.problem_version,
            domain_pack_and_version=ARCHITECTURE_DOMAIN,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(reconstruction_artifact.artifact_digest,),
            declared_trust_requirements={
                "authority_effect": "none",
                "finite_falsification_only": True,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "reconstruction_payload_digest": reconstruction.payload_digest,
                "source": "deterministic-four-twos-falsification",
            },
            media_type=FALSIFICATION_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(evidence.artifact_digest,),
        ).with_digest()
        assessment_kind = (
            ResearchAssessmentKind.REFUTED_BY_CHECKED_COUNTEREXAMPLE
            if report.counterexample_lengths
            else ResearchAssessmentKind.EMPIRICALLY_SUPPORTED
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=assessment_kind,
            evidence_artifact_digests=(evidence.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                "A checked finite counterexample was found."
                if report.counterexample_lengths
                else "The frozen finite challenge battery found no counterexample; "
                "this is not a quantified proof."
            ),
        ).with_digest()
        if report.counterexample_lengths:
            cursor = self._stopped_cursor(
                current,
                attempt,
                blocker="finite-counterexample-found",
                subjects=(output.payload_digest,),
            )
        elif self.config.terminal_stage == FALSIFICATION_TERMINAL_STAGE:
            cursor = self._stopped_cursor(
                current,
                attempt,
                blocker="configured-stage-boundary",
                subjects=(output.payload_digest,),
            )
        else:
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_EXPLORATION,
                round=0,
                outcome="advanced",
                blocker=None,
                architecture_payload_digest=architecture.payload_digest,
                reconstruction_payload_digest=reconstruction.payload_digest,
                falsification_payload_digest=output.payload_digest,
                selected_task_claim_digest=claim.claim_digest,
                role="constructor",
                role_payload_digests=(),
            )
        cursor_blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            artifacts=(evidence,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest, cursor_blob.payload_digest),
            new_blobs=(cursor_blob,),
        )

    @staticmethod
    def _codex_run_observation(
        attempt: CheckedResearchAttempt,
    ) -> tuple[ResearchOutputBlob, CodexRunObservation] | None:
        submission = attempt.submission
        if submission is None:
            return None
        matches = tuple(
            item
            for item in submission.outputs
            if item.media_type == CODEX_RUN_OBSERVATION_MEDIA_TYPE
        )
        if len(matches) != 1:
            return None
        try:
            observation = CodexRunObservation.from_bytes(matches[0].payload)
        except (TypeError, ValueError):
            return None
        return matches[0], observation

    @staticmethod
    def _codex_failure_is_retryable(
        attempt: CheckedResearchAttempt,
        observation: CodexRunObservation | None,
    ) -> bool:
        """Classify only transport/format failures for one bounded retry."""

        check = attempt.check_result
        if observation is not None:
            return (
                check is not None
                and check.verdict is ResearchCheckVerdict.INCONCLUSIVE
                and observation.submission_mode
                == "observation_only_worker_failure"
                and observation.status in _RETRYABLE_CODEX_WORKER_STATUSES
            )
        # An exception while entering the exact worker boundary has no worker
        # observation to parse.  The executor's closed diagnostic vocabulary
        # distinguishes that transport failure from retention, checker,
        # submission, and budget failures, all of which remain terminal.
        return (
            attempt.submission is None
            and check is None
            and attempt.telemetry.outcome == "failed"
            and attempt.telemetry.diagnostic.startswith("worker-boundary-failed:")
        )

    def _codex_retry_delta(
        self,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        *,
        role: str,
        subject: str,
        observation_digest: str | None,
    ) -> DerivedResearchDelta:
        """Retain one failed attempt and reopen its exact semantic role once."""

        blocker = _codex_retry_blocker(role)
        observations = (
            () if observation_digest is None else (observation_digest,)
        )
        if current.blocker == blocker:
            return self._failed_stage_delta(
                current,
                attempt,
                blocker=f"codex-{role}-failed",
                subjects=(subject,),
                observations=observations,
            )
        cursor = replace(
            current,
            parent_state_digest=current.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=current.ordinal + 1,
            outcome="inconclusive",
            blocker=blocker,
        )
        blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            observations=(*observations, blob.payload_digest),
            new_blobs=(blob,),
        )

    def _codex_artifact(
        self,
        *,
        output: ResearchOutputBlob,
        attempt: CheckedResearchAttempt,
        claim: Claim,
        statement: Artifact,
        role: str,
    ) -> Artifact:
        return Artifact(
            payload_digest=output.payload_digest,
            kind=CODEX_RESEARCH_ARTIFACT_KIND,
            problem_version=claim.problem_version,
            domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={
                "authority_effect": "none",
                "mathematical_truth_checked": False,
                "schema_only": True,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "model": self.config.model,
                "prompt_profile": SPIDER_CODEX_PROMPT_PROFILE,
                "role": role,
                "source": "isolated-codex-role-output",
            },
            media_type=output.media_type,
        ).with_digest()

    def _derive_codex_role(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        try:
            task = SpiderCodexRoleTask.from_bytes(
                resolved_inputs[attempt.action.envelope.target_digest]
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SpiderEndToEndExperimentError(
                "Codex attempt target is not its canonical role task"
            ) from exc
        expected = self._codex_role_action(state, current, task.role)
        if not _same_action_route(attempt.action, expected):
            _fail("Codex role attempt differs from its exact proposal")
        required = {
            attempt.action.envelope.target_digest,
            *attempt.action.envelope.context_digests,
        }
        if (
            not isinstance(resolved_inputs, Mapping)
            or set(resolved_inputs) != required
            or any(
                payload != self.store.get(digest_value)
                for digest_value, payload in resolved_inputs.items()
                if digest_value != task.payload_digest
            )
            or resolved_inputs.get(task.payload_digest) != task.to_bytes()
        ):
            _fail("Codex role resolved inputs changed")

        check = attempt.check_result
        submission = attempt.submission
        observation_binding = self._codex_run_observation(attempt)
        observation_output = (
            None if observation_binding is None else observation_binding[0]
        )
        observation = (
            None if observation_binding is None else observation_binding[1]
        )
        observation_digest = (
            None if observation_output is None else observation_output.payload_digest
        )
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
        ):
            if self._codex_failure_is_retryable(attempt, observation):
                return self._codex_retry_delta(
                    current,
                    attempt,
                    role=task.role,
                    subject=task.payload_digest,
                    observation_digest=observation_digest,
                )
            return self._failed_stage_delta(
                current,
                attempt,
                blocker=f"codex-{task.role}-failed",
                subjects=(task.payload_digest,),
                observations=(
                    () if observation_digest is None else (observation_digest,)
                ),
            )
        if (
            observation_output is None
            or submission.outputs[-1] != observation_output
            or check.checked_output_digests
            != tuple(sorted(item.payload_digest for item in submission.outputs))
        ):
            _fail("valid Codex role check differs from its bound outputs")
        assert observation_digest is not None
        semantic_outputs = submission.outputs[:-1]
        claim, statement = self._task_claim_and_statement(
            state, current.selected_task_claim_digest  # type: ignore[arg-type]
        )
        artifacts = tuple(
            self._codex_artifact(
                output=output,
                attempt=attempt,
                claim=claim,
                statement=statement,
                role=task.role,
            )
            for output in semantic_outputs
        )
        role_payloads = tuple(
            dict.fromkeys(
                (
                    *current.role_payload_digests,
                    *(item.payload_digest for item in semantic_outputs),
                )
            )
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=(observation_digest,),
            diagnostic=(
                f"The {task.role} output passed its byte/provenance contract only; "
                "no mathematical truth was inferred."
            ),
        ).with_digest()

        new_blobs: list[ResearchOutputBlob] = []
        extra_artifacts: list[Artifact] = []
        if task.role == CODEX_ROLE_CONSTRUCTOR:
            if current.phase != CAMPAIGN_PHASE_EXPLORATION or len(role_payloads) != 1:
                _fail("constructor transition has another role history")
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_EXPLORATION,
                round=0,
                outcome="advanced",
                blocker=None,
                architecture_payload_digest=current.architecture_payload_digest,
                reconstruction_payload_digest=current.reconstruction_payload_digest,
                falsification_payload_digest=current.falsification_payload_digest,
                selected_task_claim_digest=claim.claim_digest,
                role=CODEX_ROLE_FALSIFIER,
                role_payload_digests=role_payloads,
            )
        elif task.role == CODEX_ROLE_FALSIFIER:
            if current.phase != CAMPAIGN_PHASE_EXPLORATION or len(role_payloads) != 2:
                _fail("falsifier transition has another role history")
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_EXPLORATION,
                round=0,
                outcome="advanced",
                blocker=None,
                architecture_payload_digest=current.architecture_payload_digest,
                reconstruction_payload_digest=current.reconstruction_payload_digest,
                falsification_payload_digest=current.falsification_payload_digest,
                selected_task_claim_digest=claim.claim_digest,
                role=CODEX_ROLE_FALSIFIER,
                role_payload_digests=role_payloads,
            )
        elif task.role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}:
            if len(semantic_outputs) != 1:
                _fail("formalizer or repair did not return exactly one candidate")
            by_media = {item.media_type: item for item in semantic_outputs}
            if set(by_media) != {LEAN_CANDIDATE_MEDIA_TYPE}:
                _fail("formalizer or repair candidate media role changed")
            source_archive = build_lean_source_archive(
                {
                    FOUR_TWOS_SOURCE_PATH: by_media[
                        LEAN_CANDIDATE_MEDIA_TYPE
                    ].payload,
                    FOUR_TWOS_AUDIT_PATH: FOUR_TWOS_AUDIT_SOURCE,
                }
            )
            source_blob = ResearchOutputBlob.capture(
                LEAN_SOURCE_ARCHIVE_MEDIA_TYPE, source_archive
            )
            runtime = self._lean_runtime()
            goal = LeanGoal(
                task_claim_digest=claim.claim_digest,
                module_name=FOUR_TWOS_MODULE_NAME,
                audit_module_name=FOUR_TWOS_AUDIT_MODULE_NAME,
                theorem_name=FOUR_TWOS_THEOREM_NAME,
                expected_rendered_type=FOUR_TWOS_EXPECTED_RENDERED_TYPE,
                source_path=FOUR_TWOS_SOURCE_PATH,
                audit_path=FOUR_TWOS_AUDIT_PATH,
                base_project_payload_digest=runtime.base_project_payload_digest,
                source_payload_digest=source_blob.payload_digest,
                toolchain_digest=runtime.toolchain_digest,
                command=runtime.command,
                command_digest=runtime.command_digest,
                allowed_axioms=runtime.allowed_axioms,
            )
            goal_blob = ResearchOutputBlob.capture(LEAN_GOAL_MEDIA_TYPE, goal.to_bytes())
            source_artifact = Artifact(
                payload_digest=source_blob.payload_digest,
                kind=LEAN_SOURCE_ARCHIVE_ARTIFACT_KIND,
                problem_version=claim.problem_version,
                domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
                logical_scope=claim.logical_scope,
                producer_attempt=attempt.action.binding.action_digest,
                parent_artifact_digests=tuple(
                    sorted(item.artifact_digest for item in artifacts)
                ),
                declared_trust_requirements={
                    "authority_effect": "none",
                    "kernel_check_required": True,
                    "schema_only_inputs": True,
                },
                provenance={
                    "action_digest": attempt.action.binding.action_digest,
                    "repair_round": task.repair_round,
                    "role": task.role,
                    "audit_source": "deterministic-exact-surface",
                    "source": "canonical-candidate-plus-trusted-audit-archive",
                },
                media_type=LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
            ).with_digest()
            extra_artifacts.append(source_artifact)
            new_blobs.extend((source_blob, goal_blob))
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_FORMALIZATION,
                round=task.repair_round,
                outcome="advanced",
                blocker=None,
                selected_task_claim_digest=claim.claim_digest,
                lean_goal_payload_digest=goal.payload_digest,
                lean_source_payload_digest=source_blob.payload_digest,
                role_payload_digests=role_payloads,
            )
        elif task.role == CODEX_ROLE_SKEPTIC:
            if current.phase != CAMPAIGN_PHASE_LEAN_CHECK or len(semantic_outputs) != 1:
                _fail("skeptic transition occurred outside a checked Lean result")
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_AUDIT,
                round=current.round,
                outcome="advanced",
                blocker=None,
                selected_task_claim_digest=claim.claim_digest,
                lean_goal_payload_digest=current.lean_goal_payload_digest,
                lean_source_payload_digest=current.lean_source_payload_digest,
                lean_check_payload_digest=current.lean_check_payload_digest,
                review_payload_digest=semantic_outputs[0].payload_digest,
                role_payload_digests=role_payloads,
            )
        else:  # pragma: no cover - the task schema has a closed role enum
            _fail("unsupported Codex role transition")

        cursor_blob = self._cursor_blob(cursor)
        new_blobs.append(cursor_blob)
        return self._delta(
            attempt,
            artifacts=(*artifacts, *extra_artifacts),
            assessments=(assessment,),
            observations=(
                observation_digest,
                *(item.payload_digest for item in new_blobs),
            ),
            new_blobs=tuple(new_blobs),
        )

    def _derive_lean_check(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.phase != CAMPAIGN_PHASE_FORMALIZATION:
            _fail("Lean check action occurred outside the formalization phase")
        goal = LeanGoal.from_bytes(
            self.store.get(current.lean_goal_payload_digest)  # type: ignore[arg-type]
        )
        expected = build_lean_check_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            goal=goal,
            max_wall_time_ms=self._lean_runtime().max_wall_time_ms,
            max_peak_memory_bytes=self._lean_runtime().max_peak_memory_bytes,
        )
        if not _same_action_route(attempt.action, expected):
            _fail("Lean check attempt differs from its exact proposal")
        required = {
            goal.payload_digest,
            goal.base_project_payload_digest,
            goal.source_payload_digest,
        }
        if (
            not isinstance(resolved_inputs, Mapping)
            or set(resolved_inputs) != required
            or any(
                payload != self.store.get(digest_value)
                for digest_value, payload in resolved_inputs.items()
            )
        ):
            _fail("Lean check resolved inputs changed")
        check = attempt.check_result
        submission = attempt.submission
        if self._lean_failure_is_retryable(attempt, resolved_inputs):
            assert submission is not None
            return self._lean_retry_delta(
                current,
                attempt,
                goal=goal,
                observations=tuple(
                    item.payload_digest for item in submission.outputs
                ),
            )
        if (
            check is None
            or submission is None
            or check.verdict is ResearchCheckVerdict.INVALID_CANDIDATE
        ):
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="lean-check-invalid",
                subjects=(goal.payload_digest,),
            )
        if tuple(item.media_type for item in submission.outputs) != (
            LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
            LEAN_STDOUT_MEDIA_TYPE,
            LEAN_STDERR_MEDIA_TYPE,
        ):
            _fail("checked Lean submission output shape changed")
        observation_output = submission.outputs[0]
        observation = LeanCheckObservation.from_bytes(observation_output.payload)
        observation.require_for(goal)
        if check.checked_output_digests != tuple(
            sorted({item.payload_digest for item in submission.outputs})
        ):
            _fail("Lean check result differs from its exact outputs")
        observation_digests = tuple(
            sorted({item.payload_digest for item in submission.outputs})
        )
        claim, _statement = self._task_claim_and_statement(
            state, current.selected_task_claim_digest  # type: ignore[arg-type]
        )

        if check.verdict is ResearchCheckVerdict.VALID_CANDIDATE:
            if observation.result != "pass":
                _fail("valid Lean check did not report an exact pass")
            source_artifact = next(
                (
                    item
                    for item in state.artifacts
                    if item.kind == LEAN_SOURCE_ARCHIVE_ARTIFACT_KIND
                    and item.payload_digest == goal.source_payload_digest
                ),
                None,
            )
            if source_artifact is None:
                _fail("Lean check lacks its source archive artifact")
            evidence = Artifact(
                payload_digest=observation_output.payload_digest,
                kind=LEAN_CHECK_ARTIFACT_KIND,
                problem_version=claim.problem_version,
                domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
                logical_scope=claim.logical_scope,
                producer_attempt=attempt.action.binding.action_digest,
                parent_artifact_digests=(source_artifact.artifact_digest,),
                declared_trust_requirements={
                    "authority_effect": "none",
                    "final_audit_required": True,
                    "kernel_replay_checked": True,
                },
                provenance={
                    "action_digest": attempt.action.binding.action_digest,
                    "goal_payload_digest": goal.payload_digest,
                    "source": "deterministic-lean-double-replay",
                },
                media_type=LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
            ).with_digest()
            assessment = ResearchAssessment(
                action_digest=attempt.action.binding.action_digest,
                subject_claim_digest=claim.claim_digest,
                check_result_digest=check.check_digest,
                kind=ResearchAssessmentKind.INCONCLUSIVE,
                evidence_artifact_digests=(),
                observation_payload_digests=observation_digests,
                diagnostic=(
                    "The exact quantified Lean target passed deterministic replay; "
                    "the research result still awaits skeptic and final audit."
                ),
            ).with_digest()
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_LEAN_CHECK,
                round=current.round,
                outcome="advanced",
                blocker=None,
                selected_task_claim_digest=claim.claim_digest,
                lean_goal_payload_digest=goal.payload_digest,
                lean_source_payload_digest=goal.source_payload_digest,
                lean_check_payload_digest=observation.payload_digest,
                role_payload_digests=current.role_payload_digests,
            )
            cursor_blob = self._cursor_blob(cursor)
            return self._delta(
                attempt,
                artifacts=(evidence,),
                assessments=(assessment,),
                observations=(*observation_digests, cursor_blob.payload_digest),
                new_blobs=(cursor_blob,),
            )

        if check.verdict is not ResearchCheckVerdict.INCONCLUSIVE:
            _fail("Lean check verdict is unsupported")
        if observation.result == "pass":
            _fail("inconclusive Lean check unexpectedly satisfies the exact goal")
        if current.round >= self.config.max_repair_rounds:
            cursor = self._stopped_cursor(
                current,
                attempt,
                blocker="lean-repair-rounds-exhausted",
                subjects=(observation.payload_digest,),
            )
        else:
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_REPAIR,
                round=current.round + 1,
                outcome="inconclusive",
                blocker=f"lean-{observation.result.replace('_', '-')}",
                selected_task_claim_digest=claim.claim_digest,
                lean_goal_payload_digest=goal.payload_digest,
                lean_source_payload_digest=goal.source_payload_digest,
                lean_check_payload_digest=observation.payload_digest,
                role_payload_digests=current.role_payload_digests,
            )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            evidence_artifact_digests=(),
            observation_payload_digests=observation_digests,
            diagnostic=(
                f"Lean reported {observation.result}; no theorem result was inferred."
            ),
        ).with_digest()
        cursor_blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            assessments=(assessment,),
            observations=(*observation_digests, cursor_blob.payload_digest),
            new_blobs=(cursor_blob,),
        )

    @staticmethod
    def _lean_failure_is_retryable(
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> bool:
        """Accept only the checker-bound, exact Lean thread crash signature."""

        check = attempt.check_result
        submission = attempt.submission
        if (
            check is None
            or submission is None
        ):
            return False
        checked = tuple(
            sorted({item.payload_digest for item in submission.outputs})
        )
        checker_classified = (
            check.verdict is ResearchCheckVerdict.INCONCLUSIVE
            and check.reason_codes == (LEAN_TRANSIENT_PROCESS_FAILURE_REASON,)
            and check.checked_output_digests == checked
        )
        replay_rejected = (
            check.verdict is ResearchCheckVerdict.INVALID_CANDIDATE
            and check.reason_codes == ("lean-output-invalid",)
            and not check.checked_output_digests
        )
        if not (checker_classified or replay_rejected):
            return False
        return is_exact_transient_lean_submission(
            attempt.action.envelope,
            submission,
            resolved_inputs,
        )

    def _lean_retry_delta(
        self,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        *,
        goal: LeanGoal,
        observations: tuple[str, ...],
    ) -> DerivedResearchDelta:
        """Charge and retain one transient Lean failure, then retry once."""

        if current.blocker == _LEAN_TRANSIENT_RETRY_BLOCKER:
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="lean-transient-process-failed",
                subjects=(goal.payload_digest,),
                observations=observations,
            )
        cursor = replace(
            current,
            parent_state_digest=current.payload_digest,
            transition_action_digest=attempt.action.binding.action_digest,
            ordinal=current.ordinal + 1,
            outcome="inconclusive",
            blocker=_LEAN_TRANSIENT_RETRY_BLOCKER,
        )
        blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            observations=(*observations, blob.payload_digest),
            new_blobs=(blob,),
        )

    def _derive_final_audit(
        self,
        state: ResearchStateView,
        current: SpiderCampaignState,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        if current.phase != CAMPAIGN_PHASE_AUDIT:
            _fail("final audit action occurred outside the audit phase")
        goal = LeanGoal.from_bytes(
            self.store.get(current.lean_goal_payload_digest)  # type: ignore[arg-type]
        )
        observation = self._lean_observation(
            current.lean_check_payload_digest  # type: ignore[arg-type]
        )
        expected = build_four_twos_audit_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            goal=goal,
            observation=observation,
            source_archive_payload_digest=(
                current.lean_source_payload_digest  # type: ignore[arg-type]
            ),
            skeptic_review_payload_digest=(
                current.review_payload_digest  # type: ignore[arg-type]
            ),
        )
        if not _same_action_route(attempt.action, expected):
            _fail("final audit attempt differs from its exact proposal")
        required = {
            attempt.action.envelope.target_digest,
            *attempt.action.envelope.context_digests,
        }
        if (
            not isinstance(resolved_inputs, Mapping)
            or set(resolved_inputs) != required
            or any(
                payload != (
                    expected.new_input_blobs[0].payload
                    if digest_value == expected.new_input_blobs[0].payload_digest
                    else self.store.get(digest_value)
                )
                for digest_value, payload in resolved_inputs.items()
            )
        ):
            _fail("final audit resolved inputs changed")
        check = attempt.check_result
        submission = attempt.submission
        if (
            check is None
            or submission is None
            or check.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or len(submission.outputs) != 1
            or submission.outputs[0].media_type != FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE
            or check.checked_output_digests
            != (submission.outputs[0].payload_digest,)
        ):
            return self._failed_stage_delta(
                current,
                attempt,
                blocker="four-twos-final-audit-failed",
                subjects=(goal.payload_digest,),
            )
        output = submission.outputs[0]
        report = FourTwosFinalAuditReport.from_bytes(output.payload)
        claim, _statement = self._task_claim_and_statement(
            state, current.selected_task_claim_digest  # type: ignore[arg-type]
        )
        lean_artifact = next(
            (
                item
                for item in state.artifacts
                if item.kind == LEAN_CHECK_ARTIFACT_KIND
                and item.payload_digest == observation.payload_digest
            ),
            None,
        )
        if lean_artifact is None:
            _fail("final audit lacks its exact Lean-check artifact")
        evidence = Artifact(
            payload_digest=output.payload_digest,
            kind=FINAL_AUDIT_ARTIFACT_KIND,
            problem_version=claim.problem_version,
            domain_pack_and_version=claim.logical_scope.domain_pack_and_version,
            logical_scope=claim.logical_scope,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=(lean_artifact.artifact_digest,),
            declared_trust_requirements={
                "authority_effect": "none",
                "certification_required": True,
                "ready_for_certification": report.ready_for_certification,
            },
            provenance={
                "action_digest": attempt.action.binding.action_digest,
                "audit_request_payload_digest": report.audit_request_payload_digest,
                "source": "deterministic-four-twos-final-audit",
            },
            media_type=FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE,
        ).with_digest()
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(
                (evidence.artifact_digest,)
                if report.ready_for_certification
                else ()
            ),
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=check.check_digest,
            kind=(
                ResearchAssessmentKind.READY_FOR_CERTIFICATION
                if report.ready_for_certification
                else ResearchAssessmentKind.INCONCLUSIVE
            ),
            evidence_artifact_digests=(evidence.artifact_digest,),
            observation_payload_digests=(output.payload_digest,),
            diagnostic=(
                "Exact Lean replay and the final authority-inert audit passed; "
                "a separate certification operation is still required."
                if report.ready_for_certification
                else "The deterministic final audit retained an unresolved blocker."
            ),
        ).with_digest()
        if report.ready_for_certification:
            cursor = SpiderCampaignState(
                campaign_descriptor_digest=self.config.payload_digest,
                parent_state_digest=current.payload_digest,
                transition_action_digest=attempt.action.binding.action_digest,
                ordinal=current.ordinal + 1,
                phase=CAMPAIGN_PHASE_COMPLETE,
                round=current.round,
                outcome="succeeded",
                blocker=None,
                selected_task_claim_digest=claim.claim_digest,
                lean_goal_payload_digest=goal.payload_digest,
                lean_source_payload_digest=goal.source_payload_digest,
                audit_payload_digest=output.payload_digest,
            )
        else:
            cursor = self._stopped_cursor(
                current,
                attempt,
                blocker="four-twos-final-audit-not-ready",
                subjects=(output.payload_digest,),
            )
        cursor_blob = self._cursor_blob(cursor)
        return self._delta(
            attempt,
            artifacts=(evidence,),
            edges=(edge,),
            assessments=(assessment,),
            observations=(output.payload_digest, cursor_blob.payload_digest),
            new_blobs=(cursor_blob,),
        )



@dataclass(frozen=True, slots=True)
class PreparedSpiderEndToEndExperiment:
    """Result-free seed, adapter, and deterministic component registry."""

    config: SpiderEndToEndExperimentConfig
    plan: SpiderFrontierPlan
    spec: ResearchCampaignSpec
    initial_graph: ResearchInitialGraph
    adapter: SpiderEndToEndAdapter
    registry: ResearchComponentRegistry
    static_routes: Mapping[str, str]

    def __post_init__(self) -> None:
        if type(self.config) is not SpiderEndToEndExperimentConfig:
            _fail("prepared end-to-end config has wrong type")
        if type(self.plan) is not SpiderFrontierPlan:
            _fail("prepared end-to-end plan has wrong type")
        if type(self.spec) is not ResearchCampaignSpec:
            _fail("prepared end-to-end spec has wrong type")
        if type(self.initial_graph) is not ResearchInitialGraph:
            _fail("prepared end-to-end initial graph has wrong type")
        if type(self.adapter) is not SpiderEndToEndAdapter:
            _fail("prepared end-to-end adapter has wrong type")
        if type(self.registry) is not ResearchComponentRegistry:
            _fail("prepared end-to-end registry has wrong type")
        if (
            not isinstance(self.static_routes, Mapping)
            or not self.static_routes
            or any(
                _digest(worker, "prepared static worker") != worker
                or _digest(checker, "prepared static checker") != checker
                for worker, checker in self.static_routes.items()
            )
        ):
            _fail("prepared end-to-end static routes are malformed")


def deterministic_front_half_backend_manifest_digest(
    plan: SpiderFrontierPlan,
) -> str:
    """Bind every deterministic worker/checker used through falsification."""

    if type(plan) is not SpiderFrontierPlan:
        _fail("front-half backend manifest requires an exact plan")
    plan.__post_init__()
    search = []
    for target in plan.targets:
        single = plan.config_for(target)
        search.append(
            {
                "checker_identity_digest": single.checker_identity_digest(
                    plan.payload_digest
                ),
                "target_payload_digest": target.payload_digest,
                "worker_identity_digest": single.worker_identity_digest(
                    plan.payload_digest
                ),
            }
        )
    stages = [
        {
            "checker_identity_digest": deterministic_stage_checker_identity(stage),
            "stage": stage,
            "worker_identity_digest": deterministic_stage_worker_identity(stage),
        }
        for stage in (
            SYNTHESIZE_PATTERNS,
            MAP_PROOF_ARCHITECTURE,
            RECONSTRUCT_FOUR_TWOS,
            FALSIFY_FOUR_TWOS,
        )
    ]
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_id": END_TO_END_ADAPTER_ID,
                "plan_payload_digest": plan.payload_digest,
                "profile": "proofgraph.spiders.research.deterministic-front-half-backends/1",
                "search": search,
                "stages": stages,
            }
        )
    )


def deterministic_full_backend_manifest_digest(
    plan: SpiderFrontierPlan,
    *,
    model: str,
    lean_runtime: SpiderLeanRuntimeConfig,
    codex_boundary_profile: str,
) -> str:
    """Bind every static backend plus the dynamic model/Lean boundary profile."""

    if type(plan) is not SpiderFrontierPlan:
        _fail("full backend manifest requires an exact plan")
    plan.__post_init__()
    if type(model) is not str or _MODEL.fullmatch(model) is None:
        _fail("full backend manifest model is invalid")
    if type(lean_runtime) is not SpiderLeanRuntimeConfig:
        _fail("full backend manifest requires an exact Lean runtime")
    lean_runtime.__post_init__()
    if (
        type(codex_boundary_profile) is not str
        or not codex_boundary_profile
        or len(codex_boundary_profile.encode("utf-8")) > 256
        or "\x00" in codex_boundary_profile
    ):
        _fail("full backend Codex boundary profile is invalid")
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_id": END_TO_END_ADAPTER_ID,
                "audit": {
                    "checker_identity_digest": (
                        deterministic_four_twos_audit_checker_identity()
                    ),
                    "worker_identity_digest": (
                        deterministic_four_twos_audit_worker_identity()
                    ),
                },
                "codex": {
                    "boundary_profile": codex_boundary_profile,
                    "checker_identity_digests": {
                        role: spider_codex_checker_identity(role)
                        for role in (
                            CODEX_ROLE_CONSTRUCTOR,
                            CODEX_ROLE_FALSIFIER,
                            CODEX_ROLE_FORMALIZER,
                            CODEX_ROLE_REPAIR,
                            CODEX_ROLE_SKEPTIC,
                        )
                    },
                    "model": model,
                    "prompt_profile": SPIDER_CODEX_PROMPT_PROFILE,
                    "worker_profile": SPIDER_CODEX_WORKER_PROFILE,
                },
                "front_half_manifest_digest": (
                    deterministic_front_half_backend_manifest_digest(plan)
                ),
                "lean": {
                    "checker_identity_digest": deterministic_lean_checker_identity(),
                    "runtime_payload_digest": lean_runtime.payload_digest,
                    "worker_identity_digest": deterministic_lean_worker_identity(),
                },
                "plan_payload_digest": plan.payload_digest,
                "profile": "proofgraph.spiders.research.full-backend-manifest/1",
            }
        )
    )


def prepare_spider_end_to_end_experiment(
    repository_root: str | Path,
    store: ContentAddressedStore,
    config: SpiderEndToEndExperimentConfig,
    plan: SpiderFrontierPlan,
    *,
    lean_runtime: SpiderLeanRuntimeConfig | None = None,
    codex_boundary_profile: str | None = None,
) -> PreparedSpiderEndToEndExperiment:
    """Persist a result-free seed and assemble deterministic front-half routes."""

    if not isinstance(store, ContentAddressedStore):
        _fail("end-to-end preparation requires a content-addressed store")
    if type(config) is not SpiderEndToEndExperimentConfig:
        _fail("end-to-end preparation config has wrong type")
    if type(plan) is not SpiderFrontierPlan:
        _fail("end-to-end preparation plan has wrong type")
    config.__post_init__()
    plan.__post_init__()
    if (
        plan.payload_digest != config.plan_payload_digest
        or plan.experiment_id != config.experiment_id
        or plan.classification != config.classification
    ):
        _fail("end-to-end preparation config and plan differ")
    if len(plan.targets) > MAX_END_TO_END_FRONTIER_TARGETS:
        _fail(
            "end-to-end frontier exceeds the proven cursor/output envelope; "
            f"at most {MAX_END_TO_END_FRONTIER_TARGETS} targets are supported"
        )
    if config.terminal_stage == FALSIFICATION_TERMINAL_STAGE:
        if lean_runtime is not None or codex_boundary_profile is not None:
            _fail("staged end-to-end preparation received full backend inputs")
        if (
            config.backend_manifest_digest
            != deterministic_front_half_backend_manifest_digest(plan)
        ):
            _fail("staged end-to-end backend manifest differs from its exact routes")
    else:
        if (
            type(lean_runtime) is not SpiderLeanRuntimeConfig
            or type(codex_boundary_profile) is not str
        ):
            _fail("full end-to-end preparation requires exact backend inputs")
        if config.backend_manifest_digest != deterministic_full_backend_manifest_digest(
            plan,
            model=config.model,
            lean_runtime=lean_runtime,
            codex_boundary_profile=codex_boundary_profile,
        ):
            _fail("full end-to-end backend manifest differs from its exact routes")
        # These are immutable campaign inputs, never ambient filesystem paths.
        store.get(config.repository_snapshot_digest)
        store.get(lean_runtime.base_project_payload_digest)

    retained_manifest_digest = CANONICAL_RETAINED_SOURCE_MANIFEST.payload_digest
    if store.contains(retained_manifest_digest):
        # Once the canonical inventory marker exists, immutable CAS bytes are
        # the only accepted reopen source.  In particular, a missing or
        # damaged retained child must fail closed rather than being silently
        # replaced from a mutable checkout.
        retained_sources = load_retained_spider_sources_from_store(store)
    else:
        # The repository is consulted exactly once to bootstrap the fixed
        # retained inventory into a new campaign store.
        retained_sources = load_retained_spider_sources(repository_root)
    root_blob, root_statement, root_claim = _root_question(config)
    statements_by_target: dict[str, Artifact] = {}
    claims_by_target: dict[str, Claim] = {}
    statement_blobs: list[ResearchOutputBlob] = [root_blob]
    for target in plan.targets:
        single = plan.config_for(target)
        statement_blob, statement, claim = _seed_question(single)
        statements_by_target[target.payload_digest] = statement
        claims_by_target[target.payload_digest] = claim
        statement_blobs.append(statement_blob)
        store.put(target.to_bytes(), expected_id=target.payload_digest)

    genesis = SpiderCampaignState(
        campaign_descriptor_digest=config.payload_digest,
        ordinal=0,
        phase=CAMPAIGN_PHASE_BOUNDED_SEARCH,
        round=0,
        outcome="pending",
        blocker=None,
        plan_payload_digest=plan.payload_digest,
        ordered_target_payload_digests=tuple(
            target.payload_digest for target in plan.ordered_targets
        ),
        completed_target_payload_digests=(),
        observation_payload_digests=(),
    )
    genesis_cursor_artifact = _campaign_cursor_artifact(
        genesis,
        config=config,
        root_claim=root_claim,
        producer_attempt=sha256_digest(
            _CURSOR_SEED_PREFIX + config.payload_digest.encode("ascii")
        ),
        parent_artifact_digest=None,
    )
    control_blobs = (
        ResearchOutputBlob.capture(END_TO_END_CONFIG_MEDIA_TYPE, config.to_bytes()),
        ResearchOutputBlob.capture(
            "application/vnd.proofgraph.spider-frontier-plan+json",
            plan.to_bytes(),
        ),
        ResearchOutputBlob.capture(
            "application/vnd.proofgraph.spider-retained-source-manifest+json",
            CANONICAL_RETAINED_SOURCE_MANIFEST.to_bytes(),
        ),
        ResearchOutputBlob.capture(
            SPIDER_CAMPAIGN_STATE_MEDIA_TYPE, genesis.to_bytes()
        ),
        *(
            ()
            if lean_runtime is None
            else (
                ResearchOutputBlob.capture(
                    SPIDER_LEAN_RUNTIME_MEDIA_TYPE, lean_runtime.to_bytes()
                ),
                ResearchOutputBlob.capture(
                    _DETERMINISTIC_LEAN_AUDIT_SOURCE_MEDIA_TYPE,
                    FOUR_TWOS_AUDIT_SOURCE,
                ),
            )
        ),
    )
    retained_blobs: list[ResearchOutputBlob] = []
    for source in retained_sources:
        retained_blobs.extend(
            (
                ResearchOutputBlob.capture(
                    "application/vnd.proofgraph.spider-frontier-plan+json",
                    source.plan.to_bytes(),
                ),
                ResearchOutputBlob.capture(
                    FRESH_FRONTIER_REPORT_MEDIA_TYPE, source.report_payload
                ),
            )
        )
    for blob in _sorted_blobs(
        [*statement_blobs, *control_blobs, *retained_blobs]
    ):
        store.put(blob.payload, expected_id=blob.payload_digest)

    adapter = SpiderEndToEndAdapter(
        config,
        plan,
        retained_sources,
        store,
        root_statement=root_statement,
        root_claim=root_claim,
        genesis_cursor_artifact=genesis_cursor_artifact,
        statements_by_target=statements_by_target,
        claims_by_target=claims_by_target,
        lean_runtime=lean_runtime,
    )
    opaque = tuple(
        sorted(
            {
                *(blob.payload_digest for blob in control_blobs),
                *(blob.payload_digest for blob in retained_blobs),
                *(
                    ()
                    if lean_runtime is None
                    else (
                        config.repository_snapshot_digest,
                        lean_runtime.base_project_payload_digest,
                    )
                ),
            }
        )
    )
    initial_graph = ResearchInitialGraph(
        root_question_digest=root_claim.claim_digest,
        artifacts=adapter.seed_artifacts,
        claims=adapter.seed_claims,
        edges=(
            EvidenceEdge(
                kind="depends_on",
                parent_claim_digest=root_claim.claim_digest,
                child_claim_digests=tuple(
                    sorted(
                        item.claim_digest
                        for item in claims_by_target.values()
                    )
                ),
                evidence_artifact_digests=(),
            ).with_digest(),
        ),
        assessments=(),
        opaque_observation_digests=opaque,
    ).with_digest()
    # The complete adapter reserves enough room for search, deterministic
    # transforms, four base model roles, Lean checks, bounded repair rounds,
    # one separately journaled retry for every possible Codex occurrence, and
    # one separately journaled transient-process retry per possible Lean check.
    codex_retry_allowance = MAX_CODEX_RETRIES_PER_ROLE_OCCURRENCE * (
        4 + config.max_repair_rounds
    )
    lean_retry_allowance = MAX_LEAN_TRANSIENT_RETRIES_PER_CHECK * (
        1 + config.max_repair_rounds
    )
    max_steps = (
        len(plan.targets)
        + 12
        + 2 * config.max_repair_rounds
        + codex_retry_allowance
        + lean_retry_allowance
    )
    spec = ResearchCampaignSpec(
        root_question_digest=root_claim.claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=END_TO_END_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=max_steps,
            max_failures=min(
                max_steps,
                len(plan.targets)
                + 16
                + codex_retry_allowance
                + lean_retry_allowance,
            ),
            # External Codex telemetry may honestly lack a peak-memory sample;
            # such nodes are charged their full one-hour wall reservation.
            # Reserve the complete role/repair portfolio rather than sealing a
            # healthy run after its third model boundary.
            max_wall_time_ms=24 * 60 * 60 * 1000,
            max_total_output_bytes=64 * 1024 * 1024,
        ),
    ).with_digest()

    workers: dict[str, Any] = {}
    checkers: dict[str, Any] = {}
    static_routes: dict[str, str] = {}
    for target in plan.targets:
        single = plan.config_for(target)
        workers[single.worker_identity_digest(plan.payload_digest)] = (
            InProcessSingleSpiderWorker(
                single, store, plan_payload_digest=plan.payload_digest
            )
        )
        checkers[single.checker_identity_digest(plan.payload_digest)] = (
            SingleSpiderChecker(single, plan_payload_digest=plan.payload_digest)
        )
        static_routes[
            single.worker_identity_digest(plan.payload_digest)
        ] = single.checker_identity_digest(plan.payload_digest)
    for stage in (
        SYNTHESIZE_PATTERNS,
        MAP_PROOF_ARCHITECTURE,
        RECONSTRUCT_FOUR_TWOS,
        FALSIFY_FOUR_TWOS,
    ):
        workers[deterministic_stage_worker_identity(stage)] = (
            DeterministicSpiderStageWorker(stage, store)
        )
        checkers[deterministic_stage_checker_identity(stage)] = (
            DeterministicSpiderStageChecker(stage)
        )
        static_routes[
            deterministic_stage_worker_identity(stage)
        ] = deterministic_stage_checker_identity(stage)
    if config.terminal_stage == FULL_TERMINAL_STAGE:
        workers[deterministic_four_twos_audit_worker_identity()] = (
            DeterministicFourTwosAuditWorker(store)
        )
        checkers[deterministic_four_twos_audit_checker_identity()] = (
            DeterministicFourTwosAuditChecker()
        )
        static_routes[deterministic_four_twos_audit_worker_identity()] = (
            deterministic_four_twos_audit_checker_identity()
        )
    registry = ResearchComponentRegistry(workers=workers, checkers=checkers)
    return PreparedSpiderEndToEndExperiment(
        config, plan, spec, initial_graph, adapter, registry, static_routes
    )


__all__ = [
    "END_TO_END_ADAPTER_ID",
    "END_TO_END_CONFIG_MEDIA_TYPE",
    "END_TO_END_CONFIG_TYPE",
    "FALSIFICATION_TERMINAL_STAGE",
    "FULL_TERMINAL_STAGE",
    "KNOWLEDGE_CONTROLLED",
    "MAX_CODEX_RETRIES_PER_ROLE_OCCURRENCE",
    "MAX_END_TO_END_FRONTIER_TARGETS",
    "MAX_LEAN_TRANSIENT_RETRIES_PER_CHECK",
    "SYSTEMS_REHEARSAL",
    "PreparedSpiderEndToEndExperiment",
    "SpiderEndToEndAdapter",
    "SpiderEndToEndExperimentConfig",
    "SpiderEndToEndExperimentError",
    "deterministic_full_backend_manifest_digest",
    "deterministic_front_half_backend_manifest_digest",
    "prepare_spider_end_to_end_experiment",
]
