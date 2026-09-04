"""Target-complete archive/reopen gate for one theorem-scale Total Coloring wave.

The generic distributed archive is deliberately target agnostic.  This module
adds one authority-inert, digest-addressed bridge from the public launch
bootstrap to the theorem-scale report and its retained launch/process
evidence.  Reopen reconstructs the exact target slots on disposable storage,
replays the restored journal and broker, validates every reported output and
causal dependency, and (only after a successful passed A/B wave) exposes the
canonical next-wave resolution.

Nothing in this module grants mathematical authority.  In particular, a
checked finite corpus, a structurally valid model record, and a passed
promotion gate remain research evidence rather than a theorem.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import tempfile
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.distributed_archive import (
    CampaignArchiveManifest,
    CampaignArchiveReopenReport,
    GitRepositoryIdentity,
    create_campaign_archive,
    restore_campaign_archive,
    verify_campaign_archive,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.journal import ResearchJournal, ResearchStopReason
from proofgraph_research.live_readiness_canary import LIVE_READINESS_MAX_REPORT_BYTES
from proofgraph_research.single_vm_launch import PinnedSingleVMLaunchManifest
from proofgraph_research.single_vm_processes import (
    MAX_PINNED_PROCESS_GENERATIONS,
    PINNED_PROCESS_ROLES,
)
from proofgraph_spider_research.end_to_end_live import SpiderLiveCodexBoundaryManifest

from .archive import (
    MAX_TOTAL_COLORING_PROCESS_LIFECYCLE_BYTES,
    MAX_TOTAL_COLORING_PROCESS_PLAN_BYTES,
    _owner_directory_entries,
    _read_regular,
    _read_owner_regular,
    _sqlite_online_backup,
    _validate_process_lifecycle,
    _validate_process_plan,
)
from .campaign import (
    TOTAL_COLORING_CANDIDATE_ACTION_KIND,
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
    TOTAL_COLORING_HANDOFF_ACTION_KIND,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
)
from .independent import verify_total_coloring_independent
from .live_launch_permit import (
    TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES,
    TotalColoringLiveLaunchPermit,
    parse_total_coloring_live_readiness_report,
)
from .predicates import verify_total_coloring
from .research import (
    TotalColoringPartialColoringProjection,
    TotalColoringRecoloringHandoff,
    verify_total_coloring_local_extension,
    verify_total_coloring_local_extension_independent,
    verify_total_coloring_partial_coloring_projection,
    verify_total_coloring_partial_coloring_projection_independent,
)
from .theorem import (
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaTask,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
    build_total_coloring_lemma_task,
    build_total_coloring_skeptic_task,
)
from .theorem_scale_corpus import (
    TotalColoringTheoremScaleCorpusManifest,
    build_total_coloring_theorem_scale_corpus,
)
from .theorem_scale_distributed import (
    BOOTSTRAP_FILENAME as THEOREM_SCALE_WAVE_BOOTSTRAP_FILENAME,
    MAX_READINESS_RECORDS as MAX_THEOREM_SCALE_READINESS_RECORDS,
    PERMIT_DIRECTORY as THEOREM_SCALE_LIVE_PERMIT_DIRECTORY,
    PRIOR_REPORT_FILENAME as THEOREM_SCALE_PRIOR_REPORT_FILENAME,
    READINESS_DIRECTORY as THEOREM_SCALE_LIVE_READINESS_DIRECTORY,
    REPORT_FILENAME as THEOREM_SCALE_WAVE_REPORT_FILENAME,
    THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON,
    THEOREM_SCALE_VERIFICATION_PROFILE,
    VERIFICATION_DIRECTORY as THEOREM_SCALE_VERIFICATION_DIRECTORY,
)
from .theorem_scale_local import PreparedTotalColoringLocalExtensionCampaign
from .theorem_scale_plan import (
    WAVE_A,
    WAVE_B,
    WAVE_C,
    TotalColoringTheoremScalePlan,
    TotalColoringWaveResolution,
    build_total_coloring_theorem_scale_plan,
    evaluate_total_coloring_promotion,
    resolve_total_coloring_wave,
    verify_total_coloring_wave_runner_payload,
)
from .theorem_scale_runner import (
    MAX_THEOREM_SCALE_REPORT_BYTES,
    PreparedTotalColoringTheoremScaleWave,
    TotalColoringTheoremScaleWaveReport,
    prepare_total_coloring_theorem_scale_wave,
)
from .theorem_scale_review import (
    MAX_TOTAL_COLORING_WAVE_C_REVIEW_BYTES,
    TOTAL_COLORING_WAVE_C_REVIEW_FILENAME,
    TotalColoringWaveCHumanReview,
    verify_total_coloring_wave_c_human_review,
)
from .synthesis import (
    SYNTHESIS_CRITIC1_STAGE,
    SYNTHESIS_CRITIC2_STAGE,
    SYNTHESIS_PROPOSAL_STAGE,
    SYNTHESIS_REVISION_STAGE,
    SYNTHESIS_STAGES,
    TOTAL_COLORING_SYNTHESIS_CRITIC1_ACTION_KIND,
    TOTAL_COLORING_SYNTHESIS_CRITIC2_ACTION_KIND,
    TOTAL_COLORING_SYNTHESIS_PROPOSAL_ACTION_KIND,
    TOTAL_COLORING_SYNTHESIS_REVISION_ACTION_KIND,
    TotalColoringSynthesisCampaignAdapter,
    TotalColoringSynthesisCritique,
    TotalColoringSynthesisProposal,
    TotalColoringSynthesisRevision,
    TotalColoringSynthesisStageTask,
    build_total_coloring_synthesis_stage_task,
    total_coloring_synthesis_output_media_type,
)


THEOREM_SCALE_ARCHIVE_INDEX_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleWaveArchiveIndex@1"
)
THEOREM_SCALE_ARCHIVE_INDEX_RECORD_KIND: Final[str] = (
    "TotalColoringTheoremScaleWaveArchiveIndex"
)
THEOREM_SCALE_ARCHIVE_REPLAY_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleWaveArchiveReplay@1"
)
MAX_THEOREM_SCALE_BOOTSTRAP_BYTES: Final[int] = 16 * 1024 * 1024
MAX_THEOREM_SCALE_ARCHIVE_INDEX_BYTES: Final[int] = 128 * 1024
MAX_THEOREM_SCALE_TARGET_BYTES: Final[int] = 2 * 1024 * 1024
_MAX_PARTIAL_WALL_OVERRUN_MS: Final[int] = 7 * 24 * 60 * 60 * 1000
_PROCESS_GENERATION = re.compile(r"\Ageneration-([0-9]{4})\Z")
_EXPECTED_COUNTS: Final[dict[str, int]] = {WAVE_A: 12, WAVE_B: 3, WAVE_C: 1}
_NEXT_WAVE: Final[dict[str, str | None]] = {
    WAVE_A: WAVE_B,
    WAVE_B: WAVE_C,
    WAVE_C: None,
}
_BOOTSTRAP_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleWaveBootstrap@1"
)
_BOOTSTRAP_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authority_effect",
        "campaign_index",
        "fixture",
        "mathematical_authority",
        "maximum_active_leases",
        "maximum_model_actions",
        "model",
        "model_boundary_manifest_digest",
        "prior_model_actions",
        "profile",
        "route_descriptors",
        "runner_payload_digest",
        "schema_version",
        "theorem_scale_plan_digest",
        "wall_time_ms",
        "wave_id",
        "wave_resolution_digest",
        "worker_capability_partition",
        "worker_count",
    }
)


class TotalColoringTheoremScaleArchiveError(RuntimeError):
    """A theorem-scale archive is incomplete, cross-wired, or unreplayable."""


def _fail(message: str) -> None:
    raise TotalColoringTheoremScaleArchiveError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            f"{label} is not a canonical digest"
        ) from exc


def _exact_dict(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        _fail(f"{label} has inexact fields")
    return value


def _canonical_object(payload: bytes, maximum: int, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        _fail(f"{label} is empty or exceeds its byte cap")
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            f"{label} is not canonical JSON"
        ) from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        _fail(f"{label} is not canonical JSON")
    return value


def _cas_get(
    store: FilesystemContentAddressedStore,
    digest_value: str,
    label: str,
    *,
    maximum: int | None = None,
) -> bytes:
    digest = _digest(digest_value, label)
    try:
        payload = store.get(digest)
    except (KeyError, OSError, TypeError, ValueError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            f"archive-linked {label} is absent from ordinary CAS"
        ) from exc
    if sha256_digest(payload) != digest or (
        maximum is not None and len(payload) > maximum
    ):
        _fail(f"archive-linked {label} bytes changed or exceed their cap")
    return payload


@dataclass(frozen=True, slots=True, kw_only=True)
class TotalColoringTheoremScaleWaveArchiveIndex:
    """Discoverable, authority-inert digest bridge for one exact wave."""

    bootstrap_manifest_digest: str
    theorem_scale_plan_digest: str
    wave_resolution_digest: str
    wave_id: str
    target_snapshot_digest: str
    model_boundary_manifest_digest: str
    wave_a_corpus_manifest_digest: str | None
    prior_wave_report_digest: str | None
    wave_c_human_review_digest: str | None
    terminal_report_digest: str
    next_wave_resolution_digest: str | None
    live_launch_permit_digest: str
    live_readiness_report_digest: str
    process_generation: int
    process_command_plan_digest: str
    process_lifecycle_digest: str
    process_verification_digests: tuple[tuple[str, str], ...]
    campaign_digests: tuple[str, ...]
    profile: str = THEOREM_SCALE_ARCHIVE_INDEX_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    closure_created: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "bootstrap_manifest_digest",
            "campaign_digests",
            "closure_created",
            "live_launch_permit_digest",
            "live_readiness_report_digest",
            "mathematical_authority",
            "model_boundary_manifest_digest",
            "next_wave_resolution_digest",
            "process_command_plan_digest",
            "process_generation",
            "process_lifecycle_digest",
            "process_verification_digests",
            "prior_wave_report_digest",
            "profile",
            "schema_version",
            "target_snapshot_digest",
            "terminal_report_digest",
            "theorem_scale_plan_digest",
            "wave_a_corpus_manifest_digest",
            "wave_c_human_review_digest",
            "wave_id",
            "wave_resolution_digest",
        }
    )

    def __post_init__(self) -> None:
        if (
            self.profile != THEOREM_SCALE_ARCHIVE_INDEX_PROFILE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
            or self.closure_created is not False
            or self.wave_id not in _EXPECTED_COUNTS
        ):
            _fail("theorem-scale archive index authority/profile constants changed")
        for value, label in (
            (self.bootstrap_manifest_digest, "archive bootstrap"),
            (self.theorem_scale_plan_digest, "archive plan"),
            (self.wave_resolution_digest, "archive resolution"),
            (self.target_snapshot_digest, "archive target"),
            (self.model_boundary_manifest_digest, "archive model boundary"),
            (self.terminal_report_digest, "archive report"),
            (self.live_launch_permit_digest, "archive permit"),
            (self.live_readiness_report_digest, "archive readiness"),
            (self.process_command_plan_digest, "archive process plan"),
            (self.process_lifecycle_digest, "archive process lifecycle"),
        ):
            _digest(value, label)
        if self.wave_a_corpus_manifest_digest is not None:
            _digest(self.wave_a_corpus_manifest_digest, "archive Wave A corpus")
        if self.prior_wave_report_digest is not None:
            _digest(self.prior_wave_report_digest, "archive prior wave report")
        if self.wave_c_human_review_digest is not None:
            _digest(self.wave_c_human_review_digest, "archive Wave C human review")
        if self.next_wave_resolution_digest is not None:
            _digest(self.next_wave_resolution_digest, "archive next resolution")
        if (self.wave_a_corpus_manifest_digest is not None) != (
            self.wave_id == WAVE_A
        ):
            _fail("archive corpus identity does not match its wave")
        if (self.prior_wave_report_digest is None) != (self.wave_id == WAVE_A):
            _fail("archive prior-report identity does not match its wave")
        if self.wave_id != WAVE_C and self.wave_c_human_review_digest is not None:
            _fail("only Wave C archive may bind a human review")
        if self.wave_id == WAVE_C and self.next_wave_resolution_digest is not None:
            _fail("Wave C archive cannot name a next resolution")
        expected_count = _EXPECTED_COUNTS[self.wave_id]
        if (
            type(self.process_generation) is not int
            or not 1 <= self.process_generation <= MAX_PINNED_PROCESS_GENERATIONS
            or type(self.campaign_digests) is not tuple
            or len(self.campaign_digests) != expected_count
            or self.campaign_digests
            != tuple(sorted(set(self.campaign_digests)))
            or type(self.process_verification_digests) is not tuple
            or tuple(role for role, _digest_value in self.process_verification_digests)
            != tuple(sorted(PINNED_PROCESS_ROLES))
        ):
            _fail("archive process generation or campaign inventory is invalid")
        for value in self.campaign_digests:
            _digest(value, "archive campaign")
        for role, digest_value in self.process_verification_digests:
            if type(role) is not str:
                _fail("archive process verification role is malformed")
            _digest(digest_value, "archive process verification")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "bootstrap_manifest_digest": self.bootstrap_manifest_digest,
            "campaign_digests": list(self.campaign_digests),
            "closure_created": self.closure_created,
            "live_launch_permit_digest": self.live_launch_permit_digest,
            "live_readiness_report_digest": self.live_readiness_report_digest,
            "mathematical_authority": self.mathematical_authority,
            "model_boundary_manifest_digest": self.model_boundary_manifest_digest,
            "next_wave_resolution_digest": self.next_wave_resolution_digest,
            "process_command_plan_digest": self.process_command_plan_digest,
            "process_generation": self.process_generation,
            "process_lifecycle_digest": self.process_lifecycle_digest,
            "process_verification_digests": [
                {"payload_digest": digest_value, "role": role}
                for role, digest_value in self.process_verification_digests
            ],
            "prior_wave_report_digest": self.prior_wave_report_digest,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "target_snapshot_digest": self.target_snapshot_digest,
            "terminal_report_digest": self.terminal_report_digest,
            "theorem_scale_plan_digest": self.theorem_scale_plan_digest,
            "wave_a_corpus_manifest_digest": self.wave_a_corpus_manifest_digest,
            "wave_c_human_review_digest": self.wave_c_human_review_digest,
            "wave_id": self.wave_id,
            "wave_resolution_digest": self.wave_resolution_digest,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_THEOREM_SCALE_ARCHIVE_INDEX_BYTES:
            _fail("theorem-scale archive index exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(
        cls, payload: bytes
    ) -> "TotalColoringTheoremScaleWaveArchiveIndex":
        raw = _exact_dict(
            _canonical_object(
                payload,
                MAX_THEOREM_SCALE_ARCHIVE_INDEX_BYTES,
                "theorem-scale archive index",
            ),
            cls._FIELDS,
            "theorem-scale archive index",
        )
        campaigns = raw["campaign_digests"]
        verifications = raw["process_verification_digests"]
        if type(campaigns) is not list or type(verifications) is not list:
            _fail("theorem-scale archive campaign inventory is malformed")
        verification_rows = []
        for value in verifications:
            row = _exact_dict(
                value,
                frozenset({"payload_digest", "role"}),
                "theorem-scale process verification row",
            )
            verification_rows.append((row["role"], row["payload_digest"]))
        result = cls(
            bootstrap_manifest_digest=raw["bootstrap_manifest_digest"],
            theorem_scale_plan_digest=raw["theorem_scale_plan_digest"],
            wave_resolution_digest=raw["wave_resolution_digest"],
            wave_id=raw["wave_id"],
            target_snapshot_digest=raw["target_snapshot_digest"],
            model_boundary_manifest_digest=raw["model_boundary_manifest_digest"],
            wave_a_corpus_manifest_digest=raw[
                "wave_a_corpus_manifest_digest"
            ],
            prior_wave_report_digest=raw["prior_wave_report_digest"],
            wave_c_human_review_digest=raw["wave_c_human_review_digest"],
            terminal_report_digest=raw["terminal_report_digest"],
            next_wave_resolution_digest=raw["next_wave_resolution_digest"],
            live_launch_permit_digest=raw["live_launch_permit_digest"],
            live_readiness_report_digest=raw["live_readiness_report_digest"],
            process_generation=raw["process_generation"],
            process_command_plan_digest=raw["process_command_plan_digest"],
            process_lifecycle_digest=raw["process_lifecycle_digest"],
            process_verification_digests=tuple(verification_rows),
            campaign_digests=tuple(campaigns),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            mathematical_authority=raw["mathematical_authority"],
            closure_created=raw["closure_created"],
        )
        if result.to_bytes() != payload:
            _fail("theorem-scale archive index changed during parse")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class TotalColoringTheoremScaleCampaignReplay:
    campaign_id: str
    campaign_digest: str
    terminal_digest: str | None
    stop_reason: str | None
    final_frontier_digest: str
    completed_steps: int
    failed_steps: int
    action_kinds: tuple[str, ...]
    outputs: tuple[tuple[str, str, str], ...]

    def __post_init__(self) -> None:
        if type(self.campaign_id) is not str or not self.campaign_id:
            _fail("replayed theorem-scale campaign ID is empty")
        _digest(self.campaign_digest, "replayed campaign")
        _digest(self.final_frontier_digest, "replayed frontier")
        if self.terminal_digest is not None:
            _digest(self.terminal_digest, "replayed terminal")
        if (self.stop_reason is not None) != (self.terminal_digest is not None):
            _fail("replayed campaign terminal/stop-reason presence differs")
        if self.stop_reason is not None and (
            type(self.stop_reason) is not str or not self.stop_reason
        ):
            _fail("replayed campaign stop reason is malformed")
        if (
            type(self.completed_steps) is not int
            or self.completed_steps < 0
            or type(self.failed_steps) is not int
            or not 0 <= self.failed_steps <= self.completed_steps
            or type(self.action_kinds) is not tuple
            or any(type(item) is not str or not item for item in self.action_kinds)
            or type(self.outputs) is not tuple
        ):
            _fail("replayed theorem-scale campaign accounting is malformed")
        for role, media_type, digest_value in self.outputs:
            if not role or not media_type:
                _fail("replayed theorem-scale output role/media is empty")
            _digest(digest_value, "replayed theorem-scale output")


@dataclass(frozen=True, slots=True, kw_only=True)
class TotalColoringTheoremScaleWaveArchiveReplay:
    archive_manifest_digest: str
    archive_index_digest: str
    bootstrap_manifest_digest: str
    theorem_scale_plan_digest: str
    wave_resolution_digest: str
    terminal_report_digest: str
    wave_id: str
    outcome: str
    promotion_passed: bool
    effective_promotion_passed: bool
    aggregate_model_actions: int
    prior_wave_report_digest: str | None
    wave_c_human_review_digest: str | None
    next_wave_resolution_digest: str | None
    live_launch_permit_digest: str
    live_readiness_report_digest: str
    process_generation: int
    process_command_plan_digest: str
    process_lifecycle_digest: str
    process_verification_digests: tuple[tuple[str, str], ...]
    campaigns: tuple[TotalColoringTheoremScaleCampaignReplay, ...]
    output_index: tuple[tuple[str, str, str, str], ...]
    broker_integrity_passed: bool = True
    profile: str = THEOREM_SCALE_ARCHIVE_REPLAY_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    closure_created: bool = False

    def __post_init__(self) -> None:
        if (
            self.profile != THEOREM_SCALE_ARCHIVE_REPLAY_PROFILE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
            or self.closure_created is not False
            or self.broker_integrity_passed is not True
            or self.wave_id not in _EXPECTED_COUNTS
            or self.outcome not in {"success", "partial"}
            or type(self.promotion_passed) is not bool
            or type(self.effective_promotion_passed) is not bool
            or type(self.aggregate_model_actions) is not int
            or self.aggregate_model_actions < 0
        ):
            _fail("theorem-scale archive replay constants changed")
        for value, label in (
            (self.archive_manifest_digest, "replayed archive manifest"),
            (self.archive_index_digest, "replayed archive index"),
            (self.bootstrap_manifest_digest, "replayed bootstrap"),
            (self.theorem_scale_plan_digest, "replayed plan"),
            (self.wave_resolution_digest, "replayed resolution"),
            (self.terminal_report_digest, "replayed report"),
            (self.live_launch_permit_digest, "replayed permit"),
            (self.live_readiness_report_digest, "replayed readiness"),
            (self.process_command_plan_digest, "replayed process plan"),
            (self.process_lifecycle_digest, "replayed lifecycle"),
        ):
            _digest(value, label)
        if tuple(role for role, _value in self.process_verification_digests) != tuple(
            sorted(PINNED_PROCESS_ROLES)
        ):
            _fail("replayed process verification inventory changed")
        for _role, digest_value in self.process_verification_digests:
            _digest(digest_value, "replayed process verification")
        if self.next_wave_resolution_digest is not None:
            _digest(self.next_wave_resolution_digest, "replayed next resolution")
        if self.prior_wave_report_digest is not None:
            _digest(self.prior_wave_report_digest, "replayed prior report")
        if (self.prior_wave_report_digest is None) != (self.wave_id == WAVE_A):
            _fail("replayed prior-report identity differs from its wave")
        if self.wave_c_human_review_digest is not None:
            _digest(self.wave_c_human_review_digest, "replayed Wave C human review")
        if self.wave_id != WAVE_C:
            if (
                self.wave_c_human_review_digest is not None
                or self.effective_promotion_passed != self.promotion_passed
            ):
                _fail("non-Wave-C effective promotion or review changed")
        elif (
            self.promotion_passed is not False
            or (
                self.wave_c_human_review_digest is None
                and self.effective_promotion_passed is not False
            )
        ):
            _fail("Wave C base/effective promotion changed before human review")
        if len(self.campaigns) != _EXPECTED_COUNTS[self.wave_id]:
            _fail("replayed theorem-scale campaign count changed")
        for campaign in self.campaigns:
            campaign.__post_init__()
        if tuple(item.campaign_id for item in self.campaigns) != tuple(
            sorted(item.campaign_id for item in self.campaigns)
        ):
            _fail("replayed theorem-scale campaigns are not ID-sorted")


@dataclass(frozen=True, slots=True, kw_only=True)
class CreatedTotalColoringTheoremScaleWaveArchive:
    manifest: CampaignArchiveManifest
    index: TotalColoringTheoremScaleWaveArchiveIndex
    generic_reopen: CampaignArchiveReopenReport
    target_replay: TotalColoringTheoremScaleWaveArchiveReplay


@dataclass(frozen=True, slots=True)
class _LinkedWave:
    launch: PinnedSingleVMLaunchManifest
    bootstrap_payload: bytes
    bootstrap: dict[str, Any]
    plan_payload: bytes
    plan: TotalColoringTheoremScalePlan
    resolution_payload: bytes
    resolution: TotalColoringWaveResolution
    runner_payload: bytes
    boundary_payload: bytes
    boundary: SpiderLiveCodexBoundaryManifest
    target_payload: bytes
    corpus: TotalColoringTheoremScaleCorpusManifest | None
    prior_report_payload: bytes | None
    prior_report: TotalColoringTheoremScaleWaveReport | None
    campaign_index: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class _LaunchEvidence:
    permit_payload: bytes
    readiness_payload: bytes
    process_generation: int
    command_plan_payload: bytes
    lifecycle_payload: bytes
    verification_payloads: tuple[tuple[str, bytes], ...]


@dataclass(frozen=True, slots=True)
class _ReplayFacts:
    campaigns: tuple[TotalColoringTheoremScaleCampaignReplay, ...]
    output_index: tuple[tuple[str, str, str, str], ...]
    next_resolution: TotalColoringWaveResolution | None


def _parse_bootstrap(payload: bytes) -> tuple[dict[str, Any], tuple[tuple[str, str], ...]]:
    raw = _exact_dict(
        _canonical_object(
            payload, MAX_THEOREM_SCALE_BOOTSTRAP_BYTES, "theorem-scale bootstrap"
        ),
        _BOOTSTRAP_FIELDS,
        "theorem-scale bootstrap",
    )
    if (
        raw["profile"] != _BOOTSTRAP_PROFILE
        or raw["schema_version"] != 1
        or raw["authority_effect"] != "none"
        or raw["mathematical_authority"] is not False
        or raw["fixture"] is not False
        or raw["wave_id"] not in _EXPECTED_COUNTS
        or type(raw["model"]) is not str
        or not raw["model"]
        or raw["worker_count"] != 4
    ):
        _fail("theorem-scale bootstrap constants are not a live wave")
    for key in (
        "theorem_scale_plan_digest",
        "wave_resolution_digest",
        "runner_payload_digest",
        "model_boundary_manifest_digest",
    ):
        _digest(raw[key], f"bootstrap {key}")
    rows = raw["campaign_index"]
    if type(rows) is not list:
        _fail("theorem-scale bootstrap campaign index is malformed")
    parsed: list[tuple[str, str]] = []
    for value in rows:
        row = _exact_dict(
            value,
            frozenset({"campaign_digest", "campaign_id"}),
            "theorem-scale bootstrap campaign row",
        )
        if type(row["campaign_id"]) is not str or not row["campaign_id"]:
            _fail("theorem-scale bootstrap campaign ID is empty")
        parsed.append(
            (_digest(row["campaign_digest"], "bootstrap campaign"), row["campaign_id"])
        )
    result = tuple(parsed)
    if (
        len(result) != _EXPECTED_COUNTS[raw["wave_id"]]
        or result != tuple(sorted(set(result)))
    ):
        _fail("theorem-scale bootstrap campaign inventory changed")
    return raw, result


def _load_linked_wave(
    launch: PinnedSingleVMLaunchManifest,
    store: FilesystemContentAddressedStore,
    *,
    prior_report_payload: bytes | None = None,
    prior_report_digest: str | None = None,
) -> _LinkedWave:
    if prior_report_payload is not None and prior_report_digest is not None:
        _fail("prior wave report was selected by both bytes and digest")
    bootstrap_payload = _cas_get(
        store,
        launch.bootstrap_manifest_digest,
        "theorem-scale bootstrap",
        maximum=MAX_THEOREM_SCALE_BOOTSTRAP_BYTES,
    )
    raw, campaign_index = _parse_bootstrap(bootstrap_payload)
    plan_payload = _cas_get(store, raw["theorem_scale_plan_digest"], "theorem-scale plan")
    try:
        plan = TotalColoringTheoremScalePlan.from_bytes(plan_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archive-linked theorem-scale plan is invalid"
        ) from exc
    resolution_payload = _cas_get(
        store, raw["wave_resolution_digest"], "theorem-scale resolution"
    )
    try:
        resolution = TotalColoringWaveResolution.from_bytes(resolution_payload, plan)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archive-linked theorem-scale resolution is invalid"
        ) from exc
    runner_payload = _cas_get(
        store, raw["runner_payload_digest"], "theorem-scale runner input"
    )
    try:
        verify_total_coloring_wave_runner_payload(plan, resolution, runner_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archive-linked theorem-scale runner input is invalid"
        ) from exc
    boundary_payload = _cas_get(
        store, raw["model_boundary_manifest_digest"], "model boundary"
    )
    try:
        boundary = SpiderLiveCodexBoundaryManifest.from_bytes(boundary_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archive-linked model boundary is invalid"
        ) from exc
    target_payload = _cas_get(
        store,
        plan.target_snapshot_digest,
        "target snapshot",
        maximum=MAX_THEOREM_SCALE_TARGET_BYTES,
    )
    try:
        rebuilt_plan = build_total_coloring_theorem_scale_plan(target_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "theorem-scale plan failed exact replay"
        ) from exc
    if (
        rebuilt_plan != plan
        or resolution.wave_id != raw["wave_id"]
        or boundary.model != raw["model"]
        or plan.payload_digest != raw["theorem_scale_plan_digest"]
        or resolution.payload_digest != raw["wave_resolution_digest"]
        or sha256_digest(runner_payload) != raw["runner_payload_digest"]
        or sha256_digest(boundary_payload) != raw["model_boundary_manifest_digest"]
        or tuple(digest for digest, _campaign in campaign_index)
        != launch.campaign_digests
    ):
        _fail("theorem-scale bootstrap, launch, plan, resolution, or model is cross-wired")

    # Wave A is not merely any type-compatible finite input set: it is the
    # target-owned 12-record corpus frozen for this campaign.
    corpus: TotalColoringTheoremScaleCorpusManifest | None = None
    if resolution.wave_id == WAVE_A:
        try:
            corpus = build_total_coloring_theorem_scale_corpus(
                target_payload, plan=plan
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            raise TotalColoringTheoremScaleArchiveError(
                "theorem-scale Wave A corpus failed semantic reconstruction"
            ) from exc
        retained_corpus = _cas_get(
            store, corpus.payload_digest, "theorem-scale Wave A corpus"
        )
        if (
            retained_corpus != corpus.to_bytes()
            or corpus.wave_resolution_digest != resolution.payload_digest
            or corpus.bindings != resolution.bindings
        ):
            _fail("Wave A resolution differs from the exact retained corpus")
        if prior_report_payload is not None or prior_report_digest is not None:
            _fail("Wave A archive unexpectedly binds a predecessor report")
        prior_report = None
        retained_prior_payload = None
    else:
        if prior_report_digest is not None:
            retained_prior_payload = _cas_get(
                store, prior_report_digest, "prior theorem-scale wave report"
            )
        elif prior_report_payload is not None:
            retained_prior_payload = prior_report_payload
        else:
            _fail("Wave B/C archive lacks its exact predecessor report")
        try:
            prior_report = TotalColoringTheoremScaleWaveReport.from_bytes(
                retained_prior_payload
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            raise TotalColoringTheoremScaleArchiveError(
                "prior theorem-scale report is invalid"
            ) from exc
        if prior_report_digest is not None and (
            prior_report.payload_digest != prior_report_digest
        ):
            _fail("prior theorem-scale report digest changed")
        if _cas_get(
            store, prior_report.payload_digest, "prior theorem-scale wave report"
        ) != retained_prior_payload:
            _fail("owner and CAS prior theorem-scale report bytes differ")
        predecessor = plan.wave(resolution.wave_id).predecessor_wave_id
        if (
            predecessor is None
            or prior_report.wave_id != predecessor
            or prior_report.theorem_scale_plan_digest != plan.payload_digest
            or prior_report.outcome != "success"
            or prior_report.promotion_passed is not True
            or prior_report.failure_reasons
            or prior_report.aggregate_model_actions != raw["prior_model_actions"]
        ):
            _fail("prior theorem-scale report did not authorize this wave")
        indexed = {
            (predecessor, campaign, role): (media, digest_value)
            for campaign, role, media, digest_value in prior_report.output_index
        }
        if len(indexed) != len(prior_report.output_index):
            _fail("prior theorem-scale report output index contains duplicate keys")
        expected_bindings = []
        for source_wave, campaign, role, media in plan.wave(
            resolution.wave_id
        ).required_artifacts:
            try:
                observed_media, digest_value = indexed[
                    (source_wave, campaign, role)
                ]
            except KeyError as exc:
                raise TotalColoringTheoremScaleArchiveError(
                    "prior theorem-scale report lacks a required wave input"
                ) from exc
            if observed_media != media:
                _fail("prior theorem-scale output media differs from current input")
            _cas_get(store, digest_value, "prior theorem-scale output")
            expected_bindings.append(
                (source_wave, campaign, role, media, digest_value)
            )
        if tuple(expected_bindings) != resolution.bindings:
            _fail("current resolution was not derived from the prior report")
    return _LinkedWave(
        launch=launch,
        bootstrap_payload=bootstrap_payload,
        bootstrap=raw,
        plan_payload=plan_payload,
        plan=plan,
        resolution_payload=resolution_payload,
        resolution=resolution,
        runner_payload=runner_payload,
        boundary_payload=boundary_payload,
        boundary=boundary,
        target_payload=target_payload,
        corpus=corpus,
        prior_report_payload=retained_prior_payload,
        prior_report=prior_report,
        campaign_index=campaign_index,
    )


def _prepare_linked_wave(
    linked: _LinkedWave,
    source_store: FilesystemContentAddressedStore,
    planning_store: FilesystemContentAddressedStore,
) -> PreparedTotalColoringTheoremScaleWave:
    for _source_wave, _campaign, _role, _media, digest_value in linked.resolution.bindings:
        payload = _cas_get(source_store, digest_value, "wave input binding")
        planning_store.put(payload, expected_id=digest_value)
    for payload, digest_value in (
        (linked.plan_payload, linked.plan.payload_digest),
        (linked.resolution_payload, linked.resolution.payload_digest),
        (linked.runner_payload, sha256_digest(linked.runner_payload)),
        (linked.boundary_payload, linked.boundary.payload_digest),
        (linked.target_payload, linked.plan.target_snapshot_digest),
    ):
        planning_store.put(payload, expected_id=digest_value)
    if linked.corpus is not None:
        planning_store.put(
            linked.corpus.to_bytes(), expected_id=linked.corpus.payload_digest
        )
    try:
        prepared = prepare_total_coloring_theorem_scale_wave(
            plan=linked.plan,
            resolution=linked.resolution,
            runner_payload=linked.runner_payload,
            store=planning_store,
            fixture=False,
            model=linked.bootstrap["model"],
            boundary_manifest_digest=linked.boundary.payload_digest,
            prior_model_actions=linked.bootstrap["prior_model_actions"],
        )
        prepared.verify_bootstrap_payload(linked.bootstrap_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "theorem-scale bootstrap failed exact slot reconstruction"
        ) from exc
    if (
        prepared.campaign_ids_by_digest != linked.campaign_index
        or prepared.route_inventory != linked.launch.route_inventory
        or any(
            assignment != prepared.route_inventory
            for assignment in linked.launch.worker_route_assignments
        )
    ):
        _fail("reconstructed theorem-scale campaigns or routes differ from launch")
    return prepared


def _owner_read(path: Path, maximum: int, label: str) -> bytes:
    try:
        return _read_owner_regular(path, maximum, label)
    except Exception as exc:
        if isinstance(exc, TotalColoringTheoremScaleArchiveError):
            raise
        raise TotalColoringTheoremScaleArchiveError(
            f"cannot read retained {label}"
        ) from exc


def _find_theorem_scale_readiness_report(
    root: Path, expected_digest: str
) -> tuple[Path, bytes]:
    digest = _digest(expected_digest, "terminal live readiness report")
    matches: list[tuple[Path, bytes]] = []
    for child in _owner_directory_entries(
        root / THEOREM_SCALE_LIVE_READINESS_DIRECTORY,
        maximum_entries=MAX_THEOREM_SCALE_READINESS_RECORDS,
        label="theorem-scale live readiness report directory",
    ):
        payload = _owner_read(
            child, LIVE_READINESS_MAX_REPORT_BYTES, "live readiness report"
        )
        if sha256_digest(payload) == digest:
            matches.append((child, payload))
    if len(matches) != 1:
        _fail("terminal digest does not select exactly one readiness report")
    return matches[0]


def _validate_theorem_process_plan(
    payload: bytes,
    *,
    bootstrap_digest: str,
    permit_digest: str,
    readiness_digest: str,
) -> None:
    try:
        _validate_process_plan(
            payload,
            live_launch_permit_digest=permit_digest,
            live_readiness_report_digest=readiness_digest,
        )
    except Exception as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "pinned process plan failed launch-evidence validation"
        ) from exc
    raw = _canonical_object(
        payload, MAX_TOTAL_COLORING_PROCESS_PLAN_BYTES, "pinned process plan"
    )
    commands = raw.get("commands")
    if type(commands) is not list:
        _fail("pinned process plan command inventory is malformed")
    for value in commands:
        if type(value) is not dict or type(value.get("argv")) is not list:
            _fail("pinned process plan command is malformed")
        argv = value["argv"]
        if bootstrap_digest not in argv:
            _fail("pinned process command does not bind the exact bootstrap")


def _validate_theorem_process_lifecycle(
    payload: bytes,
    *,
    generation: int,
    report: TotalColoringTheoremScaleWaveReport,
) -> None:
    operator_stop = (
        THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON in report.failure_reasons
    )
    _validate_process_lifecycle(
        payload,
        generation=generation,
        expected_coordinator_exit_code=(0 if report.outcome == "success" else 2),
        expected_operational_failure_kind=(
            THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON
            if operator_stop
            else None
        ),
    )
    events = tuple(json.loads(line) for line in payload.splitlines())
    coordinator_terminated = any(
        item["event"] == "terminate-sent" and item["role"] == "coordinator"
        for item in events
    )
    if coordinator_terminated != operator_stop:
        _fail("theorem-scale report and coordinator TERM lifecycle differ")


def _validate_process_verification(
    payload: bytes,
    *,
    role: str,
    bootstrap_digest: str,
    permit_digest: str,
    readiness_digest: str,
) -> None:
    raw = _exact_dict(
        _canonical_object(payload, 64 * 1024, "theorem-scale process verification"),
        frozenset(
            {
                "authority_effect",
                "bootstrap_manifest_digest",
                "live_launch_permit_digest",
                "live_readiness_report_digest",
                "mathematical_authority",
                "profile",
                "role",
                "schema_version",
            }
        ),
        "theorem-scale process verification",
    )
    if (
        role not in PINNED_PROCESS_ROLES
        or raw["authority_effect"] != "none"
        or raw["bootstrap_manifest_digest"] != bootstrap_digest
        or raw["live_launch_permit_digest"] != permit_digest
        or raw["live_readiness_report_digest"] != readiness_digest
        or raw["mathematical_authority"] is not False
        or raw["profile"] != THEOREM_SCALE_VERIFICATION_PROFILE
        or raw["role"] != role
        or raw["schema_version"] != 1
    ):
        _fail("theorem-scale process verification is cross-wired")


def _load_source_process_verifications(
    root: Path,
    *,
    bootstrap_digest: str,
    permit_digest: str,
    readiness_digest: str,
) -> tuple[tuple[str, bytes], ...]:
    children = _owner_directory_entries(
        root / THEOREM_SCALE_VERIFICATION_DIRECTORY,
        maximum_entries=len(PINNED_PROCESS_ROLES),
        label="theorem-scale process verification directory",
    )
    expected_names = {f"{role}.json" for role in PINNED_PROCESS_ROLES}
    if {child.name for child in children} != expected_names:
        _fail("theorem-scale process verification inventory changed")
    result = []
    for role in sorted(PINNED_PROCESS_ROLES):
        payload = _owner_read(
            root / THEOREM_SCALE_VERIFICATION_DIRECTORY / f"{role}.json",
            64 * 1024,
            f"{role} process verification",
        )
        _validate_process_verification(
            payload,
            role=role,
            bootstrap_digest=bootstrap_digest,
            permit_digest=permit_digest,
            readiness_digest=readiness_digest,
        )
        result.append((role, payload))
    return tuple(result)


def _load_source_launch_evidence(
    *,
    root: Path,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    expected_git_identity: GitRepositoryIdentity | None,
) -> _LaunchEvidence:
    permit_digest = _digest(
        report.live_launch_permit_digest, "terminal live launch permit"
    )
    readiness_digest = _digest(
        report.live_readiness_report_digest, "terminal live readiness report"
    )
    permit_path = (
        root
        / THEOREM_SCALE_LIVE_PERMIT_DIRECTORY
        / f"{permit_digest.removeprefix('sha256:')}.json"
    )
    permit_payload = _owner_read(
        permit_path,
        TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES,
        "live launch permit",
    )
    if sha256_digest(permit_payload) != permit_digest:
        _fail("retained live launch permit digest changed")
    try:
        permit = TotalColoringLiveLaunchPermit.from_bytes(permit_payload)
        readiness_path, readiness_payload = _find_theorem_scale_readiness_report(
            root, readiness_digest
        )
        readiness = parse_total_coloring_live_readiness_report(readiness_payload)
    except Exception as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "retained permit/readiness evidence is invalid"
        ) from exc
    if (
        permit.live_readiness_report_digest != readiness_digest
        or permit.live_readiness_report_modified_at_unix_ns
        != readiness_path.stat(follow_symlinks=False).st_mtime_ns
        or permit.bootstrap_digest != linked.launch.bootstrap_manifest_digest
        or permit.target_snapshot_digest != linked.plan.target_snapshot_digest
        or permit.model != linked.boundary.model
        or readiness.model != linked.boundary.model
        or (
            expected_git_identity is not None
            and permit.git_identity != expected_git_identity
        )
    ):
        _fail("retained permit/readiness/model/Git evidence is cross-wired")
    verification_payloads = _load_source_process_verifications(
        root,
        bootstrap_digest=linked.launch.bootstrap_manifest_digest,
        permit_digest=permit_digest,
        readiness_digest=readiness_digest,
    )

    process_root = root / "ui" / "processes"
    try:
        children = _owner_directory_entries(
            process_root,
            maximum_entries=MAX_PINNED_PROCESS_GENERATIONS,
            label="pinned process generation directory",
        )
    except Exception as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "cannot inspect pinned process generation history"
        ) from exc
    generations: list[tuple[int, Path]] = []
    for child in children:
        match = _PROCESS_GENERATION.fullmatch(child.name)
        if match is None or child.is_symlink() or not child.is_dir():
            _fail("pinned process generation inventory is malformed")
        generations.append((int(match.group(1)), child))
    numbers = tuple(sorted(number for number, _path in generations))
    if numbers != tuple(range(1, len(numbers) + 1)):
        _fail("pinned process generation history is not contiguous")
    selected: _LaunchEvidence | None = None
    for generation, generation_root in sorted(generations, reverse=True):
        try:
            command_plan = _owner_read(
                generation_root / "command-plan.json",
                MAX_TOTAL_COLORING_PROCESS_PLAN_BYTES,
                "pinned process command plan",
            )
            lifecycle = _owner_read(
                generation_root / "lifecycle.jsonl",
                MAX_TOTAL_COLORING_PROCESS_LIFECYCLE_BYTES,
                "pinned process lifecycle",
            )
            _validate_theorem_process_plan(
                command_plan,
                bootstrap_digest=linked.launch.bootstrap_manifest_digest,
                permit_digest=permit_digest,
                readiness_digest=readiness_digest,
            )
            _validate_theorem_process_lifecycle(
                lifecycle,
                generation=generation,
                report=report,
            )
        except Exception:
            continue
        selected = _LaunchEvidence(
            permit_payload=permit_payload,
            readiness_payload=readiness_payload,
            process_generation=generation,
            command_plan_payload=command_plan,
            lifecycle_payload=lifecycle,
            verification_payloads=verification_payloads,
        )
        break
    if selected is None:
        _fail("no clean stopped process generation binds this theorem-scale wave")
    return selected


def _validate_archived_launch_evidence(
    *,
    manifest: CampaignArchiveManifest,
    index: TotalColoringTheoremScaleWaveArchiveIndex,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    store: FilesystemContentAddressedStore,
) -> None:
    permit_payload = _cas_get(
        store, index.live_launch_permit_digest, "live launch permit"
    )
    readiness_payload = _cas_get(
        store, index.live_readiness_report_digest, "live readiness report"
    )
    command_plan = _cas_get(
        store, index.process_command_plan_digest, "pinned process plan"
    )
    lifecycle = _cas_get(
        store, index.process_lifecycle_digest, "pinned process lifecycle"
    )
    try:
        permit = TotalColoringLiveLaunchPermit.from_bytes(permit_payload)
        readiness = parse_total_coloring_live_readiness_report(readiness_payload)
    except Exception as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archived permit/readiness evidence is invalid"
        ) from exc
    if (
        permit.git_identity != manifest.git_identity
        or permit.bootstrap_digest != linked.launch.bootstrap_manifest_digest
        or permit.target_snapshot_digest != linked.plan.target_snapshot_digest
        or permit.model != linked.boundary.model
        or readiness.model != linked.boundary.model
        or permit.live_readiness_report_digest
        != index.live_readiness_report_digest
        or report.live_launch_permit_digest != index.live_launch_permit_digest
        or report.live_readiness_report_digest
        != index.live_readiness_report_digest
    ):
        _fail("archived launch evidence is cross-wired")
    _validate_theorem_process_plan(
        command_plan,
        bootstrap_digest=index.bootstrap_manifest_digest,
        permit_digest=index.live_launch_permit_digest,
        readiness_digest=index.live_readiness_report_digest,
    )
    try:
        _validate_theorem_process_lifecycle(
            lifecycle,
            generation=index.process_generation,
            report=report,
        )
    except Exception as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archived process lifecycle is invalid"
        ) from exc
    for role, digest_value in index.process_verification_digests:
        payload = _cas_get(
            store, digest_value, f"{role} process launch verification"
        )
        _validate_process_verification(
            payload,
            role=role,
            bootstrap_digest=index.bootstrap_manifest_digest,
            permit_digest=index.live_launch_permit_digest,
            readiness_digest=index.live_readiness_report_digest,
        )


def _load_source_wave_c_review(
    *,
    root: Path,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    store: FilesystemContentAddressedStore,
) -> TotalColoringWaveCHumanReview | None:
    path = root / TOTAL_COLORING_WAVE_C_REVIEW_FILENAME
    present = path.exists() or path.is_symlink()
    if linked.resolution.wave_id != WAVE_C:
        if present:
            _fail("Wave A/B source unexpectedly owns a Wave C human review")
        return None
    if not present:
        return None
    payload = _owner_read(
        path,
        MAX_TOTAL_COLORING_WAVE_C_REVIEW_BYTES,
        "Wave C human review",
    )
    try:
        review = verify_total_coloring_wave_c_human_review(
            linked.plan, report, store, payload
        )
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "retained Wave C human review failed exact replay"
        ) from exc
    if _cas_get(
        store, review.payload_digest, "Wave C human review"
    ) != payload:
        _fail("owner and CAS Wave C human review bytes differ")
    return review


def _load_archived_wave_c_review(
    *,
    index: TotalColoringTheoremScaleWaveArchiveIndex,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    store: FilesystemContentAddressedStore,
) -> TotalColoringWaveCHumanReview | None:
    digest_value = index.wave_c_human_review_digest
    if digest_value is None:
        return None
    payload = _cas_get(store, digest_value, "Wave C human review")
    try:
        review = verify_total_coloring_wave_c_human_review(
            linked.plan, report, store, payload
        )
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archived Wave C human review failed exact replay"
        ) from exc
    if review.payload_digest != digest_value:
        _fail("archive-indexed Wave C human review identity changed")
    return review


def _effective_promotion_passed(
    report: TotalColoringTheoremScaleWaveReport,
    review: TotalColoringWaveCHumanReview | None,
) -> bool:
    if report.wave_id != WAVE_C:
        if review is not None:
            _fail("non-Wave-C report unexpectedly has a human review")
        return report.promotion_passed
    if report.promotion_passed is not False:
        _fail("Wave C machine report must remain unpromoted before human review")
    return bool(
        review is not None
        and review.credible_for_followup
        and review.promotion_passed
    )


def _campaign_artifacts(state: Any, journal: ResearchJournal) -> dict[str, Any]:
    artifacts = {
        item.artifact_digest: item for item in state.initial_graph.artifacts
    }
    for terminal in state.step_terminals:
        delta = journal.load_delta(terminal.delta_digest)
        for artifact in delta.artifacts:
            prior = artifacts.get(artifact.artifact_digest)
            if prior is not None and prior != artifact:
                _fail("theorem-scale artifact identity forked during replay")
            artifacts[artifact.artifact_digest] = artifact
    return artifacts


def _one_artifact(
    artifacts: dict[str, Any],
    *,
    media_type: str,
    stage: str | None = None,
) -> Any:
    matches = tuple(
        item
        for item in artifacts.values()
        if item.media_type == media_type
        and (stage is None or item.provenance.get("stage") == stage)
    )
    if len(matches) != 1:
        _fail("replayed campaign lacks one exact expected output artifact")
    return matches[0]


def _replay_campaign_transport(
    *,
    campaign_digest: str,
    journal: ResearchJournal,
    broker: ExperimentalSQLiteResearchBroker,
) -> tuple[Any, tuple[Any, ...], dict[str, Any]]:
    state = journal.resume(campaign_digest)
    actions: list[Any] = []
    for ordinal, decision in enumerate(state.decisions):
        action = journal.load_proposed_action(decision.selected_action_digest)
        work = ResearchWorkOrder.bind(decision, action)
        actions.append(action)
        if ordinal < len(state.step_terminals):
            terminal = state.step_terminals[ordinal]
            attempt = journal.load_checked_attempt(
                action_digest=decision.selected_action_digest,
                submission_digest=terminal.submission_digest,
                telemetry_digest=terminal.telemetry_digest,
                check_result_digest=terminal.check_result_digest,
            )
            journal.load_delta(terminal.delta_digest)
            try:
                work_state = broker.state(work.work_digest)
                broker_result = broker.result(work.work_digest)
            except Exception as exc:
                raise TotalColoringTheoremScaleArchiveError(
                    "replayed campaign work is absent from the broker"
                ) from exc
            if (
                work_state.status != "acknowledged"
                or broker_result is None
                or broker_result.work != work
                or broker_result.attempt != attempt
            ):
                _fail("journal and broker completion evidence differ")
        else:
            try:
                work_state = broker.state(work.work_digest)
            except Exception as exc:
                raise TotalColoringTheoremScaleArchiveError(
                    "open journal decision is absent from the broker"
                ) from exc
            if work_state.status not in {
                "pending",
                "leased",
                "completed",
                "dead_letter",
            }:
                _fail("open theorem-scale work has an unsupported broker state")
    return state, tuple(actions), _campaign_artifacts(state, journal)


def _wave_a_outputs(
    *,
    linked: _LinkedWave,
    prepared: PreparedTotalColoringTheoremScaleWave,
    local: PreparedTotalColoringLocalExtensionCampaign,
    state: Any,
    actions: tuple[Any, ...],
    artifacts: dict[str, Any],
    store: FilesystemContentAddressedStore,
) -> tuple[tuple[str, str, str], ...]:
    campaign_id = local.campaign_id
    blueprint = next(
        item
        for item in linked.plan.wave(WAVE_A).campaigns
        if item.campaign_id == campaign_id
    )
    obligation = next(
        item
        for item in linked.plan.obligations
        if item.obligation_id == campaign_id
    )
    if obligation.objective != blueprint.objective:
        _fail("Wave A campaign objective differs from its obligation focus")
    output_media = dict(blueprint.outputs)
    binding_by_role = {
        role: digest_value
        for _wave, campaign, role, _media, digest_value in linked.resolution.bindings
        if campaign == campaign_id
    }
    try:
        graph_payload = _cas_get(store, binding_by_role["graph"], "Wave A graph")
        projection_payload = _cas_get(
            store,
            binding_by_role["partial-total-coloring"],
            "Wave A partial coloring",
        )
        projection = TotalColoringPartialColoringProjection.from_bytes(
            projection_payload
        )
    except (KeyError, TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "Wave A graph/projection binding is malformed"
        ) from exc
    graph = local.certificate.graph_payload_digest
    if (
        sha256_digest(graph_payload) != graph
        or not verify_total_coloring(
            local.slot.adapter.seed.graph, local.certificate  # type: ignore[attr-defined]
        )
        or not verify_total_coloring_independent(
            local.slot.adapter.seed.graph, local.certificate  # type: ignore[attr-defined]
        )
        or not verify_total_coloring_partial_coloring_projection(
            local.slot.adapter.seed.graph,  # type: ignore[attr-defined]
            local.certificate,
            local.extension.configuration,
            projection,
        )
        or not verify_total_coloring_partial_coloring_projection_independent(
            local.slot.adapter.seed.graph,  # type: ignore[attr-defined]
            local.certificate,
            local.extension.configuration,
            projection,
        )
        or not verify_total_coloring_local_extension(
            local.slot.adapter.seed.graph,  # type: ignore[attr-defined]
            local.certificate,
            local.extension,
        )
        or not verify_total_coloring_local_extension_independent(
            local.slot.adapter.seed.graph,  # type: ignore[attr-defined]
            local.certificate,
            local.extension,
        )
    ):
        _fail("Wave A certificate/projection/local extension failed dual replay")

    candidate_artifact = _one_artifact(
        artifacts, media_type=TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
    )
    handoff_artifact = _one_artifact(
        artifacts, media_type=TOTAL_COLORING_HANDOFF_MEDIA_TYPE
    )
    lemma_artifact = _one_artifact(
        artifacts, media_type=TOTAL_COLORING_LEMMA_MEDIA_TYPE
    )
    skeptic_artifact = _one_artifact(
        artifacts, media_type=TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
    )
    certificate_payload = _cas_get(
        store, candidate_artifact.payload_digest, "Wave A certificate"
    )
    handoff_payload = _cas_get(
        store, handoff_artifact.payload_digest, "Wave A handoff"
    )
    lemma_payload = _cas_get(store, lemma_artifact.payload_digest, "Wave A lemma")
    skeptic_payload = _cas_get(
        store, skeptic_artifact.payload_digest, "Wave A skeptic report"
    )
    try:
        handoff = TotalColoringRecoloringHandoff.from_bytes(handoff_payload)
        lemma = TotalColoringLemmaCandidate.from_bytes(lemma_payload)
        skeptic = TotalColoringSkepticReport.from_bytes(skeptic_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "Wave A causal output is not canonical"
        ) from exc
    if certificate_payload != local.certificate.to_bytes():
        _fail("Wave A journal certificate differs from reconstructed certificate")
    action_kinds = tuple(item.binding.action_kind for item in actions)
    compressed = tuple(
        kind
        for index, kind in enumerate(action_kinds)
        if index == 0 or action_kinds[index - 1] != kind
    )
    if (
        compressed
        != (
            TOTAL_COLORING_CANDIDATE_ACTION_KIND,
            TOTAL_COLORING_HANDOFF_ACTION_KIND,
            TOTAL_COLORING_LEMMA_ACTION_KIND,
            TOTAL_COLORING_SKEPTIC_ACTION_KIND,
        )
        or action_kinds.count(TOTAL_COLORING_CANDIDATE_ACTION_KIND) != 1
        or action_kinds.count(TOTAL_COLORING_HANDOFF_ACTION_KIND) != 1
        or not 1 <= action_kinds.count(TOTAL_COLORING_LEMMA_ACTION_KIND) <= 2
        or not 1 <= action_kinds.count(TOTAL_COLORING_SKEPTIC_ACTION_KIND) <= 2
        or not 4 <= len(action_kinds) <= 6
    ):
        _fail("Wave A action chain is outside its bounded fallback sequence")

    def producing_action(artifact: Any, kind: str) -> Any:
        matching = tuple(
            action
            for action in actions
            if action.binding.action_kind == kind
            and action.binding.action_digest == artifact.producer_attempt
        )
        if len(matching) != 1:
            _fail("Wave A final artifact does not name one successful stage action")
        return matching[0]

    producing_action(candidate_artifact, TOTAL_COLORING_CANDIDATE_ACTION_KIND)
    producing_action(handoff_artifact, TOTAL_COLORING_HANDOFF_ACTION_KIND)
    lemma_action = producing_action(lemma_artifact, TOTAL_COLORING_LEMMA_ACTION_KIND)
    skeptic_action = producing_action(
        skeptic_artifact, TOTAL_COLORING_SKEPTIC_ACTION_KIND
    )
    try:
        lemma_task_payload = _cas_get(
            store, lemma_action.envelope.target_digest, "Wave A lemma task"
        )
        skeptic_task_payload = _cas_get(
            store, skeptic_action.envelope.target_digest, "Wave A skeptic task"
        )
        lemma_task = TotalColoringLemmaTask.from_bytes(lemma_task_payload)
        skeptic_task = TotalColoringSkepticTask.from_bytes(skeptic_task_payload)
        expected_lemma_task = build_total_coloring_lemma_task(
            root_claim_digest=state.spec.root_question_digest,
            target_snapshot_payload=linked.target_payload,
            handoff_payloads=(handoff_payload,),
            campaign_objective=blueprint.objective,
            configuration_kind_focus=obligation.configuration_kind,
        )
        expected_skeptic_task = build_total_coloring_skeptic_task(
            root_claim_digest=state.spec.root_question_digest,
            target_snapshot_payload=linked.target_payload,
            lemma_candidate_payload=lemma_payload,
            handoff_payloads=(handoff_payload,),
            campaign_objective=blueprint.objective,
            configuration_kind_focus=obligation.configuration_kind,
        )
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "Wave A theorem tasks failed causal reconstruction"
        ) from exc
    extension_digest = local.extension.payload_digest
    extension_payload = _cas_get(
        store, extension_digest, "Wave A checked extension"
    )
    if (
        extension_payload != local.extension.to_bytes()
        or handoff.certificate_payload_digest != candidate_artifact.payload_digest
        or extension_digest
        not in {item.payload_digest for item in handoff.local_extension_obligations}
        or lemma_task != expected_lemma_task
        or skeptic_task != expected_skeptic_task
        or lemma_action.envelope.target_digest != expected_lemma_task.payload_digest
        or skeptic_action.envelope.target_digest
        != expected_skeptic_task.payload_digest
        or lemma.task_payload_digest != expected_lemma_task.payload_digest
        or lemma.source_handoff_payload_digests
        != (handoff_artifact.payload_digest,)
        or skeptic.task_payload_digest != expected_skeptic_task.payload_digest
        or skeptic.lemma_candidate_payload_digest != lemma_artifact.payload_digest
    ):
        _fail("Wave A handoff/lemma/skeptic dependency chain changed")
    outputs = (
        (
            "checked-extension-certificate",
            output_media["checked-extension-certificate"],
            extension_digest,
        ),
        (
            "rich-local-handoff",
            output_media["rich-local-handoff"],
            handoff_artifact.payload_digest,
        ),
        (
            "lemma-candidate",
            output_media["lemma-candidate"],
            lemma_artifact.payload_digest,
        ),
        (
            "skeptic-report",
            output_media["skeptic-report"],
            skeptic_artifact.payload_digest,
        ),
    )
    return tuple(sorted(outputs))


_SYNTHESIS_ACTION_BY_STAGE: Final[dict[str, str]] = {
    SYNTHESIS_PROPOSAL_STAGE: TOTAL_COLORING_SYNTHESIS_PROPOSAL_ACTION_KIND,
    SYNTHESIS_CRITIC1_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC1_ACTION_KIND,
    SYNTHESIS_REVISION_STAGE: TOTAL_COLORING_SYNTHESIS_REVISION_ACTION_KIND,
    SYNTHESIS_CRITIC2_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC2_ACTION_KIND,
}


def _synthesis_outputs(
    *,
    linked: _LinkedWave,
    slot: Any,
    actions: tuple[Any, ...],
    artifacts: dict[str, Any],
    store: FilesystemContentAddressedStore,
) -> tuple[tuple[str, str, str], ...]:
    if type(slot.adapter) is not TotalColoringSynthesisCampaignAdapter:
        _fail("replayed synthesis slot has another adapter")
    seed = slot.adapter.seed
    expected_action_kinds = tuple(_SYNTHESIS_ACTION_BY_STAGE[item] for item in SYNTHESIS_STAGES)
    if tuple(item.binding.action_kind for item in actions) != expected_action_kinds:
        _fail("synthesis action chain is not proposal/critic/revision/critic")
    campaign_id = seed.plan.campaign_id
    blueprint = next(
        item
        for item in linked.plan.wave(linked.resolution.wave_id).campaigns
        if item.campaign_id == campaign_id
    )
    role_by_stage = (
        {
            SYNTHESIS_PROPOSAL_STAGE: "synthesis-proposal",
            SYNTHESIS_CRITIC1_STAGE: "critic-one-report",
            SYNTHESIS_REVISION_STAGE: "revised-synthesis",
            SYNTHESIS_CRITIC2_STAGE: "critic-two-report",
        }
        if linked.resolution.wave_id == WAVE_B
        else {
            SYNTHESIS_PROPOSAL_STAGE: "reduction-architecture",
            SYNTHESIS_CRITIC1_STAGE: "critic-one-report",
            SYNTHESIS_REVISION_STAGE: "revised-reduction-architecture",
            SYNTHESIS_CRITIC2_STAGE: "critic-two-report",
        }
    )
    predecessors: dict[str, bytes] = {}
    outputs: list[tuple[str, str, str]] = []
    for stage, action in zip(SYNTHESIS_STAGES, actions, strict=True):
        media_type = total_coloring_synthesis_output_media_type(stage)
        artifact = _one_artifact(artifacts, media_type=media_type, stage=stage)
        payload = _cas_get(store, artifact.payload_digest, f"synthesis {stage} output")
        task_payload = _cas_get(
            store, action.envelope.target_digest, f"synthesis {stage} task"
        )
        try:
            task = TotalColoringSynthesisStageTask.from_bytes(task_payload)
            expected_task = build_total_coloring_synthesis_stage_task(
                stage=stage,
                objective_plan_payload=seed.plan_payload,
                source_payloads=seed.source_payloads,
                proposal_payload=predecessors.get(SYNTHESIS_PROPOSAL_STAGE),
                critic1_payload=predecessors.get(SYNTHESIS_CRITIC1_STAGE),
                revision_payload=predecessors.get(SYNTHESIS_REVISION_STAGE),
            )
            if stage == SYNTHESIS_PROPOSAL_STAGE:
                structured: Any = TotalColoringSynthesisProposal.from_bytes(payload)
                causal = (
                    structured.task_payload_digest == task.payload_digest
                    and structured.objective_plan_payload_digest
                    == task.objective_plan_payload_digest
                    and structured.imported_source_payload_digests
                    == task.imported_source_payload_digests
                )
            elif stage == SYNTHESIS_CRITIC1_STAGE:
                structured = TotalColoringSynthesisCritique.from_bytes(payload)
                causal = (
                    structured.task_payload_digest == task.payload_digest
                    and structured.subject_payload_digest
                    == task.proposal_payload_digest
                    and structured.critic_round == 1
                )
            elif stage == SYNTHESIS_REVISION_STAGE:
                structured = TotalColoringSynthesisRevision.from_bytes(payload)
                causal = (
                    structured.task_payload_digest == task.payload_digest
                    and structured.proposal_payload_digest
                    == task.proposal_payload_digest
                    and structured.critic1_payload_digest
                    == task.critic1_payload_digest
                )
            else:
                structured = TotalColoringSynthesisCritique.from_bytes(payload)
                causal = (
                    structured.task_payload_digest == task.payload_digest
                    and structured.subject_payload_digest
                    == task.revision_payload_digest
                    and structured.critic_round == 2
                )
        except (TypeError, ValueError, RuntimeError) as exc:
            raise TotalColoringTheoremScaleArchiveError(
                f"synthesis {stage} dependency chain is invalid"
            ) from exc
        if task != expected_task or not causal:
            _fail(f"synthesis {stage} task/output causal binding changed")
        predecessors[stage] = payload
        role = role_by_stage[stage]
        if (role, media_type) not in blueprint.outputs:
            _fail("synthesis plan role/media contract differs from stage output")
        outputs.append((role, media_type, artifact.payload_digest))
    if len(blueprint.outputs) != 4:
        _fail("synthesis output contract is not four exact roles")
    return tuple(sorted(outputs))


def _derive_next_resolution(
    *,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    output_index: tuple[tuple[str, str, str, str], ...],
    store: FilesystemContentAddressedStore,
) -> TotalColoringWaveResolution | None:
    next_wave = _NEXT_WAVE[linked.resolution.wave_id]
    if report.outcome != "success" or not report.promotion_passed or next_wave is None:
        return None
    indexed = {
        (linked.resolution.wave_id, campaign, role): (media, digest_value)
        for campaign, role, media, digest_value in output_index
    }
    bindings = []
    for source_wave, campaign, role, media in linked.plan.wave(
        next_wave
    ).required_artifacts:
        try:
            observed_media, digest_value = indexed[(source_wave, campaign, role)]
        except KeyError as exc:
            raise TotalColoringTheoremScaleArchiveError(
                "successful report lacks an exact next-wave requirement"
            ) from exc
        if observed_media != media:
            _fail("next-wave requirement media type changed")
        _cas_get(store, digest_value, "next-wave source output")
        bindings.append((source_wave, campaign, role, media, digest_value))
    try:
        return resolve_total_coloring_wave(
            linked.plan, next_wave, tuple(bindings)
        )
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "next-wave resolution failed exact plan binding"
        ) from exc


def _recompute_promotion(
    *,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    campaigns: tuple[TotalColoringTheoremScaleCampaignReplay, ...],
    output_index: tuple[tuple[str, str, str, str], ...],
) -> None:
    observed = dict(report.promotion_metrics)
    if len(observed) != len(report.promotion_metrics):
        _fail("promotion metric inventory contains duplicate IDs")
    common = {
        "archive-replay-failures": 0,
        "infrastructure-integrity-failures": 0,
    }
    for key, expected in common.items():
        if observed.get(key) != expected:
            _fail("promotion report claims an archive/infrastructure failure")
    if linked.resolution.wave_id == WAVE_A:
        complete = sum(
            item.terminal_digest is not None and len(item.outputs) == 4
            for item in campaigns
        )
        handoffs = {
            digest_value
            for _campaign, role, _media, digest_value in output_index
            if role == "rich-local-handoff"
        }
        if (
            observed.get("completed-local-obligations") != complete
            or observed.get("unique-checked-rich-handoffs") != len(handoffs)
            or type(
                observed.get("maximum-overlapping-distinct-campaign-leases")
            )
            is not int
            or not 0
            <= observed["maximum-overlapping-distinct-campaign-leases"]
            <= 4
        ):
            _fail("Wave A promotion observations differ from replay facts")
    elif linked.resolution.wave_id == WAVE_B:
        complete = sum(len(item.outputs) == 4 for item in campaigns)
        if (
            observed.get("exact-cross-campaign-artifact-reuses")
            != len(linked.resolution.bindings)
            or observed.get("revised-syntheses-with-two-critic-chain")
            != complete
        ):
            _fail("Wave B promotion observations differ from replay facts")
    else:
        complete = int(len(output_index) == 4)
        if (
            observed.get("revised-architectures-with-two-critic-chain")
            != complete
            or observed.get("human-reviewed-credible-architectures") != 0
            or report.promotion_passed is not False
        ):
            _fail("Wave C machine report did not remain at the human-review gate")
    try:
        decision = evaluate_total_coloring_promotion(
            linked.plan, linked.resolution.wave_id, observed
        )
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "promotion observations cannot be replayed against the frozen gate"
        ) from exc
    if (
        decision.observed_metrics != report.promotion_metrics
        or decision.promotion_passed != report.promotion_passed
        or decision.stop_rules != report.stop_rules
    ):
        _fail("terminal promotion decision differs from exact gate replay")


def _validate_report_budget_observation(
    *,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    model_actions: int,
) -> None:
    wave = linked.plan.wave(linked.resolution.wave_id)
    effective_model_limit = min(
        wave.maximum_model_actions,
        linked.plan.maximum_model_actions - linked.bootstrap["prior_model_actions"],
    )
    wall_exceeded = report.elapsed_wall_time_ms > wave.wall_time_ms
    model_exceeded = model_actions > effective_model_limit
    generic_reason = "wave-or-global-budget-exceeded"
    wall_reason = "wave-wall-time-exceeded"
    model_reason = "model-action-budget-exceeded"
    failures = set(report.failure_reasons)
    if report.outcome == "success":
        if wall_exceeded or model_exceeded:
            _fail("successful theorem-scale report exceeds its frozen budget")
        return
    # The live coordinator checks the wall cap first on every loop, then the
    # model-action cap after one bounded fleet tick.  Preserve that exact
    # trigger ordering while still accepting a canonical timeout report.
    expected_trigger = (
        wall_reason if wall_exceeded else model_reason if model_exceeded else None
    )
    if (
        (generic_reason in failures) != (expected_trigger is not None)
        or (wall_reason in failures) != (expected_trigger == wall_reason)
        or (model_reason in failures) != (expected_trigger == model_reason)
        or report.elapsed_wall_time_ms
        > wave.wall_time_ms + _MAX_PARTIAL_WALL_OVERRUN_MS
        or model_actions
        > effective_model_limit + wave.maximum_active_leases
    ):
        _fail("partial theorem-scale budget trigger is absent, false, or unbounded")


def _replay_databases(
    *,
    ledger_path: Path,
    broker_path: Path,
    store: FilesystemContentAddressedStore,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
) -> _ReplayFacts:
    with tempfile.TemporaryDirectory(
        prefix="proofgraph-theorem-scale-archive-replay-"
    ) as raw:
        temporary = Path(raw)
        planning_store = FilesystemContentAddressedStore(temporary / "planning-cas")
        prepared = _prepare_linked_wave(linked, store, planning_store)
        if (
            report.live_launch_permit_digest is None
            or report.live_readiness_report_digest is None
        ):
            _fail("live theorem-scale report lacks launch evidence")
        prepared = prepared.bind_live_launch_evidence(
            live_launch_permit_digest=report.live_launch_permit_digest,
            live_readiness_report_digest=report.live_readiness_report_digest,
        )
        copied_ledger = temporary / "authority.sqlite3"
        copied_broker = temporary / "broker.sqlite3"
        try:
            _sqlite_online_backup(ledger_path, copied_ledger, "authority ledger")
            _sqlite_online_backup(broker_path, copied_broker, "broker database")
        except Exception as exc:
            raise TotalColoringTheoremScaleArchiveError(
                "cannot snapshot theorem-scale authority databases"
            ) from exc
        ledger = SQLiteLedger(copied_ledger)
        broker = ExperimentalSQLiteResearchBroker(copied_broker, store)
        try:
            ledger.validate_integrity()
            broker.check_integrity()
            journal = ResearchJournal(ledger, store)
            slot_by_id = {
                campaign_id: next(
                    slot
                    for slot in prepared.slots
                    if slot.campaign_digest == campaign_digest
                )
                for campaign_digest, campaign_id in prepared.campaign_ids_by_digest
            }
            local_by_id = {
                item.campaign_id: item for item in prepared.local_campaigns
            }
            replayed: list[TotalColoringTheoremScaleCampaignReplay] = []
            derived_output_index: list[tuple[str, str, str, str]] = []
            total_decisions = 0
            model_actions = 0
            model_worker_identities = {
                item.worker_identity_digest
                for item in prepared.route_descriptors
                if not item.deterministic
            }
            for campaign_id in sorted(slot_by_id):
                slot = slot_by_id[campaign_id]
                state, actions, artifacts = _replay_campaign_transport(
                    campaign_digest=slot.campaign_digest,
                    journal=journal,
                    broker=broker,
                )
                if state.spec != slot.spec or state.initial_graph != slot.initial_graph:
                    _fail("restored theorem-scale journal slot changed")
                action_kinds = tuple(item.binding.action_kind for item in actions)
                total_decisions += len(actions)
                model_actions += sum(
                    action.binding.worker_identity_digest
                    in model_worker_identities
                    for action in actions
                )
                outputs: tuple[tuple[str, str, str], ...] = ()
                maximum_actions = 6 if linked.resolution.wave_id == WAVE_A else 4
                complete_chain = (
                    state.campaign_terminal is not None
                    and state.open_decision is None
                    and 4 <= len(actions) <= maximum_actions
                    and len(state.step_terminals) == len(actions)
                )
                if complete_chain:
                    if linked.resolution.wave_id == WAVE_A:
                        outputs = _wave_a_outputs(
                            linked=linked,
                            prepared=prepared,
                            local=local_by_id[campaign_id],
                            state=state,
                            actions=actions,
                            artifacts=artifacts,
                            store=store,
                        )
                    else:
                        outputs = _synthesis_outputs(
                            linked=linked,
                            slot=slot,
                            actions=actions,
                            artifacts=artifacts,
                            store=store,
                        )
                    derived_output_index.extend(
                        (campaign_id, role, media, digest_value)
                        for role, media, digest_value in outputs
                    )
                replayed.append(
                    TotalColoringTheoremScaleCampaignReplay(
                        campaign_id=campaign_id,
                        campaign_digest=slot.campaign_digest,
                        terminal_digest=(
                            None
                            if state.campaign_terminal is None
                            else state.campaign_terminal.campaign_terminal_digest
                        ),
                        stop_reason=(
                            None
                            if state.campaign_terminal is None
                            else state.campaign_terminal.stop_reason.value
                        ),
                        final_frontier_digest=state.frontier_digest,
                        completed_steps=state.completed_steps,
                        failed_steps=state.failed_steps,
                        action_kinds=action_kinds,
                        outputs=outputs,
                    )
                )
            counts = broker.counts
            if counts.total != total_decisions or (
                report.outcome == "success"
                and counts.acknowledged != total_decisions
            ):
                _fail("broker work inventory differs from journal decisions")
        finally:
            broker.close()
            ledger.close()

    campaigns = tuple(replayed)
    output_index = tuple(sorted(derived_output_index))
    report_rows = {
        campaign_id: (digest_value, stop_reason, completed, failed)
        for campaign_id, digest_value, stop_reason, completed, failed
        in report.campaign_rows
    }
    if len(report_rows) != len(report.campaign_rows):
        _fail("terminal report repeats a campaign row")
    expected_ids = {item.campaign_id for item in campaigns}
    if not set(report_rows).issubset(expected_ids):
        _fail("terminal report names a campaign outside the bootstrap")
    for item in campaigns:
        row = report_rows.get(item.campaign_id)
        if row is None:
            continue
        if (
            row[0] != item.campaign_digest
            or row[1] != item.stop_reason
            or row[2] != item.completed_steps
            or row[3] != item.failed_steps
        ):
            _fail("terminal campaign row differs from journal replay")
    if report.outcome == "success":
        if (
            set(report_rows) != expected_ids
            or any(item.terminal_digest is None for item in campaigns)
            or any(
                row[2] != ResearchStopReason.NO_ACTIONS.value
                for row in report.campaign_rows
            )
            or report.output_index != output_index
            or len(output_index)
            != 4 * _EXPECTED_COUNTS[linked.resolution.wave_id]
            or report.failure_reasons
        ):
            _fail("successful theorem-scale report differs from exact terminal replay")
    else:
        if not report.failure_reasons:
            _fail("partial theorem-scale report has no explicit failure reason")
        derived_set = set(output_index)
        if any(item not in derived_set for item in report.output_index):
            _fail("partial report names an output not reconstructed from journal")
        output_index = report.output_index
    if (
        report.theorem_scale_plan_digest != linked.plan.payload_digest
        or report.wave_resolution_digest != linked.resolution.payload_digest
        or report.bootstrap_manifest_digest
        != linked.launch.bootstrap_manifest_digest
        or report.wave_id != linked.resolution.wave_id
        or report.model_actions != model_actions
        or report.aggregate_model_actions
        != linked.bootstrap["prior_model_actions"] + model_actions
    ):
        _fail("terminal report plan/bootstrap/model-action budget changed")
    _validate_report_budget_observation(
        linked=linked, report=report, model_actions=model_actions
    )
    _recompute_promotion(
        linked=linked,
        report=report,
        campaigns=campaigns,
        output_index=output_index,
    )
    next_resolution = _derive_next_resolution(
        linked=linked,
        report=report,
        output_index=output_index,
        store=store,
    )
    return _ReplayFacts(
        campaigns=campaigns,
        output_index=output_index,
        next_resolution=next_resolution,
    )


def _load_archive_index(
    *,
    ledger: SQLiteLedger,
    store: FilesystemContentAddressedStore,
    bootstrap_digest: str,
) -> TotalColoringTheoremScaleWaveArchiveIndex:
    matches: list[TotalColoringTheoremScaleWaveArchiveIndex] = []
    for record in ledger.records(kind=THEOREM_SCALE_ARCHIVE_INDEX_RECORD_KIND):
        try:
            index = TotalColoringTheoremScaleWaveArchiveIndex.from_bytes(
                record.canonical_bytes
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            raise TotalColoringTheoremScaleArchiveError(
                "ledger contains a malformed theorem-scale archive index"
            ) from exc
        if record.content_id != index.payload_digest:
            _fail("theorem-scale archive index ledger identity changed")
        if index.bootstrap_manifest_digest != bootstrap_digest:
            continue
        payload = _cas_get(store, index.payload_digest, "theorem-scale archive index")
        if payload != index.to_bytes():
            _fail("ledger and CAS theorem-scale archive index bytes differ")
        matches.append(index)
    if len(matches) != 1:
        _fail("launch bootstrap does not select exactly one theorem-scale archive index")
    return matches[0]


def _validate_index_links(
    *,
    index: TotalColoringTheoremScaleWaveArchiveIndex,
    linked: _LinkedWave,
    report: TotalColoringTheoremScaleWaveReport,
    replay: _ReplayFacts,
    review: TotalColoringWaveCHumanReview | None,
) -> None:
    expected_next = (
        None
        if replay.next_resolution is None
        else replay.next_resolution.payload_digest
    )
    if (
        index.bootstrap_manifest_digest != linked.launch.bootstrap_manifest_digest
        or index.theorem_scale_plan_digest != linked.plan.payload_digest
        or index.wave_resolution_digest != linked.resolution.payload_digest
        or index.wave_id != linked.resolution.wave_id
        or index.target_snapshot_digest != linked.plan.target_snapshot_digest
        or index.model_boundary_manifest_digest != linked.boundary.payload_digest
        or index.wave_a_corpus_manifest_digest
        != (None if linked.corpus is None else linked.corpus.payload_digest)
        or index.prior_wave_report_digest
        != (
            None
            if linked.prior_report is None
            else linked.prior_report.payload_digest
        )
        or index.wave_c_human_review_digest
        != (None if review is None else review.payload_digest)
        or index.terminal_report_digest != report.payload_digest
        or index.next_wave_resolution_digest != expected_next
        or index.live_launch_permit_digest
        != report.live_launch_permit_digest
        or index.live_readiness_report_digest
        != report.live_readiness_report_digest
        or index.campaign_digests != linked.launch.campaign_digests
    ):
        _fail("theorem-scale archive index is cross-wired")


def materialize_total_coloring_theorem_scale_wave_archive_metadata(
    run_root: str | os.PathLike[str],
    *,
    expected_git_identity: GitRepositoryIdentity | None = None,
) -> TotalColoringTheoremScaleWaveArchiveIndex:
    """Replay a stopped live wave, then append its inert discoverability index."""

    root = Path(run_root).resolve(strict=True)
    if root.is_symlink() or not root.is_dir():
        _fail("theorem-scale run root is unsafe")
    try:
        launch_payload = _read_regular(
            root / "launch-manifest.json", 2 * 1024 * 1024, "launch manifest"
        )
        launch = PinnedSingleVMLaunchManifest.from_bytes(launch_payload)
    except Exception as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "theorem-scale public launch manifest is invalid"
        ) from exc
    if launch.paths.run_root.resolve(strict=True) != root:
        _fail("theorem-scale launch manifest belongs to another run root")
    store = FilesystemContentAddressedStore(launch.paths.authority_store_root)
    bootstrap_payload = _cas_get(
        store,
        launch.bootstrap_manifest_digest,
        "theorem-scale bootstrap",
        maximum=MAX_THEOREM_SCALE_BOOTSTRAP_BYTES,
    )
    bootstrap, _campaigns = _parse_bootstrap(bootstrap_payload)
    prior_path = root / THEOREM_SCALE_PRIOR_REPORT_FILENAME
    if bootstrap["wave_id"] == WAVE_A:
        if prior_path.exists() or prior_path.is_symlink():
            _fail("Wave A source unexpectedly owns a predecessor report")
        prior_payload = None
    else:
        prior_payload = _owner_read(
            prior_path,
            MAX_THEOREM_SCALE_REPORT_BYTES,
            "prior theorem-scale wave report",
        )
    linked = _load_linked_wave(
        launch, store, prior_report_payload=prior_payload
    )
    owner_bootstrap = _owner_read(
        root / THEOREM_SCALE_WAVE_BOOTSTRAP_FILENAME,
        MAX_THEOREM_SCALE_BOOTSTRAP_BYTES,
        "theorem-scale bootstrap",
    )
    if owner_bootstrap != linked.bootstrap_payload:
        _fail("owner theorem-scale bootstrap differs from public launch/CAS")
    report_payload = _owner_read(
        root / THEOREM_SCALE_WAVE_REPORT_FILENAME,
        MAX_THEOREM_SCALE_REPORT_BYTES,
        "theorem-scale wave report",
    )
    try:
        report = TotalColoringTheoremScaleWaveReport.from_bytes(report_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "owner theorem-scale wave report is invalid"
        ) from exc
    if _cas_get(store, report.payload_digest, "theorem-scale wave report") != report_payload:
        _fail("owner and CAS theorem-scale report bytes differ")
    evidence = _load_source_launch_evidence(
        root=root,
        linked=linked,
        report=report,
        expected_git_identity=expected_git_identity,
    )
    replay = _replay_databases(
        ledger_path=launch.paths.authority_ledger_path,
        broker_path=launch.paths.broker_database_path,
        store=store,
        linked=linked,
        report=report,
    )
    review = _load_source_wave_c_review(
        root=root,
        linked=linked,
        report=report,
        store=store,
    )
    _effective_promotion_passed(report, review)
    if replay.next_resolution is not None:
        store.put(
            replay.next_resolution.to_bytes(),
            expected_id=replay.next_resolution.payload_digest,
        )
    for payload, expected in (
        (evidence.permit_payload, report.live_launch_permit_digest),
        (evidence.readiness_payload, report.live_readiness_report_digest),
        (
            evidence.command_plan_payload,
            sha256_digest(evidence.command_plan_payload),
        ),
        (evidence.lifecycle_payload, sha256_digest(evidence.lifecycle_payload)),
    ):
        if expected is None:
            _fail("live archive evidence digest is absent")
        store.put(payload, expected_id=expected)
    for _role, payload in evidence.verification_payloads:
        store.put(payload, expected_id=sha256_digest(payload))
    index = TotalColoringTheoremScaleWaveArchiveIndex(
        bootstrap_manifest_digest=launch.bootstrap_manifest_digest,
        theorem_scale_plan_digest=linked.plan.payload_digest,
        wave_resolution_digest=linked.resolution.payload_digest,
        wave_id=linked.resolution.wave_id,
        target_snapshot_digest=linked.plan.target_snapshot_digest,
        model_boundary_manifest_digest=linked.boundary.payload_digest,
        wave_a_corpus_manifest_digest=(
            None if linked.corpus is None else linked.corpus.payload_digest
        ),
        prior_wave_report_digest=(
            None
            if linked.prior_report is None
            else linked.prior_report.payload_digest
        ),
        wave_c_human_review_digest=(
            None if review is None else review.payload_digest
        ),
        terminal_report_digest=report.payload_digest,
        next_wave_resolution_digest=(
            None
            if replay.next_resolution is None
            else replay.next_resolution.payload_digest
        ),
        live_launch_permit_digest=_digest(
            report.live_launch_permit_digest, "report permit"
        ),
        live_readiness_report_digest=_digest(
            report.live_readiness_report_digest, "report readiness"
        ),
        process_generation=evidence.process_generation,
        process_command_plan_digest=sha256_digest(evidence.command_plan_payload),
        process_lifecycle_digest=sha256_digest(evidence.lifecycle_payload),
        process_verification_digests=tuple(
            (role, sha256_digest(payload))
            for role, payload in evidence.verification_payloads
        ),
        campaign_digests=launch.campaign_digests,
    )
    store.put(index.to_bytes(), expected_id=index.payload_digest)
    ledger = SQLiteLedger(launch.paths.authority_ledger_path)
    try:
        existing = []
        for record in ledger.records(kind=THEOREM_SCALE_ARCHIVE_INDEX_RECORD_KIND):
            parsed = TotalColoringTheoremScaleWaveArchiveIndex.from_bytes(
                record.canonical_bytes
            )
            if parsed.bootstrap_manifest_digest == index.bootstrap_manifest_digest:
                existing.append(parsed)
        if not existing:
            record = ledger.append_record(
                THEOREM_SCALE_ARCHIVE_INDEX_RECORD_KIND,
                index.to_bytes(),
                expected_id=index.payload_digest,
            )
            if record.content_id != index.payload_digest:
                _fail("persisted theorem-scale archive index identity changed")
        elif existing != [index]:
            _fail("bootstrap already names a different theorem-scale archive index")
        ledger.validate_integrity()
    finally:
        ledger.close()
    return index


def reopen_total_coloring_theorem_scale_wave_archive(
    restored_root: str | os.PathLike[str],
    *,
    expected_manifest_digest: str | None = None,
) -> TotalColoringTheoremScaleWaveArchiveReplay:
    """Discover the inert index and semantically replay one restored wave."""

    root = Path(restored_root).resolve(strict=True)
    manifest = verify_campaign_archive(
        root, expected_manifest_digest=expected_manifest_digest
    )
    roles = {item.role: item for item in manifest.files}
    launch_item = roles["public-launch-manifest"]
    try:
        launch_payload = _read_regular(
            root.joinpath(*PurePosixPath(launch_item.path).parts),
            2 * 1024 * 1024,
            "restored public launch manifest",
        )
        launch = PinnedSingleVMLaunchManifest.from_bytes(launch_payload)
    except Exception as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "restored theorem-scale launch manifest is invalid"
        ) from exc
    store = FilesystemContentAddressedStore(root / "cas")
    if manifest.campaign_digests != launch.campaign_digests:
        _fail("archive manifest campaign identities differ from launch")
    ledger_path = root / "sqlite" / "authority-ledger.sqlite3"
    broker_path = root / "sqlite" / "broker-control.sqlite3"
    with tempfile.TemporaryDirectory(
        prefix="proofgraph-theorem-scale-index-replay-"
    ) as raw:
        copied = Path(raw) / "authority.sqlite3"
        try:
            _sqlite_online_backup(ledger_path, copied, "restored authority ledger")
        except Exception as exc:
            raise TotalColoringTheoremScaleArchiveError(
                "cannot snapshot restored authority ledger"
            ) from exc
        ledger = SQLiteLedger(copied)
        try:
            ledger.validate_integrity()
            index = _load_archive_index(
                ledger=ledger,
                store=store,
                bootstrap_digest=launch.bootstrap_manifest_digest,
            )
        finally:
            ledger.close()
    linked = _load_linked_wave(
        launch,
        store,
        prior_report_digest=index.prior_wave_report_digest,
    )
    report_payload = _cas_get(
        store,
        index.terminal_report_digest,
        "theorem-scale terminal report",
        maximum=MAX_THEOREM_SCALE_REPORT_BYTES,
    )
    try:
        report = TotalColoringTheoremScaleWaveReport.from_bytes(report_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise TotalColoringTheoremScaleArchiveError(
            "archive-indexed theorem-scale report is invalid"
        ) from exc
    _validate_archived_launch_evidence(
        manifest=manifest,
        index=index,
        linked=linked,
        report=report,
        store=store,
    )
    replay = _replay_databases(
        ledger_path=ledger_path,
        broker_path=broker_path,
        store=store,
        linked=linked,
        report=report,
    )
    review = _load_archived_wave_c_review(
        index=index,
        linked=linked,
        report=report,
        store=store,
    )
    effective_promotion = _effective_promotion_passed(report, review)
    _validate_index_links(
        index=index,
        linked=linked,
        report=report,
        replay=replay,
        review=review,
    )
    if replay.next_resolution is not None:
        payload = _cas_get(
            store,
            replay.next_resolution.payload_digest,
            "next-wave resolution",
        )
        try:
            retained = TotalColoringWaveResolution.from_bytes(payload, linked.plan)
        except (TypeError, ValueError, RuntimeError) as exc:
            raise TotalColoringTheoremScaleArchiveError(
                "archive-indexed next-wave resolution is invalid"
            ) from exc
        if retained != replay.next_resolution:
            _fail("archive-indexed next-wave resolution changed")
    return TotalColoringTheoremScaleWaveArchiveReplay(
        archive_manifest_digest=manifest.manifest_digest,
        archive_index_digest=index.payload_digest,
        bootstrap_manifest_digest=linked.launch.bootstrap_manifest_digest,
        theorem_scale_plan_digest=linked.plan.payload_digest,
        wave_resolution_digest=linked.resolution.payload_digest,
        terminal_report_digest=report.payload_digest,
        wave_id=linked.resolution.wave_id,
        outcome=report.outcome,
        promotion_passed=report.promotion_passed,
        effective_promotion_passed=effective_promotion,
        aggregate_model_actions=report.aggregate_model_actions,
        prior_wave_report_digest=index.prior_wave_report_digest,
        wave_c_human_review_digest=index.wave_c_human_review_digest,
        next_wave_resolution_digest=index.next_wave_resolution_digest,
        live_launch_permit_digest=index.live_launch_permit_digest,
        live_readiness_report_digest=index.live_readiness_report_digest,
        process_generation=index.process_generation,
        process_command_plan_digest=index.process_command_plan_digest,
        process_lifecycle_digest=index.process_lifecycle_digest,
        process_verification_digests=index.process_verification_digests,
        campaigns=replay.campaigns,
        output_index=replay.output_index,
    )


def create_total_coloring_theorem_scale_wave_archive(
    run_root: str | os.PathLike[str],
    archive_root: str | os.PathLike[str],
    *,
    git_identity: GitRepositoryIdentity,
) -> CreatedTotalColoringTheoremScaleWaveArchive:
    """Materialize target metadata, generic-archive, restore, and target-replay."""

    if type(git_identity) is not GitRepositoryIdentity:
        raise TypeError("git_identity must be an exact GitRepositoryIdentity")
    git_identity.__post_init__()
    index = materialize_total_coloring_theorem_scale_wave_archive_metadata(
        run_root, expected_git_identity=git_identity
    )
    manifest = create_campaign_archive(
        run_root, archive_root, git_identity=git_identity
    )
    archive = Path(archive_root).resolve(strict=True)
    with tempfile.TemporaryDirectory(
        prefix=f".{archive.name}.theorem-scale-drill-", dir=archive.parent
    ) as raw:
        restored = Path(raw) / "restored"
        generic = restore_campaign_archive(
            archive,
            restored,
            expected_manifest_digest=manifest.manifest_digest,
        )
        target = reopen_total_coloring_theorem_scale_wave_archive(
            restored,
            expected_manifest_digest=manifest.manifest_digest,
        )
    if target.archive_index_digest != index.payload_digest:
        _fail("target archive drill reopened another theorem-scale index")
    return CreatedTotalColoringTheoremScaleWaveArchive(
        manifest=manifest,
        index=index,
        generic_reopen=generic,
        target_replay=target,
    )


__all__ = [
    "MAX_THEOREM_SCALE_ARCHIVE_INDEX_BYTES",
    "MAX_THEOREM_SCALE_BOOTSTRAP_BYTES",
    "THEOREM_SCALE_ARCHIVE_INDEX_PROFILE",
    "THEOREM_SCALE_ARCHIVE_INDEX_RECORD_KIND",
    "THEOREM_SCALE_ARCHIVE_REPLAY_PROFILE",
    "THEOREM_SCALE_WAVE_BOOTSTRAP_FILENAME",
    "THEOREM_SCALE_WAVE_REPORT_FILENAME",
    "CreatedTotalColoringTheoremScaleWaveArchive",
    "TotalColoringTheoremScaleArchiveError",
    "TotalColoringTheoremScaleCampaignReplay",
    "TotalColoringTheoremScaleWaveArchiveIndex",
    "TotalColoringTheoremScaleWaveArchiveReplay",
    "create_total_coloring_theorem_scale_wave_archive",
    "materialize_total_coloring_theorem_scale_wave_archive_metadata",
    "reopen_total_coloring_theorem_scale_wave_archive",
]
