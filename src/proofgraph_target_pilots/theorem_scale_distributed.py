"""Pinned single-VM process composition for theorem-scale Total Coloring.

This is the target-owned last mile between the frozen theorem-scale runner and
the existing distributed runtime.  It intentionally supports one resolved
wave at a time: twelve Wave A campaigns, three Wave B campaigns, or one Wave C
campaign on four equally capable physical workers, the pinned loopback mTLS
coordinator, and the portfolio UI.  Broker, fencing,
control-plane, worker, UI, and process-supervisor semantics stay in their
generic modules.

The result-free A, B, or C bootstrap is frozen before live readiness and
launch-permit evidence is bound.  Every process independently reloads the complete
deployment and verifies both evidence files before it opens a listener or
claims work.  All mathematical outputs remain authority-inert.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import http.client
import json
import os
from pathlib import Path
import signal
import shutil
import stat
import sys
import tempfile
import threading
import time
from typing import Any, ClassVar, Final, Mapping, Sequence

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import ContentAddressedStore, FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.campaign import (
    ResearchAttemptExecutor,
    ResearchCampaignResult,
    ResearchCampaignRunner,
)
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CodexCliResearchWorker,
    CodexOutputRoleSpec,
)
from proofgraph_research.distributed_activity import (
    ExperimentalDistributedActivityStore,
)
from proofgraph_research.distributed_campaign_fleet import (
    DistributedCampaignFleetTick,
    ExperimentalDistributedCampaignFleet,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_http import (
    DistributedHTTPError,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.distributed_worker import (
    DistributedWorkerAgent,
    DistributedWorkerRetryableError,
)
from proofgraph_research.journal import ResearchJournal, ResearchStopReason
from proofgraph_research.live_readiness_canary import (
    LIVE_READINESS_MAX_REPORT_BYTES,
)
from proofgraph_research.runtime_activity import ResearchRuntimeActivitySink
from proofgraph_research.single_vm_launch import (
    PINNED_REPOSITORY_ROOT,
    PINNED_WORKER_COUNT,
    PinnedSingleVMLaunchRequest,
    PreparedPinnedSingleVMLaunch,
    load_pinned_single_vm_launch,
    provision_pinned_single_vm_launch,
    worker_principal_id,
)
from proofgraph_research.single_vm_processes import (
    PinnedSingleVMProcessCommands,
    PinnedSingleVMProcessRun,
    PinnedSingleVMProcessSupervisor,
)
from proofgraph_spider_research.end_to_end_deployment import (
    build_spider_live_codex_boundary_config,
)
from proofgraph_spider_research.end_to_end_live import (
    CODEX_ROLE_CONSTRUCTOR,
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
)

from .campaign import (
    TOTAL_COLORING_CANDIDATE_ACTION_KIND,
)
from .distributed_campaign import (
    DEFAULT_TOTAL_COLORING_MODEL,
    DEFAULT_TOTAL_COLORING_MODEL_SCRATCH,
    DEFAULT_TOTAL_COLORING_NATIVE_CODEX,
    build_total_coloring_live_boundary_config,
)
from .live_launch_permit import (
    TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES,
    TotalColoringLiveLaunchPermit,
    bind_total_coloring_live_launch_permit,
    prepare_total_coloring_live_launch_permit,
    verify_total_coloring_live_launch_permit,
    write_total_coloring_live_launch_permit,
)
from .synthesis import (
    SYNTHESIS_STAGES,
    TotalColoringSynthesisChecker,
    TotalColoringSynthesisPlan,
    TotalColoringSynthesisStageTask,
    total_coloring_synthesis_output_role_specs,
)
from .theorem import (
    LEMMA_STAGE,
    SKEPTIC_STAGE,
    TotalColoringLemmaChecker,
    TotalColoringLemmaTask,
    TotalColoringSkepticChecker,
    TotalColoringSkepticTask,
    total_coloring_theorem_output_role_specs,
)
from .theorem_scale_corpus import (
    TotalColoringTheoremScaleCorpusManifest,
    build_total_coloring_theorem_scale_corpus,
    publish_total_coloring_theorem_scale_corpus,
)
from .theorem_scale_plan import (
    MAX_MODEL_ACTIONS,
    WAVE_A,
    WAVE_B,
    WAVE_C,
    TotalColoringTheoremScalePlan,
    TotalColoringWaveResolution,
    build_total_coloring_theorem_scale_plan,
    materialize_total_coloring_wave_runner_payload,
    resolve_total_coloring_wave,
)
from .theorem_scale_runner import (
    PreparedTotalColoringTheoremScaleWave,
    TotalColoringTheoremScaleRouteDescriptor,
    TotalColoringTheoremScaleWaveReport,
    _collect_outputs,
    finalize_total_coloring_theorem_scale_wave,
    prepare_total_coloring_theorem_scale_wave,
)


THEOREM_SCALE_DISTRIBUTED_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleDistributedWave@1"
)
THEOREM_SCALE_REOPEN_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleDistributedReopen@1"
)
THEOREM_SCALE_FIXTURE_READINESS_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleNoModelReadiness@1"
)
THEOREM_SCALE_FIXTURE_PERMIT_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleNoModelPermit@1"
)
THEOREM_SCALE_VERIFICATION_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleProcessVerification@1"
)
THEOREM_SCALE_START_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleWaveStart@1"
)
THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON: Final[str] = (
    "operator-or-supervisor-stop"
)

TARGET_FILENAME: Final[str] = "theorem-scale-target.json"
PLAN_FILENAME: Final[str] = "theorem-scale-plan.json"
CORPUS_FILENAME: Final[str] = "theorem-scale-corpus.json"
PRIOR_REPORT_FILENAME: Final[str] = "theorem-scale-prior-wave-report.json"
RESOLUTION_FILENAME: Final[str] = "theorem-scale-wave-resolution.json"
RUNNER_FILENAME: Final[str] = "theorem-scale-runner-input.json"
BOOTSTRAP_FILENAME: Final[str] = "theorem-scale-wave-bootstrap.json"
BOUNDARY_FILENAME: Final[str] = "theorem-scale-model-boundary.json"
REPORT_FILENAME: Final[str] = "theorem-scale-wave-report.json"
START_FILENAME: Final[str] = "theorem-scale-wave-start.json"
READINESS_DIRECTORY: Final[str] = "theorem-scale-live-readiness"
PERMIT_DIRECTORY: Final[str] = "theorem-scale-live-permits"
VERIFICATION_DIRECTORY: Final[str] = "theorem-scale-launch-verifications"
FIXTURE_BARRIER_DIRECTORY: Final[str] = "theorem-scale-fixture-barrier"

MAX_DEPLOYMENT_RECORD_BYTES: Final[int] = 16 * 1024 * 1024
MAX_READINESS_RECORDS: Final[int] = 64
WAVE_CAMPAIGN_COUNTS: Final[dict[str, int]] = {
    WAVE_A: 12,
    WAVE_B: 3,
    WAVE_C: 1,
}
WAVE_WALL_TIME_MS: Final[dict[str, int]] = {
    WAVE_A: 6 * 60 * 60 * 1000,
    WAVE_B: 3 * 60 * 60 * 1000,
    WAVE_C: 2 * 60 * 60 * 1000,
}
WAVE_MODEL_ACTIONS: Final[dict[str, int]] = {
    WAVE_A: 48,
    WAVE_B: 12,
    WAVE_C: 4,
}
MODULE_REPOSITORY_ROOT: Final[Path] = Path(__file__).resolve().parents[2]
DEFAULT_TARGET_PATH: Final[Path] = (
    PINNED_REPOSITORY_ROOT
    / "problems"
    / "total_coloring_delta6_pilot"
    / "target.json"
)
_PROCESS_ROLES: Final[tuple[str, ...]] = (
    "coordinator",
    "worker-000",
    "worker-001",
    "worker-002",
    "worker-003",
    "ui",
)


class TotalColoringTheoremScaleDistributedError(RuntimeError):
    """The pinned theorem-scale process composition is ambiguous or cross-wired."""


def _fail(message: str) -> None:
    raise TotalColoringTheoremScaleDistributedError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringTheoremScaleDistributedError(
            f"{label} is not a canonical digest"
        ) from exc


def _canonical_object(payload: bytes, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_DEPLOYMENT_RECORD_BYTES:
        _fail(f"{label} bytes are empty or oversized")
    try:
        raw = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise TotalColoringTheoremScaleDistributedError(
            f"{label} is not canonical JSON"
        ) from exc
    if type(raw) is not dict or canonical_json_bytes(raw) != payload:
        _fail(f"{label} is not canonical JSON")
    return raw


def _owner_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    metadata = path.lstat()
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        _fail(f"owner directory is unsafe: {path}")
    path.chmod(0o700)


def _write_new_owner_file(path: Path, payload: bytes) -> None:
    if type(payload) is not bytes or not payload:
        _fail("owner file payload is empty")
    _owner_directory(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise TotalColoringTheoremScaleDistributedError(
            f"owner file already exists or is unsafe: {path}"
        ) from exc
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _read_owner_file(path: Path, maximum: int, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise TotalColoringTheoremScaleDistributedError(
            f"{label} is unavailable"
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
        or not 0 < len(payload) <= maximum
    ):
        _fail(f"{label} is not one bounded owner-only regular file")
    return payload


def _target_snapshot(path: Path) -> bytes:
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise TotalColoringTheoremScaleDistributedError(
            "Total Coloring target snapshot is unavailable"
        ) from exc
    if payload.endswith(b"\n"):
        payload = payload[:-1]
    _canonical_object(payload, "Total Coloring target snapshot")
    # The corpus builder owns the exact target identity check.
    build_total_coloring_theorem_scale_plan(payload)
    return payload


def _coordinator_identity(bootstrap_digest: str) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "bootstrap_manifest_digest": _digest(
                    bootstrap_digest, "coordinator bootstrap"
                ),
                "composition_source_digest": sha256_digest(
                    Path(__file__).read_bytes()
                ),
                "profile": (
                    "proofgraph.targets/TotalColoringTheoremScaleCoordinator@1"
                ),
            }
        )
    )


@dataclass(frozen=True, slots=True)
class PreparedTotalColoringTheoremScaleDistributedWave:
    """Exact reconstructable theorem-scale wave plus its pinned local launch."""

    launch: PreparedPinnedSingleVMLaunch
    target_snapshot_payload: bytes
    plan: TotalColoringTheoremScalePlan
    corpus: TotalColoringTheoremScaleCorpusManifest | None
    prior_wave_report: TotalColoringTheoremScaleWaveReport | None
    resolution: TotalColoringWaveResolution
    runner_payload: bytes
    wave: PreparedTotalColoringTheoremScaleWave
    boundary_manifest: SpiderLiveCodexBoundaryManifest | None
    profile: str = THEOREM_SCALE_DISTRIBUTED_PROFILE

    def __post_init__(self) -> None:
        if type(self.launch) is not PreparedPinnedSingleVMLaunch:
            _fail("distributed theorem-scale launch has another type")
        if type(self.plan) is not TotalColoringTheoremScalePlan:
            _fail("distributed theorem-scale plan has another type")
        if type(self.resolution) is not TotalColoringWaveResolution:
            _fail("distributed theorem-scale resolution has another type")
        if type(self.wave) is not PreparedTotalColoringTheoremScaleWave:
            _fail("distributed theorem-scale runner has another type")
        if self.profile != THEOREM_SCALE_DISTRIBUTED_PROFILE:
            _fail("distributed theorem-scale profile changed")
        self.launch.__post_init__()
        self.plan.__post_init__()
        self.resolution.__post_init__()
        self.wave.__post_init__()
        expected_plan = build_total_coloring_theorem_scale_plan(
            self.target_snapshot_payload
        )
        expected_runner = materialize_total_coloring_wave_runner_payload(
            self.plan, self.resolution
        )
        wave_plan = self.plan.wave(self.resolution.wave_id)
        if self.resolution.wave_id == WAVE_A:
            if (
                type(self.corpus) is not TotalColoringTheoremScaleCorpusManifest
                or self.prior_wave_report is not None
            ):
                _fail("Wave A must own its corpus and cannot import a prior report")
            self.corpus.__post_init__()
            expected_resolution = resolve_total_coloring_wave(
                self.plan, WAVE_A, self.corpus.bindings
            )
            if self.corpus.theorem_scale_plan_digest != self.plan.payload_digest:
                _fail("Wave A corpus differs from its theorem-scale plan")
        else:
            if self.corpus is not None or type(
                self.prior_wave_report
            ) is not TotalColoringTheoremScaleWaveReport:
                _fail("Wave B/C must import exactly one prior wave report")
            self.prior_wave_report.__post_init__()
            expected_resolution = _resolution_from_prior_report(
                self.plan,
                self.resolution.wave_id,
                self.prior_wave_report,
                self.wave.store,
            )
            if self.wave.prior_model_actions != (
                self.prior_wave_report.aggregate_model_actions
            ):
                _fail("wave aggregate model usage was not inherited from its predecessor")
        full_routes = self.wave.route_inventory
        if (
            self.plan != expected_plan
            or self.resolution != expected_resolution
            or self.runner_payload != expected_runner
            or self.wave.wave_id != self.resolution.wave_id
            or self.wave.plan != self.plan
            or self.wave.resolution != self.resolution
            or self.wave.runner_payload != self.runner_payload
            or len(self.wave.slots)
            != WAVE_CAMPAIGN_COUNTS[self.resolution.wave_id]
            or len(self.wave.campaign_ids_by_digest)
            != WAVE_CAMPAIGN_COUNTS[self.resolution.wave_id]
            or wave_plan.wall_time_ms
            != WAVE_WALL_TIME_MS[self.resolution.wave_id]
            or wave_plan.maximum_model_actions
            != WAVE_MODEL_ACTIONS[self.resolution.wave_id]
            or self.plan.maximum_model_actions != MAX_MODEL_ACTIONS
            or self.launch.manifest.bootstrap_manifest_digest
            != self.wave.bootstrap_manifest_digest
            or self.launch.manifest.coordinator_identity_digest
            != _coordinator_identity(self.wave.bootstrap_manifest_digest)
            or self.launch.manifest.campaign_digests
            != tuple(sorted(slot.campaign_digest for slot in self.wave.slots))
            or self.launch.manifest.route_inventory != full_routes
            or self.launch.manifest.worker_route_assignments
            != tuple(full_routes for _slot in range(PINNED_WORKER_COUNT))
            or self.wave.worker_capability_partition
            != tuple((slot, full_routes) for slot in range(PINNED_WORKER_COUNT))
        ):
            _fail("distributed theorem-scale components differ")
        if self.wave.fixture:
            if self.boundary_manifest is not None:
                _fail("no-model theorem-scale deployment has a model boundary")
        else:
            if type(self.boundary_manifest) is not SpiderLiveCodexBoundaryManifest:
                _fail("live theorem-scale deployment lacks its model boundary")
            self.boundary_manifest.__post_init__()
            if (
                self.wave.model != self.boundary_manifest.model
                or self.wave.model_boundary_manifest_digest
                != self.boundary_manifest.payload_digest
            ):
                _fail("live theorem-scale model boundary changed")

    @property
    def run_root(self) -> Path:
        return self.launch.paths.run_root

    @property
    def bootstrap_path(self) -> Path:
        return self.run_root / BOOTSTRAP_FILENAME

    @property
    def report_path(self) -> Path:
        return self.run_root / REPORT_FILENAME

    @property
    def readiness_root(self) -> Path:
        return self.run_root / READINESS_DIRECTORY

    @property
    def permit_root(self) -> Path:
        return self.run_root / PERMIT_DIRECTORY

    @property
    def verification_root(self) -> Path:
        return self.run_root / VERIFICATION_DIRECTORY

    @property
    def barrier_root(self) -> Path:
        return self.run_root / FIXTURE_BARRIER_DIRECTORY

    def permit_path(self, digest: str) -> Path:
        permit = _digest(digest, "permit").removeprefix("sha256:")
        return self.permit_root / f"{permit}.json"


def _validate_prior_report(
    plan: TotalColoringTheoremScalePlan,
    wave_id: str,
    report: TotalColoringTheoremScaleWaveReport,
) -> str:
    if wave_id not in (WAVE_B, WAVE_C):
        _fail("only Wave B/C may import a predecessor report")
    report.__post_init__()
    expected_prior = plan.wave(wave_id).predecessor_wave_id
    if (
        expected_prior is None
        or report.theorem_scale_plan_digest != plan.payload_digest
        or report.wave_id != expected_prior
        or report.outcome != "success"
        or report.promotion_passed is not True
        or report.failure_reasons
        or report.aggregate_model_actions > MAX_MODEL_ACTIONS
    ):
        _fail("prior wave report did not pass the exact promotion boundary")
    return expected_prior


def _resolution_from_prior_report(
    plan: TotalColoringTheoremScalePlan,
    wave_id: str,
    report: TotalColoringTheoremScaleWaveReport,
    source_store: ContentAddressedStore,
) -> TotalColoringWaveResolution:
    expected_prior = _validate_prior_report(plan, wave_id, report)
    if not isinstance(source_store, ContentAddressedStore):
        raise TypeError("prior source store must implement ContentAddressedStore")
    output_index = {
        (campaign, role, media): digest
        for campaign, role, media, digest in report.output_index
    }
    if len(output_index) != len(report.output_index):
        _fail("prior wave report output index contains duplicate typed keys")
    bindings = []
    for source_wave, campaign, role, media in plan.wave(
        wave_id
    ).required_artifacts:
        if source_wave != expected_prior:
            _fail("current wave requires an unexpected predecessor wave")
        try:
            digest = output_index[(campaign, role, media)]
        except KeyError as exc:
            raise TotalColoringTheoremScaleDistributedError(
                "prior report lacks one exact current-wave source"
            ) from exc
        if not source_store.contains(digest):
            _fail("prior source CAS lacks a report-indexed payload")
        payload = source_store.get(digest)
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            _fail("prior source CAS changed a report-indexed payload")
        bindings.append((source_wave, campaign, role, media, digest))
    return resolve_total_coloring_wave(plan, wave_id, tuple(bindings))


def _materialize_wave(
    *,
    store: FilesystemContentAddressedStore,
    target_snapshot_payload: bytes,
    wave_id: str,
    fixture: bool,
    model: str | None,
    boundary_manifest: SpiderLiveCodexBoundaryManifest | None,
    prior_wave_report: TotalColoringTheoremScaleWaveReport | None,
    source_store: ContentAddressedStore | None,
    expected_resolution_payload: bytes | None = None,
) -> tuple[
    TotalColoringTheoremScalePlan,
    TotalColoringTheoremScaleCorpusManifest | None,
    TotalColoringTheoremScaleWaveReport | None,
    TotalColoringWaveResolution,
    bytes,
    PreparedTotalColoringTheoremScaleWave,
]:
    plan = build_total_coloring_theorem_scale_plan(target_snapshot_payload)
    if wave_id == WAVE_A:
        if prior_wave_report is not None or source_store is not None:
            _fail("Wave A cannot import predecessor campaign state")
        corpus = build_total_coloring_theorem_scale_corpus(
            target_snapshot_payload, plan=plan
        )
        bindings = publish_total_coloring_theorem_scale_corpus(
            store, target_snapshot_payload, plan=plan
        )
        if bindings != corpus.bindings:
            _fail("published theorem-scale corpus bindings changed")
        resolution = resolve_total_coloring_wave(plan, WAVE_A, bindings)
        prior_model_actions = 0
    else:
        if (
            type(prior_wave_report) is not TotalColoringTheoremScaleWaveReport
            or source_store is None
        ):
            _fail("Wave B/C require a canonical predecessor report and source CAS")
        corpus = None
        resolution = _resolution_from_prior_report(
            plan, wave_id, prior_wave_report, source_store
        )
        for _source_wave, _campaign, _role, _media, digest in resolution.bindings:
            payload = source_store.get(digest)
            if store.put(payload, expected_id=digest) != digest:
                _fail("new authority CAS changed an imported predecessor payload")
        prior_model_actions = prior_wave_report.aggregate_model_actions
    if expected_resolution_payload is not None:
        expected_resolution = TotalColoringWaveResolution.from_bytes(
            expected_resolution_payload, plan
        )
        if expected_resolution != resolution:
            _fail("operator-supplied canonical wave resolution changed")
    runner_payload = materialize_total_coloring_wave_runner_payload(
        plan, resolution
    )
    wave = prepare_total_coloring_theorem_scale_wave(
        plan=plan,
        resolution=resolution,
        runner_payload=runner_payload,
        store=store,
        fixture=fixture,
        model=model,
        boundary_manifest_digest=(
            None if boundary_manifest is None else boundary_manifest.payload_digest
        ),
        prior_model_actions=prior_model_actions,
    )
    retained_payloads = [
        target_snapshot_payload,
        plan.to_bytes(),
        resolution.to_bytes(),
        runner_payload,
        wave.bootstrap_payload(),
    ]
    if corpus is not None:
        retained_payloads.append(corpus.to_bytes())
    if prior_wave_report is not None:
        retained_payloads.append(prior_wave_report.to_bytes())
    for payload in retained_payloads:
        if store.put(payload) != sha256_digest(payload):
            _fail("content store changed theorem-scale deployment bytes")
    if boundary_manifest is not None:
        payload = boundary_manifest.to_bytes()
        if store.put(payload) != boundary_manifest.payload_digest:
            _fail("content store changed theorem-scale boundary bytes")
    return plan, corpus, prior_wave_report, resolution, runner_payload, wave


def provision_total_coloring_theorem_scale_wave(
    *,
    run_id: str,
    fixture: bool = False,
    model: str = DEFAULT_TOTAL_COLORING_MODEL,
    codex_executable: Path | None = None,
    model_scratch_root: Path = DEFAULT_TOTAL_COLORING_MODEL_SCRATCH,
    target_snapshot_payload: bytes | None = None,
    wave_id: str = WAVE_A,
    prior_wave_report_payload: bytes | None = None,
    prior_source_store: ContentAddressedStore | None = None,
    expected_resolution_payload: bytes | None = None,
) -> PreparedTotalColoringTheoremScaleDistributedWave:
    """Provision one exact resolved A/B/C wave and its pinned process topology."""

    if type(run_id) is not str:
        _fail("theorem-scale run ID must be an ASCII string")
    try:
        run_id_bytes = run_id.encode("ascii")
    except UnicodeEncodeError:
        _fail("theorem-scale run ID must be an ASCII string")
    if len(run_id_bytes) > 42:
        _fail("theorem-scale run ID must be at most 42 ASCII characters for mTLS")
    if type(fixture) is not bool:
        raise TypeError("fixture must be a bool")
    target = (
        _target_snapshot(DEFAULT_TARGET_PATH)
        if target_snapshot_payload is None
        else target_snapshot_payload
    )
    # This also rejects any target other than the checked-in frozen corpus target.
    plan = build_total_coloring_theorem_scale_plan(target)
    plan.wave(wave_id)
    prior_report = (
        None
        if prior_wave_report_payload is None
        else TotalColoringTheoremScaleWaveReport.from_bytes(
            prior_wave_report_payload
        )
    )
    if wave_id == WAVE_A:
        if any(
            item is not None
            for item in (
                prior_report,
                prior_source_store,
                expected_resolution_payload,
            )
        ):
            _fail("Wave A does not accept prior-wave operator inputs")
    elif prior_report is None or prior_source_store is None:
        _fail("Wave B/C require --prior-wave-report and --prior-source-store")
    boundary: SpiderLiveCodexBoundaryManifest | None = None
    selected_model: str | None = None
    if not fixture:
        if MODULE_REPOSITORY_ROOT != PINNED_REPOSITORY_ROOT:
            _fail("live launch must run from the pinned /root/proofgraph checkout")
        boundary = build_total_coloring_live_boundary_config(
            model=model,
            codex_executable=codex_executable,
            model_scratch_root=model_scratch_root,
        ).manifest()
        selected_model = model
    with tempfile.TemporaryDirectory(
        prefix="proofgraph-theorem-scale-wave-plan-"
    ) as temporary:
        planning_store = FilesystemContentAddressedStore(
            Path(temporary) / "objects"
        )
        (
            _plan,
            _corpus,
            _prior,
            _resolution,
            _runner,
            planned,
        ) = _materialize_wave(
            store=planning_store,
            target_snapshot_payload=target,
            wave_id=wave_id,
            fixture=fixture,
            model=selected_model,
            boundary_manifest=boundary,
            prior_wave_report=prior_report,
            source_store=prior_source_store,
            expected_resolution_payload=expected_resolution_payload,
        )
    request = PinnedSingleVMLaunchRequest.uniform_routes(
        run_id=run_id,
        coordinator_identity_digest=_coordinator_identity(
            planned.bootstrap_manifest_digest
        ),
        bootstrap_manifest_digest=planned.bootstrap_manifest_digest,
        campaign_digests=tuple(
            sorted(slot.campaign_digest for slot in planned.slots)
        ),
        route_inventory=planned.route_inventory,
    )
    launch = provision_pinned_single_vm_launch(request)
    store = FilesystemContentAddressedStore(launch.paths.authority_store_root)
    plan, corpus, prior_report, resolution, runner_payload, wave = _materialize_wave(
        store=store,
        target_snapshot_payload=target,
        wave_id=wave_id,
        fixture=fixture,
        model=selected_model,
        boundary_manifest=boundary,
        prior_wave_report=prior_report,
        source_store=prior_source_store,
        expected_resolution_payload=expected_resolution_payload,
    )
    if wave.bootstrap_payload() != planned.bootstrap_payload():
        _fail("provisioned theorem-scale bootstrap changed after mTLS setup")
    records = [
        (TARGET_FILENAME, target),
        (PLAN_FILENAME, plan.to_bytes()),
        (RESOLUTION_FILENAME, resolution.to_bytes()),
        (RUNNER_FILENAME, runner_payload),
        (BOOTSTRAP_FILENAME, wave.bootstrap_payload()),
    ]
    if corpus is not None:
        records.append((CORPUS_FILENAME, corpus.to_bytes()))
    if prior_report is not None:
        records.append((PRIOR_REPORT_FILENAME, prior_report.to_bytes()))
    for filename, payload in records:
        _write_new_owner_file(launch.paths.run_root / filename, payload)
    if boundary is not None:
        _write_new_owner_file(
            launch.paths.run_root / BOUNDARY_FILENAME, boundary.to_bytes()
        )
    for directory in (
        launch.paths.run_root / READINESS_DIRECTORY,
        launch.paths.run_root / PERMIT_DIRECTORY,
        launch.paths.run_root / VERIFICATION_DIRECTORY,
        launch.paths.run_root / FIXTURE_BARRIER_DIRECTORY,
    ):
        _owner_directory(directory)
    deployment = PreparedTotalColoringTheoremScaleDistributedWave(
        launch=launch,
        target_snapshot_payload=target,
        plan=plan,
        corpus=corpus,
        prior_wave_report=prior_report,
        resolution=resolution,
        runner_payload=runner_payload,
        wave=wave,
        boundary_manifest=boundary,
    )
    if fixture:
        create_total_coloring_theorem_scale_fixture_launch_evidence(deployment)
    return load_total_coloring_theorem_scale_wave(deployment.run_root)


def load_total_coloring_theorem_scale_wave(
    run_root: str | Path,
) -> PreparedTotalColoringTheoremScaleDistributedWave:
    """Reload every immutable deployment input and reconstruct its exact slots."""

    launch = load_pinned_single_vm_launch(run_root)
    root = launch.paths.run_root
    target = _read_owner_file(root / TARGET_FILENAME, 1024 * 1024, "wave target")
    plan = TotalColoringTheoremScalePlan.from_bytes(
        _read_owner_file(root / PLAN_FILENAME, MAX_DEPLOYMENT_RECORD_BYTES, "wave plan")
    )
    resolution = TotalColoringWaveResolution.from_bytes(
        _read_owner_file(
            root / RESOLUTION_FILENAME,
            MAX_DEPLOYMENT_RECORD_BYTES,
            "wave resolution",
        ),
        plan,
    )
    runner_payload = _read_owner_file(
        root / RUNNER_FILENAME, MAX_DEPLOYMENT_RECORD_BYTES, "wave runner input"
    )
    bootstrap_payload = _read_owner_file(
        root / BOOTSTRAP_FILENAME,
        MAX_DEPLOYMENT_RECORD_BYTES,
        "wave bootstrap",
    )
    bootstrap = _canonical_object(bootstrap_payload, "wave bootstrap")
    fixture = bootstrap.get("fixture")
    if type(fixture) is not bool:
        _fail("wave bootstrap fixture mode is malformed")
    wave_id = bootstrap.get("wave_id")
    if wave_id not in (WAVE_A, WAVE_B, WAVE_C):
        _fail("wave bootstrap ID is malformed")
    corpus: TotalColoringTheoremScaleCorpusManifest | None = None
    prior_report: TotalColoringTheoremScaleWaveReport | None = None
    if wave_id == WAVE_A:
        if (root / PRIOR_REPORT_FILENAME).exists():
            _fail("Wave A deployment unexpectedly imports a prior report")
        corpus = TotalColoringTheoremScaleCorpusManifest.from_bytes(
            _read_owner_file(
                root / CORPUS_FILENAME,
                MAX_DEPLOYMENT_RECORD_BYTES,
                "wave corpus",
            ),
            target,
            plan=plan,
        )
    else:
        if (root / CORPUS_FILENAME).exists():
            _fail("Wave B/C deployment unexpectedly owns a Wave A corpus")
        prior_report = TotalColoringTheoremScaleWaveReport.from_bytes(
            _read_owner_file(
                root / PRIOR_REPORT_FILENAME,
                MAX_DEPLOYMENT_RECORD_BYTES,
                "prior wave report",
            )
        )
    boundary: SpiderLiveCodexBoundaryManifest | None = None
    if fixture:
        if (root / BOUNDARY_FILENAME).exists():
            _fail("fixture deployment unexpectedly contains a model boundary")
        model = None
    else:
        boundary = SpiderLiveCodexBoundaryManifest.from_bytes(
            _read_owner_file(
                root / BOUNDARY_FILENAME,
                MAX_DEPLOYMENT_RECORD_BYTES,
                "wave model boundary",
            )
        )
        model = boundary.model
    store = FilesystemContentAddressedStore(launch.paths.authority_store_root)
    (
        rebuilt_plan,
        rebuilt_corpus,
        rebuilt_prior,
        rebuilt_resolution,
        rebuilt_runner,
        wave,
    ) = (
        _materialize_wave(
            store=store,
            target_snapshot_payload=target,
            wave_id=wave_id,
            fixture=fixture,
            model=model,
            boundary_manifest=boundary,
            prior_wave_report=prior_report,
            source_store=(None if wave_id == WAVE_A else store),
            expected_resolution_payload=resolution.to_bytes(),
        )
    )
    if (
        plan != rebuilt_plan
        or corpus != rebuilt_corpus
        or prior_report != rebuilt_prior
        or resolution != rebuilt_resolution
        or runner_payload != rebuilt_runner
    ):
        _fail("reconstructed theorem-scale deployment changed")
    wave.verify_bootstrap_payload(bootstrap_payload)
    return PreparedTotalColoringTheoremScaleDistributedWave(
        launch=launch,
        target_snapshot_payload=target,
        plan=plan,
        corpus=corpus,
        prior_wave_report=prior_report,
        resolution=resolution,
        runner_payload=runner_payload,
        wave=wave,
        boundary_manifest=boundary,
    )


def _fixture_readiness_payload(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
) -> bytes:
    return canonical_json_bytes(
        {
            "authority_effect": "none",
            "bootstrap_manifest_digest": deployment.wave.bootstrap_manifest_digest,
            "fixture_only": True,
            "mathematical_authority": False,
            "profile": THEOREM_SCALE_FIXTURE_READINESS_PROFILE,
            "schema_version": 1,
        }
    )


def _fixture_permit_payload(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    readiness_digest: str,
) -> bytes:
    return canonical_json_bytes(
        {
            "authority_effect": "none",
            "bootstrap_manifest_digest": deployment.wave.bootstrap_manifest_digest,
            "fixture_only": True,
            "live_readiness_report_digest": _digest(
                readiness_digest, "fixture readiness"
            ),
            "mathematical_authority": False,
            "profile": THEOREM_SCALE_FIXTURE_PERMIT_PROFILE,
            "schema_version": 1,
        }
    )


def create_total_coloring_theorem_scale_fixture_launch_evidence(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
) -> tuple[str, str]:
    """Create authority-inert permit/readiness stand-ins for no-model rehearsal."""

    if not deployment.wave.fixture:
        _fail("live deployment cannot create no-model launch evidence")
    readiness = _fixture_readiness_payload(deployment)
    readiness_digest = sha256_digest(readiness)
    readiness_path = deployment.readiness_root / (
        f"{readiness_digest.removeprefix('sha256:')}.json"
    )
    permit = _fixture_permit_payload(deployment, readiness_digest)
    permit_digest = sha256_digest(permit)
    permit_path = deployment.permit_path(permit_digest)
    if not readiness_path.exists():
        _write_new_owner_file(readiness_path, readiness)
    elif _read_owner_file(readiness_path, MAX_DEPLOYMENT_RECORD_BYTES, "fixture readiness") != readiness:
        _fail("retained fixture readiness changed")
    if not permit_path.exists():
        _write_new_owner_file(permit_path, permit)
    elif _read_owner_file(permit_path, MAX_DEPLOYMENT_RECORD_BYTES, "fixture permit") != permit:
        _fail("retained fixture permit changed")
    return permit_digest, readiness_digest


def _find_readiness(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    expected_digest: str,
) -> Path:
    digest = _digest(expected_digest, "live readiness report")
    try:
        children = tuple(deployment.readiness_root.iterdir())
    except OSError as exc:
        raise TotalColoringTheoremScaleDistributedError(
            "live readiness directory is unavailable"
        ) from exc
    if not 0 < len(children) <= MAX_READINESS_RECORDS:
        _fail("live readiness inventory is empty or unbounded")
    matches = []
    for child in children:
        payload = _read_owner_file(
            child, LIVE_READINESS_MAX_REPORT_BYTES, "live readiness report"
        )
        if sha256_digest(payload) == digest:
            matches.append(child)
    if len(matches) != 1:
        _fail("readiness digest does not select exactly one retained report")
    return matches[0]


def authorize_total_coloring_theorem_scale_wave(
    run_root: str | Path,
    *,
    live_readiness_report_path: Path,
    expected_live_readiness_report_digest: str,
) -> TotalColoringLiveLaunchPermit:
    """Bind a fresh live readiness report to the already frozen bootstrap."""

    deployment = load_total_coloring_theorem_scale_wave(run_root)
    if deployment.wave.fixture or deployment.boundary_manifest is None:
        _fail("no-model deployment cannot receive a live permit")
    try:
        selected = live_readiness_report_path.resolve(strict=True)
        root = deployment.readiness_root.resolve(strict=True)
    except OSError as exc:
        raise TotalColoringTheoremScaleDistributedError(
            "live readiness report path is unavailable"
        ) from exc
    if selected.parent != root:
        _fail("live readiness report is outside the provisioned directory")
    prepared = prepare_total_coloring_live_launch_permit(
        selected,
        expected_live_readiness_report_digest=(
            expected_live_readiness_report_digest
        ),
        expected_model=deployment.boundary_manifest.model,
        target_snapshot_payload=deployment.target_snapshot_payload,
    )
    permit = bind_total_coloring_live_launch_permit(
        prepared,
        bootstrap_digest=deployment.wave.bootstrap_manifest_digest,
        bootstrap_model=deployment.boundary_manifest.model,
    )
    if write_total_coloring_live_launch_permit(
        permit, deployment.permit_path(permit.payload_digest)
    ) != permit.payload_digest:
        _fail("written theorem-scale permit identity changed")
    verify_total_coloring_theorem_scale_launch(
        deployment,
        expected_bootstrap_manifest_digest=(
            deployment.wave.bootstrap_manifest_digest
        ),
        expected_live_launch_permit_digest=permit.payload_digest,
        expected_live_readiness_report_digest=(
            prepared.live_readiness_report_digest
        ),
        role=None,
    )
    return permit


def _record_process_verification(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    *,
    role: str,
    permit_digest: str,
    readiness_digest: str,
) -> None:
    if role not in _PROCESS_ROLES:
        _fail("launch-verification role is outside the pinned process fleet")
    payload = canonical_json_bytes(
        {
            "authority_effect": "none",
            "bootstrap_manifest_digest": deployment.wave.bootstrap_manifest_digest,
            "live_launch_permit_digest": permit_digest,
            "live_readiness_report_digest": readiness_digest,
            "mathematical_authority": False,
            "profile": THEOREM_SCALE_VERIFICATION_PROFILE,
            "role": role,
            "schema_version": 1,
        }
    )
    path = deployment.verification_root / f"{role}.json"
    if path.exists():
        if _read_owner_file(path, MAX_DEPLOYMENT_RECORD_BYTES, "process verification") != payload:
            _fail(f"retained {role} verification differs")
        return
    _write_new_owner_file(path, payload)


def verify_total_coloring_theorem_scale_launch(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    *,
    expected_bootstrap_manifest_digest: str,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
    role: str | None,
) -> PreparedTotalColoringTheoremScaleWave:
    """Independently replay permit, readiness, bootstrap, target, and boundary."""

    deployment.__post_init__()
    bootstrap_digest = _digest(
        expected_bootstrap_manifest_digest, "theorem-scale bootstrap"
    )
    if bootstrap_digest != deployment.wave.bootstrap_manifest_digest:
        _fail("process bootstrap digest differs from the reconstructed deployment")
    permit_digest = _digest(
        expected_live_launch_permit_digest, "live launch permit"
    )
    readiness_digest = _digest(
        expected_live_readiness_report_digest, "live readiness report"
    )
    readiness_path = _find_readiness(deployment, readiness_digest)
    if deployment.wave.fixture:
        readiness = _read_owner_file(
            readiness_path, MAX_DEPLOYMENT_RECORD_BYTES, "fixture readiness"
        )
        permit = _read_owner_file(
            deployment.permit_path(permit_digest),
            MAX_DEPLOYMENT_RECORD_BYTES,
            "fixture permit",
        )
        if (
            readiness != _fixture_readiness_payload(deployment)
            or sha256_digest(readiness) != readiness_digest
            or permit != _fixture_permit_payload(deployment, readiness_digest)
            or sha256_digest(permit) != permit_digest
        ):
            _fail("no-model launch evidence changed")
        bound = deployment.wave
    else:
        if deployment.boundary_manifest is None:
            _fail("live launch lost its model boundary")
        permit = verify_total_coloring_live_launch_permit(
            deployment.permit_path(permit_digest),
            readiness_path,
            expected_permit_digest=permit_digest,
            expected_live_readiness_report_digest=readiness_digest,
            expected_model=deployment.boundary_manifest.model,
            target_snapshot_payload=deployment.target_snapshot_payload,
            bootstrap_digest=deployment.wave.bootstrap_manifest_digest,
            bootstrap_model=deployment.boundary_manifest.model,
        )
        bound = deployment.wave.bind_live_launch_evidence(
            live_launch_permit_digest=permit.payload_digest,
            live_readiness_report_digest=permit.live_readiness_report_digest,
        )
    if bound.bootstrap_manifest_digest != deployment.wave.bootstrap_manifest_digest:
        _fail("launch evidence changed the result-free bootstrap")
    if role is not None:
        _record_process_verification(
            deployment,
            role=role,
            permit_digest=permit_digest,
            readiness_digest=readiness_digest,
        )
    return bound


def total_coloring_theorem_scale_process_commands(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    *,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> PinnedSingleVMProcessCommands:
    """Construct six credential-free argv vectors for the pinned supervisor."""

    deployment.__post_init__()
    permit = _digest(expected_live_launch_permit_digest, "process permit")
    readiness = _digest(expected_live_readiness_report_digest, "process readiness")
    environment = Path(shutil.which("env") or "")
    python = Path(sys.executable).resolve(strict=True)
    if not environment.is_absolute():
        _fail("absolute env executable is unavailable")
    base = (
        environment.resolve(strict=True).as_posix(),
        f"PYTHONPATH={(MODULE_REPOSITORY_ROOT / 'src').as_posix()}",
        python.as_posix(),
        "-m",
        "proofgraph_target_pilots.theorem_scale_distributed",
    )
    evidence = (
        "--bootstrap-manifest-digest",
        deployment.wave.bootstrap_manifest_digest,
        "--live-launch-permit-digest",
        permit,
        "--live-readiness-report-digest",
        readiness,
    )
    root = deployment.run_root.as_posix()
    commands = PinnedSingleVMProcessCommands(
        coordinator_argv=(
            *base,
            "coordinator",
            "--run-root",
            root,
            *evidence,
        ),
        worker_argvs=tuple(
            (
                *base,
                "worker",
                "--run-root",
                root,
                "--slot",
                str(slot),
                *evidence,
            )
            for slot in range(PINNED_WORKER_COUNT)
        ),
        ui_argv=(*base, "ui", "--run-root", root, *evidence),
    )
    payload = commands.to_bytes()
    for _principal, token in deployment.launch.runtime_secrets.worker_bearer_tokens:
        if token.encode("ascii") in payload:
            _fail("worker credential appeared in theorem-scale process argv")
    if deployment.launch.runtime_secrets.operator_bearer_token.encode("ascii") in payload:
        _fail("operator credential appeared in theorem-scale process argv")
    return commands


class _NoCoordinatorExecution:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del action, resolved_inputs
        _fail("distributed coordinator cannot execute a worker action")


class _FixtureOverlapRouter:
    """Hold two distinct fixture candidate leases long enough to observe overlap."""

    def __init__(
        self,
        router: ResearchAttemptExecutor,
        barrier_root: Path,
    ) -> None:
        self.router = router
        self.barrier_root = barrier_root

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        if action.binding.action_kind == TOTAL_COLORING_CANDIDATE_ACTION_KIND:
            marker = self.barrier_root / (
                f"{action.binding.action_digest.removeprefix('sha256:')}.lease"
            )
            if not marker.exists():
                _write_new_owner_file(marker, b"leased\n")
            deadline = time.monotonic() + 15
            while len(tuple(self.barrier_root.glob("*.lease"))) < 2:
                if time.monotonic() >= deadline:
                    _fail("fixture did not obtain two distinct candidate leases")
                time.sleep(0.01)
            # The coordinator samples broker lease state every 100 ms.
            time.sleep(0.35)
        return self.router.execute(action, resolved_inputs)


def _boundary_config(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
) -> SpiderLiveCodexBoundaryConfig:
    manifest = deployment.boundary_manifest
    if manifest is None:
        _fail("no-model deployment cannot build a live Codex boundary")
    config = build_spider_live_codex_boundary_config(
        model=manifest.model,
        codex_executable=Path(manifest.codex_executable_path),
        codex_home=Path(manifest.codex_home_path),
        scratch_root=Path(manifest.scratch_root_path),
    )
    if config.manifest() != manifest:
        _fail("installed Codex boundary differs from its exact descriptor")
    return config


def _checker_for_descriptor(
    descriptor: TotalColoringTheoremScaleRouteDescriptor,
) -> object:
    if descriptor.stage_id == "lemma-proposal":
        return TotalColoringLemmaChecker()
    if descriptor.stage_id == "skeptic-review":
        return TotalColoringSkepticChecker()
    if descriptor.stage_id in SYNTHESIS_STAGES:
        return TotalColoringSynthesisChecker(descriptor.stage_id)
    _fail("live model descriptor names a deterministic or unknown stage")


def _codex_output_role_specs(
    descriptor: TotalColoringTheoremScaleRouteDescriptor,
) -> tuple[CodexOutputRoleSpec, ...]:
    if descriptor.stage_id == "lemma-proposal":
        expected = total_coloring_theorem_output_role_specs(LEMMA_STAGE)
    elif descriptor.stage_id == "skeptic-review":
        expected = total_coloring_theorem_output_role_specs(SKEPTIC_STAGE)
    elif descriptor.stage_id in SYNTHESIS_STAGES:
        expected = total_coloring_synthesis_output_role_specs(
            descriptor.stage_id
        )
    else:
        _fail("Codex route descriptor names a deterministic or unknown stage")
    exact_roles = tuple(
        (spec.role, spec.media_types[0]) for spec in expected
    )
    if descriptor.output_roles != exact_roles:
        _fail("Codex route descriptor changed its semantic output contract")
    return expected


def _campaign_digest_for_action(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    action: Any,
    resolved_inputs: Mapping[str, bytes],
) -> str:
    task_payload = resolved_inputs[action.envelope.target_digest]
    campaign_by_root = {
        slot.initial_graph.root_question_digest: slot.campaign_digest
        for slot in deployment.wave.slots
    }
    campaign_by_id = {
        campaign_id: digest
        for digest, campaign_id in deployment.wave.campaign_ids_by_digest
    }
    if action.binding.action_kind.endswith("lemma"):
        key = TotalColoringLemmaTask.from_bytes(task_payload).root_claim_digest
        mapping = campaign_by_root
    elif action.binding.action_kind.endswith("skeptic"):
        key = TotalColoringSkepticTask.from_bytes(task_payload).root_claim_digest
        mapping = campaign_by_root
    elif action.binding.action_kind.startswith("total-coloring-synthesis-"):
        task = TotalColoringSynthesisStageTask.from_bytes(task_payload)
        plan = TotalColoringSynthesisPlan.from_bytes(
            resolved_inputs[task.objective_plan_payload_digest]
        )
        key = plan.campaign_id
        mapping = campaign_by_id
    else:
        _fail("model executor received a deterministic action")
    try:
        return mapping[key]
    except KeyError as exc:
        raise TotalColoringTheoremScaleDistributedError(
            "model action is outside the frozen campaign portfolio"
        ) from exc


class _TheoremScaleCodexExecutor:
    def __init__(
        self,
        *,
        deployment: PreparedTotalColoringTheoremScaleDistributedWave,
        descriptor: TotalColoringTheoremScaleRouteDescriptor,
        boundary: SpiderLiveCodexBoundaryConfig,
        cache: FilesystemContentAddressedStore,
        activity_path: Path,
    ) -> None:
        self.deployment = deployment
        self.descriptor = descriptor
        self.boundary = boundary
        self.cache = cache
        self.activity_path = activity_path
        self.checker = _checker_for_descriptor(descriptor)

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        if (
            action.binding.worker_identity_digest
            != self.descriptor.worker_identity_digest
            or action.binding.checker_identity_digest
            != self.descriptor.checker_identity_digest
            or action.binding.strategy_id not in self.descriptor.strategy_ids
        ):
            _fail("live action differs from its exact route descriptor")
        role_specs = _codex_output_role_specs(self.descriptor)
        base = self.boundary.worker_config_for_role(CODEX_ROLE_CONSTRUCTOR)
        config = replace(
            base,
            output_role_specs=role_specs,
            max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
        )
        progress = ResearchRuntimeActivitySink(
            self.activity_path,
            campaign_digest=_campaign_digest_for_action(
                self.deployment, action, resolved_inputs
            ),
            action_digest=action.binding.action_digest,
        )
        worker = CodexCliResearchWorker(
            config, environment={}, progress_sink=progress
        )
        executor = CodexCliResearchExecutor(
            worker,
            worker_identity_digest=self.descriptor.worker_identity_digest,
            store=self.cache,
            checkers={self.descriptor.checker_identity_digest: self.checker},
        )
        return executor.execute(action, dict(resolved_inputs))


def _worker_router(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    *,
    slot: int,
    bound_wave: PreparedTotalColoringTheoremScaleWave,
    cache: FilesystemContentAddressedStore,
) -> ResearchAttemptExecutor:
    if bound_wave.fixture:
        return _FixtureOverlapRouter(
            bound_wave.fixture_executor_router(), deployment.barrier_root
        )
    boundary = _boundary_config(deployment)

    def factory(
        descriptor: TotalColoringTheoremScaleRouteDescriptor,
    ) -> ResearchAttemptExecutor:
        return _TheoremScaleCodexExecutor(
            deployment=deployment,
            descriptor=descriptor,
            boundary=boundary,
            cache=cache,
            activity_path=deployment.launch.paths.worker_activity_path(slot),
        )

    return bound_wave.build_executor_router(factory)


def _wave_start_ms(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
) -> int:
    path = deployment.run_root / START_FILENAME
    if not path.exists():
        payload = canonical_json_bytes(
            {
                "authority_effect": "none",
                "bootstrap_manifest_digest": deployment.wave.bootstrap_manifest_digest,
                "profile": THEOREM_SCALE_START_PROFILE,
                "schema_version": 1,
                "started_at_unix_ms": time.time_ns() // 1_000_000,
            }
        )
        _write_new_owner_file(path, payload)
    raw = _canonical_object(
        _read_owner_file(path, 64 * 1024, "wave start"), "wave start"
    )
    if (
        frozenset(raw)
        != frozenset(
            {
                "authority_effect",
                "bootstrap_manifest_digest",
                "profile",
                "schema_version",
                "started_at_unix_ms",
            }
        )
        or raw["authority_effect"] != "none"
        or raw["bootstrap_manifest_digest"]
        != deployment.wave.bootstrap_manifest_digest
        or raw["profile"] != THEOREM_SCALE_START_PROFILE
        or raw["schema_version"] != 1
        or type(raw["started_at_unix_ms"]) is not int
        or raw["started_at_unix_ms"] < 0
        or raw["started_at_unix_ms"] > time.time_ns() // 1_000_000 + 5_000
    ):
        _fail("wave start record changed")
    return raw["started_at_unix_ms"]


def _model_action_count(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    journal: ResearchJournal,
) -> int:
    model_workers = {
        item.worker_identity_digest
        for item in deployment.wave.route_descriptors
        if not item.deterministic
    }
    committed_actions = []
    for slot in deployment.wave.slots:
        state = journal.resume(slot.campaign_digest)
        for decision in state.decisions:
            action = journal.load_proposed_action(decision.selected_action_digest)
            committed_actions.append(action)
    return sum(
        action.binding.worker_identity_digest in model_workers
        for action in committed_actions
    )


def _retained_terminal_results(
    bound_wave: PreparedTotalColoringTheoremScaleWave,
    journal: ResearchJournal,
    runner: ResearchCampaignRunner,
) -> tuple[ResearchCampaignResult, ...]:
    """Replay already-sealed campaigns without opening a new decision."""

    results = []
    for slot in bound_wave.slots:
        if journal.resume(slot.campaign_digest).campaign_terminal is None:
            continue
        result = runner.advance_to_open_decision(
            slot.spec, slot.initial_graph, slot.adapter
        )
        if type(result) is not ResearchCampaignResult:
            _fail("sealed campaign did not replay to its exact terminal result")
        results.append(result)
    return tuple(sorted(results, key=lambda item: item.spec.campaign_digest))


def _leased_campaign_count(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    journal: ResearchJournal,
    broker: ExperimentalSQLiteResearchBroker,
) -> int:
    campaigns = set()
    for slot in deployment.wave.slots:
        state = journal.resume(slot.campaign_digest)
        decision = state.open_decision
        if decision is None:
            continue
        action = journal.load_proposed_action(decision.selected_action_digest)
        work = ResearchWorkOrder.bind(decision, action)
        broker_state = broker.state(work.work_digest)
        if broker_state.status == "leased":
            campaigns.add(slot.campaign_digest)
    return len(campaigns)


def _dead_letter_campaigns(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    journal: ResearchJournal,
    broker: ExperimentalSQLiteResearchBroker,
) -> tuple[str, ...]:
    failures = []
    campaign_ids = dict(deployment.wave.campaign_ids_by_digest)
    for slot in deployment.wave.slots:
        state = journal.resume(slot.campaign_digest)
        decision = state.open_decision
        if decision is None:
            continue
        action = journal.load_proposed_action(decision.selected_action_digest)
        work = ResearchWorkOrder.bind(decision, action)
        if broker.state(work.work_digest).status == "dead_letter":
            failures.append(campaign_ids[slot.campaign_digest])
    return tuple(sorted(failures))


def _terminal_is_complete(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    result: ResearchCampaignResult,
) -> bool:
    if result.terminal.stop_reason is not ResearchStopReason.NO_ACTIONS:
        return False
    required = tuple(
        (descriptor.stage_id, media)
        for descriptor in deployment.wave.route_descriptors
        for _role, media in descriptor.output_roles
    )
    for stage, media in required:
        matches = tuple(
            artifact
            for artifact in result.state.artifacts
            if artifact.media_type == media
            and (
                deployment.wave.wave_id == WAVE_A
                or artifact.provenance.get("stage") == stage
            )
        )
        if len(matches) != 1:
            return False
    return True


def _write_wave_report(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    report: TotalColoringTheoremScaleWaveReport,
) -> None:
    payload = report.to_bytes()
    if deployment.report_path.exists():
        retained = TotalColoringTheoremScaleWaveReport.from_bytes(
            _read_owner_file(
                deployment.report_path,
                MAX_DEPLOYMENT_RECORD_BYTES,
                "retained wave report",
            )
        )
        if retained != report:
            _fail("retained wave report differs from replayed terminal facts")
        return
    _write_new_owner_file(deployment.report_path, payload)


def _finalize(
    deployment: PreparedTotalColoringTheoremScaleDistributedWave,
    bound_wave: PreparedTotalColoringTheoremScaleWave,
    terminal_results: tuple[ResearchCampaignResult, ...],
    *,
    started_at_ms: int,
    maximum_overlap: int,
    observed_model_actions: int,
    failure_reasons: tuple[str, ...] = (),
) -> TotalColoringTheoremScaleWaveReport:
    elapsed = max(0, time.time_ns() // 1_000_000 - started_at_ms)
    wave_plan = deployment.plan.wave(deployment.wave.wave_id)
    exact_failures = set(failure_reasons)
    if elapsed > wave_plan.wall_time_ms:
        exact_failures.add("wave-wall-time-exceeded")
    elif (
        observed_model_actions > wave_plan.maximum_model_actions
        or bound_wave.prior_model_actions + observed_model_actions
        > MAX_MODEL_ACTIONS
    ):
        exact_failures.add("model-action-budget-exceeded")
    report = finalize_total_coloring_theorem_scale_wave(
        bound_wave,
        terminal_results,
        elapsed_wall_time_ms=elapsed,
        maximum_overlapping_distinct_campaign_leases=maximum_overlap,
        extra_failure_reasons=tuple(sorted(exact_failures)),
    )
    campaign_ids = dict(bound_wave.campaign_ids_by_digest)
    complete_results = {
        campaign_ids[result.spec.campaign_digest]: result
        for result in terminal_results
        if _terminal_is_complete(deployment, result)
    }
    retained_outputs = _collect_outputs(bound_wave, complete_results)
    if report.outcome == "success" and report.output_index != retained_outputs:
        _fail("successful runner report differs from exact terminal outputs")
    replacement: dict[str, object] = {}
    if report.model_actions != observed_model_actions:
        replacement.update(
            model_actions=observed_model_actions,
            aggregate_model_actions=(
                bound_wave.prior_model_actions + observed_model_actions
            ),
        )
    if report.outcome == "partial" and report.output_index != retained_outputs:
        replacement["output_index"] = retained_outputs
    if replacement:
        report = replace(
            report,
            **replacement,
        )
        report.__post_init__()
        if bound_wave.store.put(report.to_bytes()) != report.payload_digest:
            _fail("content store changed the partial wave budget report")
    _write_wave_report(deployment, report)
    return report


def run_total_coloring_theorem_scale_coordinator(
    run_root: str | Path,
    *,
    expected_bootstrap_manifest_digest: str,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> int:
    deployment = load_total_coloring_theorem_scale_wave(run_root)
    bound_wave = verify_total_coloring_theorem_scale_launch(
        deployment,
        expected_bootstrap_manifest_digest=expected_bootstrap_manifest_digest,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
        role="coordinator",
    )
    started_at_ms = _wave_start_ms(deployment)
    paths = deployment.launch.paths
    store = FilesystemContentAddressedStore(paths.authority_store_root)
    ledger = SQLiteLedger(paths.authority_ledger_path)
    broker = ExperimentalSQLiteResearchBroker(
        paths.broker_database_path,
        store,
        lease_duration_ns=deployment.launch.manifest.budgets.lease_duration_ns,
        max_deliveries=deployment.launch.manifest.budgets.maximum_deliveries,
    )
    fence = CoordinatorFence.acquire(paths.fence_root)
    control = deployment.launch.durable_control_plane(fence=fence)
    activity = ExperimentalDistributedActivityStore(paths.distributed_activity_path)
    journal = ResearchJournal(ledger, store)
    for slot in bound_wave.slots:
        journal.persist_initial_graph(slot.initial_graph)
        journal.append_campaign(slot.spec)
    runner = ResearchCampaignRunner(journal, _NoCoordinatorExecution())
    coordinator = FencedDistributedResearchCoordinator(
        ExperimentalDistributedResearchCoordinator(runner, broker), fence
    )
    fleet = ExperimentalDistributedCampaignFleet(
        coordinator,
        bound_wave.slots,
        max_deliveries=deployment.launch.manifest.budgets.maximum_deliveries,
    )
    broker.check_integrity()
    control.check_durable_integrity()
    server = deployment.launch.coordinator_server(
        broker=broker,
        fence=fence,
        object_service=store,
        activity_recorder=activity,
        control_plane=control,
    )
    stop_requested = threading.Event()

    def request_graceful_stop(_signal: int, _frame: object) -> None:
        stop_requested.set()

    previous_signal_handlers = tuple(
        (selected, signal.getsignal(selected))
        for selected in (signal.SIGTERM, signal.SIGINT)
    )
    for selected, _previous in previous_signal_handlers:
        signal.signal(selected, request_graceful_stop)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}
    )
    thread.start()
    server_quiesced = False

    def quiesce_server() -> None:
        nonlocal server_quiesced
        if server_quiesced:
            return
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        if thread.is_alive():
            _fail("coordinator server did not quiesce for graceful stop")
        server_quiesced = True

    maximum_overlap = 0
    terminal_results = _retained_terminal_results(bound_wave, journal, runner)
    wave_plan = deployment.plan.wave(deployment.wave.wave_id)

    def finalize_quiesced_snapshot(
        *, failure_reasons: tuple[str, ...] = ()
    ) -> TotalColoringTheoremScaleWaveReport:
        nonlocal maximum_overlap, terminal_results
        quiesce_server()
        # Every mutating HTTP path is fence-guarded.  Stopping the listener and
        # then taking this guard drains an already accepted mutation.  Closing
        # the fence while still holding the guard rejects every late waiter.
        with fence.guard():
            try:
                terminal_results = _retained_terminal_results(
                    bound_wave, journal, runner
                )
                maximum_overlap = max(
                    maximum_overlap,
                    _leased_campaign_count(deployment, journal, broker),
                )
                broker.check_integrity()
                dead_letters = _dead_letter_campaigns(
                    deployment, journal, broker
                )
                incomplete = tuple(
                    dict(deployment.wave.campaign_ids_by_digest)[
                        result.spec.campaign_digest
                    ]
                    for result in terminal_results
                    if not _terminal_is_complete(deployment, result)
                )
                exact_failures = {
                    *failure_reasons,
                    *(f"transport-dead-letter:{item}" for item in dead_letters),
                    *(
                        f"natural-terminal-incomplete:{item}"
                        for item in incomplete
                    ),
                }
                return _finalize(
                    deployment,
                    bound_wave,
                    terminal_results,
                    started_at_ms=started_at_ms,
                    maximum_overlap=maximum_overlap,
                    observed_model_actions=_model_action_count(
                        deployment, journal
                    ),
                    failure_reasons=tuple(sorted(exact_failures)),
                )
            finally:
                fence.close()

    try:
        while True:
            if stop_requested.is_set():
                report = finalize_quiesced_snapshot(
                    failure_reasons=(
                        THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON,
                    )
                )
                return 0 if report.outcome == "success" else 2
            elapsed = time.time_ns() // 1_000_000 - started_at_ms
            model_actions = _model_action_count(deployment, journal)
            if elapsed > wave_plan.wall_time_ms:
                report = finalize_quiesced_snapshot(
                    failure_reasons=("wave-wall-time-exceeded",),
                )
                return 0 if report.outcome == "success" else 2
            tick: DistributedCampaignFleetTick = fleet.tick()
            terminal_results = tick.terminal_results
            maximum_overlap = max(
                maximum_overlap,
                _leased_campaign_count(deployment, journal, broker),
            )
            dead_letters = _dead_letter_campaigns(deployment, journal, broker)
            model_actions = _model_action_count(deployment, journal)
            if (
                model_actions > wave_plan.maximum_model_actions
                or bound_wave.prior_model_actions + model_actions > MAX_MODEL_ACTIONS
            ):
                report = finalize_quiesced_snapshot(
                    failure_reasons=("model-action-budget-exceeded",),
                )
                return 0 if report.outcome == "success" else 2
            if stop_requested.is_set():
                continue
            incomplete = tuple(
                dict(deployment.wave.campaign_ids_by_digest)[
                    result.spec.campaign_digest
                ]
                for result in terminal_results
                if not _terminal_is_complete(deployment, result)
            )
            if dead_letters or incomplete:
                report = finalize_quiesced_snapshot()
                return 0 if report.outcome == "success" else 2
            if tick.all_terminal:
                report = finalize_quiesced_snapshot()
                return 0 if report.outcome == "success" else 2
            time.sleep(
                deployment.launch.manifest.budgets.coordinator_poll_interval_ms
                / 1000
            )
    finally:
        quiesce_server()
        control.close()
        fence.close()
        broker.close()
        ledger.close()
        for selected, previous in previous_signal_handlers:
            signal.signal(selected, previous)


def run_total_coloring_theorem_scale_worker(
    run_root: str | Path,
    slot: int,
    *,
    expected_bootstrap_manifest_digest: str,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> int:
    deployment = load_total_coloring_theorem_scale_wave(run_root)
    if type(slot) is not int or not 0 <= slot < PINNED_WORKER_COUNT:
        _fail("worker slot is outside the pinned fleet")
    bound_wave = verify_total_coloring_theorem_scale_launch(
        deployment,
        expected_bootstrap_manifest_digest=expected_bootstrap_manifest_digest,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
        role=f"worker-{slot:03d}",
    )
    enrollment = deployment.launch.topology.workers[slot]
    if enrollment.capabilities != bound_wave.route_inventory:
        _fail("worker enrollment lacks the full exact current-wave route inventory")
    cache = FilesystemContentAddressedStore(
        deployment.launch.paths.worker_cache_root(slot)
    )
    router = _worker_router(
        deployment, slot=slot, bound_wave=bound_wave, cache=cache
    )
    agent = DistributedWorkerAgent(
        deployment.launch.worker_client(slot),
        consumer_id=f"total-coloring-theorem-scale-{slot:03d}",
        capabilities=enrollment.capabilities,
        attempt_executor=router,
        cache=cache,
        spool_directory=deployment.launch.paths.worker_spool_root(slot),
        heartbeat_interval_seconds=(
            deployment.launch.manifest.budgets.heartbeat_interval_ms / 1000
        ),
        runtime_activity_path=deployment.launch.paths.worker_activity_path(slot),
        control_principal_id=worker_principal_id(slot),
        control_enrollment_digest=enrollment.enrollment_digest,
        completion_attempts=deployment.launch.manifest.budgets.maximum_deliveries,
        retry_delay_seconds=(
            deployment.launch.manifest.budgets.worker_poll_interval_ms / 1000
        ),
    )
    while True:
        try:
            result = agent.run_once()
        except DistributedWorkerRetryableError:
            time.sleep(
                deployment.launch.manifest.budgets.worker_poll_interval_ms
                / 1000
            )
            continue
        except OSError:
            time.sleep(
                deployment.launch.manifest.budgets.worker_poll_interval_ms
                / 1000
            )
            continue
        except DistributedHTTPError as exc:
            if exc.status == 503 and exc.reason_code == "transport_unavailable":
                time.sleep(
                    deployment.launch.manifest.budgets.worker_poll_interval_ms
                    / 1000
                )
                continue
            raise
        if result.status == "idle":
            time.sleep(
                deployment.launch.manifest.budgets.worker_poll_interval_ms
                / 1000
            )


def run_total_coloring_theorem_scale_ui(
    run_root: str | Path,
    *,
    expected_bootstrap_manifest_digest: str,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> int:
    deployment = load_total_coloring_theorem_scale_wave(run_root)
    verify_total_coloring_theorem_scale_launch(
        deployment,
        expected_bootstrap_manifest_digest=expected_bootstrap_manifest_digest,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
        role="ui",
    )
    from proofgraph_research.web_ui import serve

    values = deployment.launch.web_ui_kwargs(
        deployment.launch.manifest.campaign_digests[0]
    )
    values["portfolio_campaign_labels"] = deployment.wave.campaign_ids_by_digest
    values["observation_index_path"] = None
    values["runtime_activity_path"] = None
    serve(**values)  # type: ignore[arg-type]
    return 0


def run_total_coloring_theorem_scale_wave(
    run_root: str | Path,
    *,
    timeout_seconds: float,
    expected_bootstrap_manifest_digest: str,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> PinnedSingleVMProcessRun:
    deployment = load_total_coloring_theorem_scale_wave(run_root)
    verify_total_coloring_theorem_scale_launch(
        deployment,
        expected_bootstrap_manifest_digest=expected_bootstrap_manifest_digest,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
        role=None,
    )
    supervisor = PinnedSingleVMProcessSupervisor(
        deployment.launch,
        total_coloring_theorem_scale_process_commands(
            deployment,
            expected_live_launch_permit_digest=(
                expected_live_launch_permit_digest
            ),
            expected_live_readiness_report_digest=(
                expected_live_readiness_report_digest
            ),
        ),
    )
    stop_requested = threading.Event()

    def request_graceful_stop(_signal: int, _frame: object) -> None:
        stop_requested.set()

    previous_signal_handlers: list[tuple[signal.Signals, object]] = []
    try:
        for selected in (signal.SIGTERM, signal.SIGINT):
            previous = signal.getsignal(selected)
            signal.signal(selected, request_graceful_stop)
            previous_signal_handlers.append((selected, previous))
        if stop_requested.is_set():
            _fail("operator stop requested before pinned fleet startup")
        supervisor.start()
        return supervisor.wait_for_coordinator_exit(
            timeout_seconds=timeout_seconds,
            stop_requested=stop_requested.is_set,
        )
    except BaseException:
        if supervisor.active:
            try:
                supervisor.stop()
            except BaseException:
                pass
        raise
    finally:
        for selected, previous in reversed(previous_signal_handlers):
            signal.signal(selected, previous)


def reopen_total_coloring_theorem_scale_wave(
    run_root: str | Path,
) -> dict[str, Any]:
    """Fail-closed reconstruction of retained theorem-scale journal/report state."""

    deployment = load_total_coloring_theorem_scale_wave(run_root)
    store = FilesystemContentAddressedStore(
        deployment.launch.paths.authority_store_root
    )
    ledger = SQLiteLedger(deployment.launch.paths.authority_ledger_path)
    broker = ExperimentalSQLiteResearchBroker(
        deployment.launch.paths.broker_database_path, store
    )
    try:
        journal = ResearchJournal(ledger, store)
        states = []
        state_by_campaign = {}
        for campaign_digest, campaign_id in deployment.wave.campaign_ids_by_digest:
            state = journal.resume(campaign_digest)
            state_by_campaign[campaign_id] = state
            states.append(
                {
                    "campaign_digest": campaign_digest,
                    "campaign_id": campaign_id,
                    "completed_steps": state.completed_steps,
                    "failed_steps": state.failed_steps,
                    "terminal": state.campaign_terminal is not None,
                }
            )
        broker.check_integrity()
        report_digest = None
        outcome = None
        if deployment.report_path.exists():
            payload = _read_owner_file(
                deployment.report_path,
                MAX_DEPLOYMENT_RECORD_BYTES,
                "theorem-scale wave report",
            )
            report = TotalColoringTheoremScaleWaveReport.from_bytes(payload)
            expected_campaign_count = WAVE_CAMPAIGN_COUNTS[
                deployment.wave.wave_id
            ]
            if (
                report.theorem_scale_plan_digest != deployment.plan.payload_digest
                or report.wave_resolution_digest
                != deployment.resolution.payload_digest
                or report.bootstrap_manifest_digest
                != deployment.wave.bootstrap_manifest_digest
                or report.wave_id != deployment.wave.wave_id
                or len(report.campaign_rows) > expected_campaign_count
                or (
                    report.outcome == "success"
                    and len(report.campaign_rows) != expected_campaign_count
                )
                or report.model_actions != _model_action_count(deployment, journal)
                or report.aggregate_model_actions
                != deployment.wave.prior_model_actions + report.model_actions
            ):
                _fail("retained theorem-scale report changed deployment identity")
            for campaign_id, digest, stop, completed, failed in report.campaign_rows:
                state = state_by_campaign[campaign_id]
                if (
                    state.spec.campaign_digest != digest
                    or state.campaign_terminal is None
                    or state.campaign_terminal.stop_reason.value != stop
                    or state.completed_steps != completed
                    or state.failed_steps != failed
                ):
                    _fail("retained report differs from reconstructed journal")
            for _campaign, _role, _media, digest in report.output_index:
                if not store.contains(digest) or sha256_digest(store.get(digest)) != digest:
                    _fail("retained report output is missing from CAS")
            report_digest = report.payload_digest
            outcome = report.outcome
        counts = broker.counts
        return {
            "authority_effect": "none",
            "bootstrap_manifest_digest": deployment.wave.bootstrap_manifest_digest,
            "broker_counts": {
                "acknowledged": counts.acknowledged,
                "completed": counts.completed,
                "dead_letter": counts.dead_letter,
                "leased": counts.leased,
                "pending": counts.pending,
                "total": counts.total,
            },
            "campaign_count": len(states),
            "campaigns": states,
            "mathematical_authority": False,
            "outcome": outcome,
            "profile": THEOREM_SCALE_REOPEN_PROFILE,
            "report_digest": report_digest,
            "schema_version": 1,
        }
    finally:
        broker.close()
        ledger.close()


def run_spawned_total_coloring_theorem_scale_fixture(
    *,
    run_id: str,
    target_snapshot_payload: bytes,
    timeout_seconds: float = 90,
) -> dict[str, Any]:
    """Run the real pinned mTLS six-process fleet with zero model calls."""

    deployment = provision_total_coloring_theorem_scale_wave(
        run_id=run_id,
        fixture=True,
        target_snapshot_payload=target_snapshot_payload,
    )
    permit, readiness = create_total_coloring_theorem_scale_fixture_launch_evidence(
        deployment
    )
    supervisor = PinnedSingleVMProcessSupervisor(
        deployment.launch,
        total_coloring_theorem_scale_process_commands(
            deployment,
            expected_live_launch_permit_digest=permit,
            expected_live_readiness_report_digest=readiness,
        ),
    )
    portfolio_count = 0
    portfolio_labels: tuple[str, ...] = ()
    try:
        supervisor.start()
        ui_values = deployment.launch.web_ui_kwargs(
            deployment.launch.manifest.campaign_digests[0]
        )
        connection = http.client.HTTPConnection(
            str(ui_values["host"]), int(ui_values["port"]), timeout=5
        )
        try:
            connection.request("GET", "/api/v1/portfolio")
            response = connection.getresponse()
            payload = response.read()
            if response.status != 200:
                _fail("theorem-scale portfolio UI did not answer")
            portfolio = _canonical_object(payload, "theorem-scale UI portfolio")
            portfolio_count = portfolio.get("campaign_count")  # type: ignore[assignment]
            rows = portfolio.get("campaigns")
            if (
                type(rows) is not list
                or any(type(row) is not dict for row in rows)
                or any(type(row.get("campaign_label")) is not str for row in rows)
            ):
                _fail("theorem-scale UI portfolio rows are malformed")
            portfolio_labels = tuple(
                sorted(row.get("campaign_label") for row in rows)
            )
        finally:
            connection.close()
        if (
            portfolio_count != WAVE_CAMPAIGN_COUNTS[WAVE_A]
            or portfolio_labels
            != tuple(sorted(dict(deployment.wave.campaign_ids_by_digest).values()))
        ):
            _fail("theorem-scale UI did not expose all twelve campaigns")
        process_run = supervisor.wait_for_coordinator_exit(
            timeout_seconds=timeout_seconds
        )
    except BaseException:
        if supervisor.active:
            try:
                supervisor.stop()
            except BaseException:
                pass
        raise
    if not process_run.completed_successfully:
        _fail("no-model theorem-scale process rehearsal failed")
    reopened = reopen_total_coloring_theorem_scale_wave(deployment.run_root)
    report = TotalColoringTheoremScaleWaveReport.from_bytes(
        _read_owner_file(
            deployment.report_path,
            MAX_DEPLOYMENT_RECORD_BYTES,
            "fixture theorem-scale report",
        )
    )
    verifications = tuple(
        sorted(path.stem for path in deployment.verification_root.glob("*.json"))
    )
    if (
        report.outcome != "success"
        or reopened["outcome"] != "success"
        or verifications != tuple(sorted(_PROCESS_ROLES))
    ):
        _fail("no-model theorem-scale process evidence is incomplete")
    return {
        "authority_effect": "none",
        "bootstrap_manifest_digest": deployment.wave.bootstrap_manifest_digest,
        "campaign_count": WAVE_CAMPAIGN_COUNTS[WAVE_A],
        "clean_teardown_passed": not supervisor.active,
        "fixture_only": True,
        "live_launch_permit_digest": permit,
        "live_readiness_report_digest": readiness,
        "mathematical_authority": False,
        "maximum_overlapping_distinct_campaign_leases": dict(
            report.promotion_metrics
        )["maximum-overlapping-distinct-campaign-leases"],
        "output_count": len(report.output_index),
        "portfolio_campaign_count": portfolio_count,
        "portfolio_campaign_labels": list(portfolio_labels),
        "process_generation": process_run.generation,
        "profile": "proofgraph.targets/TotalColoringTheoremScaleProcessRehearsal@1",
        "reopen_report_digest": reopened["report_digest"],
        "report_digest": report.payload_digest,
        "schema_version": 1,
        "verified_process_roles": list(verifications),
    }


def _command_line_wave_id(value: str) -> str:
    aliases = {"A": WAVE_A, "B": WAVE_B, "C": WAVE_C}
    normalized = aliases.get(value, value)
    if normalized not in {WAVE_A, WAVE_B, WAVE_C}:
        raise argparse.ArgumentTypeError(
            "wave ID must be A, B, C, or one canonical theorem-scale wave ID"
        )
    return normalized


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pinned distributed Total Coloring theorem-scale wave"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("provision")
    provision.add_argument("--run-id", required=True)
    provision.add_argument(
        "--wave-id",
        type=_command_line_wave_id,
        default=WAVE_A,
        metavar="{A,B,C,canonical-wave-id}",
    )
    provision.add_argument("--fixture", action="store_true")
    provision.add_argument("--model", default=DEFAULT_TOTAL_COLORING_MODEL)
    provision.add_argument("--codex-executable", type=Path)
    provision.add_argument(
        "--model-scratch-root",
        type=Path,
        default=DEFAULT_TOTAL_COLORING_MODEL_SCRATCH,
    )
    provision.add_argument("--prior-wave-report", type=Path)
    provision.add_argument("--prior-source-store", type=Path)
    provision.add_argument("--expected-resolution", type=Path)
    authorize = commands.add_parser("authorize")
    authorize.add_argument("--run-root", required=True, type=Path)
    authorize.add_argument("--live-readiness-report", required=True, type=Path)
    authorize.add_argument("--live-readiness-report-digest", required=True)
    run = commands.add_parser("run")
    run.add_argument("--run-root", required=True, type=Path)
    run.add_argument("--timeout-seconds", type=float, default=7 * 60 * 60)
    run.add_argument("--bootstrap-manifest-digest", required=True)
    run.add_argument("--live-launch-permit-digest", required=True)
    run.add_argument("--live-readiness-report-digest", required=True)
    reopen = commands.add_parser("reopen")
    reopen.add_argument("--run-root", required=True, type=Path)
    archive = commands.add_parser("archive")
    archive.add_argument("--run-root", required=True, type=Path)
    archive.add_argument("--archive-root", required=True, type=Path)
    restore_replay = commands.add_parser("restore-replay")
    restore_replay.add_argument("--archive-root", required=True, type=Path)
    restore_replay.add_argument("--restore-root", required=True, type=Path)
    restore_replay.add_argument("--expected-manifest-digest", required=True)
    coordinator = commands.add_parser("coordinator")
    coordinator.add_argument("--run-root", required=True, type=Path)
    coordinator.add_argument("--bootstrap-manifest-digest", required=True)
    coordinator.add_argument("--live-launch-permit-digest", required=True)
    coordinator.add_argument("--live-readiness-report-digest", required=True)
    worker = commands.add_parser("worker")
    worker.add_argument("--run-root", required=True, type=Path)
    worker.add_argument("--slot", required=True, type=int)
    worker.add_argument("--bootstrap-manifest-digest", required=True)
    worker.add_argument("--live-launch-permit-digest", required=True)
    worker.add_argument("--live-readiness-report-digest", required=True)
    ui = commands.add_parser("ui")
    ui.add_argument("--run-root", required=True, type=Path)
    ui.add_argument("--bootstrap-manifest-digest", required=True)
    ui.add_argument("--live-launch-permit-digest", required=True)
    ui.add_argument("--live-readiness-report-digest", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "provision":
            prior_report_payload = None
            prior_source_store = None
            expected_resolution_payload = None
            supplied_prior = (
                args.prior_wave_report is not None
                or args.prior_source_store is not None
            )
            if args.wave_id == WAVE_A and (
                supplied_prior or args.expected_resolution is not None
            ):
                _fail("Wave A does not accept predecessor inputs")
            if args.wave_id != WAVE_A:
                if (
                    args.prior_wave_report is None
                    or args.prior_source_store is None
                ):
                    _fail(
                        "Wave B/C require a prior report and its exact source CAS"
                    )
                prior_report_payload = _read_owner_file(
                    args.prior_wave_report,
                    MAX_DEPLOYMENT_RECORD_BYTES,
                    "prior theorem-scale wave report",
                )
                source_root = args.prior_source_store
                if source_root.is_symlink() or not source_root.is_dir():
                    _fail("prior source CAS must be an existing non-symlink directory")
                prior_source_store = FilesystemContentAddressedStore(
                    source_root.resolve(strict=True)
                )
                if args.expected_resolution is not None:
                    expected_resolution_payload = _read_owner_file(
                        args.expected_resolution,
                        MAX_DEPLOYMENT_RECORD_BYTES,
                        "expected theorem-scale wave resolution",
                    )
            deployment = provision_total_coloring_theorem_scale_wave(
                run_id=args.run_id,
                fixture=args.fixture,
                model=args.model,
                codex_executable=args.codex_executable,
                model_scratch_root=args.model_scratch_root,
                wave_id=args.wave_id,
                prior_wave_report_payload=prior_report_payload,
                prior_source_store=prior_source_store,
                expected_resolution_payload=expected_resolution_payload,
            )
            result: dict[str, Any] = {
                "bootstrap_manifest_digest": (
                    deployment.wave.bootstrap_manifest_digest
                ),
                "campaign_count": len(deployment.wave.slots),
                "fixture": deployment.wave.fixture,
                "run_root": deployment.run_root.as_posix(),
                "wave_id": deployment.wave.wave_id,
            }
            if deployment.wave.fixture:
                permit, readiness = (
                    create_total_coloring_theorem_scale_fixture_launch_evidence(
                        deployment
                    )
                )
                result["live_launch_permit_digest"] = permit
                result["live_readiness_report_digest"] = readiness
            else:
                result["live_readiness_root"] = (
                    deployment.readiness_root.as_posix()
                )
            print(canonical_json_bytes(result).decode("utf-8"))
            return 0
        if args.command == "authorize":
            permit = authorize_total_coloring_theorem_scale_wave(
                args.run_root,
                live_readiness_report_path=args.live_readiness_report,
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
            print(
                canonical_json_bytes(
                    {
                        "live_launch_permit_digest": permit.payload_digest,
                        "live_readiness_report_digest": (
                            permit.live_readiness_report_digest
                        ),
                    }
                ).decode("utf-8")
            )
            return 0
        if args.command == "run":
            result = run_total_coloring_theorem_scale_wave(
                args.run_root,
                timeout_seconds=args.timeout_seconds,
                expected_bootstrap_manifest_digest=(
                    args.bootstrap_manifest_digest
                ),
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
            print(
                canonical_json_bytes(
                    {
                        "completed": result.completed_successfully,
                        "generation": result.generation,
                    }
                ).decode("utf-8")
            )
            return 0 if result.completed_successfully else 2
        if args.command == "reopen":
            print(
                canonical_json_bytes(
                    reopen_total_coloring_theorem_scale_wave(args.run_root)
                ).decode("utf-8")
            )
            return 0
        if args.command == "archive":
            from proofgraph_research.distributed_archive import capture_git_identity

            from .theorem_scale_archive import (
                create_total_coloring_theorem_scale_wave_archive,
            )

            created = create_total_coloring_theorem_scale_wave_archive(
                args.run_root,
                args.archive_root,
                git_identity=capture_git_identity(PINNED_REPOSITORY_ROOT),
            )
            replay = created.target_replay
            print(
                canonical_json_bytes(
                    {
                        "archive_index_digest": created.index.payload_digest,
                        "archive_manifest_digest": created.manifest.manifest_digest,
                        "base_promotion_passed": replay.promotion_passed,
                        "campaign_count": len(replay.campaigns),
                        "effective_promotion_passed": (
                            replay.effective_promotion_passed
                        ),
                        "live_launch_permit_digest": (
                            replay.live_launch_permit_digest
                        ),
                        "live_readiness_report_digest": (
                            replay.live_readiness_report_digest
                        ),
                        "next_wave_resolution_digest": (
                            replay.next_wave_resolution_digest
                        ),
                        "process_command_plan_digest": (
                            replay.process_command_plan_digest
                        ),
                        "process_generation": replay.process_generation,
                        "process_lifecycle_digest": (
                            replay.process_lifecycle_digest
                        ),
                        "process_verification_digests": [
                            {"payload_digest": digest, "role": role}
                            for role, digest in replay.process_verification_digests
                        ],
                        "wave_c_human_review_digest": (
                            replay.wave_c_human_review_digest
                        ),
                        "wave_id": replay.wave_id,
                    }
                ).decode("utf-8")
            )
            return 0
        if args.command == "restore-replay":
            from proofgraph_research.distributed_archive import (
                restore_campaign_archive,
            )

            from .theorem_scale_archive import (
                reopen_total_coloring_theorem_scale_wave_archive,
            )

            restored = restore_campaign_archive(
                args.archive_root,
                args.restore_root,
                expected_manifest_digest=args.expected_manifest_digest,
            )
            replay = reopen_total_coloring_theorem_scale_wave_archive(
                args.restore_root,
                expected_manifest_digest=args.expected_manifest_digest,
            )
            print(
                canonical_json_bytes(
                    {
                        "archive_index_digest": replay.archive_index_digest,
                        "archive_manifest_digest": restored.manifest_digest,
                        "base_promotion_passed": replay.promotion_passed,
                        "broker_integrity_passed": replay.broker_integrity_passed,
                        "campaign_count": len(replay.campaigns),
                        "effective_promotion_passed": (
                            replay.effective_promotion_passed
                        ),
                        "live_launch_permit_digest": (
                            replay.live_launch_permit_digest
                        ),
                        "live_readiness_report_digest": (
                            replay.live_readiness_report_digest
                        ),
                        "next_wave_resolution_digest": (
                            replay.next_wave_resolution_digest
                        ),
                        "process_command_plan_digest": (
                            replay.process_command_plan_digest
                        ),
                        "process_generation": replay.process_generation,
                        "process_lifecycle_digest": (
                            replay.process_lifecycle_digest
                        ),
                        "process_verification_digests": [
                            {"payload_digest": digest, "role": role}
                            for role, digest in replay.process_verification_digests
                        ],
                        "wave_c_human_review_digest": (
                            replay.wave_c_human_review_digest
                        ),
                        "wave_id": replay.wave_id,
                    }
                ).decode("utf-8")
            )
            return 0
        if args.command == "coordinator":
            return run_total_coloring_theorem_scale_coordinator(
                args.run_root,
                expected_bootstrap_manifest_digest=(
                    args.bootstrap_manifest_digest
                ),
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
        if args.command == "worker":
            return run_total_coloring_theorem_scale_worker(
                args.run_root,
                args.slot,
                expected_bootstrap_manifest_digest=(
                    args.bootstrap_manifest_digest
                ),
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
        if args.command == "ui":
            return run_total_coloring_theorem_scale_ui(
                args.run_root,
                expected_bootstrap_manifest_digest=(
                    args.bootstrap_manifest_digest
                ),
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
        _fail("unsupported theorem-scale subcommand")
    except (OSError, TypeError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "BOOTSTRAP_FILENAME",
    "BOUNDARY_FILENAME",
    "CORPUS_FILENAME",
    "DEFAULT_TARGET_PATH",
    "PERMIT_DIRECTORY",
    "PLAN_FILENAME",
    "PRIOR_REPORT_FILENAME",
    "PreparedTotalColoringTheoremScaleDistributedWave",
    "READINESS_DIRECTORY",
    "REPORT_FILENAME",
    "RESOLUTION_FILENAME",
    "RUNNER_FILENAME",
    "TARGET_FILENAME",
    "THEOREM_SCALE_DISTRIBUTED_PROFILE",
    "THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON",
    "THEOREM_SCALE_REOPEN_PROFILE",
    "TotalColoringTheoremScaleDistributedError",
    "VERIFICATION_DIRECTORY",
    "authorize_total_coloring_theorem_scale_wave",
    "create_total_coloring_theorem_scale_fixture_launch_evidence",
    "load_total_coloring_theorem_scale_wave",
    "main",
    "provision_total_coloring_theorem_scale_wave",
    "reopen_total_coloring_theorem_scale_wave",
    "run_spawned_total_coloring_theorem_scale_fixture",
    "run_total_coloring_theorem_scale_coordinator",
    "run_total_coloring_theorem_scale_ui",
    "run_total_coloring_theorem_scale_wave",
    "run_total_coloring_theorem_scale_worker",
    "total_coloring_theorem_scale_process_commands",
    "verify_total_coloring_theorem_scale_launch",
]
