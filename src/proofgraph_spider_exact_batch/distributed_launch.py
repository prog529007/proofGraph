"""Pinned same-host distributed launch for one exact-spider campaign.

This module is deliberately an experiment launcher, not a deployment system.
One process owns the research journal, coordinator CAS, SQLite broker, and
coordinator fence.  Spawned workers receive only an authenticated loopback
endpoint, an executor bootstrap, and their own cache/spool roots.  They keep
pulling after idle responses so later campaign decisions do not require worker
restarts.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import multiprocessing
import os
from pathlib import Path
import queue
import secrets
import stat
import sys
import time
from typing import Any, Final

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_fleet_projection import (
    observe_experimental_broker_fleet,
)
from proofgraph_research._experimental_sqlite_broker import (
    DEFAULT_LEASE_DURATION_NS,
    DEFAULT_MAX_DELIVERIES,
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.campaign import ResearchCampaignResult
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_activity import (
    ExperimentalDistributedActivityStore,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedWorkerPrincipal,
    FencedBrokerService,
    create_distributed_server,
    serve_in_thread,
)
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.distributed_worker import (
    DistributedWorkerAgent,
    DistributedWorkerRetryableError,
)
from proofgraph_spider_research.end_to_end_lean import (
    deterministic_lean_checker_identity,
    deterministic_lean_worker_identity,
)
from proofgraph_spider_research.end_to_end_live import (
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
)

from .codex import _checker_identity as _codex_checker_identity
from .experiment import (
    ExactSpiderBatchCampaignPlan,
    ExactSpiderBatchCampaignSeed,
    prepare_exact_spider_batch_campaign_seed,
)
from .launch import (
    PreparedExactSpiderBatchLaunch,
    build_exact_spider_batch_attempt_executor,
    open_exact_spider_batch_execution,
)
from .package import ExactSpiderFrozenPackage
from .seed import prepare_exact_spider_batch_seed
from .wire import STAGE_LIVE_EXPLORATION, STAGE_SKEPTIC


EXACT_SPIDER_DISTRIBUTED_BOOTSTRAP_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/DistributedWorkerBootstrap@1"
)
EXACT_SPIDER_DISTRIBUTED_TOPOLOGY_PROFILE: Final[str] = (
    "proofgraph.spiders.exact-batch/same-host-distributed-topology/2"
)
EXACT_SPIDER_DISTRIBUTED_EXECUTOR_PROFILE: Final[str] = (
    "proofgraph.spiders.exact-batch/heterogeneous-attempt-executor/1"
)
_MAX_WORKERS: Final[int] = 64
_MAX_RUN_TIMEOUT_SECONDS: Final[float] = 30 * 24 * 60 * 60
_WORKER_CONSUMER_SUFFIX: Final[str] = "agent"
_TOPOLOGY_FILENAME: Final[str] = "topology.json"


class ExactSpiderDistributedLaunchError(RuntimeError):
    """A same-host launch is cross-wired, unbounded, or cannot progress."""


def _fail(message: str) -> None:
    raise ExactSpiderDistributedLaunchError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ExactSpiderDistributedLaunchError(
            f"{label} must be a canonical digest"
        ) from exc


def _route_inventory(value: object) -> tuple[tuple[str, str], ...]:
    if type(value) is not tuple or not value:
        _fail("exact-spider distributed route inventory is empty")
    routes: list[tuple[str, str]] = []
    for item in value:
        if type(item) is not tuple or len(item) != 2:
            _fail("exact-spider distributed route has another shape")
        routes.append(
            (
                _digest(item[0], "route worker identity"),
                _digest(item[1], "route checker identity"),
            )
        )
    result = tuple(routes)
    if result != tuple(sorted(set(result))):
        _fail("exact-spider distributed routes must be sorted and unique")
    if len({worker for worker, _checker in result}) != len(result):
        _fail("exact-spider distributed routes contain a duplicate worker")
    return result


def exact_spider_distributed_route_inventory(
    launch: PreparedExactSpiderBatchLaunch,
) -> tuple[tuple[str, str], ...]:
    """Return every static, live-Codex, and Lean route in the frozen plan."""

    if type(launch) is not PreparedExactSpiderBatchLaunch:
        raise TypeError("route inventory requires an exact prepared launch")
    static = dict(launch.adapter.static_worker_checker_identity_digests)
    if set(static) != set(launch.attempt_executor.static_worker_identity_digests):
        _fail("prepared exact-spider static executor routes changed")
    workflow = launch.campaign_seed.workflow
    for stage, worker in (
        (STAGE_LIVE_EXPLORATION, launch.plan.exploration_implementation_digest),
        (STAGE_SKEPTIC, launch.plan.skeptic_implementation_digest),
    ):
        checker = _codex_checker_identity(
            stage=stage,
            implementation_identity_digest=worker,
            workflow=workflow,
        )
        if worker in static and static[worker] != checker:
            _fail("live exact-spider route collides with a static route")
        static[worker] = checker
    lean_route = (
        deterministic_lean_worker_identity(),
        deterministic_lean_checker_identity(),
    )
    if lean_route[0] in static and static[lean_route[0]] != lean_route[1]:
        _fail("Lean exact-spider route collides with another route")
    static[lean_route[0]] = lean_route[1]
    return _route_inventory(tuple(sorted(static.items())))


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderDistributedBootstrapManifest:
    """Credential- and path-free identity advertised for every worker."""

    campaign_digest: str
    initial_state_digest: str
    plan_payload_digest: str
    repository_snapshot_digest: str
    lean_base_project_payload_digest: str
    codex_boundary_manifest_digest: str
    workflow_payload_digest: str
    coordinator_derivation_identity_digest: str
    route_inventory: tuple[tuple[str, str], ...]
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_DISTRIBUTED_BOOTSTRAP_TYPE
    executor_profile: str = EXACT_SPIDER_DISTRIBUTED_EXECUTOR_PROFILE

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("distributed bootstrap schema version changed")
        if self.type != EXACT_SPIDER_DISTRIBUTED_BOOTSTRAP_TYPE:
            _fail("distributed bootstrap type changed")
        if self.executor_profile != EXACT_SPIDER_DISTRIBUTED_EXECUTOR_PROFILE:
            _fail("distributed bootstrap executor profile changed")
        for value, label in (
            (self.campaign_digest, "bootstrap campaign"),
            (self.initial_state_digest, "bootstrap initial state"),
            (self.plan_payload_digest, "bootstrap plan"),
            (self.repository_snapshot_digest, "bootstrap repository snapshot"),
            (self.lean_base_project_payload_digest, "bootstrap Lean base"),
            (self.codex_boundary_manifest_digest, "bootstrap Codex boundary"),
            (self.workflow_payload_digest, "bootstrap workflow"),
            (
                self.coordinator_derivation_identity_digest,
                "bootstrap coordinator derivation",
            ),
        ):
            _digest(value, label)
        _route_inventory(self.route_inventory)

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "campaign_digest": self.campaign_digest,
            "codex_boundary_manifest_digest": (
                self.codex_boundary_manifest_digest
            ),
            "coordinator_derivation_identity_digest": (
                self.coordinator_derivation_identity_digest
            ),
            "executor_profile": self.executor_profile,
            "initial_state_digest": self.initial_state_digest,
            "lean_base_project_payload_digest": (
                self.lean_base_project_payload_digest
            ),
            "plan_payload_digest": self.plan_payload_digest,
            "repository_snapshot_digest": self.repository_snapshot_digest,
            "route_inventory": [
                {
                    "checker_identity_digest": checker,
                    "worker_identity_digest": worker,
                }
                for worker, checker in self.route_inventory
            ],
            "schema_version": self.schema_version,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def for_launch(
        cls,
        launch: PreparedExactSpiderBatchLaunch,
    ) -> "ExactSpiderDistributedBootstrapManifest":
        if type(launch) is not PreparedExactSpiderBatchLaunch:
            raise TypeError("worker bootstrap requires an exact prepared launch")
        locator = launch.locator
        return cls(
            campaign_digest=locator.campaign_digest,
            initial_state_digest=locator.initial_state_digest,
            plan_payload_digest=locator.plan_payload_digest,
            repository_snapshot_digest=locator.repository_snapshot_digest,
            lean_base_project_payload_digest=(
                locator.lean_base_project_payload_digest
            ),
            codex_boundary_manifest_digest=(
                locator.codex_boundary_manifest_digest
            ),
            workflow_payload_digest=locator.workflow_payload_digest,
            coordinator_derivation_identity_digest=(
                locator.coordinator_derivation_identity_digest
            ),
            route_inventory=exact_spider_distributed_route_inventory(launch),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderDistributedLaunchConfig:
    """Bounded operational settings for one local process fleet."""

    distributed_root: Path
    host: str = "127.0.0.1"
    port: int = 0
    worker_count: int = 3
    lease_duration_ns: int = DEFAULT_LEASE_DURATION_NS
    max_deliveries: int = DEFAULT_MAX_DELIVERIES
    heartbeat_interval_seconds: float = 10.0
    activity_report_interval_seconds: float = 1.0
    worker_poll_interval_seconds: float = 0.25
    coordinator_poll_interval_seconds: float = 0.1
    client_timeout_seconds: float = 30.0
    run_timeout_seconds: float = 48 * 60 * 60
    shutdown_grace_seconds: float = 5.0

    def __post_init__(self) -> None:
        if (
            type(self.distributed_root) is not type(Path())
            or not self.distributed_root.is_absolute()
        ):
            _fail("distributed root must be an absolute Path")
        if type(self.host) is not str or self.host != "127.0.0.1":
            _fail("the same-host launcher binds only literal 127.0.0.1")
        if type(self.port) is not int or not 0 <= self.port <= 65535:
            _fail("distributed coordinator port is outside its bound")
        if type(self.worker_count) is not int or not 1 <= self.worker_count <= _MAX_WORKERS:
            _fail("distributed worker count is outside its bound")
        if (
            type(self.lease_duration_ns) is not int
            or not 1 <= self.lease_duration_ns <= (1 << 63) - 1
        ):
            _fail("distributed lease duration is outside its bound")
        if type(self.max_deliveries) is not int or not 1 <= self.max_deliveries <= 10_000:
            _fail("distributed max deliveries is outside its bound")
        for value, label, allow_zero in (
            (self.heartbeat_interval_seconds, "heartbeat interval", False),
            (
                self.activity_report_interval_seconds,
                "activity report interval",
                False,
            ),
            (self.worker_poll_interval_seconds, "worker poll interval", False),
            (
                self.coordinator_poll_interval_seconds,
                "coordinator poll interval",
                False,
            ),
            (self.client_timeout_seconds, "client timeout", False),
            (self.run_timeout_seconds, "run timeout", False),
            (self.shutdown_grace_seconds, "shutdown grace", False),
        ):
            try:
                numeric = float(value)
            except (TypeError, ValueError, OverflowError):
                _fail(f"distributed {label} is outside its bound")
            if (
                type(value) not in (int, float)
                or not math.isfinite(numeric)
                or numeric < 0
                or (not allow_zero and numeric == 0)
                or numeric > _MAX_RUN_TIMEOUT_SECONDS
            ):
                _fail(f"distributed {label} is outside its bound")
        if self.heartbeat_interval_seconds * 1_000_000_000 >= self.lease_duration_ns:
            _fail("worker heartbeat interval must be shorter than its lease")


def _paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _prepare_directory(path: Path, label: str) -> Path:
    if path.is_symlink():
        _fail(f"{label} cannot be a symbolic link")
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or path.resolve(strict=True) != path:
        _fail(f"{label} must be a canonical non-symbolic directory")
    return path


def _require_prepared_directory(path: Path, label: str) -> None:
    if (
        path.is_symlink()
        or not path.is_dir()
        or path.resolve(strict=True) != path
    ):
        _fail(f"{label} changed after distributed preparation")


def _require_exact_topology_file(path: Path, expected: bytes) -> None:
    descriptor = -1
    try:
        metadata = path.stat(follow_symlinks=False)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_size != len(expected)
        ):
            _fail("distributed topology manifest differs from the pinned launch")
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if (
            opened.st_dev != metadata.st_dev
            or opened.st_ino != metadata.st_ino
            or not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.geteuid()
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_size != len(expected)
        ):
            _fail("distributed topology manifest changed while reopening")
        chunks: list[bytes] = []
        remaining = len(expected)
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                _fail("distributed topology manifest ended before its pinned size")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            _fail("distributed topology manifest exceeds its pinned size")
        observed = b"".join(chunks)
    except OSError as exc:
        raise ExactSpiderDistributedLaunchError(
            "distributed topology manifest cannot be reopened"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if observed != expected:
        _fail("distributed topology manifest differs from the pinned launch")


def _persist_exact_topology(path: Path, payload: bytes) -> None:
    """Atomically create, or exactly match, the durable topology binding."""

    if type(payload) is not bytes or not payload:
        _fail("distributed topology payload is empty")
    if path.exists() or path.is_symlink():
        _require_exact_topology_file(path, payload)
        return
    temporary = path.parent / (
        f".{_TOPOLOGY_FILENAME}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(temporary, flags, 0o600)
        os.fchmod(descriptor, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short topology manifest write")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            _require_exact_topology_file(path, payload)
        directory_descriptor = os.open(path.parent, os.O_RDONLY | os.O_CLOEXEC)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
        _require_exact_topology_file(path, payload)
    except ExactSpiderDistributedLaunchError:
        raise
    except OSError as exc:
        raise ExactSpiderDistributedLaunchError(
            "distributed topology manifest cannot be retained"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderDistributedWorkerBootstrap:
    """Executor material safe to copy to a spawned worker process."""

    manifest: ExactSpiderDistributedBootstrapManifest
    frozen_package: ExactSpiderFrozenPackage
    plan: ExactSpiderBatchCampaignPlan
    dfs_node_limit: int
    additional_coordinator_source_filenames: tuple[str, ...]
    max_steps: int
    max_failures: int
    max_wall_time_ms: int
    max_total_output_bytes: int
    live_codex_config: SpiderLiveCodexBoundaryConfig
    codex_boundary_manifest: SpiderLiveCodexBoundaryManifest
    max_dfs_wall_time_ms: int
    max_codex_wall_time_ms: int
    max_codex_tool_calls: int
    max_codex_network_requests: int

    def __post_init__(self) -> None:
        if type(self.manifest) is not ExactSpiderDistributedBootstrapManifest:
            _fail("worker executor bootstrap has another manifest type")
        if type(self.frozen_package) is not ExactSpiderFrozenPackage:
            _fail("worker executor bootstrap has another frozen package type")
        if type(self.plan) is not ExactSpiderBatchCampaignPlan:
            _fail("worker executor bootstrap has another campaign plan type")
        if type(self.live_codex_config) is not SpiderLiveCodexBoundaryConfig:
            _fail("worker executor bootstrap has another Codex configuration")
        if type(self.codex_boundary_manifest) is not SpiderLiveCodexBoundaryManifest:
            _fail("worker executor bootstrap has another boundary manifest")
        self.manifest.__post_init__()
        self.frozen_package.__post_init__()
        self.plan.__post_init__()
        self.live_codex_config.__post_init__()
        self.codex_boundary_manifest.__post_init__()
        if type(self.dfs_node_limit) is not int or self.dfs_node_limit <= 0:
            _fail("worker executor bootstrap DFS node limit is invalid")
        if (
            type(self.additional_coordinator_source_filenames) is not tuple
            or any(
                type(item) is not str
                for item in self.additional_coordinator_source_filenames
            )
        ):
            _fail("worker executor bootstrap source inventory is invalid")
        for value, label in (
            (self.max_steps, "campaign step limit"),
            (self.max_failures, "campaign failure limit"),
            (self.max_wall_time_ms, "campaign wall-time limit"),
            (self.max_total_output_bytes, "campaign output limit"),
        ):
            if type(value) is not int or value <= 0:
                _fail(f"worker executor bootstrap {label} is invalid")
        domain_seed = prepare_exact_spider_batch_seed(
            pool=self.frozen_package.pool,
            selection=self.frozen_package.selection,
            manifest=self.frozen_package.manifest,
            dfs_node_limit=self.dfs_node_limit,
            additional_coordinator_source_filenames=(
                self.additional_coordinator_source_filenames
            ),
        )
        plan = self.plan
        if (
            self.manifest.plan_payload_digest != plan.payload_digest
            or self.manifest.workflow_payload_digest
            != domain_seed.workflow.payload_digest
            or self.manifest.codex_boundary_manifest_digest
            != self.codex_boundary_manifest.payload_digest
            or self.manifest.lean_base_project_payload_digest
            != plan.lean_base_project_payload_digest
            or self.manifest.coordinator_derivation_identity_digest
            != domain_seed.workflow.coordinator_derivation_identity_digest
        ):
            _fail("worker executor bootstrap differs from its manifest")
        if self.live_codex_config.manifest() != self.codex_boundary_manifest:
            _fail("worker executor bootstrap Codex boundary changed")
        if (
            self.max_dfs_wall_time_ms != plan.max_dfs_wall_time_ms
            or self.max_codex_wall_time_ms != plan.max_codex_wall_time_ms
            or self.max_codex_tool_calls != plan.max_codex_tool_calls
            or self.max_codex_network_requests != plan.max_codex_network_requests
        ):
            _fail("worker executor bootstrap budgets differ from the plan")

    def campaign_seed_for_store(
        self,
        store: FilesystemContentAddressedStore,
    ) -> ExactSpiderBatchCampaignSeed:
        """Reconstruct the result-free seed inside the worker-owned cache."""

        if type(store) is not FilesystemContentAddressedStore:
            _fail("worker campaign reconstruction requires its filesystem CAS")
        self.__post_init__()
        domain_seed = prepare_exact_spider_batch_seed(
            pool=self.frozen_package.pool,
            selection=self.frozen_package.selection,
            manifest=self.frozen_package.manifest,
            dfs_node_limit=self.dfs_node_limit,
            store=store,
            additional_coordinator_source_filenames=(
                self.additional_coordinator_source_filenames
            ),
        )
        result = prepare_exact_spider_batch_campaign_seed(
            frozen_package=self.frozen_package,
            domain_seed=domain_seed,
            plan=self.plan,
            store=store,
            max_steps=self.max_steps,
            max_failures=self.max_failures,
            max_wall_time_ms=self.max_wall_time_ms,
            max_total_output_bytes=self.max_total_output_bytes,
        )
        if (
            result.spec.campaign_digest != self.manifest.campaign_digest
            or result.initial_graph.initial_state_digest
            != self.manifest.initial_state_digest
        ):
            _fail("worker reconstructed another campaign seed")
        return result

    @classmethod
    def for_launch(
        cls,
        launch: PreparedExactSpiderBatchLaunch,
        manifest: ExactSpiderDistributedBootstrapManifest,
    ) -> "ExactSpiderDistributedWorkerBootstrap":
        limits = launch.campaign_seed.spec.limits
        return cls(
            manifest=manifest,
            frozen_package=launch.frozen_package,
            plan=launch.plan,
            dfs_node_limit=launch.campaign_seed.workflow.dfs_node_limit,
            additional_coordinator_source_filenames=(
                launch.campaign_seed.domain_seed.additional_coordinator_source_filenames
            ),
            max_steps=limits.max_steps,
            max_failures=limits.max_failures,
            max_wall_time_ms=limits.max_wall_time_ms,
            max_total_output_bytes=limits.max_total_output_bytes,
            live_codex_config=launch.live_codex_config,
            codex_boundary_manifest=launch.codex_boundary_manifest,
            max_dfs_wall_time_ms=launch.max_dfs_wall_time_ms,
            max_codex_wall_time_ms=launch.max_codex_wall_time_ms,
            max_codex_tool_calls=launch.max_codex_tool_calls,
            max_codex_network_requests=launch.max_codex_network_requests,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class PreparedExactSpiderDistributedLaunch:
    """One immutable binding of campaign authority and worker-owned paths."""

    launch: PreparedExactSpiderBatchLaunch
    config: ExactSpiderDistributedLaunchConfig
    bootstrap_manifest: ExactSpiderDistributedBootstrapManifest
    worker_bootstrap: ExactSpiderDistributedWorkerBootstrap

    def __post_init__(self) -> None:
        if type(self.launch) is not PreparedExactSpiderBatchLaunch:
            _fail("distributed launch has another exact-spider launch type")
        if type(self.config) is not ExactSpiderDistributedLaunchConfig:
            _fail("distributed launch has another configuration type")
        if type(self.bootstrap_manifest) is not ExactSpiderDistributedBootstrapManifest:
            _fail("distributed launch has another bootstrap manifest type")
        if type(self.worker_bootstrap) is not ExactSpiderDistributedWorkerBootstrap:
            _fail("distributed launch has another worker bootstrap type")
        self.config.__post_init__()
        self.bootstrap_manifest.__post_init__()
        self.worker_bootstrap.__post_init__()
        if (
            self.bootstrap_manifest
            != ExactSpiderDistributedBootstrapManifest.for_launch(self.launch)
            or self.worker_bootstrap.manifest != self.bootstrap_manifest
        ):
            _fail("distributed launch bootstrap changed")
        protected = (
            self.launch.locator.store_root,
            self.launch.locator.ledger_path,
            self.launch.locator.observation_index_path,
        )
        if any(_paths_overlap(self.config.distributed_root, path) for path in protected):
            _fail("distributed runtime root overlaps coordinator authority paths")

    @property
    def fence_directory(self) -> Path:
        return self.config.distributed_root / "coordinator-fence"

    @property
    def broker_database_path(self) -> Path:
        return self.config.distributed_root / "broker.sqlite3"

    @property
    def activity_database_path(self) -> Path:
        return self.config.distributed_root / "distributed-activity.sqlite3"

    @property
    def workers_root(self) -> Path:
        return self.config.distributed_root / "workers"

    @property
    def topology_manifest_path(self) -> Path:
        return self.config.distributed_root / _TOPOLOGY_FILENAME

    def worker_root(self, index: int) -> Path:
        if type(index) is not int or not 0 <= index < self.config.worker_count:
            _fail("distributed worker index is outside the launch")
        return self.workers_root / f"worker-{index:03d}"

    def worker_cache_root(self, index: int) -> Path:
        return self.worker_root(index) / "cache"

    def worker_spool_root(self, index: int) -> Path:
        return self.worker_root(index) / "spool"

    def worker_activity_path(self, index: int) -> Path:
        return self.worker_root(index) / "runtime-activity.json"

    def worker_principal_id(self, index: int) -> str:
        self.worker_root(index)
        return f"exact-spider-worker-{index:03d}"

    @property
    def topology_payload(self) -> bytes:
        """Canonical operational binding; never sent to worker processes."""

        return canonical_json_bytes(
            {
                "bootstrap_manifest_digest": self.bootstrap_manifest.payload_digest,
                "activity_database_path": self.activity_database_path.as_posix(),
                "activity_report_interval_seconds_hex": float(
                    self.config.activity_report_interval_seconds
                ).hex(),
                "broker_database_path": self.broker_database_path.as_posix(),
                "campaign_digest": self.launch.locator.campaign_digest,
                "coordinator_cas_root": self.launch.locator.store_root.as_posix(),
                "coordinator_fence_directory": self.fence_directory.as_posix(),
                "coordinator_journal_path": self.launch.locator.ledger_path.as_posix(),
                "coordinator_observation_index_path": (
                    self.launch.locator.observation_index_path.as_posix()
                ),
                "coordinator_runtime_activity_path": (
                    self.launch.locator.runtime_activity_path.as_posix()
                ),
                "coordinator_poll_interval_seconds_hex": float(
                    self.config.coordinator_poll_interval_seconds
                ).hex(),
                "client_timeout_seconds_hex": float(
                    self.config.client_timeout_seconds
                ).hex(),
                "heartbeat_interval_seconds_hex": float(
                    self.config.heartbeat_interval_seconds
                ).hex(),
                "host": self.config.host,
                "lease_duration_ns": self.config.lease_duration_ns,
                "max_deliveries": self.config.max_deliveries,
                "port": self.config.port,
                "profile": EXACT_SPIDER_DISTRIBUTED_TOPOLOGY_PROFILE,
                "run_timeout_seconds_hex": float(
                    self.config.run_timeout_seconds
                ).hex(),
                "route_inventory": [
                    {
                        "checker_identity_digest": checker,
                        "worker_identity_digest": worker,
                    }
                    for worker, checker in self.bootstrap_manifest.route_inventory
                ],
                "worker_count": self.config.worker_count,
                "worker_poll_interval_seconds_hex": float(
                    self.config.worker_poll_interval_seconds
                ).hex(),
                "worker_shutdown_grace_seconds_hex": float(
                    self.config.shutdown_grace_seconds
                ).hex(),
                "workers": [
                    {
                        "cache_root": self.worker_cache_root(index).as_posix(),
                        "runtime_activity_path": self.worker_activity_path(
                            index
                        ).as_posix(),
                        "principal_id": self.worker_principal_id(index),
                        "spool_root": self.worker_spool_root(index).as_posix(),
                    }
                    for index in range(self.config.worker_count)
                ],
            }
        )

    @property
    def topology_digest(self) -> str:
        return sha256_digest(self.topology_payload)

    def web_ui_kwargs(self) -> dict[str, object]:
        values = self.launch.locator.web_ui_kwargs()
        values["distributed_state_path"] = self.broker_database_path
        values["distributed_activity_path"] = self.activity_database_path
        return values

    def web_ui_argv(self) -> tuple[str, ...]:
        return (
            *self.launch.locator.web_ui_argv(),
            "--distributed-state",
            self.broker_database_path.as_posix(),
            "--distributed-activity",
            self.activity_database_path.as_posix(),
        )


def prepare_exact_spider_distributed_launch(
    launch: PreparedExactSpiderBatchLaunch,
    config: ExactSpiderDistributedLaunchConfig,
) -> PreparedExactSpiderDistributedLaunch:
    """Pin paths and identities without opening a coordinator or worker."""

    if type(launch) is not PreparedExactSpiderBatchLaunch:
        raise TypeError("distributed preparation requires an exact prepared launch")
    if type(config) is not ExactSpiderDistributedLaunchConfig:
        raise TypeError("distributed preparation requires an exact configuration")
    config.__post_init__()
    root = _prepare_directory(config.distributed_root, "distributed runtime root")
    if root != config.distributed_root:
        _fail("distributed runtime root changed during preparation")
    manifest = ExactSpiderDistributedBootstrapManifest.for_launch(launch)
    prepared = PreparedExactSpiderDistributedLaunch(
        launch=launch,
        config=config,
        bootstrap_manifest=manifest,
        worker_bootstrap=ExactSpiderDistributedWorkerBootstrap.for_launch(
            launch,
            manifest,
        ),
    )
    _persist_exact_topology(
        prepared.topology_manifest_path,
        prepared.topology_payload,
    )
    _prepare_directory(prepared.fence_directory, "coordinator fence directory")
    _prepare_directory(prepared.workers_root, "distributed workers root")
    for index in range(config.worker_count):
        _prepare_directory(prepared.worker_root(index), "distributed worker root")
        _prepare_directory(prepared.worker_cache_root(index), "worker cache root")
        _prepare_directory(prepared.worker_spool_root(index), "worker spool root")
    broker_path = prepared.broker_database_path
    if broker_path.is_symlink() or (broker_path.exists() and not broker_path.is_file()):
        _fail("distributed broker path must be a regular non-symbolic file")
    activity_path = prepared.activity_database_path
    if activity_path.is_symlink() or (
        activity_path.exists() and not activity_path.is_file()
    ):
        _fail("distributed activity path must be a regular non-symbolic file")
    return prepared


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderDistributedDelivery:
    ordinal: int
    work_digest: str
    completion_digest: str
    consumer_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    generation: int
    delivery_count: int

    def __post_init__(self) -> None:
        if type(self.ordinal) is not int or self.ordinal < 0:
            _fail("distributed delivery ordinal is invalid")
        for value, label in (
            (self.work_digest, "delivery work"),
            (self.completion_digest, "delivery completion"),
            (self.worker_identity_digest, "delivery worker"),
            (self.checker_identity_digest, "delivery checker"),
        ):
            _digest(value, label)
        if type(self.consumer_id) is not str or not self.consumer_id:
            _fail("distributed delivery consumer is empty")
        if (
            type(self.generation) is not int
            or type(self.delivery_count) is not int
            or self.generation <= 0
            or self.delivery_count != self.generation
        ):
            _fail("distributed delivery generation is invalid")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderDistributedWorkerTelemetry:
    principal_id: str
    consumer_id: str
    completed_deliveries: int
    idle_polls: int
    exit_code: int
    clean_shutdown: bool
    failure_type: str | None = None

    def __post_init__(self) -> None:
        if type(self.principal_id) is not str or not self.principal_id:
            _fail("worker telemetry principal is empty")
        if type(self.consumer_id) is not str or not self.consumer_id:
            _fail("worker telemetry consumer is empty")
        if (
            type(self.completed_deliveries) is not int
            or self.completed_deliveries < 0
            or type(self.idle_polls) is not int
            or self.idle_polls < 0
            or type(self.exit_code) is not int
            or type(self.clean_shutdown) is not bool
        ):
            _fail("worker telemetry counters are invalid")
        if self.failure_type is not None and (
            type(self.failure_type) is not str or not self.failure_type
        ):
            _fail("worker telemetry failure type is invalid")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderDistributedRunResult:
    campaign_result: ResearchCampaignResult
    topology_digest: str
    coordinator_epoch: int
    service_base_url: str
    started_at_unix_ms: int
    finished_at_unix_ms: int
    coordinator_cycles: int
    imported_completions: int
    deliveries: tuple[ExactSpiderDistributedDelivery, ...]
    workers: tuple[ExactSpiderDistributedWorkerTelemetry, ...]

    def __post_init__(self) -> None:
        if type(self.campaign_result) is not ResearchCampaignResult:
            _fail("distributed run result has another campaign result type")
        _digest(self.topology_digest, "distributed topology")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            _fail("distributed run coordinator epoch is invalid")
        if type(self.service_base_url) is not str or not self.service_base_url.startswith(
            "http://127.0.0.1:"
        ):
            _fail("distributed run service URL is not loopback HTTP")
        if (
            type(self.started_at_unix_ms) is not int
            or type(self.finished_at_unix_ms) is not int
            or self.started_at_unix_ms < 0
            or self.finished_at_unix_ms < self.started_at_unix_ms
            or type(self.coordinator_cycles) is not int
            or self.coordinator_cycles <= 0
            or type(self.imported_completions) is not int
            or self.imported_completions < 0
        ):
            _fail("distributed run bounds or timestamps are invalid")
        if self.imported_completions != len(self.deliveries):
            _fail("distributed run delivery count differs from imports")
        if tuple(item.ordinal for item in self.deliveries) != tuple(
            sorted(item.ordinal for item in self.deliveries)
        ):
            _fail("distributed run deliveries are not ordinal-sorted")
        if not self.workers:
            _fail("distributed run has no worker telemetry")


@dataclass(frozen=True, slots=True)
class _WorkerEnvelope:
    base_url: str
    bearer_token: str
    principal_id: str
    cache_root: Path
    spool_root: Path
    runtime_activity_path: Path
    bootstrap: ExactSpiderDistributedWorkerBootstrap
    heartbeat_interval_seconds: float
    activity_report_interval_seconds: float
    worker_poll_interval_seconds: float
    client_timeout_seconds: float


@dataclass(frozen=True, slots=True)
class _WorkerEvent:
    principal_id: str
    kind: str
    completed: int
    idle_polls: int
    failure_type: str | None = None


def _exact_spider_worker_process(
    envelope: _WorkerEnvelope,
    stop_event: Any,
    event_queue: Any,
) -> None:
    """Spawn target containing no journal, broker, adapter, or coordinator CAS."""

    completed = 0
    idle_polls = 0
    failure_type: str | None = None
    try:
        cache = FilesystemContentAddressedStore(envelope.cache_root)
        bootstrap = envelope.bootstrap
        bootstrap.__post_init__()
        campaign_seed = bootstrap.campaign_seed_for_store(cache)
        executor = build_exact_spider_batch_attempt_executor(
            store=cache,
            campaign_seed=campaign_seed,
            base_project_payload_digest=(
                bootstrap.manifest.lean_base_project_payload_digest
            ),
            live_codex_config=bootstrap.live_codex_config,
            expected_manifest=bootstrap.codex_boundary_manifest,
            runtime_activity_path=envelope.runtime_activity_path,
            max_dfs_wall_time_ms=bootstrap.max_dfs_wall_time_ms,
            max_codex_wall_time_ms=bootstrap.max_codex_wall_time_ms,
            max_codex_tool_calls=bootstrap.max_codex_tool_calls,
            max_codex_network_requests=bootstrap.max_codex_network_requests,
        )
        if set(executor.static_worker_identity_digests) - {
            worker for worker, _checker in bootstrap.manifest.route_inventory
        }:
            _fail("worker executor contains a route outside its bootstrap")
        agent = DistributedWorkerAgent(
            DistributedHTTPClient(
                envelope.base_url,
                envelope.bearer_token,
                timeout_seconds=envelope.client_timeout_seconds,
            ),
            consumer_id=_WORKER_CONSUMER_SUFFIX,
            capabilities=bootstrap.manifest.route_inventory,
            attempt_executor=executor,
            cache=cache,
            spool_directory=envelope.spool_root,
            heartbeat_interval_seconds=envelope.heartbeat_interval_seconds,
            runtime_activity_path=envelope.runtime_activity_path,
            activity_report_interval_seconds=(
                envelope.activity_report_interval_seconds
            ),
        )
        completion_bound = bootstrap.max_steps
        while not stop_event.is_set():
            try:
                run = agent.run_once()
            except DistributedWorkerRetryableError:
                stop_event.wait(envelope.worker_poll_interval_seconds)
                continue
            if run.status == "completed":
                completed += 1
                if completed > completion_bound:
                    _fail("worker completion count exceeded the campaign bound")
                event_queue.put(
                    _WorkerEvent(
                        envelope.principal_id,
                        "delivery",
                        completed,
                        idle_polls,
                    )
                )
                continue
            idle_polls += 1
            stop_event.wait(envelope.worker_poll_interval_seconds)
    except BaseException as exc:
        failure_type = type(exc).__name__
        event_queue.put(
            _WorkerEvent(
                envelope.principal_id,
                "error",
                completed,
                idle_polls,
                failure_type,
            )
        )
    finally:
        event_queue.put(
            _WorkerEvent(
                envelope.principal_id,
                "stopped",
                completed,
                idle_polls,
                failure_type,
            )
        )
    if failure_type is not None:
        raise SystemExit(1)


def _drain_worker_events(event_queue: Any) -> dict[str, _WorkerEvent]:
    latest: dict[str, _WorkerEvent] = {}
    while True:
        try:
            event = event_queue.get_nowait()
        except queue.Empty:
            return latest
        if type(event) is not _WorkerEvent:
            _fail("worker process returned malformed telemetry")
        latest[event.principal_id] = event


def _merge_events(
    current: dict[str, _WorkerEvent],
    observed: dict[str, _WorkerEvent],
) -> None:
    for principal_id, event in observed.items():
        previous = current.get(principal_id)
        if previous is None or (
            event.completed,
            event.idle_polls,
            event.kind == "stopped",
        ) >= (
            previous.completed,
            previous.idle_polls,
            previous.kind == "stopped",
        ):
            current[principal_id] = event


def _worker_telemetry(
    prepared: PreparedExactSpiderDistributedLaunch,
    processes: tuple[Any, ...],
    events: dict[str, _WorkerEvent],
    deliveries: tuple[ExactSpiderDistributedDelivery, ...],
) -> tuple[ExactSpiderDistributedWorkerTelemetry, ...]:
    delivery_counts: dict[str, int] = {}
    for delivery in deliveries:
        principal = delivery.consumer_id.split(":", 1)[0]
        delivery_counts[principal] = delivery_counts.get(principal, 0) + 1
    rows: list[ExactSpiderDistributedWorkerTelemetry] = []
    for index, process in enumerate(processes):
        principal = prepared.worker_principal_id(index)
        event = events.get(principal)
        exit_code = process.exitcode
        if type(exit_code) is not int:
            exit_code = -1
        rows.append(
            ExactSpiderDistributedWorkerTelemetry(
                principal_id=principal,
                consumer_id=f"{principal}:{_WORKER_CONSUMER_SUFFIX}",
                completed_deliveries=delivery_counts.get(principal, 0),
                idle_polls=0 if event is None else event.idle_polls,
                exit_code=exit_code,
                clean_shutdown=(exit_code == 0 and event is not None and event.kind == "stopped"),
                failure_type=None if event is None else event.failure_type,
            )
        )
    return tuple(rows)


def _join_fleet_until(processes: tuple[Any, ...], deadline: float) -> None:
    """Join a whole fleet against one shared monotonic deadline."""

    for process in processes:
        remaining = max(0.0, deadline - time.monotonic())
        process.join(timeout=remaining)


def _stop_worker_fleet(
    processes: tuple[Any, ...],
    stop_event: Any | None,
    *,
    shutdown_grace_seconds: float,
) -> None:
    """Grace, terminate, then kill as three fleet-wide bounded phases."""

    if stop_event is not None:
        stop_event.set()
    if not processes:
        return
    phase_seconds = shutdown_grace_seconds / 3.0

    _join_fleet_until(processes, time.monotonic() + phase_seconds)
    survivors = tuple(process for process in processes if process.is_alive())
    for process in survivors:
        process.terminate()

    _join_fleet_until(survivors, time.monotonic() + phase_seconds)
    survivors = tuple(process for process in survivors if process.is_alive())
    for process in survivors:
        process.kill()

    _join_fleet_until(survivors, time.monotonic() + phase_seconds)
    if any(process.is_alive() for process in processes):
        _fail("distributed worker fleet survived bounded termination")


def _cleanup_worker_service(
    *,
    processes: tuple[Any, ...],
    stop_event: Any | None,
    event_queue: Any | None,
    worker_events: dict[str, _WorkerEvent],
    server: Any,
    server_thread: Any | None,
    shutdown_grace_seconds: float,
    primary_error: BaseException | None,
) -> None:
    """Always close processes and HTTP resources without masking body errors."""

    cleanup_error: BaseException | None = None

    def remember(exc: BaseException) -> None:
        nonlocal cleanup_error
        if cleanup_error is None:
            cleanup_error = exc

    try:
        _stop_worker_fleet(
            processes,
            stop_event,
            shutdown_grace_seconds=shutdown_grace_seconds,
        )
    except BaseException as exc:
        remember(exc)
    if event_queue is not None:
        try:
            _merge_events(worker_events, _drain_worker_events(event_queue))
        except BaseException as exc:
            remember(exc)
    if server_thread is not None:
        try:
            server.shutdown()
        except BaseException as exc:
            remember(exc)
    try:
        server.server_close()
    except BaseException as exc:
        remember(exc)
    if server_thread is not None:
        try:
            server_thread.join(timeout=5)
            if server_thread.is_alive():
                remember(
                    ExactSpiderDistributedLaunchError(
                        "distributed HTTP server thread survived shutdown"
                    )
                )
        except BaseException as exc:
            remember(exc)
    if cleanup_error is None:
        return
    if primary_error is not None:
        primary_error.add_note(
            "distributed worker/service cleanup also failed: "
            f"{type(cleanup_error).__name__}"
        )
        return
    raise cleanup_error


def _delivery_for_import(imported: Any) -> ExactSpiderDistributedDelivery:
    work = imported.work
    state = imported.broker_state
    if state.lease_consumer_id is None or state.completion_digest is None:
        _fail("acknowledged work lacks retained delivery attribution")
    return ExactSpiderDistributedDelivery(
        ordinal=work.ordinal,
        work_digest=work.work_digest,
        completion_digest=state.completion_digest,
        consumer_id=state.lease_consumer_id,
        worker_identity_digest=work.worker_identity_digest,
        checker_identity_digest=work.checker_identity_digest,
        generation=state.generation,
        delivery_count=state.delivery_count,
    )


def run_exact_spider_distributed_launch(
    prepared: PreparedExactSpiderDistributedLaunch,
) -> ExactSpiderDistributedRunResult:
    """Run or resume the bounded campaign through a local spawned fleet."""

    if type(prepared) is not PreparedExactSpiderDistributedLaunch:
        raise TypeError("distributed run requires an exact prepared launch")
    prepared.__post_init__()
    _require_exact_topology_file(
        prepared.topology_manifest_path,
        prepared.topology_payload,
    )
    for path, label in (
        (prepared.config.distributed_root, "distributed runtime root"),
        (prepared.fence_directory, "coordinator fence directory"),
        (prepared.workers_root, "distributed workers root"),
        *(
            (prepared.worker_root(index), "distributed worker root")
            for index in range(prepared.config.worker_count)
        ),
        *(
            (prepared.worker_cache_root(index), "worker cache root")
            for index in range(prepared.config.worker_count)
        ),
        *(
            (prepared.worker_spool_root(index), "worker spool root")
            for index in range(prepared.config.worker_count)
        ),
    ):
        _require_prepared_directory(path, label)
    if prepared.broker_database_path.is_symlink() or (
        prepared.broker_database_path.exists()
        and not prepared.broker_database_path.is_file()
    ):
        _fail("distributed broker path changed after preparation")
    if prepared.activity_database_path.is_symlink() or (
        prepared.activity_database_path.exists()
        and not prepared.activity_database_path.is_file()
    ):
        _fail("distributed activity path changed after preparation")
    config = prepared.config
    started_ms = time.time_ns() // 1_000_000
    deadline = time.monotonic() + config.run_timeout_seconds
    stop_event: Any | None = None
    event_queue: Any | None = None
    processes: tuple[Any, ...] = ()
    worker_events: dict[str, _WorkerEvent] = {}
    server: Any | None = None
    server_thread: Any | None = None
    service_base_url = ""
    deliveries: list[ExactSpiderDistributedDelivery] = []
    campaign_result: ResearchCampaignResult | None = None
    cycles = 0
    epoch_value = 0

    with CoordinatorFence.acquire(prepared.fence_directory) as fence:
        epoch_value = fence.epoch.epoch
        with open_exact_spider_batch_execution(prepared.launch) as opened:
            with ExperimentalSQLiteResearchBroker(
                prepared.broker_database_path,
                opened.observation.store,
                lease_duration_ns=config.lease_duration_ns,
                max_deliveries=config.max_deliveries,
            ) as broker:
                activity_store = ExperimentalDistributedActivityStore(
                    prepared.activity_database_path
                )
                all_work = observe_experimental_broker_fleet(
                    broker,
                    work_limit=0,
                    consumer_limit=0,
                ).counts.total
                campaign_work = observe_experimental_broker_fleet(
                    broker,
                    campaign_digest=prepared.launch.locator.campaign_digest,
                    work_limit=0,
                    consumer_limit=0,
                ).counts.total
                if all_work != campaign_work:
                    _fail("distributed broker contains work for another campaign")

                raw = ExperimentalDistributedResearchCoordinator(
                    opened.runner,
                    broker,
                )
                coordinator = FencedDistributedResearchCoordinator(raw, fence)
                principals = tuple(
                    DistributedWorkerPrincipal(
                        prepared.worker_principal_id(index),
                        secrets.token_hex(32),
                        prepared.bootstrap_manifest.payload_digest,
                        prepared.bootstrap_manifest.route_inventory,
                    )
                    for index in range(config.worker_count)
                )
                server = create_distributed_server(
                    config.host,
                    config.port,
                    FencedBrokerService(
                        broker,
                        fence,
                        activity_recorder=activity_store,
                    ),
                    principals,
                )
                try:
                    server_thread, service_base_url = serve_in_thread(server)
                    context = multiprocessing.get_context("spawn")
                    stop_event = context.Event()
                    event_queue = context.Queue(
                        maxsize=max(32, config.worker_count * 4)
                    )
                    mutable_processes: list[Any] = []
                    for index, principal in enumerate(principals):
                        envelope = _WorkerEnvelope(
                            service_base_url,
                            principal.bearer_token,
                            principal.principal_id,
                            prepared.worker_cache_root(index),
                            prepared.worker_spool_root(index),
                            prepared.worker_activity_path(index),
                            prepared.worker_bootstrap,
                            config.heartbeat_interval_seconds,
                            config.activity_report_interval_seconds,
                            config.worker_poll_interval_seconds,
                            config.client_timeout_seconds,
                        )
                        process = context.Process(
                            target=_exact_spider_worker_process,
                            args=(envelope, stop_event, event_queue),
                            name=principal.principal_id,
                        )
                        process.start()
                        mutable_processes.append(process)
                        # Update the cleanup collection after every successful
                        # start so a later spawn failure cannot orphan children.
                        processes = tuple(mutable_processes)

                    while campaign_result is None:
                        if time.monotonic() >= deadline:
                            _fail("distributed campaign exceeded its launcher timeout")
                        _merge_events(
                            worker_events,
                            _drain_worker_events(event_queue),
                        )
                        if processes and not any(process.is_alive() for process in processes):
                            _fail("all distributed workers exited before campaign terminal")

                        # Recover the coordinator-side completion outbox before
                        # opening another decision.  This covers both a crash
                        # before journal import and the narrower terminal-before-
                        # broker-ack window; import and acknowledgment are exact
                        # idempotent retries.
                        for completed_work_digest in broker.completed_work_digests(
                            opened.seed.spec.campaign_digest,
                            limit=opened.seed.spec.limits.max_steps,
                        ):
                            recovered = coordinator.import_completed_work(
                                opened.seed.spec.campaign_digest,
                                opened.adapter,
                                completed_work_digest,
                            )
                            recovered_delivery = _delivery_for_import(recovered)
                            if all(
                                item.work_digest != recovered_delivery.work_digest
                                for item in deliveries
                            ):
                                deliveries.append(recovered_delivery)

                        cycles += 1
                        opened_or_terminal = coordinator.advance_and_reconcile(
                            opened.seed.spec,
                            opened.seed.initial_graph,
                            opened.adapter,
                            max_deliveries=config.max_deliveries,
                        )
                        if type(opened_or_terminal) is ResearchCampaignResult:
                            campaign_result = opened_or_terminal
                            break
                        if type(opened_or_terminal) is not ResearchWorkOrder:
                            _fail("distributed coordinator returned another scheduling type")
                        work = opened_or_terminal

                        while True:
                            if time.monotonic() >= deadline:
                                _fail("distributed campaign exceeded its launcher timeout")
                            _merge_events(
                                worker_events,
                                _drain_worker_events(event_queue),
                            )
                            with fence.guard():
                                state = broker.state(work.work_digest)
                            if state.status in ("completed", "acknowledged"):
                                break
                            if state.status == "dead_letter":
                                _fail("distributed campaign work became a dead letter")
                            if processes and not any(
                                process.is_alive() for process in processes
                            ):
                                _fail(
                                    "all distributed workers exited before work completed"
                                )
                            time.sleep(config.coordinator_poll_interval_seconds)

                        imported = coordinator.import_completed_work(
                            opened.seed.spec.campaign_digest,
                            opened.adapter,
                            work.work_digest,
                        )
                        deliveries.append(_delivery_for_import(imported))
                finally:
                    _cleanup_worker_service(
                        processes=processes,
                        stop_event=stop_event,
                        event_queue=event_queue,
                        worker_events=worker_events,
                        server=server,
                        server_thread=server_thread,
                        shutdown_grace_seconds=config.shutdown_grace_seconds,
                        primary_error=sys.exc_info()[1],
                    )

    assert campaign_result is not None
    finished_ms = time.time_ns() // 1_000_000
    delivery_tuple = tuple(deliveries)
    return ExactSpiderDistributedRunResult(
        campaign_result=campaign_result,
        topology_digest=prepared.topology_digest,
        coordinator_epoch=epoch_value,
        service_base_url=service_base_url,
        started_at_unix_ms=started_ms,
        finished_at_unix_ms=finished_ms,
        coordinator_cycles=cycles,
        imported_completions=len(delivery_tuple),
        deliveries=delivery_tuple,
        workers=_worker_telemetry(
            prepared,
            processes,
            worker_events,
            delivery_tuple,
        ),
    )


__all__ = [
    "EXACT_SPIDER_DISTRIBUTED_BOOTSTRAP_TYPE",
    "EXACT_SPIDER_DISTRIBUTED_EXECUTOR_PROFILE",
    "EXACT_SPIDER_DISTRIBUTED_TOPOLOGY_PROFILE",
    "ExactSpiderDistributedBootstrapManifest",
    "ExactSpiderDistributedDelivery",
    "ExactSpiderDistributedLaunchConfig",
    "ExactSpiderDistributedLaunchError",
    "ExactSpiderDistributedRunResult",
    "ExactSpiderDistributedWorkerBootstrap",
    "ExactSpiderDistributedWorkerTelemetry",
    "PreparedExactSpiderDistributedLaunch",
    "exact_spider_distributed_route_inventory",
    "prepare_exact_spider_distributed_launch",
    "run_exact_spider_distributed_launch",
]
