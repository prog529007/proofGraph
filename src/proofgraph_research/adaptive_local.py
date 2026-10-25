"""Resumable single-host launcher for Adaptive ProofGraph v1.

This is the deliberately small live vertical slice.  One process owns the
adaptive/research journals and fenced coordinator, exposes the existing
loopback broker transport, runs a configurable handful of ordinary
``DistributedWorkerAgent`` threads, and serves the read-only research UI.
Child campaigns are discovered and registered dynamically by
``ExperimentalAdaptiveDistributedFleet``; there is no frozen campaign list.

The launch manifest and status sidecar are operational records only.  A
``settled`` status means that every materialized adaptive node has a durable
child terminal and every proposal has a decision.  It is not mathematical
closure and grants no ProofGraph authority.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
import json
import math
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Protocol, runtime_checkable

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import MAX_TOTAL_OUTPUT_BYTES, NO_AUTHORITY
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_spider_research import end_to_end_live as _spider_live
from proofgraph_spider_research.lean_role_runtime import (
    LeanRoleRuntimeError,
    SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
    SPIDER_LEAN_ROLE_RUNTIME_ROOT,
    ensure_lean_role_runtime,
    inspect_lean_role_runtime,
)

from ._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from ._experimental_sqlite_broker import ExperimentalSQLiteResearchBroker
from .adaptive import (
    AdaptiveExplorationBudget,
    AdaptiveExplorationSpec,
    AdaptiveJournal,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
)
from .adaptive_attempt_guard import (
    ADAPTIVE_COMPILER_RUNTIME_ATTEMPT_GUARD_PROFILE,
    AdaptiveCompilerRuntimeGuardedAttemptExecutor,
)
from .adaptive_compiler_runtime import (
    ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
    AdaptiveCompilerRuntimeError,
    AdaptiveStandardCCxxRuntime,
    verify_nested_standard_c_cxx_runtime,
)
from .adaptive_linux_platform import (
    ADAPTIVE_LINUX_X86_64_PROFILE,
    AdaptiveLinuxPlatformError,
    resolve_adaptive_linux_profile,
)
from .adaptive_codex import (
    ADAPTIVE_DEFAULT_MODEL_PROFILE,
    ADAPTIVE_MODEL_PROFILES,
    adaptive_model_client,
    adaptive_model_config,
    adaptive_model_profile_fields,
    ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES,
    ADAPTIVE_CODEX_MAX_PROCESSES,
    ADAPTIVE_CODEX_MAX_SWAP_BYTES,
    ADAPTIVE_CODEX_MAX_WALL_TIME_MS,
    ADAPTIVE_CODEX_MEMORY_HIGH_BYTES,
    AdaptiveCodexToolchain,
    adaptive_codex_worker_config,
    adaptive_codex_restricted_worker_config,
)
from .adaptive_codex_worker import AdaptiveCodexWorkerBoundary
from .deadline_synthesis import DeadlineSynthesisPlan, consolidation_reading_brief
from .worker_deadline import parse_deadline_instruction
from .adaptive_distributed import (
    AdaptiveCampaignOutcomeProjector,
    ExperimentalAdaptiveDistributedFleet,
)
from .adaptive_node_campaign import (
    AdaptiveCodexNodeCampaignFactory,
    AdaptivePacketOutcomeProjector,
)
from .discovery_memory import CONVERGENCE_PROFILE, memory_bundle
from .discovery_prompt import discovery_prompt_identity
from .discovery_updates import build_update
from .discovery_plan import proof_plan
from .proof_package import bundle_records
from .discovery_memory_tool import main as evidence_helper
from .adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
    AdaptiveResearchPacketChecker,
)
from .single_stream import (
    SINGLE_STREAM_EXPECTED,
    SINGLE_STREAM_OBJECTIVE,
    SingleStreamPacketOutcomeProjector,
)
from .adaptive_runtime import (
    ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE,
    ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE,
    AdaptiveExpansionPolicy,
    AdaptiveExplorationCoordinator,
    AdaptiveNodeCampaignFactory,
    adaptive_semantic_dedup_key,
)
from .adaptive_steering import (
    AdaptiveSteeringJournal,
    AdaptiveSteeringService,
)
from .campaign import ResearchAttemptExecutor, ResearchCampaignRunner
from .codex_executor import CodexCliResearchExecutor
from .model_client import CLAUDE_CLIENT, CODEX_CLIENT, claude_settings
from .usage_limits import UsageMonitor
from .codex_worker import (
    CodexCliResearchWorker,
    CodexFilesystemIsolation,
    CodexSystemdScopeConfig,
    validate_systemd_slice_name,
)
from .distributed_control import (
    CONTROL_SCOPES,
    CONTROL_SCOPE_NODES_STEER,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    ExperimentalDistributedControlPlane,
)
from .distributed_http import (
    DistributedHTTPClient,
    DistributedWorkerPrincipal,
    FencedBrokerService,
    create_distributed_server,
    serve_in_thread,
)
from .distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from .distributed_recovery import (
    CoordinatorRecoveryManager,
    SQLiteCoordinatorRecoveryRegistry,
)
from .distributed_worker import (
    DistributedWorkerAgent,
    DistributedWorkerRetryableError,
)
from .journal import ResearchJournal
from .web_ui import (
    AdaptiveRunWindow,
    ResearchWebUIServer,
    create_server as create_web_ui_server,
)


ADAPTIVE_LOCAL_LAUNCH_PROFILE = "proofgraph.research.adaptive-local-launch/1"
ADAPTIVE_LOCAL_STATUS_PROFILE = "proofgraph.research.adaptive-local-status/1"
ADAPTIVE_LOCAL_LIVE_COMPONENT_PROFILE = (
    "proofgraph.research.adaptive-local-live-components/1"
)

DEFAULT_LOCAL_WORKERS = 1
DEFAULT_MAX_NODES: int | None = None
DEFAULT_MAX_DEPTH: int | None = None
DEFAULT_MAX_CHILDREN = 8
DEFAULT_MAX_CONCURRENT_NODES = 1
DEFAULT_HANDOFF_RESERVE_NODES: int | None = None
DEFAULT_NODE_WALL_TIME_MS = ADAPTIVE_CODEX_MAX_WALL_TIME_MS
DEFAULT_NODE_TOOL_CALLS = 512
DEFAULT_NODE_SEARCH_EVENTS = 128
DEFAULT_NODE_OUTPUT_BYTES = MAX_TOTAL_OUTPUT_BYTES
DEFAULT_RUN_WALL_TIME_MS = 24 * 60 * 60 * 1000
DEFAULT_HOST_MEMORY_RESERVE_BYTES = 4 * 1024 * 1024 * 1024

_MAX_PROBLEM_BYTES = 8 * 1024 * 1024
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_STATUS_BYTES = 1024 * 1024
_TOKEN_BYTES = 48
_MAX_CLOSED_COMPLETION_REPLAY_FAILURES = 3


class AdaptiveLocalLaunchError(RuntimeError):
    """A local adaptive run cannot be created or resumed exactly."""


class AdaptiveRunDeadline:
    """One persisted Unix deadline guarded by wall and monotonic clocks."""

    def __init__(
        self,
        deadline_unix_ms: int,
        *,
        wall_clock_ms: Callable[[], int] | None = None,
        monotonic_ns: Callable[[], int] | None = None,
    ) -> None:
        if type(deadline_unix_ms) is not int or deadline_unix_ms < 0:
            raise AdaptiveLocalLaunchError("adaptive deadline is invalid")
        wall = (
            (lambda: time.time_ns() // 1_000_000)
            if wall_clock_ms is None
            else wall_clock_ms
        )
        monotonic = time.monotonic_ns if monotonic_ns is None else monotonic_ns
        if not callable(wall) or not callable(monotonic):
            raise AdaptiveLocalLaunchError("adaptive deadline clocks are invalid")
        observed_wall = wall()
        observed_monotonic = monotonic()
        if type(observed_wall) is not int or type(observed_monotonic) is not int:
            raise AdaptiveLocalLaunchError("adaptive deadline clocks are invalid")
        remaining_ms = max(0, deadline_unix_ms - observed_wall)
        self.deadline_unix_ms = deadline_unix_ms
        self._wall_clock_ms = wall
        self._monotonic_ns = monotonic
        self._deadline_monotonic_ns = observed_monotonic + remaining_ms * 1_000_000

    def remaining_ms(self) -> int:
        remaining_ns = self._deadline_monotonic_ns - self._monotonic_ns()
        observed_wall = self._wall_clock_ms()
        if type(observed_wall) is not int:
            raise AdaptiveLocalLaunchError("adaptive deadline wall clock is invalid")
        remaining_wall_ms = self.deadline_unix_ms - observed_wall
        if remaining_ns <= 0 or remaining_wall_ms <= 0:
            return 0
        # CLOCK_MONOTONIC commonly pauses while a VM is suspended. The Unix
        # side prevents suspend from extending an absolute campaign window;
        # the monotonic side prevents a backwards wall-clock correction from
        # extending the process-local allowance.
        return min(
            remaining_wall_ms,
            (remaining_ns + 999_999) // 1_000_000,
        )

    @property
    def expired(self) -> bool:
        return self.remaining_ms() == 0


def _strict_object(payload: bytes, *, label: str, maximum: int) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        raise AdaptiveLocalLaunchError(f"{label} bytes are outside their bound")
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AdaptiveLocalLaunchError(f"{label} is not JSON") from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        raise AdaptiveLocalLaunchError(f"{label} is not a canonical object")
    return value


def _write_atomic(path: Path, payload: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _read_bounded(path: Path, *, label: str, maximum: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise AdaptiveLocalLaunchError(f"{label} is not a regular file")
    try:
        size = path.stat().st_size
        if not 0 < size <= maximum:
            raise AdaptiveLocalLaunchError(f"{label} exceeds its byte bound")
        payload = path.read_bytes()
    except OSError as exc:
        raise AdaptiveLocalLaunchError(f"{label} could not be read") from exc
    if len(payload) != size:
        raise AdaptiveLocalLaunchError(f"{label} changed while being read")
    return payload


def _secret(path: Path) -> str:
    if path.exists():
        payload = _read_bounded(path, label=path.name, maximum=512)
        try:
            value = payload.decode("ascii").strip()
        except UnicodeError as exc:
            raise AdaptiveLocalLaunchError("local credential is not ASCII") from exc
        if len(value) < 32:
            raise AdaptiveLocalLaunchError("local credential is malformed")
        return value
    value = secrets.token_hex(_TOKEN_BYTES)
    _write_atomic(path, (value + "\n").encode("ascii"), mode=0o600)
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveLocalPaths:
    run_root: Path
    ledger: Path
    store: Path
    broker: Path
    fence: Path
    recovery: Path
    scratch: Path
    workers: Path
    manifest: Path
    status: Path
    operator_secret: Path
    worker_secret: Path

    @classmethod
    def under(cls, run_root: str | Path, *, scratch_root: Path | None = None) -> "AdaptiveLocalPaths":
        root = Path(run_root).expanduser()
        if not root.is_absolute():
            root = (Path.cwd() / root).resolve()
        else:
            root = root.resolve()
        return cls(
            run_root=root,
            ledger=root / "authority.sqlite3",
            store=root / "objects",
            broker=root / "broker.sqlite3",
            fence=root / "coordinator-fence",
            recovery=root / "coordinator-recovery.sqlite3",
            scratch=root / "scratch" if scratch_root is None else scratch_root,
            workers=root / "workers",
            manifest=root / "launch.json",
            status=root / "status.json",
            operator_secret=root / "operator.token",
            worker_secret=root / "worker.token",
        )


def _require_fenced_fresh_root(paths: AdaptiveLocalPaths) -> None:
    """Revalidate the fresh-run precondition after acquiring its fence.

    Directory creation happens before fence acquisition so the fence itself
    has somewhere to live.  Two launchers can nevertheless both observe an
    empty root before either creates those directories.  The winner may then
    initialize and close before the delayed process acquires the next epoch;
    this second check prevents that delayed process from treating retained
    authority as a fresh run and replacing its finite deadline.
    """

    expected = frozenset(path for path in (paths.store, paths.scratch, paths.workers, paths.fence)
                         if path.parent == paths.run_root)
    try:
        entries = frozenset(paths.run_root.iterdir())
    except OSError as exc:
        raise AdaptiveLocalLaunchError(
            "fresh run root could not be revalidated under its fence"
        ) from exc
    if entries != expected:
        raise AdaptiveLocalLaunchError(
            "fresh run root changed before fenced initialization"
        )
    if paths.fence.is_symlink() or not paths.fence.is_dir():
        raise AdaptiveLocalLaunchError("fresh coordinator fence is not a directory")
    for directory in (paths.store, paths.scratch, paths.workers):
        if directory.is_symlink() or not directory.is_dir():
            raise AdaptiveLocalLaunchError(
                "fresh run bootstrap directory changed before initialization"
            )
        try:
            populated = any(directory.iterdir())
        except OSError as exc:
            raise AdaptiveLocalLaunchError(
                "fresh run bootstrap directory could not be inspected"
            ) from exc
        if populated:
            raise AdaptiveLocalLaunchError(
                "fresh run bootstrap directory is not empty"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveLocalLaunchConfig:
    """Operator inputs for one local process lifetime.

    On a fresh run, ``run_wall_time_ms`` is converted to one absolute deadline
    in the immutable launch manifest.  Resume never resets or extends that
    deadline, so stopped time counts against the finite campaign window.
    """

    run_root: Path
    problem_path: Path | None
    scratch_root: Path | None = None
    resume: bool = False
    worker_count: int = DEFAULT_LOCAL_WORKERS
    max_nodes: int | None = DEFAULT_MAX_NODES
    max_depth: int | None = DEFAULT_MAX_DEPTH
    max_children_per_node: int = DEFAULT_MAX_CHILDREN
    max_concurrent_nodes: int = DEFAULT_MAX_CONCURRENT_NODES
    handoff_reserve_nodes: int | None = DEFAULT_HANDOFF_RESERVE_NODES
    node_wall_time_ms: int = DEFAULT_NODE_WALL_TIME_MS
    node_tool_calls: int = DEFAULT_NODE_TOOL_CALLS
    node_search_events: int = DEFAULT_NODE_SEARCH_EVENTS
    research_network: str = "open"
    research_mode: str = "adaptive"
    node_output_bytes: int = DEFAULT_NODE_OUTPUT_BYTES
    run_wall_time_ms: int = DEFAULT_RUN_WALL_TIME_MS
    deadline_unix_ms: int | None = None
    synthesis_reserve_ms: int | None = None
    ui_host: str = "127.0.0.1"
    ui_port: int = 8765
    coordinator_poll_seconds: float = 0.20
    maximum_deliveries: int = 3
    checkpoint_interval_seconds: float = 3600
    checkpoint_max_storage_mib: int = 64
    allow_codex_credits: bool = False

    def __post_init__(self) -> None:
        if type(self.run_root) is not type(Path()) or not self.run_root.is_absolute():
            raise AdaptiveLocalLaunchError("run_root must be an absolute Path")
        if self.scratch_root is not None:
            scratch = self.scratch_root
            if (type(scratch) is not type(Path()) or not scratch.is_absolute()
                    or scratch.resolve() != scratch
                    or scratch.is_relative_to(self.run_root.resolve())
                    or self.run_root.resolve().is_relative_to(scratch)):
                raise AdaptiveLocalLaunchError("explicit scratch_root must be canonical and disjoint from run_root")
        if self.problem_path is not None and type(self.problem_path) is not type(Path()):
            raise AdaptiveLocalLaunchError("problem_path must be a Path or None")
        if type(self.resume) is not bool:
            raise AdaptiveLocalLaunchError("resume must be boolean")
        if type(self.allow_codex_credits) is not bool:
            raise AdaptiveLocalLaunchError("allow_codex_credits must be boolean")
        if (isinstance(self.checkpoint_interval_seconds, bool)
                or not isinstance(self.checkpoint_interval_seconds, (int, float))
                or not math.isfinite(self.checkpoint_interval_seconds)
                or self.checkpoint_interval_seconds < 0):
            raise AdaptiveLocalLaunchError("checkpoint interval must be finite and nonnegative")
        if type(self.checkpoint_max_storage_mib) is not int or self.checkpoint_max_storage_mib <= 0:
            raise AdaptiveLocalLaunchError("checkpoint storage limit must be a positive integer")
        if self.deadline_unix_ms is not None and (type(self.deadline_unix_ms) is not int or self.deadline_unix_ms <= 0):
            raise AdaptiveLocalLaunchError("deadline_unix_ms must be positive")
        if self.synthesis_reserve_ms is not None and (type(self.synthesis_reserve_ms) is not int or self.synthesis_reserve_ms < 0):
            raise AdaptiveLocalLaunchError("synthesis_reserve_ms must be nonnegative")
        if type(self.worker_count) is not int or not 1 <= self.worker_count <= 8:
            raise AdaptiveLocalLaunchError("worker_count must be in 1..8")
        for value, label, minimum, maximum in (
            (self.max_children_per_node, "max_children_per_node", 1, 64),
            (self.max_concurrent_nodes, "max_concurrent_nodes", 1, 32),
            (
                self.node_wall_time_ms,
                "node_wall_time_ms",
                1,
                ADAPTIVE_CODEX_MAX_WALL_TIME_MS,
            ),
            (self.node_tool_calls, "node_tool_calls", 1, 100_000),
            (self.node_search_events, "node_search_events", 0, 100_000),
            (
                self.node_output_bytes,
                "node_output_bytes",
                1,
                MAX_TOTAL_OUTPUT_BYTES,
            ),
            (self.run_wall_time_ms, "run_wall_time_ms", 1, 30 * 24 * 60 * 60 * 1000),
            (self.ui_port, "ui_port", 0, 65_535),
            (self.maximum_deliveries, "maximum_deliveries", 1, 100),
        ):
            if type(value) is not int or not minimum <= value <= maximum:
                raise AdaptiveLocalLaunchError(
                    f"{label} must be an integer in {minimum}..{maximum}"
                )
        if self.research_network not in {"open", "disabled"}:
            raise AdaptiveLocalLaunchError("unsupported research_network")
        if self.research_mode not in {"adaptive", "single-stream"}:
            raise AdaptiveLocalLaunchError("unsupported research_mode")
        if self.research_mode == "single-stream" and (
            self.worker_count != 1 or self.max_concurrent_nodes != 1
            or self.max_nodes is not None or self.max_depth is not None
            or self.handoff_reserve_nodes is not None
        ):
            raise AdaptiveLocalLaunchError(
                "single-stream requires one worker, one concurrent session, "
                "unlimited nodes/depth, and no handoff reserve"
            )
        if ((self.research_network == "open" and self.node_search_events == 0) or
                (self.research_network == "disabled" and self.node_search_events != 0)):
            raise AdaptiveLocalLaunchError("node_search_events differs from research_network policy")
        if self.max_nodes is not None and (
            type(self.max_nodes) is not int or not 1 <= self.max_nodes <= 100_000
        ):
            raise AdaptiveLocalLaunchError(
                "max_nodes must be absent or an integer in 1..100000"
            )
        if self.max_depth is not None and (
            type(self.max_depth) is not int or not 0 <= self.max_depth <= 1_024
        ):
            raise AdaptiveLocalLaunchError(
                "max_depth must be absent or an integer in 0..1024"
            )
        if (
            self.max_nodes is not None
            and self.max_concurrent_nodes > self.max_nodes
        ):
            raise AdaptiveLocalLaunchError("concurrency exceeds max_nodes")
        if self.handoff_reserve_nodes is not None:
            if self.max_nodes is None:
                raise AdaptiveLocalLaunchError(
                    "handoff_reserve_nodes requires finite max_nodes"
                )
            if (
                type(self.handoff_reserve_nodes) is not int
                or not 1 <= self.handoff_reserve_nodes < self.max_nodes
            ):
                raise AdaptiveLocalLaunchError(
                    "handoff_reserve_nodes must be in 1..max_nodes-1"
                )
            if (
                self.max_nodes - self.handoff_reserve_nodes
                < self.max_concurrent_nodes
            ):
                raise AdaptiveLocalLaunchError(
                    "handoff reserve leaves fewer ordinary nodes than concurrency"
                )
        if self.ui_host != "127.0.0.1":
            raise AdaptiveLocalLaunchError("the POC UI must bind IPv4 loopback")
        if (
            type(self.coordinator_poll_seconds) not in (int, float)
            or not 0.01 <= self.coordinator_poll_seconds <= 5.0
        ):
            raise AdaptiveLocalLaunchError("coordinator poll interval is invalid")

    @property
    def node_budget(self) -> AdaptiveNodeBudget:
        return AdaptiveNodeBudget(
            max_wall_time_ms=self.node_wall_time_ms,
            max_tool_calls=self.node_tool_calls,
            max_search_events=self.node_search_events,
            max_output_bytes=self.node_output_bytes,
        )

    @property
    def exploration_budget(self) -> AdaptiveExplorationBudget:
        finite_nodes = self.max_nodes
        return AdaptiveExplorationBudget(
            max_nodes=finite_nodes,
            max_depth=self.max_depth,
            max_children_per_node=(
                1 if self.research_mode == "single-stream" else self.max_children_per_node
            ),
            max_concurrent_nodes=self.max_concurrent_nodes,
            max_total_requested_wall_time_ms=(
                None
                if finite_nodes is None
                else finite_nodes * self.node_wall_time_ms
            ),
            max_total_requested_tool_calls=(
                None
                if finite_nodes is None
                else finite_nodes * self.node_tool_calls
            ),
            max_total_requested_search_events=(
                None
                if finite_nodes is None
                else finite_nodes * self.node_search_events
            ),
            max_total_requested_output_bytes=(
                None
                if finite_nodes is None
                else finite_nodes * self.node_output_bytes
            ),
            handoff_reserve_nodes=self.handoff_reserve_nodes,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveLocalComponentContext:
    adaptive_journal: AdaptiveJournal
    research_journal: ResearchJournal
    store: FilesystemContentAddressedStore
    scratch_root: Path
    run_deadline: AdaptiveRunDeadline | None = None
    research_mode: str = "adaptive"
    deadline_plan: dict[str, int] | None = None
    usage_monitor: UsageMonitor | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveLocalComponents:
    campaign_factory: AdaptiveNodeCampaignFactory
    outcome_projector: AdaptiveCampaignOutcomeProjector
    attempt_executor: ResearchAttemptExecutor
    worker_identity_digest: str
    checker_identity_digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.campaign_factory, AdaptiveNodeCampaignFactory):
            raise AdaptiveLocalLaunchError("component factory has another interface")
        if not isinstance(self.outcome_projector, AdaptiveCampaignOutcomeProjector):
            raise AdaptiveLocalLaunchError("component projector has another interface")
        if not isinstance(self.attempt_executor, ResearchAttemptExecutor):
            raise AdaptiveLocalLaunchError("component executor has another interface")
        validate_digest(self.worker_identity_digest)
        validate_digest(self.checker_identity_digest)


@runtime_checkable
class AdaptiveLocalComponentBuilder(Protocol):
    def __call__(
        self,
        context: AdaptiveLocalComponentContext,
        node_budget: AdaptiveNodeBudget,
    ) -> AdaptiveLocalComponents: ...


def _file_identity(path: Path) -> dict[str, object]:
    payload = path.read_bytes()
    return {
        "path": path.as_posix(),
        "payload_digest": sha256_digest(payload),
        "size_bytes": len(payload),
    }


def _source_closure_identity(*objects: object) -> str:
    sources: dict[str, dict[str, object]] = {}
    for value in objects:
        module_name = getattr(value, "__module__", None)
        module = sys.modules.get(module_name) if type(module_name) is str else None
        source = getattr(module, "__file__", None)
        if type(source) is not str:
            raise AdaptiveLocalLaunchError("live component source is unavailable")
        path = Path(source).resolve(strict=True)
        sources[path.as_posix()] = _file_identity(path)
    return sha256_digest(
        canonical_json_bytes(
            {
                "profile": "proofgraph.research.adaptive-local-source-closure/1",
                "schema_version": SCHEMA_VERSION,
                "sources": [sources[key] for key in sorted(sources)],
            }
        )
    )


def _linux_memory_info() -> dict[str, int]:
    """Read the four admission facts needed by the managed-VM profile."""

    try:
        lines = Path("/proc/meminfo").read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise AdaptiveLocalLaunchError("Linux memory admission facts are unavailable") from exc
    selected: dict[str, int] = {}
    for line in lines:
        name, separator, tail = line.partition(":")
        if name not in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
            continue
        parts = tail.split()
        if not separator or len(parts) != 2 or parts[1] != "kB" or name in selected:
            raise AdaptiveLocalLaunchError("Linux memory admission facts are malformed")
        try:
            kibibytes = int(parts[0])
        except ValueError as exc:
            raise AdaptiveLocalLaunchError(
                "Linux memory admission facts are malformed"
            ) from exc
        if kibibytes < 0:
            raise AdaptiveLocalLaunchError("Linux memory admission facts are malformed")
        selected[name] = kibibytes * 1024
    if set(selected) != {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
        raise AdaptiveLocalLaunchError("Linux memory admission facts are incomplete")
    return selected


def _require_scope_host_capacity(
    scope: CodexSystemdScopeConfig,
    *,
    maximum_parallel_nodes: int,
    host_memory_reserve_bytes: int,
) -> None:
    """Fail before claims if this host cannot safely honor the frozen profile."""

    scope.__post_init__()
    if os.geteuid() != 0:
        raise AdaptiveLocalLaunchError(
            "live Codex containment currently requires the root system manager"
        )
    if not Path("/run/systemd/system").is_dir():
        raise AdaptiveLocalLaunchError(
            "live Codex containment requires a running systemd manager"
        )
    try:
        controllers = set(
            Path("/sys/fs/cgroup/cgroup.controllers")
            .read_text(encoding="ascii")
            .split()
        )
    except (OSError, UnicodeError) as exc:
        raise AdaptiveLocalLaunchError(
            "live Codex containment requires cgroup v2"
        ) from exc
    if not {"memory", "pids"}.issubset(controllers):
        raise AdaptiveLocalLaunchError(
            "live Codex containment requires memory and pids controllers"
        )
    memory = _linux_memory_info()
    required_total = (
        maximum_parallel_nodes * scope.memory_max_bytes
        + host_memory_reserve_bytes
    )
    if memory["MemTotal"] < required_total:
        raise AdaptiveLocalLaunchError(
            "host RAM cannot honor all admitted Codex scopes plus the reserve"
        )
    if memory["MemAvailable"] < required_total:
        raise AdaptiveLocalLaunchError(
            "host MemAvailable cannot honor all admitted Codex scopes plus the reserve"
        )
    required_swap = maximum_parallel_nodes * scope.memory_swap_max_bytes
    if memory["SwapTotal"] < required_swap:
        raise AdaptiveLocalLaunchError(
            "host swap cannot honor all admitted Codex scope ceilings"
        )
    if memory["SwapFree"] < required_swap:
        raise AdaptiveLocalLaunchError(
            "host SwapFree cannot honor all admitted Codex scope ceilings"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveLocalLiveComponentBuilder:
    """Construct the full frontier-model/maximum-reasoning/live-web boundary."""

    codex_executable: Path
    bubblewrap_executable: Path
    codex_home: Path
    toolchain: AdaptiveCodexToolchain
    isolation_read_only_paths: tuple[Path, ...]
    lean_toolchain_root: Path
    lean_launcher_root: Path
    standard_c_cxx_runtime: AdaptiveStandardCCxxRuntime
    runtime_identities: tuple[tuple[str, str], ...]
    process_scope: CodexSystemdScopeConfig
    maximum_parallel_nodes: int
    host_memory_reserve_bytes: int
    linux_profile: str | None = None
    lean_runtime_compiler: Path = SPIDER_LEAN_ROLE_RUNTIME_COMPILER
    research_network: str = "open"
    model_gateway_url: str | None = None
    codex_auth_pool: Path | None = None
    model_profile: str = ADAPTIVE_DEFAULT_MODEL_PROFILE
    large_evidence_file_bytes: int = 0
    large_evidence_total_bytes: int = 0
    native_tool_threads: int | None = None

    @property
    def model_client(self) -> str:
        return adaptive_model_client(self.model_profile)

    def native_executables(self) -> tuple[Path, ...]:
        # The Lean tool binding is a reviewed shell wrapper; qualify the real
        # Lean/Lake ELF files behind it as well as its native build compiler.
        return tuple(sorted({
            self.codex_executable,
            self.bubblewrap_executable,
            self.process_scope.systemd_run_executable,
            self.process_scope.systemctl_executable,
            self.lean_runtime_compiler,
            self.lean_toolchain_root / "bin" / "lean",
            self.lean_toolchain_root / "bin" / "lake",
            *(tool.executable_path for tool in self.toolchain.tools
              if tool.name != "lean"),
        }, key=lambda path: path.as_posix()))

    def __post_init__(self) -> None:
        if type(self.process_scope) is not CodexSystemdScopeConfig:
            raise AdaptiveLocalLaunchError(
                "live components require exact systemd scope containment"
            )
        self.process_scope.__post_init__()
        if (
            type(self.maximum_parallel_nodes) is not int
            or not 1 <= self.maximum_parallel_nodes <= 8
        ):
            raise AdaptiveLocalLaunchError(
                "maximum_parallel_nodes must be in 1..8"
            )
        if (
            type(self.host_memory_reserve_bytes) is not int
            or not 512 * 1024 * 1024
            <= self.host_memory_reserve_bytes
            <= 1 << 40
        ):
            raise AdaptiveLocalLaunchError(
                "host_memory_reserve_bytes is outside its hard bounds"
            )
        if (
            type(self.runtime_identities) is not tuple
            or self.runtime_identities
            != tuple(sorted(set(self.runtime_identities)))
        ):
            raise AdaptiveLocalLaunchError(
                "live runtime identities must be sorted and duplicate-free"
            )
        for identity in self.runtime_identities:
            if (
                type(identity) is not tuple
                or len(identity) != 2
                or type(identity[0]) is not str
                or not identity[0]
                or len(identity[0].encode("utf-8")) > 256
            ):
                raise AdaptiveLocalLaunchError("live runtime identity is malformed")
            try:
                validate_digest(identity[1])
            except (TypeError, ValueError) as exc:
                raise AdaptiveLocalLaunchError(
                    "live runtime identity digest is malformed"
                ) from exc
        if type(self.standard_c_cxx_runtime) is not AdaptiveStandardCCxxRuntime:
            raise AdaptiveLocalLaunchError(
                "live standard C/C++ runtime has the wrong type"
            )
        platform_identities: tuple[tuple[str, str], ...] = ()
        try:
            platform = resolve_adaptive_linux_profile(
                ADAPTIVE_LINUX_X86_64_PROFILE
                if self.linux_profile is None
                else self.linux_profile
            )
            platform.require_current_host()
            if self.standard_c_cxx_runtime.architecture != platform.architecture:
                raise AdaptiveLinuxPlatformError(
                    "compiler and worker architectures differ"
                )
            for executable in self.native_executables():
                platform.require_executable(executable)
            if self.linux_profile is not None:
                platform_identities = ((platform.profile, platform.identity_digest),)
        except AdaptiveLinuxPlatformError as exc:
            raise AdaptiveLocalLaunchError(
                f"adaptive Linux profile rejected: {exc}"
            ) from exc
        try:
            self.standard_c_cxx_runtime.require_current_identity()
        except AdaptiveCompilerRuntimeError as exc:
            raise AdaptiveLocalLaunchError(
                "identity-bound standard C/C++ runtime changed after discovery"
            ) from exc
        try:
            toolchain_profile, toolchain_digest = (
                _spider_live._lean_toolchain_identity(self.lean_toolchain_root)
            )
            launcher_profile, launcher_digest = inspect_lean_role_runtime(
                self.lean_launcher_root,
                toolchain_root=self.lean_toolchain_root,
                toolchain_digest=toolchain_digest,
                toolchain_identity_profile=toolchain_profile,
                compiler=self.lean_runtime_compiler,
            )
        except (LeanRoleRuntimeError, OSError, RuntimeError, ValueError) as exc:
            raise AdaptiveLocalLaunchError(
                "identity-bound Lean runtime changed after discovery"
            ) from exc
        if tuple(
            sorted(
                (
                    *platform_identities,
                    (toolchain_profile, toolchain_digest),
                    (launcher_profile, launcher_digest),
                    (
                        self.standard_c_cxx_runtime.profile,
                        self.standard_c_cxx_runtime.identity_digest,
                    ),
                )
            )
        ) != self.runtime_identities:
            raise AdaptiveLocalLaunchError(
                "identity-bound live runtime differs from the worker identity"
            )
        for root in self.standard_c_cxx_runtime.model_read_only_roots:
            if root not in self.toolchain.read_only_runtime_roots:
                raise AdaptiveLocalLaunchError(
                    "standard compiler root is absent from the model runtime"
                )
        for compiler in (
            self.standard_c_cxx_runtime.c_compiler,
            self.standard_c_cxx_runtime.cxx_compiler,
        ):
            if not any(
                compiler == root or root in compiler.parents
                for root in self.toolchain.read_only_runtime_roots
            ):
                raise AdaptiveLocalLaunchError(
                    "standard compiler is absent from the model runtime"
                )
        search_path = ":".join(
            path.as_posix() for path in self.toolchain.command_search_paths
        )
        expected_aliases = {
            "c++": self.standard_c_cxx_runtime.cxx_compiler,
            "cc": self.standard_c_cxx_runtime.c_compiler,
            "g++": self.standard_c_cxx_runtime.cxx_compiler,
            "gcc": self.standard_c_cxx_runtime.c_compiler,
        }
        for name, expected in expected_aliases.items():
            selected = shutil.which(name, path=search_path)
            if (
                selected is None
                or Path(selected).resolve(strict=True) != expected
            ):
                raise AdaptiveLocalLaunchError(
                    f"model command path does not select the bound {name} compiler"
                )

    def __call__(
        self,
        context: AdaptiveLocalComponentContext,
        node_budget: AdaptiveNodeBudget,
    ) -> AdaptiveLocalComponents:
        self.__post_init__()
        if type(context.run_deadline) is not AdaptiveRunDeadline:
            raise AdaptiveLocalLaunchError(
                "live components require the retained campaign deadline"
            )
        model_client = self.model_client
        isolation = CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=self.bubblewrap_executable,
            read_only_paths=self.isolation_read_only_paths,
            codex_home=self.codex_home,
            auth_pool=self.codex_auth_pool,
            # Relocated clients need the exact executable in the inner policy
            # on x86_64 too; the default minimal runtime need not include /opt.
            bind_codex_runtime_executable=model_client == CODEX_CLIENT,
            model_client=model_client,
        )
        if self.research_network not in {"open", "disabled"}:
            raise AdaptiveLocalLaunchError("unsupported research network profile")
        if self.research_network == "disabled" and node_budget.max_search_events != 0:
            raise AdaptiveLocalLaunchError("restricted research requires zero search allocation")
        configure = adaptive_codex_worker_config if self.research_network == "open" else adaptive_codex_restricted_worker_config
        worker_config = configure(
            codex_executable=self.codex_executable,
            scratch_root=context.scratch_root,
            filesystem_isolation=isolation,
            toolchain=self.toolchain,
            process_scope=self.process_scope,
            model_client=model_client,
        )
        if self.model_gateway_url is not None:
            worker_config = replace(worker_config, model_gateway_url=self.model_gateway_url)
        worker_config = adaptive_model_config(worker_config, self.model_profile)
        from .native_resources import tool_thread_budget
        worker_config = replace(worker_config, native_tool_threads=(
            tool_thread_budget(self.maximum_parallel_nodes)
            if self.native_tool_threads is None else self.native_tool_threads))
        worker_config = replace(worker_config, large_evidence_file_bytes=self.large_evidence_file_bytes,
                               large_evidence_total_bytes=self.large_evidence_total_bytes)
        from .large_evidence import capture_large_evidence
        client_identity = (
            {"claude": _file_identity(self.codex_executable),
             "claude_home": self.codex_home.as_posix(),
             "model_client": CLAUDE_CLIENT,
             "model_effort": worker_config.model_effort}
            if model_client == CLAUDE_CLIENT
            else {"codex": _file_identity(self.codex_executable),
                  "codex_home": self.codex_home.as_posix()}
        )
        worker_identity = sha256_digest(
            canonical_json_bytes(
                {
                    "boundary_profile": AdaptiveCodexWorkerBoundary.interface_version,
                    "bubblewrap": _file_identity(self.bubblewrap_executable),
                    **client_identity,
                    **({"codex_auth_pool": self.codex_auth_pool.as_posix()}
                       if self.codex_auth_pool is not None else {}),
                    "model": worker_config.model,
                    "large_evidence_retention": {"max_file_bytes": self.large_evidence_file_bytes,
                                                 "max_total_bytes": self.large_evidence_total_bytes},
                    "effective_config": [
                        list(item) for item in worker_config.effective_config
                    ],
                    "filesystem_roots": [
                        item.as_posix() for item in self.isolation_read_only_paths
                    ],
                    "implementation_identity_digest": _source_closure_identity(
                        build_update,
                        proof_plan,
                        AdaptiveRunDeadline,
                        parse_deadline_instruction,
                        AdaptiveStandardCCxxRuntime,
                        AdaptiveCompilerRuntimeGuardedAttemptExecutor,
                        AdaptiveCodexWorkerBoundary,
                        CodexCliResearchWorker,
                        CodexCliResearchExecutor,
                        claude_settings,
                        verify_nested_standard_c_cxx_runtime,
                        resolve_adaptive_linux_profile,
                        capture_large_evidence,
                    ),
                    "profile": ADAPTIVE_LOCAL_LIVE_COMPONENT_PROFILE,
                    "process_scope": self.process_scope.identity_dict(),
                    "runtime_identities": [
                        {"profile": profile, "payload_digest": digest}
                        for profile, digest in self.runtime_identities
                    ],
                    "runtime_guard_profile": (
                        ADAPTIVE_COMPILER_RUNTIME_ATTEMPT_GUARD_PROFILE
                    ),
                    "schema_version": SCHEMA_VERSION,
                    "toolchain": self.toolchain.to_dicts(),
                    "worker_profile": CodexCliResearchWorker.interface_version,
                }
            )
        )
        checker_implementation = _source_closure_identity(
            AdaptiveResearchPacketChecker,
        )
        execution_implementation = _source_closure_identity(
            consolidation_reading_brief,
            memory_bundle,
            discovery_prompt_identity,
            build_update,
            proof_plan,
            AdaptiveExpansionPolicy,
            UsageMonitor,
            AdaptiveRunDeadline,
            parse_deadline_instruction,
            AdaptiveCodexNodeCampaignFactory,
            AdaptiveCompilerRuntimeGuardedAttemptExecutor,
            AdaptiveCodexWorkerBoundary,
            CodexCliResearchExecutor,
            claude_settings,
            capture_large_evidence,
            bundle_records,
            evidence_helper,
        )
        sandbox_policy = sha256_digest(
            canonical_json_bytes(
                {
                    "effective_config": [
                        list(item) for item in worker_config.effective_config
                    ],
                    "isolation": "bubblewrap",
                    "linux_profile": self.linux_profile,
                    "large_evidence_retention": {"max_file_bytes": self.large_evidence_file_bytes,
                                                 "max_total_bytes": self.large_evidence_total_bytes},
                    "process_scope": self.process_scope.identity_dict(),
                    "profile": "proofgraph.research.adaptive-local-sandbox/1",
                    "schema_version": SCHEMA_VERSION,
                }
            )
        )
        factory = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=context.adaptive_journal,
            research_journal=context.research_journal,
            toolchain=self.toolchain,
            worker_identity_digest=worker_identity,
            checker_implementation_identity_digest=checker_implementation,
            sandbox_policy_digest=sandbox_policy,
            execution_implementation_identity_digest=execution_implementation,
            max_peak_memory_bytes=self.process_scope.memory_max_bytes,
            research_network=self.research_network,
            research_mode=context.research_mode,
            deadline_plan=context.deadline_plan,
            model_client=model_client,
            model=worker_config.model,
            model_effort=worker_config.model_effort,
            discovery_memory=context.research_mode == "adaptive",
        )
        projector = AdaptivePacketOutcomeProjector(
            adaptive_journal=context.adaptive_journal,
            research_journal=context.research_journal,
            checker_identity_digest=factory.checker_identity_digest,
            successor_budget=node_budget,
            convergence=context.research_mode == "adaptive",
        )
        base_worker = CodexCliResearchWorker(
            worker_config,
            environment={},
            wall_time_limit_ms=context.run_deadline.remaining_ms,
            usage_monitor=context.usage_monitor,
        )
        boundary = AdaptiveCodexWorkerBoundary(base_worker)
        base_executor = CodexCliResearchExecutor(
            boundary,
            worker_identity_digest=worker_identity,
            store=context.store,
            checkers={factory.checker_identity_digest: factory.checker},
        )
        executor = AdaptiveCompilerRuntimeGuardedAttemptExecutor(
            delegate=base_executor,
            runtime=self.standard_c_cxx_runtime,
            command_search_paths=self.toolchain.command_search_paths,
            linux_profile=self.linux_profile,
            native_executables=self.native_executables(),
        )
        return AdaptiveLocalComponents(
            campaign_factory=factory,
            outcome_projector=projector,
            attempt_executor=executor,
            worker_identity_digest=worker_identity,
            checker_identity_digest=factory.checker_identity_digest,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveLocalRunManifest:
    root_question_digest: str
    exploration_digest: str
    root_node_digest: str
    coordinator_policy_digest: str
    worker_identity_digest: str
    checker_identity_digest: str
    node_budget: AdaptiveNodeBudget
    exploration_budget: AdaptiveExplorationBudget
    created_at_unix_ms: int
    deadline_unix_ms: int
    scratch_root: str | None = None
    deadline_plan: dict[str, int] | None = None
    schema_version: int = SCHEMA_VERSION
    profile: str = ADAPTIVE_LOCAL_LAUNCH_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False

    def __post_init__(self) -> None:
        for value in (
            self.root_question_digest,
            self.exploration_digest,
            self.root_node_digest,
            self.coordinator_policy_digest,
            self.worker_identity_digest,
            self.checker_identity_digest,
        ):
            validate_digest(value)
        self.node_budget.__post_init__()
        self.exploration_budget.__post_init__()
        if self.deadline_plan is not None:
            plan = DeadlineSynthesisPlan.from_dict(self.deadline_plan)
            if plan.deadline_unix_ms != self.deadline_unix_ms or plan.created_at_unix_ms != self.created_at_unix_ms:
                raise AdaptiveLocalLaunchError("synthesis plan differs from campaign clock")
        if self.scratch_root is not None and (
            type(self.scratch_root) is not str or not Path(self.scratch_root).is_absolute()
            or str(Path(self.scratch_root)) != self.scratch_root
        ):
            raise AdaptiveLocalLaunchError("local scratch root identity is invalid")
        if (
            type(self.created_at_unix_ms) is not int
            or type(self.deadline_unix_ms) is not int
            or self.created_at_unix_ms < 0
            or self.deadline_unix_ms <= self.created_at_unix_ms
        ):
            raise AdaptiveLocalLaunchError("local launch timestamps are invalid")
        if (
            self.schema_version != SCHEMA_VERSION
            or self.profile != ADAPTIVE_LOCAL_LAUNCH_PROFILE
            or self.authority_effect != NO_AUTHORITY
            or self.closure_created is not False
        ):
            raise AdaptiveLocalLaunchError("local launch constants changed")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "checker_identity_digest": self.checker_identity_digest,
            "closure_created": self.closure_created,
            "coordinator_policy_digest": self.coordinator_policy_digest,
            "created_at_unix_ms": self.created_at_unix_ms,
            "deadline_unix_ms": self.deadline_unix_ms,
            "exploration_budget": self.exploration_budget.to_dict(),
            "exploration_digest": self.exploration_digest,
            "node_budget": self.node_budget.to_dict(),
            "profile": self.profile,
            "root_node_digest": self.root_node_digest,
            "root_question_digest": self.root_question_digest,
            "schema_version": self.schema_version,
            "worker_identity_digest": self.worker_identity_digest,
            **({"scratch_root": self.scratch_root} if self.scratch_root is not None else {}),
            **({"deadline_plan": self.deadline_plan} if self.deadline_plan is not None else {}),
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > _MAX_MANIFEST_BYTES:
            raise AdaptiveLocalLaunchError("local launch manifest is too large")
        return payload

    @property
    def manifest_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveLocalRunManifest":
        value = _strict_object(
            payload,
            label="local launch manifest",
            maximum=_MAX_MANIFEST_BYTES,
        )
        expected = {
            "authority_effect",
            "checker_identity_digest",
            "closure_created",
            "coordinator_policy_digest",
            "created_at_unix_ms",
            "deadline_unix_ms",
            "exploration_budget",
            "exploration_digest",
            "node_budget",
            "profile",
            "root_node_digest",
            "root_question_digest",
            "schema_version",
            "worker_identity_digest",
        }
        if "scratch_root" in value:
            expected.add("scratch_root")
        if "deadline_plan" in value:
            expected.add("deadline_plan")
        if set(value) != expected:
            raise AdaptiveLocalLaunchError("local launch manifest fields changed")
        try:
            result = cls(
                root_question_digest=value["root_question_digest"],
                exploration_digest=value["exploration_digest"],
                root_node_digest=value["root_node_digest"],
                coordinator_policy_digest=value["coordinator_policy_digest"],
                worker_identity_digest=value["worker_identity_digest"],
                checker_identity_digest=value["checker_identity_digest"],
                node_budget=AdaptiveNodeBudget.from_dict(value["node_budget"]),
                exploration_budget=AdaptiveExplorationBudget.from_dict(
                    value["exploration_budget"]
                ),
                created_at_unix_ms=value["created_at_unix_ms"],
                deadline_unix_ms=value["deadline_unix_ms"],
                scratch_root=value.get("scratch_root"),
                deadline_plan=value.get("deadline_plan"),
                schema_version=value["schema_version"],
                profile=value["profile"],
                authority_effect=value["authority_effect"],
                closure_created=value["closure_created"],
            )
        except (TypeError, ValueError) as exc:
            raise AdaptiveLocalLaunchError("local launch manifest is invalid") from exc
        if result.to_bytes() != payload:
            raise AdaptiveLocalLaunchError("local launch manifest bytes changed")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveLocalRunResult:
    status: str
    exploration_digest: str
    manifest_digest: str
    ui_url: str
    materialized_nodes: int
    terminal_nodes: int
    campaign_count: int


class AdaptiveLocalRuntime:
    """Opened local resources and the coordinator reconciliation loop.

    Callers must construct this runtime with :func:`open_adaptive_local_runtime`.
    Direct construction is an internal composition seam whose required
    collaborators may change.
    """

    def __init__(
        self,
        *,
        config: AdaptiveLocalLaunchConfig,
        paths: AdaptiveLocalPaths,
        manifest: AdaptiveLocalRunManifest,
        ledger: SQLiteLedger,
        store: FilesystemContentAddressedStore,
        broker: ExperimentalSQLiteResearchBroker,
        fence: CoordinatorFence,
        control: ExperimentalDistributedControlPlane,
        steering: AdaptiveSteeringService | None = None,
        steering_journal: AdaptiveSteeringJournal | None = None,
        recovery: CoordinatorRecoveryManager | None = None,
        recovery_registry: SQLiteCoordinatorRecoveryRegistry | None = None,
        adaptive_journal: AdaptiveJournal,
        fleet: ExperimentalAdaptiveDistributedFleet,
        components: AdaptiveLocalComponents,
        run_deadline: AdaptiveRunDeadline,
        root_campaign_digest: str,
        worker_token: str,
        usage_monitor: UsageMonitor | None = None,
    ) -> None:
        if type(run_deadline) is not AdaptiveRunDeadline:
            raise AdaptiveLocalLaunchError("runtime deadline has another type")
        if usage_monitor is not None and type(usage_monitor) is not UsageMonitor:
            raise AdaptiveLocalLaunchError("usage monitor has another type")
        self.usage_monitor = usage_monitor
        self._usage_wrapup = False
        self._resource_wrapup = False
        pressure = os.environ.get("PROOFGRAPH_RESOURCE_PRESSURE_FILE")
        self._resource_pressure_path = None if not pressure else Path(pressure)
        optional_collaborators = (
            steering,
            steering_journal,
            recovery,
            recovery_registry,
        )
        if any(item is None for item in optional_collaborators) and not all(
            item is None for item in optional_collaborators
        ):
            raise AdaptiveLocalLaunchError(
                "steering and recovery collaborators must be supplied together"
            )
        if all(item is None for item in optional_collaborators):
            # Preserve the pre-steering/recovery direct-construction surface
            # without inventing either authority.  The compatibility path owns
            # a normal durable recovery registry and opens admission only after
            # the same exact named plan used by the launcher.  Pending steering
            # cannot be decided without an authenticated steering service, so
            # it fails closed instead of being silently ignored.
            compatibility_steering_journal = AdaptiveSteeringJournal(
                adaptive_journal
            )
            recovery_configuration_digest = sha256_digest(
                canonical_json_bytes(
                    {
                        "checker_identity_digest": manifest.checker_identity_digest,
                        "coordinator_policy_digest": (
                            manifest.coordinator_policy_digest
                        ),
                        "exploration_digest": manifest.exploration_digest,
                        "profile": (
                            "proofgraph.research."
                            "adaptive-local-recovery-configuration/1"
                        ),
                        "schema_version": SCHEMA_VERSION,
                        "worker_identity_digest": manifest.worker_identity_digest,
                    }
                )
            )
            compatibility_recovery_registry = SQLiteCoordinatorRecoveryRegistry(
                paths.recovery,
                coordinator_id="adaptive-local-coordinator",
                configuration_digest=recovery_configuration_digest,
                fence_domain_identity_digest=fence.domain_identity_digest,
            )

            def require_no_pending_steering() -> bool:
                state = compatibility_steering_journal.resume(
                    manifest.exploration_digest
                )
                return state.pending_proposal is None

            try:
                compatibility_recovery = CoordinatorRecoveryManager(
                    coordinator_id="adaptive-local-coordinator",
                    configuration_digest=recovery_configuration_digest,
                    fence=fence,
                    registry=compatibility_recovery_registry,
                )
                compatibility_recovery.recover(
                    trigger_reason="legacy_constructor",
                    integrity_checks=(
                        ("ledger.integrity", ledger.validate_integrity),
                        ("broker.integrity", broker.check_integrity),
                        ("control.integrity", control.check_durable_integrity),
                        (
                            "adaptive.replay",
                            lambda: adaptive_journal.resume(
                                manifest.exploration_digest
                            ),
                        ),
                        (
                            "steering.replay",
                            lambda: compatibility_steering_journal.resume(
                                manifest.exploration_digest
                            ),
                        ),
                    ),
                    reconciliations=(
                        ("steering.resolve-pending", require_no_pending_steering),
                        (
                            "completion.import",
                            lambda: fleet.reconcile_completed(
                                manifest.exploration_digest
                            ),
                        ),
                    ),
                )
            except BaseException:
                compatibility_recovery_registry.close()
                raise
            steering_journal = compatibility_steering_journal
            recovery = compatibility_recovery
            recovery_registry = compatibility_recovery_registry

        self.config = config
        self.paths = paths
        self.manifest = manifest
        self.ledger = ledger
        self.store = store
        self.broker = broker
        self.fence = fence
        self.control = control
        self.steering = steering
        self.steering_journal = steering_journal
        self.recovery = recovery
        self.recovery_registry = recovery_registry
        self.adaptive_journal = adaptive_journal
        self.fleet = fleet
        self.components = components
        self.run_deadline = run_deadline
        self.root_campaign_digest = root_campaign_digest
        self.worker_token = worker_token
        self._stop = threading.Event()
        self._worker_errors: list[BaseException] = []
        self._worker_error_lock = threading.Lock()
        self._worker_threads: list[threading.Thread] = []
        self._transport_server = None
        self._transport_thread: threading.Thread | None = None
        self._ui_server: ResearchWebUIServer | None = None
        self._ui_thread: threading.Thread | None = None
        self._closed = False
        from .research_checkpoints import CheckpointProcess
        self._checkpoint_process = CheckpointProcess(
            config.run_root, interval_seconds=config.checkpoint_interval_seconds,
            scratch_root=paths.scratch, max_storage_mib=config.checkpoint_max_storage_mib,
        )
        self.deadline_campaign = None
        if manifest.deadline_plan is not None:
            plan = DeadlineSynthesisPlan.from_dict(manifest.deadline_plan)
            if plan.enabled:
                from .deadline_campaign import DeadlineCampaign
                self.deadline_campaign = DeadlineCampaign(
                    directory=config.run_root / "synthesis", plan=plan,
                    exploration_digest=manifest.exploration_digest, fleet=fleet,
                    store=store, node_budget=manifest.node_budget,
                    checker_identity_digest=manifest.checker_identity_digest,
                    worker_count=min(config.worker_count, config.max_concurrent_nodes),
                    early_handoff_remaining_ms=(None if usage_monitor is None else
                                                usage_monitor.research_handoff_remaining_ms),
                    clock_ms=lambda: self.manifest.deadline_unix_ms - self.run_deadline.remaining_ms(),
                    admission_open=lambda: (self.recovery.gate()
                                            and not self._stop.is_set()
                                            and not self.run_deadline.expired),
                )
                self._usage_wrapup = self.deadline_campaign.state.get("early_reason") == "usage_limit"
                self._resource_wrapup = self.deadline_campaign.state.get("early_reason") == "resource_pressure"

    @property
    def ui_url(self) -> str:
        return "" if self._ui_server is None else self._ui_server.local_url

    def _start_usage_wrapup(self) -> str | None:
        """Begin the wrap-up once every observed account is nearly out of usage.

        Research admission closes and the deadline campaign runs its handoff,
        accumulators, and synthesis early (``"wrap_up"``).  Without a synthesis
        plan the run stops gracefully and stays resumable (``"stop"``).
        """

        if self._usage_wrapup or self._resource_wrapup:
            return None
        pressure = (self._resource_pressure_path is not None and self._resource_pressure_path.is_file())
        if not pressure and (self.usage_monitor is None or not self.usage_monitor.low()):
            return None
        self._resource_wrapup = pressure
        self._usage_wrapup = not pressure
        if self.usage_monitor is not None:
            self.usage_monitor.request_research_handoff()
        if self.deadline_campaign is None:
            return "stop"
        if not self.deadline_campaign.started:
            self.deadline_campaign.state["early_reason"] = "resource_pressure" if pressure else "usage_limit"
            self.deadline_campaign.tick(early=True)
        return "wrap_up"

    def request_stop(self) -> None:
        """Request a journal-safe stop; the same run root can then resume."""

        self._stop.set()

    def _write_status(self, status: str, *, diagnostic: str = "") -> None:
        state = self.adaptive_journal.resume(self.manifest.exploration_digest)
        broker = self.broker.counts
        reserve = state.spec.budget.handoff_reserve_nodes or 0
        status_payload = {
            "authority_effect": NO_AUTHORITY,
            "broker": {
                "acknowledged": broker.acknowledged,
                "completed": broker.completed,
                "dead_letter": broker.dead_letter,
                "leased": broker.leased,
                "pending": broker.pending,
            },
            "campaign_count": self.control.snapshot().campaign_count,
            "closure_created": False,
            "diagnostic": diagnostic[:4096],
            "exploration_digest": self.manifest.exploration_digest,
            "manifest_digest": self.manifest.manifest_digest,
            "materialized_nodes": len(state.materialized_nodes),
            "pending_proposals": len(state.pending_proposals),
            "profile": ADAPTIVE_LOCAL_STATUS_PROFILE,
            "schema_version": SCHEMA_VERSION,
            "status": status,
            "terminal_nodes": len(state.node_terminals),
            "updated_at_unix_ms": time.time_ns() // 1_000_000,
            "checkpoints": {
                "interval_seconds": self.config.checkpoint_interval_seconds,
                "max_storage_mib": self.config.checkpoint_max_storage_mib,
                "latest_path": "checkpoints/latest.json",
                "health_path": "checkpoints/health.json",
                "start_error": self._checkpoint_process.start_error,
            },
        }
        if self.config.research_mode == "single-stream":
            status_payload["research_mode"] = "single-stream"
        if self.usage_monitor is not None:
            status_payload["usage"] = {**self.usage_monitor.snapshot(), "wrap_up_started": self._usage_wrapup}
        if self._resource_wrapup:
            status_payload["resource_pressure_wrap_up_started"] = True
        if self.deadline_campaign is not None:
            status_payload["deadline_synthesis"] = {
                "phase": self.deadline_campaign.state["phase"],
                "plan": self.deadline_campaign.plan.to_dict(),
                "accumulator_explorations": [e["exploration_digest"] for e in self.deadline_campaign.state["accumulators"]],
                "synthesis_explorations": [e["exploration_digest"] for e in self.deadline_campaign.state["synthesis"]],
                "report_path": "synthesis/report.md", "findings_path": "synthesis/findings.json",
                "editorial_complete": self.deadline_campaign.state.get("editorial_complete", False),
                "evidence_inventory_exported": self.deadline_campaign.state.get("evidence_inventory_exported", False),
            }
        if reserve:
            status_payload["handoff_reserve"] = {
                "ordinary_node_limit": state.spec.budget.max_nodes - reserve,
                "remaining": reserve - state.handoff_reserve_used,
                "reserved_nodes": reserve,
                "used": state.handoff_reserve_used,
            }
        payload = canonical_json_bytes(status_payload)
        if len(payload) > _MAX_STATUS_BYTES:
            raise AdaptiveLocalLaunchError("local status exceeds its byte bound")
        _write_atomic(self.paths.status, payload)

    def _settled(self) -> bool:
        state = self.adaptive_journal.resume(self.manifest.exploration_digest)
        steering_state = self.steering_journal.resume(
            self.manifest.exploration_digest,
            adaptive_state=state,
        )
        return (
            not state.pending_proposals
            and steering_state.pending_proposal is None
            and not state.active_node_digests
            and len(state.activations) == len(state.materialized_nodes)
            and len(state.node_terminals) == len(state.materialized_nodes)
        )

    def _start_servers_and_workers(self) -> None:
        route = (
            self.components.worker_identity_digest,
            self.components.checker_identity_digest,
        )
        principal = DistributedWorkerPrincipal(
            principal_id="adaptive-local-worker",
            bearer_token=self.worker_token,
            bootstrap_manifest_digest=sha256_digest(
                canonical_json_bytes(
                    {
                        "manifest_digest": self.manifest.manifest_digest,
                        "profile": "proofgraph.research.adaptive-local-worker/1",
                        "route": list(route),
                        "schema_version": SCHEMA_VERSION,
                    }
                )
            ),
            capabilities=(route,),
        )
        service = FencedBrokerService(
            self.broker,
            self.fence,
            object_service=self.store,
            discovery_updates=lambda envelope, after: build_update(
                self.adaptive_journal, self.fleet.adaptive_coordinator.research_journal, envelope, after),
            claim_campaign_priorities=(None if self.deadline_campaign is None else self.deadline_campaign.claim_priorities),
            claim_admission_open=lambda: (
                self.recovery.gate()
                and not self._stop.is_set()
                and not self.run_deadline.expired
            ),
        )
        self._transport_server = create_distributed_server(
            "127.0.0.1",
            0,
            service,
            (principal,),
        )
        self._transport_thread, base_url = serve_in_thread(
            self._transport_server
        )

        self._ui_server = create_web_ui_server(
            ledger_path=self.paths.ledger,
            store_path=self.paths.store,
            campaign_digest=self.root_campaign_digest,
            adaptive_exploration_digest=self.manifest.exploration_digest,
            adaptive_run_window=AdaptiveRunWindow(
                created_at_unix_ms=self.manifest.created_at_unix_ms,
                deadline_unix_ms=self.manifest.deadline_unix_ms,
            ),
            distributed_state_path=self.paths.broker,
            control_plane=self.control,
            adaptive_steering_service=self.steering,
            host=self.config.ui_host,
            port=self.config.ui_port,
        )
        self._ui_thread = threading.Thread(
            target=self._ui_server.serve_forever,
            kwargs={"poll_interval": 0.10},
            daemon=True,
            name="adaptive-local-ui",
        )
        self._ui_thread.start()

        for index in range(self.config.worker_count):
            worker_root = self.paths.workers / f"worker-{index + 1:02d}"
            cache_path = worker_root / "cache"
            spool_path = worker_root / "spool"
            cache_path.mkdir(parents=True, exist_ok=True)
            spool_path.mkdir(parents=True, exist_ok=True)
            agent = DistributedWorkerAgent(
                DistributedHTTPClient(
                    base_url,
                    self.worker_token,
                    timeout_seconds=30,
                ),
                consumer_id=f"local-{index + 1:02d}",
                capabilities=(route,),
                attempt_executor=self.components.attempt_executor,
                cache=FilesystemContentAddressedStore(cache_path),
                spool_directory=spool_path,
                heartbeat_interval_seconds=10,
                completion_attempts=5,
                retry_delay_seconds=0.20,
            )

            def worker_loop(selected: DistributedWorkerAgent = agent) -> None:
                def admission_open() -> bool:
                    return (
                        self.recovery.gate()
                        and not self._stop.is_set()
                        and not self.run_deadline.expired
                    )

                closed_replay_failures = 0
                try:
                    while True:
                        if self.run_deadline.expired:
                            self._stop.set()
                        try:
                            result = selected.run_once(
                                admission_open=admission_open,
                            )
                        except DistributedWorkerRetryableError as exc:
                            if admission_open():
                                # Retryable claim/input/completion transport
                                # ambiguity must yield a worker turn, not fail
                                # the complete campaign.  A pending completion
                                # was fsynced before this exception and will be
                                # replayed before any later claim.
                                self._stop.wait(
                                    self.config.coordinator_poll_seconds
                                )
                                continue
                            closed_replay_failures += 1
                            if (
                                closed_replay_failures
                                < _MAX_CLOSED_COMPLETION_REPLAY_FAILURES
                            ):
                                # Admission is closed, so the next turn can
                                # only replay a durable completion outbox.  Do
                                # not use ``self._stop.wait`` here: the stop bit
                                # is intentionally already set during drain.
                                continue
                            with self._worker_error_lock:
                                self._worker_errors.append(exc)
                            self._stop.set()
                            break
                        if not admission_open():
                            # ``run_once`` replayed any pending completion before
                            # consulting the closed predicate.  No claim was
                            # issued, so this worker is now safe to drain.
                            break
                        if result.status == "idle":
                            self._stop.wait(self.config.coordinator_poll_seconds)
                except BaseException as exc:
                    with self._worker_error_lock:
                        self._worker_errors.append(exc)
                    self._stop.set()

            thread = threading.Thread(
                target=worker_loop,
                # A graceful process stop must not orphan the Codex process
                # owned by this thread.  The base worker enforces the finite
                # node timeout; this launcher drains the thread before it
                # closes transport, broker, fence, or ledger resources.
                daemon=False,
                name=f"adaptive-local-worker-{index + 1:02d}",
            )
            self._worker_threads.append(thread)
            thread.start()

    def run(
        self,
        *,
        ready: Callable[["AdaptiveLocalRuntime"], None] | None = None,
        install_signal_handlers: bool = True,
    ) -> AdaptiveLocalRunResult:
        previous_handlers: tuple[tuple[int, Any], ...] = ()

        def request_stop(_number: int, _frame: object) -> None:
            self._stop.set()

        if install_signal_handlers:
            if threading.current_thread() is not threading.main_thread():
                raise AdaptiveLocalLaunchError(
                    "signal handlers require run() on the main thread"
                )
            previous_handlers = tuple(
                (number, signal.getsignal(number))
                for number in (signal.SIGINT, signal.SIGTERM)
            )
            for number, _handler in previous_handlers:
                signal.signal(number, request_stop)

        try:
            self._start_servers_and_workers()
            if ready is not None:
                ready(self)
            self._write_status("running")
            self._checkpoint_process.start()
            status = "interrupted"
            diagnostic = "operator_stop"
            while not self._stop.is_set():
                if self.run_deadline.expired:
                    status = "budget_exhausted"
                    diagnostic = "run_wall_time_exhausted"
                    self._stop.set()
                    break
                # The fleet records exhausted deliveries as failed attempts
                # in their owning child campaign. Retained dead letters are
                # evidence, not a reason to abort unrelated research/synthesis.
                if self._start_usage_wrapup() == "stop":
                    status = "interrupted"
                    diagnostic = ("resource_pressure" if self._resource_wrapup
                                  else "usage_limit_remaining_below_threshold")
                    self._stop.set()
                    break
                if self.deadline_campaign is not None and not self.deadline_campaign.research_open():
                    self.deadline_campaign.tick()
                    if self.deadline_campaign.done:
                        status = "finalized"
                        reason = ("resource_pressure" if self._resource_wrapup else
                                  "usage_limit" if self._usage_wrapup else "deadline")
                        outcome = "complete" if self.deadline_campaign.state.get("editorial_complete") else "incomplete"
                        diagnostic = f"{reason}_synthesis_{outcome}"
                        self._stop.set()
                        break
                    self._write_status(self.deadline_campaign.state["phase"])
                    self._stop.wait(self.config.coordinator_poll_seconds)
                    continue
                self.fleet.tick(
                    self.manifest.exploration_digest,
                    admission_open=lambda: (
                        self.recovery.gate()
                        and not self._stop.is_set()
                        and not self.run_deadline.expired
                        and (self.deadline_campaign is None or self.deadline_campaign.new_research_admission_open())
                    ),
                )
                if self._settled():
                    if self.deadline_campaign is not None:
                        self.deadline_campaign.tick(early=True)
                        continue
                    state = self.adaptive_journal.resume(
                        self.manifest.exploration_digest
                    )
                    failed_nodes = tuple(
                        item
                        for item in state.node_terminals
                        if item.disposition == "failed"
                    )
                    if failed_nodes:
                        status = "failed"
                        diagnostic = (
                            f"adaptive_node_failures:{len(failed_nodes)}:"
                            f"{failed_nodes[0].node_digest}"
                        )
                    else:
                        status = "settled"
                        diagnostic = ""
                    self._stop.set()
                    break
                self._write_status("running")
                self._stop.wait(self.config.coordinator_poll_seconds)
            if (
                status == "interrupted"
                and diagnostic == "operator_stop"
                and self.run_deadline.expired
            ):
                status = "budget_exhausted"
                diagnostic = "run_wall_time_exhausted"
            with self._worker_error_lock:
                if self._worker_errors:
                    status = "failed"
                    diagnostic = type(self._worker_errors[0]).__name__
            # There is intentionally no false asynchronous-cancellation claim
            # here.  Once a worker owns a lease, graceful stop lets that finite
            # node finish and durably spool/submit its result.  Reconciliation
            # of a completion produced during this drain happens on resume.
            self._write_status("draining", diagnostic=diagnostic)
            self._drain_worker_threads()
            # Workers use the retained deadline as an outer process timeout.
            # Their bounded cleanup/submission may complete just after the
            # admission window closes.  Import those exact completions without
            # resolving, activating, or publishing any successor work.
            try:
                self.fleet.reconcile_completed(
                    self.manifest.exploration_digest
                )
                if self.deadline_campaign is not None:
                    self.deadline_campaign.finalize()
            except BaseException as exc:
                with self._worker_error_lock:
                    self._worker_errors.append(exc)
            # Recheck every failure source after drain/reconciliation. A
            # completion imported in the final pass can create an adaptive
            # failed terminal, and lease expiry can create a dead letter while
            # the coordinator was reporting ``draining``.
            postflight_state = self.adaptive_journal.resume(
                self.manifest.exploration_digest
            )
            postflight_failed_nodes = tuple(
                item
                for item in postflight_state.node_terminals
                if item.disposition == "failed"
            )
            postflight_dead_letters = self.broker.counts.dead_letter
            with self._worker_error_lock:
                if self._worker_errors:
                    status = "failed"
                    diagnostic = type(self._worker_errors[0]).__name__
                elif postflight_failed_nodes:
                    failure_detail = (
                        "adaptive_node_failures:"
                        f"{len(postflight_failed_nodes)}:"
                        f"{postflight_failed_nodes[0].node_digest}"
                    )
                    if status in {"budget_exhausted", "finalized"}:
                        # A process clamped by the campaign deadline is still
                        # an honest budget stop. A finalized report can also
                        # contain failed research; it is not theorem success.
                        # Preserve those failures in diagnostics.
                        diagnostic = f"{diagnostic};{failure_detail}"
                    else:
                        status = "failed"
                        diagnostic = failure_detail
                if postflight_dead_letters:
                    detail = f"broker_dead_letters:{postflight_dead_letters}"
                    diagnostic = f"{diagnostic};{detail}" if diagnostic else detail
            self._write_status(status, diagnostic=diagnostic)
            state = postflight_state
            return AdaptiveLocalRunResult(
                status=status,
                exploration_digest=self.manifest.exploration_digest,
                manifest_digest=self.manifest.manifest_digest,
                ui_url=self.ui_url,
                materialized_nodes=len(state.materialized_nodes),
                terminal_nodes=len(state.node_terminals),
                campaign_count=self.control.snapshot().campaign_count,
            )
        finally:
            try:
                # Keep the graceful signal handler installed while close may
                # still be draining a live node.  Repeated Ctrl-C requests do
                # not turn a safe drain into an orphaning KeyboardInterrupt.
                self.close()
            finally:
                for number, handler in previous_handlers:
                    signal.signal(number, handler)

    def _drain_worker_threads(self) -> None:
        """Wait for every finite active node before closing shared resources."""

        current = threading.current_thread()
        if any(thread is current for thread in self._worker_threads):
            raise AdaptiveLocalLaunchError(
                "a worker thread cannot close its own adaptive runtime"
            )
        for thread in self._worker_threads:
            while thread.is_alive():
                thread.join(timeout=1.0)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        self._drain_worker_threads()
        self._checkpoint_process.close()
        if self._ui_server is not None:
            self._ui_server.shutdown()
            self._ui_server.server_close()
        if self._ui_thread is not None:
            self._ui_thread.join(timeout=5)
        if self._transport_server is not None:
            self._transport_server.shutdown()
            self._transport_server.server_close()
        if self._transport_thread is not None:
            self._transport_thread.join(timeout=5)
        self.control.close()
        self.recovery.gate.close()
        self.recovery_registry.close()
        self.fence.close()
        self.broker.close()
        self.ledger.close()

    def __enter__(self) -> "AdaptiveLocalRuntime":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:  # type: ignore[no-untyped-def]
        self.close()


def _root_node(
    spec: AdaptiveExplorationSpec,
    *,
    checker_identity_digest: str,
    policy_identity_digest: str,
    node_budget: AdaptiveNodeBudget,
    research_mode: str = "adaptive",
) -> AdaptiveNodeSpec:
    direct = spec.budget.max_nodes == 1 or spec.budget.max_depth == 0
    if research_mode == "single-stream":
        objective = SINGLE_STREAM_OBJECTIVE
        expected = SINGLE_STREAM_EXPECTED
    elif direct:
        objective = (
            "Solve the exact root problem directly within this single-node run. "
            "Persist through obstacles, revise unsuccessful approaches, and "
            "check your candidate results internally using the available tools. "
            "No successor nodes can run: do not delegate or defer solving to "
            "future nodes. Produce the requested proof or certificate yourself."
        )
        expected = (
            "Return the exact requested deliverables and one statically checked "
            "adaptive research packet reporting precise results, evidence, and "
            "any unresolved blockers. Set successor_intents to an empty list; "
            "the research packet alone does not establish mathematical success."
        )
    else:
        objective = (
            "Analyze the exact open finite graph problem, make concrete progress, "
            "and adaptively propose the strongest causally useful next research nodes."
        )
        expected = (
            "Return one statically checked adaptive research packet containing "
            "precise progress, blockers, evidence, and any justified successor intents."
        )
    return AdaptiveNodeSpec(
        exploration_digest=spec.exploration_digest,
        root_node_digest=None,
        parent_node_digests=(),
        dependency_node_digests=(),
        depth=0,
        semantic_dedup_key=adaptive_semantic_dedup_key(
            kind=AdaptiveNodeKind.ROOT,
            objective=objective,
            expected_output=expected,
            prerequisite_node_digests=(),
            checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
            checker_identity_digest=checker_identity_digest,
            coordinator_policy_digest=policy_identity_digest,
        ),
        objective=objective,
        display_label=("Single research stream: session 1" if research_mode == "single-stream"
                       else "Direct single-node investigation" if direct
                       else "Adaptive root investigation"),
        kind=AdaptiveNodeKind.ROOT,
        expected_output=expected,
        checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
        checker_identity_digest=checker_identity_digest,
        priority=1_000,
        requested_budget=node_budget,
    ).with_digest()


def open_adaptive_local_runtime(
    config: AdaptiveLocalLaunchConfig,
    component_builder: AdaptiveLocalComponentBuilder,
) -> AdaptiveLocalRuntime:
    """Create or exactly resume one local adaptive run without starting it."""

    config.__post_init__()
    if not isinstance(component_builder, AdaptiveLocalComponentBuilder):
        raise AdaptiveLocalLaunchError("component builder has another interface")
    from .adaptive_darwin import AdaptiveDarwinComponentBuilder
    if type(component_builder) is AdaptiveDarwinComponentBuilder:
        component_builder.require_launch(config)
    if type(component_builder) is AdaptiveLocalLiveComponentBuilder:
        if component_builder.research_network != config.research_network:
            raise AdaptiveLocalLaunchError("launch and worker research network profiles differ")
        _require_scope_host_capacity(
            component_builder.process_scope,
            maximum_parallel_nodes=component_builder.maximum_parallel_nodes,
            host_memory_reserve_bytes=(
                component_builder.host_memory_reserve_bytes
            ),
        )
    paths = AdaptiveLocalPaths.under(config.run_root, scratch_root=config.scratch_root)
    if paths.run_root.exists() and paths.run_root.is_symlink():
        raise AdaptiveLocalLaunchError("run root must not be a symbolic link")
    if config.resume:
        if not paths.manifest.is_file() or paths.manifest.is_symlink():
            raise AdaptiveLocalLaunchError("resume requires an existing launch manifest")
    else:
        if paths.run_root.exists() and any(paths.run_root.iterdir()):
            raise AdaptiveLocalLaunchError("fresh run root is not empty")
    paths.run_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(paths.run_root, 0o700)
    for directory in (paths.store, paths.scratch, paths.workers):
        directory.mkdir(parents=True, exist_ok=True)

    ledger: SQLiteLedger | None = None
    broker: ExperimentalSQLiteResearchBroker | None = None
    fence: CoordinatorFence | None = None
    control: ExperimentalDistributedControlPlane | None = None
    recovery_registry: SQLiteCoordinatorRecoveryRegistry | None = None
    try:
        # Acquire the single-writer boundary before the first CAS, journal, or
        # manifest mutation.  Two fresh launchers can both observe an empty
        # directory, but only the fenced owner may initialize authority state.
        fence = CoordinatorFence.acquire(paths.fence)
        if not config.resume:
            _require_fenced_fresh_root(paths)
        store = FilesystemContentAddressedStore(paths.store)
        ledger = SQLiteLedger(paths.ledger)
        research_journal = ResearchJournal(ledger, store)
        adaptive_journal = AdaptiveJournal(ledger)
        steering_journal = AdaptiveSteeringJournal(adaptive_journal)
        retained_manifest: AdaptiveLocalRunManifest | None = None
        if config.resume:
            retained_manifest = AdaptiveLocalRunManifest.from_bytes(
                _read_bounded(
                    paths.manifest,
                    label="local launch manifest",
                    maximum=_MAX_MANIFEST_BYTES,
                )
            )
            if retained_manifest.scratch_root != (str(config.scratch_root) if config.scratch_root is not None else None):
                raise AdaptiveLocalLaunchError("resume scratch root differs from the launch manifest")
            created_at_unix_ms = retained_manifest.created_at_unix_ms
            deadline_unix_ms = retained_manifest.deadline_unix_ms
        else:
            created_at_unix_ms = time.time_ns() // 1_000_000
            deadline_unix_ms = created_at_unix_ms + config.run_wall_time_ms
            if config.deadline_unix_ms is not None:
                deadline_unix_ms = min(deadline_unix_ms, config.deadline_unix_ms)
            if deadline_unix_ms <= created_at_unix_ms:
                raise AdaptiveLocalLaunchError("campaign deadline has already expired")
        deadline_plan = (
            retained_manifest.deadline_plan if retained_manifest is not None
            else DeadlineSynthesisPlan.create(
                created_at_unix_ms, deadline_unix_ms,
                reserve_ms=config.synthesis_reserve_ms,
            ).to_dict()
        )
        if deadline_plan is not None and not DeadlineSynthesisPlan.from_dict(deadline_plan).enabled:
            deadline_plan = None
        run_deadline = AdaptiveRunDeadline(deadline_unix_ms)
        # Shared by every worker of this process and the run loop below.
        usage_monitor = UsageMonitor(allow_codex_credits=config.allow_codex_credits, reserve_horizon_ms=(
            0 if deadline_plan is None else deadline_plan["deadline_unix_ms"] - deadline_plan["research_cutoff_unix_ms"]
        ))
        components = component_builder(
            AdaptiveLocalComponentContext(
                adaptive_journal=adaptive_journal,
                research_journal=research_journal,
                store=store,
                scratch_root=paths.scratch,
                run_deadline=run_deadline,
                usage_monitor=usage_monitor,
                research_mode=config.research_mode,
                deadline_plan=(None if deadline_plan is None else {
                    key: value for key, value in deadline_plan.items()
                    if key.endswith("cutoff_unix_ms") or key == "deadline_unix_ms"
                }),
            ),
            config.node_budget,
        )
        components.__post_init__()
        if config.research_mode == "single-stream":
            if getattr(components.campaign_factory, "research_mode", None) != "single-stream":
                raise AdaptiveLocalLaunchError(
                    "component builder does not support single-stream prompts"
                )
            components = replace(
                components,
                outcome_projector=SingleStreamPacketOutcomeProjector(
                    adaptive_journal=adaptive_journal,
                    research_journal=research_journal,
                    checker_identity_digest=components.checker_identity_digest,
                    successor_budget=config.node_budget,
                ),
            )
        from .timeout_renewal import TimeoutRenewalProjector
        components = replace(components, outcome_projector=TimeoutRenewalProjector(
            components.outcome_projector, adaptive_journal, research_journal))
        policy = AdaptiveExpansionPolicy(
            allowed_node_kinds=(
                (AdaptiveNodeKind.CONTINUE_RESEARCH,)
                if config.research_mode == "single-stream"
                else AdaptiveExpansionPolicy().allowed_node_kinds
            ),
            require_checker_identity=True,
            allow_operational_retry=True,
            allow_same_profile_retry=True,
            outcome_projection_identity_digest=(
                components.outcome_projector.identity_digest
            ),
            allocation_profile=(
                None
                if config.handoff_reserve_nodes is None
                else ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE
            ),
            scheduling_profile=(
                CONVERGENCE_PROFILE
                if config.research_mode == "adaptive" else
                ADAPTIVE_CAUSAL_LANE_SCHEDULING_PROFILE if config.max_nodes is None else None
            ),
        )
        adaptive_coordinator = AdaptiveExplorationCoordinator(
            adaptive_journal,
            research_journal,
            policy,
            steering_journal,
        )

        if config.resume:
            assert retained_manifest is not None
            manifest = retained_manifest
            if (
                manifest.worker_identity_digest
                != components.worker_identity_digest
                or manifest.checker_identity_digest
                != components.checker_identity_digest
                or manifest.coordinator_policy_digest != policy.identity_digest
                or manifest.node_budget != config.node_budget
                or manifest.exploration_budget != config.exploration_budget
            ):
                raise AdaptiveLocalLaunchError(
                    "resume configuration differs from the launch manifest"
                )
            state = adaptive_journal.resume(manifest.exploration_digest)
            if (
                state.spec.root_question_digest != manifest.root_question_digest
                or state.root_node.node_digest != manifest.root_node_digest
            ):
                raise AdaptiveLocalLaunchError("resumed adaptive identity changed")
            problem_payload = store.get(manifest.root_question_digest)
            if sha256_digest(problem_payload) != manifest.root_question_digest:
                raise AdaptiveLocalLaunchError("resumed root problem bytes changed")
            if config.problem_path is not None:
                supplied = _read_bounded(
                    config.problem_path,
                    label="problem file",
                    maximum=_MAX_PROBLEM_BYTES,
                )
                if sha256_digest(supplied) != manifest.root_question_digest:
                    raise AdaptiveLocalLaunchError(
                        "supplied problem differs from the resumed run"
                    )
        else:
            if config.problem_path is None:
                raise AdaptiveLocalLaunchError("fresh run requires a problem file")
            problem_payload = _read_bounded(
                config.problem_path,
                label="problem file",
                maximum=_MAX_PROBLEM_BYTES,
            )
            root_question_digest = store.put(problem_payload)
            spec = AdaptiveExplorationSpec(
                root_question_digest=root_question_digest,
                coordinator_policy_digest=policy.identity_digest,
                budget=config.exploration_budget,
            ).with_digest()
            root = _root_node(
                spec,
                checker_identity_digest=components.checker_identity_digest,
                policy_identity_digest=policy.identity_digest,
                node_budget=config.node_budget,
                research_mode=config.research_mode,
            )
            adaptive_coordinator.initialize(spec, root)
            manifest = AdaptiveLocalRunManifest(
                root_question_digest=root_question_digest,
                exploration_digest=spec.exploration_digest,
                root_node_digest=root.node_digest,
                coordinator_policy_digest=policy.identity_digest,
                worker_identity_digest=components.worker_identity_digest,
                checker_identity_digest=components.checker_identity_digest,
                node_budget=config.node_budget,
                exploration_budget=config.exploration_budget,
                created_at_unix_ms=created_at_unix_ms,
                deadline_unix_ms=deadline_unix_ms,
                scratch_root=str(config.scratch_root) if config.scratch_root is not None else None,
                deadline_plan=deadline_plan,
            )
            _write_atomic(paths.manifest, manifest.to_bytes())

        broker = ExperimentalSQLiteResearchBroker(
            paths.broker,
            store,
            lease_duration_ns=120 * 1_000_000_000,
            max_deliveries=config.maximum_deliveries,
        )
        operator_token = _secret(paths.operator_secret)
        worker_token = _secret(paths.worker_secret)
        control_operator_credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="adaptive-local-operator",
                scopes=tuple(sorted(CONTROL_SCOPES)),
            ),
            operator_token,
        )
        steering_operator_credential = DistributedControlOperatorCredential(
            DistributedControlOperator(
                principal_id="adaptive-local-operator",
                scopes=(CONTROL_SCOPE_NODES_STEER,),
            ),
            operator_token,
        )
        control = ExperimentalDistributedControlPlane(
            coordinator_id="adaptive-local-coordinator",
            fence=fence,
            operator_credentials=(control_operator_credential,),
            campaign_digests=(),
            database_path=paths.broker,
        )
        steering = AdaptiveSteeringService(
            coordinator_id="adaptive-local-coordinator",
            fence=fence,
            journal=steering_journal,
            operator_credentials=(steering_operator_credential,),
        )
        research_runner = ResearchCampaignRunner(
            research_journal,
            _CoordinatorMustNotExecute(),
        )
        fenced = FencedDistributedResearchCoordinator(
            ExperimentalDistributedResearchCoordinator(research_runner, broker),
            fence,
        )
        fleet = ExperimentalAdaptiveDistributedFleet(
            adaptive_coordinator,
            components.campaign_factory,
            fenced,
            control,
            components.outcome_projector,
            max_deliveries=config.maximum_deliveries,
            steering_service=steering,
        )
        broker.check_integrity()
        control.check_durable_integrity()
        recovery_configuration_digest = sha256_digest(
            canonical_json_bytes(
                {
                    "checker_identity_digest": manifest.checker_identity_digest,
                    "coordinator_policy_digest": manifest.coordinator_policy_digest,
                    "exploration_digest": manifest.exploration_digest,
                    "profile": "proofgraph.research.adaptive-local-recovery-configuration/1",
                    "schema_version": SCHEMA_VERSION,
                    "worker_identity_digest": manifest.worker_identity_digest,
                }
            )
        )
        recovery_registry = SQLiteCoordinatorRecoveryRegistry(
            paths.recovery,
            coordinator_id="adaptive-local-coordinator",
            configuration_digest=recovery_configuration_digest,
            fence_domain_identity_digest=fence.domain_identity_digest,
        )
        recovery = CoordinatorRecoveryManager(
            coordinator_id="adaptive-local-coordinator",
            configuration_digest=recovery_configuration_digest,
            fence=fence,
            registry=recovery_registry,
        )
        recovery.recover(
            trigger_reason=("coordinator_restart" if config.resume else "startup"),
            integrity_checks=(
                ("ledger.integrity", ledger.validate_integrity),
                ("broker.integrity", broker.check_integrity),
                ("control.integrity", control.check_durable_integrity),
                (
                    "adaptive.replay",
                    lambda: adaptive_journal.resume(manifest.exploration_digest),
                ),
                (
                    "steering.replay",
                    lambda: steering_journal.resume(manifest.exploration_digest),
                ),
            ),
            reconciliations=(
                (
                    "steering.resolve-pending",
                    lambda: steering.recover_pending(manifest.exploration_digest),
                ),
                (
                    "completion.import",
                    lambda: fleet.reconcile_completed(manifest.exploration_digest),
                ),
            ),
        )
        state = adaptive_journal.resume(manifest.exploration_digest)
        root_activation = next(
            (
                item
                for item in state.activations
                if item.node_digest == manifest.root_node_digest
            ),
            None,
        )
        # Establish only a missing root campaign after integrity recovery has
        # opened this exact fenced term.  In particular, opening an expired
        # retained run must not opportunistically activate another ready node.
        # Normal successor activation belongs to the governed fleet tick, not
        # to resource construction.
        if root_activation is None:
            if config.resume and run_deadline.expired:
                raise AdaptiveLocalLaunchError(
                    "expired adaptive run has no root campaign activation"
                )
            with fence.guard():
                if not recovery.gate():
                    raise AdaptiveLocalLaunchError(
                        "adaptive root activation is closed during recovery"
                    )
                adaptive_coordinator.activate_ready(
                    manifest.exploration_digest,
                    components.campaign_factory,
                    max_new_activations=1,
                    admission_open=recovery.gate,
                )
            state = adaptive_journal.resume(manifest.exploration_digest)
            root_activation = next(
                (
                    item
                    for item in state.activations
                    if item.node_digest == manifest.root_node_digest
                ),
                None,
            )
        if root_activation is None:
            raise AdaptiveLocalLaunchError("adaptive root campaign was not activated")
        return AdaptiveLocalRuntime(
            config=config,
            paths=paths,
            manifest=manifest,
            ledger=ledger,
            store=store,
            broker=broker,
            fence=fence,
            control=control,
            steering=steering,
            steering_journal=steering_journal,
            recovery=recovery,
            recovery_registry=recovery_registry,
            adaptive_journal=adaptive_journal,
            fleet=fleet,
            components=components,
            run_deadline=run_deadline,
            root_campaign_digest=root_activation.node_campaign_digest,
            worker_token=worker_token,
            usage_monitor=usage_monitor,
        )
    except BaseException:
        if recovery_registry is not None:
            recovery_registry.close()
        if control is not None:
            control.close()
        if fence is not None:
            fence.close()
        if broker is not None:
            broker.close()
        if ledger is not None:
            ledger.close()
        raise


class _CoordinatorMustNotExecute:
    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        raise AssertionError("adaptive coordinator cannot execute worker actions")


def _which(name: str) -> Path:
    selected = shutil.which(name)
    if selected is None:
        raise AdaptiveLocalLaunchError(f"required executable {name!r} is absent")
    return Path(selected).resolve(strict=True)


def _require_qualified_codex(codex: Path, args: argparse.Namespace) -> None:
    """Refuse an unqualified Codex CLI for campaigns; record the result for preflight.

    A preflight-only run may inspect an unqualified version so that it can be
    qualified; its report states ``codex_version_qualified``.
    """

    from .model_client import ModelClientError, qualify_codex_cli
    try:
        args.codex_version, args.codex_version_qualified = qualify_codex_cli(
            codex, admit_unqualified=bool(getattr(args, "preflight_only", False)))
    except ModelClientError as exc:
        raise AdaptiveLocalLaunchError(f"Codex CLI qualification failed: {exc}") from exc


def _default_codex() -> Path:
    entry = _which("codex")
    if entry.name != "codex.js":
        return entry
    package = entry.parent.parent
    matches = sorted(
        package.glob(
            "node_modules/@openai/codex-linux-*/vendor/*/bin/codex"
        )
    )
    if len(matches) != 1:
        raise AdaptiveLocalLaunchError(
            "could not select one native Codex executable; pass --codex"
        )
    return matches[0].resolve(strict=True)


def _default_claude() -> Path:
    """Resolve the installed Claude Code executable through its ``claude`` alias.

    The native installer links ``~/.local/bin/claude`` to one versioned
    single-file executable; the resolved file, not the alias, is bound into
    the worker identity.
    """

    return _which("claude")


def default_claude_home() -> Path:
    """Return the Claude Code configuration directory holding the existing sign-in.

    This mirrors ``CODEX_HOME``/``~/.codex``: the client's own file-backed
    ``.credentials.json`` is reused, or a runner-owned ``credentials.json``
    placed in the same directory takes precedence.
    """

    configured = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(configured) if configured else Path.home() / ".claude"


def _default_outer_bubblewrap(codex_executable: Path) -> Path:
    """Select the static outer helper, leaving system bwrap for inner policy."""

    bundled = codex_executable.parent.parent / "codex-resources" / "bwrap"
    if (
        bundled.is_symlink()
        or not bundled.is_file()
        or not os.access(bundled, os.X_OK)
    ):
        raise AdaptiveLocalLaunchError(
            "native Codex package has no executable bundled outer bubblewrap"
        )
    return bundled.resolve(strict=True)


def _default_lean() -> Path:
    try:
        completed = subprocess.run(
            ("elan", "which", "lean"),
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        selected = completed.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return _which("lean")
    if not selected:
        return _which("lean")
    return Path(selected).resolve(strict=True)


def _prepare_lean_runtime(
    lean_executable: Path,
    *,
    compiler: Path = SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
    linux_profile: str = "linux-x86_64",
) -> tuple[Path, Path, Path, tuple[tuple[str, str], ...]]:
    """Prepare the exact launcher needed when model commands cannot read /proc."""

    toolchain_root = lean_executable.parent.parent
    try:
        expected_lean = (toolchain_root / "bin" / "lean").resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise AdaptiveLocalLaunchError(
            "declared Lean executable is outside a complete toolchain"
        ) from exc
    if expected_lean != lean_executable:
        raise AdaptiveLocalLaunchError(
            "declared Lean executable must be the toolchain bin/lean"
        )
    try:
        toolchain_profile, toolchain_digest = _spider_live._lean_toolchain_identity(
            toolchain_root
        )
        if linux_profile == "linux-arm64":
            launcher_root = (
                SPIDER_LEAN_ROLE_RUNTIME_ROOT.parent
                / "adaptive-lean-role-runtimes-arm64"
                / toolchain_digest.removeprefix("sha256:")
            )
        elif toolchain_root == _spider_live.SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT:
            launcher_root = SPIDER_LEAN_ROLE_RUNTIME_ROOT
        else:
            launcher_root = (
                SPIDER_LEAN_ROLE_RUNTIME_ROOT.parent
                / "adaptive-lean-role-runtimes"
                / toolchain_digest.removeprefix("sha256:")
            )
        launcher_profile, launcher_digest = ensure_lean_role_runtime(
            launcher_root,
            toolchain_root=toolchain_root,
            toolchain_digest=toolchain_digest,
            toolchain_identity_profile=toolchain_profile,
            compiler=compiler,
        )
        launcher = (launcher_root / "bin" / "lean").resolve(strict=True)
    except (LeanRoleRuntimeError, OSError, RuntimeError, ValueError) as exc:
        raise AdaptiveLocalLaunchError(
            "identity-bound Lean runtime could not be prepared"
        ) from exc
    identities = tuple(
        sorted(
            (
                (toolchain_profile, toolchain_digest),
                (launcher_profile, launcher_digest),
            )
        )
    )
    return launcher, toolchain_root, launcher_root, identities


def default_live_component_builder(args: argparse.Namespace) -> AdaptiveLocalComponentBuilder:
    from .large_evidence import validate_limits
    validate_limits(getattr(args, "large_evidence_file_bytes", 0),
                    getattr(args, "large_evidence_total_bytes", 0))
    # Each client has its own pool flag; the builders hold the selected
    # client's pool in ``codex_auth_pool``, as ``codex_home`` holds its home.
    client = adaptive_model_client(args.model_profile)
    claude = client == CLAUDE_CLIENT
    label = "Claude" if claude else "Codex"
    other = getattr(args, "codex_auth_pool" if claude else "claude_auth_pool", None)
    if other is not None:
        raise AdaptiveLocalLaunchError(
            f"{'Codex' if claude else 'Claude'} authentication pools apply to "
            f"{'Codex' if claude else 'Claude'} model profiles only")
    auth_pool = getattr(args, "claude_auth_pool" if claude else "codex_auth_pool", None)
    if auth_pool is not None:
        from .codex_worker import codex_auth_pool_slots
        auth_pool = auth_pool.expanduser().resolve(strict=True)
        for root in (args.run_root, getattr(args, "scratch_root", None)):
            if root is not None:
                root = root.expanduser().resolve()
                if auth_pool == root or auth_pool in root.parents or root in auth_pool.parents:
                    raise AdaptiveLocalLaunchError(f"{label} authentication pool must be outside campaign and scratch trees")
        slots = codex_auth_pool_slots(auth_pool, client=client)
        if len(slots) < min(args.workers, args.max_concurrent):
            raise AdaptiveLocalLaunchError(f"{label} authentication pool needs one independent login per concurrent worker")
        if getattr(args, "model_gateway_url", None) is not None:
            raise AdaptiveLocalLaunchError(f"{label} authentication pools cannot be combined with a model gateway")
        if claude:
            args.claude_home = slots[0]
        else:
            args.codex_home = slots[0]
    args.codex_auth_pool = auth_pool
    selected = getattr(args, "worker_platform", "auto")
    if selected == "auto":
        selected = "darwin-" + os.uname().machine if sys.platform == "darwin" else "linux"
    if selected.startswith("darwin-"):
        if getattr(args, "systemd_slice", None) is not None:
            raise AdaptiveLocalLaunchError("--systemd-slice is supported only on Linux")
        from .adaptive_darwin import default_darwin_builder
        return default_darwin_builder(args, selected)
    try:
        platform = resolve_adaptive_linux_profile(args.linux_profile)
        platform.require_current_host()
    except AdaptiveLinuxPlatformError as exc:
        raise AdaptiveLocalLaunchError(f"adaptive Linux profile rejected: {exc}") from exc
    model_client = adaptive_model_client(args.model_profile)
    if model_client == CLAUDE_CLIENT:
        codex = (
            _default_claude()
            if args.claude is None
            else args.claude.expanduser().resolve(strict=True)
        )
        # Claude Code ships no static bubblewrap; the outer namespace uses
        # the system bwrap, which its inner sandbox also expects on PATH.
        bwrap = (
            _which("bwrap")
            if args.bubblewrap is None
            else args.bubblewrap.expanduser().resolve(strict=True)
        )
    else:
        codex = (
            _default_codex()
            if args.codex is None
            else args.codex.expanduser().resolve(strict=True)
        )
        _require_qualified_codex(codex, args)
        bwrap = (
            _default_outer_bubblewrap(codex)
            if args.bubblewrap is None
            else args.bubblewrap.expanduser().resolve(strict=True)
        )
    python = (
        _which("python3")
        if args.python is None
        else args.python.expanduser().resolve(strict=True)
    )
    shell = (
        _which("bash")
        if args.shell is None
        else args.shell.expanduser().resolve(strict=True)
    )
    lean = (
        _default_lean()
        if args.lean is None
        else args.lean.expanduser().resolve(strict=True)
    )
    cadical = (
        _which("cadical")
        if args.cadical is None
        else args.cadical.expanduser().resolve(strict=True)
    )
    if model_client == CLAUDE_CLIENT:
        codex_home = (
            default_claude_home() if args.claude_home is None else args.claude_home
        ).expanduser().resolve(strict=True)
    else:
        codex_home = (
            Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex")))
            if args.codex_home is None
            else args.codex_home
        ).expanduser().resolve(strict=True)
    process_scope = CodexSystemdScopeConfig(
        systemd_run_executable=_which("systemd-run"),
        systemctl_executable=_which("systemctl"),
        memory_high_bytes=args.node_memory_high_bytes,
        memory_max_bytes=args.node_memory_bytes,
        memory_swap_max_bytes=args.node_swap_bytes,
        tasks_max=args.node_processes,
        systemd_slice=getattr(args, "systemd_slice", None),
    )
    _require_scope_host_capacity(
        process_scope,
        maximum_parallel_nodes=min(args.workers, args.max_concurrent),
        host_memory_reserve_bytes=args.host_memory_reserve_bytes,
    )

    try:
        standard_c_cxx_runtime = AdaptiveStandardCCxxRuntime.capture_host_gcc(
            architecture=platform.architecture,
        )
    except AdaptiveCompilerRuntimeError as exc:
        raise AdaptiveLocalLaunchError(
            "the standard C/C++ research runtime is unavailable"
        ) from exc
    # Use the identity-bound native GCC discovered on this host, rather than
    # requiring the historical x86_64 fixture's particular GCC version.
    lean_runtime_compiler = standard_c_cxx_runtime.c_compiler
    try:
        for executable in (
            codex, bwrap, python, shell, lean, cadical, lean_runtime_compiler,
            lean.parent / "lake",
            process_scope.systemd_run_executable,
            process_scope.systemctl_executable,
        ):
            platform.require_executable(executable)
    except AdaptiveLinuxPlatformError as exc:
        raise AdaptiveLocalLaunchError(f"adaptive native executable rejected: {exc}") from exc
    lean_launcher, lean_root, lean_launcher_root, lean_runtime_identities = (
        _prepare_lean_runtime(
            lean, compiler=lean_runtime_compiler, linux_profile=args.linux_profile,
        )
    )
    runtime_identities = tuple(
        sorted(
            (
                (platform.profile, platform.identity_digest),
                *lean_runtime_identities,
                (
                    standard_c_cxx_runtime.profile,
                    standard_c_cxx_runtime.identity_digest,
                ),
            )
        )
    )
    tool_roots = tuple(
        sorted(
            {
                python.parent,
                shell.parent,
                cadical.parent,
                lean_root,
                lean_launcher_root,
                *standard_c_cxx_runtime.model_read_only_roots,
            },
            key=lambda item: item.as_posix(),
        )
    )
    toolchain = AdaptiveCodexToolchain.capture(
        python_executable=python,
        shell_executable=shell,
        lean_executable=lean_launcher,
        cadical_executable=cadical,
        read_only_runtime_roots=tool_roots,
    )
    extras = tuple(
        path
        for path in (
            # The Lean launcher has a /bin/sh shebang.  Keep this literal
            # usrmerge alias as well as the canonical /usr/bin runtime root.
            Path("/bin"),
            # `/lib` is a usrmerge symlink on this host, but dynamic loaders
            # inside the fresh mount namespace still resolve through that
            # literal path.  Without it, bwrap, Python, Bash, and the declared
            # mathematical tools exist but cannot execute.
            Path("/lib"),
            Path("/usr/lib"),
            Path("/usr/lib64"),
            Path("/lib64"),
            Path("/etc/ssl/certs"),
            Path("/etc/resolv.conf"),
            Path("/etc/hosts"),
            Path("/etc/nsswitch.conf"),
        )
        if path.exists()
    )
    supplied = tuple(
        item.expanduser().resolve(strict=True) for item in args.runtime_root
    )
    outer_roots = {codex.parent, *extras, *supplied}
    # The inner model policy names narrow GCC roots.  A broader existing
    # dynamic-runtime mount such as /usr/lib may already contain one of them;
    # do not emit redundant nested bwrap bindings.
    uncovered_tool_roots = {
        root
        for root in tool_roots
        if not any(root == outer or outer in root.parents for outer in outer_roots)
    }
    isolation_roots = tuple(
        sorted(
            {*outer_roots, *uncovered_tool_roots},
            key=lambda item: item.as_posix(),
        )
    )
    builder = AdaptiveLocalLiveComponentBuilder(
        codex_executable=codex,
        bubblewrap_executable=bwrap,
        codex_home=codex_home,
        toolchain=toolchain,
        isolation_read_only_paths=isolation_roots,
        lean_toolchain_root=lean_root,
        lean_launcher_root=lean_launcher_root,
        standard_c_cxx_runtime=standard_c_cxx_runtime,
        runtime_identities=runtime_identities,
        process_scope=process_scope,
        maximum_parallel_nodes=min(args.workers, args.max_concurrent),
        host_memory_reserve_bytes=args.host_memory_reserve_bytes,
        linux_profile=args.linux_profile,
        research_network=args.research_network,
        model_gateway_url=args.model_gateway_url,
        codex_auth_pool=auth_pool,
        model_profile=args.model_profile,
        lean_runtime_compiler=lean_runtime_compiler,
        large_evidence_file_bytes=getattr(args, "large_evidence_file_bytes", 0),
        large_evidence_total_bytes=getattr(args, "large_evidence_total_bytes", 0),
        native_tool_threads=getattr(args, "node_tool_threads", None),
    )
    try:
        verify_nested_standard_c_cxx_runtime(
            runtime=standard_c_cxx_runtime,
            codex_executable=codex,
            bubblewrap_executable=bwrap,
            codex_home=codex_home,
            toolchain=toolchain,
            isolation_read_only_paths=isolation_roots,
            model_client=model_client,
        )
    except AdaptiveCompilerRuntimeError as exc:
        raise AdaptiveLocalLaunchError(
            f"the standard C/C++ research runtime failed nested verification: {exc}"
        ) from exc
    return builder


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _nonnegative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a nonnegative integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be a nonnegative integer")
    return parsed


def _optional_positive_int(value: str) -> int | None:
    if value in {"none", "unlimited"}:
        return None
    return _positive_int(value)


def _optional_nonnegative_int(value: str) -> int | None:
    if value in {"none", "unlimited"}:
        return None
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be a nonnegative integer or 'unlimited'"
        ) from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError(
            "must be a nonnegative integer or 'unlimited'"
        )
    return parsed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run or resume the local Adaptive ProofGraph v1 POC."
    )
    parser.add_argument("--run-root", required=True, type=Path)
    parser.add_argument("--scratch-root", type=Path,
                        help="optional separate native scratch directory, pinned on resume")
    parser.add_argument("--problem", type=Path)
    parser.add_argument("--checkpoint-interval-seconds", type=float, default=3600,
                        help="passive research snapshot interval, default 3600; 0 disables capture")
    parser.add_argument("--checkpoint-max-storage-mib", type=_positive_int, default=64,
                        help="maximum extra checkpoint storage per run, default 64 MiB")
    parser.add_argument(
        "--resume",
        action="store_true",
        help="resume exact retained state without extending its original deadline",
    )
    parser.add_argument("--workers", type=int, default=DEFAULT_LOCAL_WORKERS)
    parser.add_argument(
        "--research-mode", choices=("adaptive", "single-stream"), default="adaptive",
        help="adaptive discovery or one non-branching stream of checkpointed sessions",
    )
    parser.add_argument(
        "--max-nodes",
        type=_optional_positive_int,
        default=DEFAULT_MAX_NODES,
        help=(
            "optional legacy total-node ceiling; default/unlimited leaves "
            "discovery governed by the campaign deadline"
        ),
    )
    parser.add_argument(
        "--max-depth",
        type=_optional_nonnegative_int,
        default=DEFAULT_MAX_DEPTH,
        help=(
            "optional causal-depth ceiling; default/unlimited permits growth "
            "until the campaign deadline"
        ),
    )
    parser.add_argument("--max-children", type=int, default=DEFAULT_MAX_CHILDREN)
    parser.add_argument(
        "--max-concurrent",
        type=int,
        default=DEFAULT_MAX_CONCURRENT_NODES,
    )
    parser.add_argument(
        "--handoff-reserve-nodes",
        type=int,
        default=DEFAULT_HANDOFF_RESERVE_NODES,
        help=(
            "reserve the final node slots for join/synthesis handoffs or "
            "explicit continuations"
        ),
    )
    parser.add_argument(
        "--node-wall-time-ms",
        type=_positive_int,
        default=DEFAULT_NODE_WALL_TIME_MS,
        help="per-node wall-time allocation in milliseconds",
    )
    parser.add_argument(
        "--node-tool-calls",
        type=_positive_int,
        default=DEFAULT_NODE_TOOL_CALLS,
        help="per-node tool-call allocation",
    )
    parser.add_argument("--research-network", choices=("open", "disabled"), default="open",
                        help="research command/search policy; model transport remains available")
    parser.add_argument(
        "--node-search-events",
        type=_positive_int,
        default=DEFAULT_NODE_SEARCH_EVENTS,
        help="per-node hosted-search/network-event allocation",
    )
    parser.add_argument(
        "--node-output-bytes",
        type=_positive_int,
        default=DEFAULT_NODE_OUTPUT_BYTES,
        help="per-node output allocation in bytes",
    )
    parser.add_argument("--large-evidence-file-bytes", type=_nonnegative_int, default=0,
                        help="opt-in local work/evidence retention, max512MiB/file; requires total limit")
    parser.add_argument("--large-evidence-total-bytes", type=_nonnegative_int, default=0,
                        help="opt-in local evidence bytes/attempt, max2GiB; 0 disables, not network uploads")
    parser.add_argument(
        "--node-memory-high-bytes",
        type=_positive_int,
        default=ADAPTIVE_CODEX_MEMORY_HIGH_BYTES,
        help="Linux per-node cgroup MemoryHigh; unused on macOS",
    )
    parser.add_argument(
        "--node-memory-bytes",
        type=_positive_int,
        default=ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES,
        help="per-node memory ceiling: Linux cgroup MemoryMax, macOS sampled descendant RSS",
    )
    parser.add_argument(
        "--node-swap-bytes",
        type=_nonnegative_int,
        default=ADAPTIVE_CODEX_MAX_SWAP_BYTES,
        help="Linux per-node cgroup MemorySwapMax; macOS has no per-node swap limit",
    )
    parser.add_argument(
        "--node-processes",
        type=_positive_int,
        default=ADAPTIVE_CODEX_MAX_PROCESSES,
        help="Linux cgroup TasksMax or macOS sampled descendant process count",
    )
    parser.add_argument("--node-tool-threads", type=_positive_int,
                        help="per-tool thread default (1..256); otherwise CPU affinity / active workers")
    parser.add_argument(
        "--host-memory-reserve-bytes",
        type=_positive_int,
        default=DEFAULT_HOST_MEMORY_RESERVE_BYTES,
        help="RAM kept outside all admitted Codex scopes for the host and coordinator",
    )
    parser.add_argument(
        "--systemd-slice",
        type=validate_systemd_slice_name,
        help="Linux parent slice for all Codex scopes; configure its shared limits externally",
    )
    parser.add_argument(
        "--run-wall-time-ms",
        type=_positive_int,
        default=DEFAULT_RUN_WALL_TIME_MS,
        help=(
            "fresh-run campaign window in milliseconds; resume never "
            "extends the retained deadline"
        ),
    )
    parser.add_argument("--ui-port", type=int, default=8765)
    parser.add_argument("--deadline-unix-ms", type=_positive_int,
                        help="absolute outer deadline; may shorten, never extend the run window")
    parser.add_argument("--synthesis-reserve-ms", type=_nonnegative_int,
                        help="reserved handoff/synthesis window; default auto, 0 disables")
    parser.add_argument("--allow-codex-credits", action="store_true",
                        help="explicitly allow confirmed available Codex credits to bridge included usage limits")
    parser.add_argument("--codex", type=Path)
    parser.add_argument("--codex-home", type=Path)
    parser.add_argument("--codex-auth-pool", type=Path,
                        help="private directory of independently logged-in slot directories; one per concurrent worker")
    parser.add_argument("--claude", type=Path, help="native Claude Code executable for claude-* model profiles")
    parser.add_argument("--claude-auth-pool", type=Path,
                        help="private directory of independently signed-in Claude slot directories; one per concurrent worker")
    parser.add_argument("--claude-home", type=Path,
                        help="Claude Code configuration directory holding the sign-in "
                             "(.credentials.json) or a runner-owned credentials.json; "
                             "default $CLAUDE_CONFIG_DIR or ~/.claude")
    parser.add_argument("--claude-live-preflight", action="store_true",
                        help="macOS: qualify the Claude command sandbox with one bounded real model call")
    parser.add_argument("--model-gateway-url")
    parser.add_argument("--model-profile", choices=tuple(ADAPTIVE_MODEL_PROFILES),
                        default=ADAPTIVE_DEFAULT_MODEL_PROFILE,
                        help="explicit model/reasoning pair; bound into campaign identity")
    parser.add_argument("--bubblewrap", type=Path)
    parser.add_argument("--python", type=Path)
    parser.add_argument("--shell", type=Path)
    parser.add_argument("--lean", type=Path)
    parser.add_argument("--cadical", type=Path)
    parser.add_argument("--worker-platform", choices=("auto", "linux", "darwin-arm64", "darwin-x86_64"),
                        default="auto", help="local campaign backend; auto selects native macOS on a Mac")
    parser.add_argument(
        "--linux-profile",
        choices=("linux-x86_64", "linux-arm64"),
        default="linux-x86_64",
        help="native adaptive worker architecture; ARM64 requires explicit selection",
    )
    parser.add_argument(
        "--preflight-only",
        action="store_true",
        help="validate native tools, containment, and nested compiler/Lean probes without starting a campaign",
    )
    parser.add_argument(
        "--runtime-root",
        action="append",
        default=[],
        type=Path,
        help="additional exact read-only outer bubblewrap path",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        run_root = args.run_root.expanduser().resolve()
        problem = None if args.problem is None else args.problem.expanduser().resolve(strict=True)
        config = AdaptiveLocalLaunchConfig(
            run_root=run_root,
            problem_path=problem,
            scratch_root=None if args.scratch_root is None else args.scratch_root.expanduser().absolute(),
            resume=args.resume,
            worker_count=args.workers,
            max_nodes=args.max_nodes,
            max_depth=args.max_depth,
            max_children_per_node=args.max_children,
            max_concurrent_nodes=args.max_concurrent,
            handoff_reserve_nodes=args.handoff_reserve_nodes,
            node_wall_time_ms=args.node_wall_time_ms,
            node_tool_calls=args.node_tool_calls,
            node_search_events=0 if args.research_network == "disabled" else args.node_search_events,
            research_network=args.research_network,
            research_mode=args.research_mode,
            node_output_bytes=args.node_output_bytes,
            run_wall_time_ms=args.run_wall_time_ms,
            deadline_unix_ms=args.deadline_unix_ms,
            synthesis_reserve_ms=args.synthesis_reserve_ms,
            allow_codex_credits=args.allow_codex_credits,
            checkpoint_interval_seconds=args.checkpoint_interval_seconds,
            checkpoint_max_storage_mib=args.checkpoint_max_storage_mib,
            ui_port=args.ui_port,
        )
        builder = default_live_component_builder(args)
        if args.preflight_only:
            from .adaptive_darwin import AdaptiveDarwinComponentBuilder
            codex_version = (
                {"codex_version": args.codex_version, "codex_version_qualified": args.codex_version_qualified}
                if hasattr(args, "codex_version") else {}
            )
            if type(builder) is AdaptiveDarwinComponentBuilder:
                print(canonical_json_bytes({**builder.preflight_report(), **codex_version}).decode("utf-8"))
                return 0
            print(canonical_json_bytes({
                **codex_version,
                "authority_effect": NO_AUTHORITY,
                "campaign_started": False,
                "compiler_runtime_digest": builder.standard_c_cxx_runtime.identity_digest,
                "linux_profile": args.linux_profile,
                "model_profile": args.model_profile,
                "model_client": adaptive_model_profile_fields(args.model_profile)[0],
                "model": adaptive_model_profile_fields(args.model_profile)[1],
                "reasoning_effort": adaptive_model_profile_fields(args.model_profile)[2],
                "runtime_identities": [
                    {"profile": profile, "payload_digest": digest}
                    for profile, digest in builder.runtime_identities
                ],
                "schema_version": SCHEMA_VERSION,
                "type": "proofgraph.research.adaptive-linux-preflight/1",
            }).decode("utf-8"))
            return 0
        runtime = open_adaptive_local_runtime(config, builder)

        def ready(opened: AdaptiveLocalRuntime) -> None:
            print(f"Adaptive exploration: {opened.manifest.exploration_digest}")
            print(f"UI: {opened.ui_url}")
            print("Operator principal: adaptive-local-operator")
            print(f"Operator bearer file: {opened.paths.operator_secret}")
            print(
                "Ctrl-C stops new claims and waits for active finite nodes; "
                "rerun with --resume to continue."
            )

        result = runtime.run(ready=ready)
        print(
            f"{result.status}: {result.terminal_nodes}/"
            f"{result.materialized_nodes} nodes terminal"
        )
        return 0 if result.status in {"settled", "interrupted", "finalized"} else 2
    except (AdaptiveLocalLaunchError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "ADAPTIVE_LOCAL_LAUNCH_PROFILE",
    "ADAPTIVE_LOCAL_LIVE_COMPONENT_PROFILE",
    "ADAPTIVE_LOCAL_STATUS_PROFILE",
    "AdaptiveLocalComponentBuilder",
    "AdaptiveLocalComponentContext",
    "AdaptiveLocalComponents",
    "AdaptiveLocalLaunchConfig",
    "AdaptiveLocalLaunchError",
    "AdaptiveLocalLiveComponentBuilder",
    "AdaptiveLocalPaths",
    "AdaptiveLocalRunManifest",
    "AdaptiveLocalRunResult",
    "AdaptiveLocalRuntime",
    "default_live_component_builder",
    "main",
    "open_adaptive_local_runtime",
]
