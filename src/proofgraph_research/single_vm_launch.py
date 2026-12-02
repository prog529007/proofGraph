"""Pinned operator-owned deployment foundation for the eight-vCPU POC VM.

This module closes the gap between the deployment-neutral static-fleet
protocol and one concrete machine.  It deliberately describes *one* topology:

* a run below ``/root/proofgraph-runs``;
* four pre-enrolled worker process slots;
* one mTLS coordinator on ``127.0.0.1:8443``;
* one research UI on ``127.0.0.1:8787``; and
* an eight-CPU affinity plan with one CPU left to the host.

The theorem adapter remains responsible for creating the journal, publishing
work, and constructing worker executors.  This is not a service manager or a
general deployment platform.  It prepares exact paths and credentials,
performs a fail-closed host preflight, emits a canonical secret-free launch
manifest plus :class:`~proofgraph_research.distributed_static.StaticDistributedTopology`,
and delegates transport construction to the reviewed static-runtime APIs.

Model-command networking and hosted web search are intentionally enabled.  A
ProofGraph discovery worker is a research worker, not an offline toy solver.
The target executor remains the enforcement boundary for its per-attempt tool,
network-request, output, and wall-time budgets.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest

from .distributed_activity import DistributedActivityRecorder
from .distributed_backends import DistributedLeaseBrokerBackend, DistributedObjectService
from .distributed_control import (
    CONTROL_SCOPES,
    DistributedControlOperator,
    DistributedControlOperatorCredential,
    ExperimentalDistributedControlPlane,
)
from .distributed_runtime import CoordinatorFence
from .distributed_static import (
    StaticCoordinatorEndpoint,
    StaticDistributedTopology,
    StaticWorkerEnrollment,
)
from .distributed_static_runtime import (
    build_static_worker_client,
    create_static_coordinator_server,
)


PINNED_SINGLE_VM_LAUNCH_PROFILE: Final[str] = (
    "proofgraph.research/pinned-single-vm-launch/1"
)
PINNED_SINGLE_VM_SECRETS_PROFILE: Final[str] = (
    "proofgraph.research/pinned-single-vm-secrets/1"
)
PINNED_SINGLE_VM_HOST_PROFILE: Final[str] = "hetzner-8vcpu-proofgraph-poc/1"
PINNED_SINGLE_VM_AUTH_MODE: Final[str] = "external-owner-only-auth-file"
PINNED_SINGLE_VM_NETWORK_POLICY: Final[dict[str, str]] = {
    "coordinator_transport": "loopback-mtls",
    "hosted_web_search": "live",
    "model_command_network": "enabled-unrestricted",
    "model_provider_access": "required",
    "policy_enforcement": "target-executor-boundary",
}

PINNED_RUNS_ROOT: Final[Path] = Path("/root/proofgraph-runs")
PINNED_REPOSITORY_ROOT: Final[Path] = Path("/root/proofgraph")
PINNED_CODEX_AUTH_FILE: Final[Path] = (
    PINNED_RUNS_ROOT / "codex-auth-only-20260828-v2" / "auth.json"
)
PINNED_COORDINATOR_HOST: Final[str] = "127.0.0.1"
PINNED_COORDINATOR_PORT: Final[int] = 8443
PINNED_UI_HOST: Final[str] = "127.0.0.1"
PINNED_UI_PORT: Final[int] = 8787
PINNED_CPU_COUNT: Final[int] = 8
PINNED_WORKER_COUNT: Final[int] = 4
PINNED_MIN_AVAILABLE_MEMORY_BYTES: Final[int] = 16 * 1024**3
PINNED_MIN_FREE_DISK_BYTES: Final[int] = 40 * 1024**3
PINNED_REQUIRED_BINARIES: Final[tuple[str, ...]] = (
    "bwrap",
    "cadical",
    "codex",
    "git",
    "lake",
    "lean",
    "openssl",
)
PINNED_OPERATOR_SCOPES: Final[tuple[str, ...]] = (
    "campaigns.pause",
    "campaigns.prioritize",
    "campaigns.resume",
    "workers.drain",
    "workers.join",
)
PINNED_OPERATOR_PRINCIPAL_ID: Final[str] = "proofgraph-operator"
PINNED_COORDINATOR_ID: Final[str] = "proofgraph-coordinator"
PINNED_CPU_ROLE_BINDINGS: Final[tuple[tuple[str, tuple[int, ...]], ...]] = (
    ("coordinator", (4, 5)),
    ("reserve", (7,)),
    ("ui", (6,)),
    ("worker-000", (0,)),
    ("worker-001", (1,)),
    ("worker-002", (2,)),
    ("worker-003", (3,)),
)

MAX_PINNED_SINGLE_VM_MANIFEST_BYTES: Final[int] = 1024 * 1024
MAX_PINNED_SINGLE_VM_SECRETS_BYTES: Final[int] = 64 * 1024
MAX_PINNED_SINGLE_VM_AUTH_BYTES: Final[int] = 4 * 1024 * 1024
_RUN_ID = re.compile(r"\A[a-z0-9][a-z0-9-]{0,62}\Z")
_TOKEN = re.compile(r"\A[A-Za-z0-9_.~+-]{32,256}\Z")
_BINARY = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,62}\Z")


class PinnedSingleVMLaunchError(RuntimeError):
    """The pinned launch is ambiguous, cross-wired, or unsafe to start."""


class PinnedSingleVMPreflightError(PinnedSingleVMLaunchError):
    """The current machine does not satisfy the frozen POC resource gate."""

    def __init__(self, issues: tuple[str, ...]) -> None:
        if type(issues) is not tuple or not issues:
            raise TypeError("preflight issues must be a nonempty tuple")
        self.issues = issues
        super().__init__("single-VM preflight failed: " + "; ".join(issues))


def _fail(message: str) -> None:
    raise PinnedSingleVMLaunchError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise PinnedSingleVMLaunchError(f"{label} is not a canonical digest") from exc


def _exact_dict(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        _fail(f"{label} has inexact fields")
    return value


def _canonical_object(payload: bytes, *, maximum: int, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        _fail(f"{label} is empty or exceeds its byte cap")
    try:
        raw = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise PinnedSingleVMLaunchError(f"{label} is not canonical JSON") from exc
    if type(raw) is not dict or canonical_json_bytes(raw) != payload:
        _fail(f"{label} is not canonical JSON")
    return raw


def _absolute_path(value: object, label: str) -> Path:
    if type(value) is not str:
        _fail(f"{label} is not an absolute canonical path")
    path = Path(value)
    if not path.is_absolute() or path.as_posix() != value or ".." in path.parts:
        _fail(f"{label} is not an absolute canonical path")
    return path


def _paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _route_inventory(value: object) -> tuple[tuple[str, str], ...]:
    if type(value) is not tuple or not value:
        _fail("single-VM route inventory is empty")
    routes: list[tuple[str, str]] = []
    for item in value:
        if type(item) is not tuple or len(item) != 2:
            _fail("single-VM route has another shape")
        routes.append(
            (
                _digest(item[0], "route worker identity"),
                _digest(item[1], "route checker identity"),
            )
        )
    result = tuple(routes)
    if result != tuple(sorted(set(result))):
        _fail("single-VM routes must be sorted and unique")
    return result


def _campaigns(value: object) -> tuple[str, ...]:
    if type(value) is not tuple or not 1 <= len(value) <= 32:
        _fail("single-VM campaign inventory is empty or unbounded")
    result = tuple(_digest(item, "campaign") for item in value)
    if result != tuple(sorted(set(result))):
        _fail("single-VM campaigns must be sorted and unique")
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMBudgets:
    """One measured, bounded budget envelope for the first theorem campaign."""

    lease_duration_ns: int = 180_000_000_000
    heartbeat_interval_ms: int = 15_000
    worker_poll_interval_ms: int = 250
    coordinator_poll_interval_ms: int = 100
    client_timeout_ms: int = 30_000
    maximum_deliveries: int = 3
    maximum_campaign_wall_time_ms: int = 7 * 24 * 60 * 60 * 1000
    maximum_attempt_wall_time_ms: int = 45 * 60 * 1000
    maximum_model_tool_calls_per_attempt: int = 64
    maximum_model_network_requests_per_attempt: int = 64
    maximum_attempt_output_bytes: int = 64 * 1024 * 1024

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "client_timeout_ms",
            "coordinator_poll_interval_ms",
            "heartbeat_interval_ms",
            "lease_duration_ns",
            "maximum_attempt_output_bytes",
            "maximum_attempt_wall_time_ms",
            "maximum_campaign_wall_time_ms",
            "maximum_deliveries",
            "maximum_model_network_requests_per_attempt",
            "maximum_model_tool_calls_per_attempt",
            "worker_poll_interval_ms",
        }
    )

    def __post_init__(self) -> None:
        observed = (
            self.lease_duration_ns,
            self.heartbeat_interval_ms,
            self.worker_poll_interval_ms,
            self.coordinator_poll_interval_ms,
            self.client_timeout_ms,
            self.maximum_deliveries,
            self.maximum_campaign_wall_time_ms,
            self.maximum_attempt_wall_time_ms,
            self.maximum_model_tool_calls_per_attempt,
            self.maximum_model_network_requests_per_attempt,
            self.maximum_attempt_output_bytes,
        )
        expected = (
            180_000_000_000,
            15_000,
            250,
            100,
            30_000,
            3,
            7 * 24 * 60 * 60 * 1000,
            45 * 60 * 1000,
            64,
            64,
            64 * 1024 * 1024,
        )
        if observed != expected:
            _fail("single-VM theorem budget constants changed")
        if self.heartbeat_interval_ms * 1_000_000 >= self.lease_duration_ns:
            _fail("single-VM heartbeat does not fit inside its lease")

    def to_dict(self) -> dict[str, int]:
        # Avoid calling __post_init__ here: constructing the exact default has
        # already validated the constants, and doing so would recurse.
        return {
            "client_timeout_ms": self.client_timeout_ms,
            "coordinator_poll_interval_ms": self.coordinator_poll_interval_ms,
            "heartbeat_interval_ms": self.heartbeat_interval_ms,
            "lease_duration_ns": self.lease_duration_ns,
            "maximum_attempt_output_bytes": self.maximum_attempt_output_bytes,
            "maximum_attempt_wall_time_ms": self.maximum_attempt_wall_time_ms,
            "maximum_campaign_wall_time_ms": self.maximum_campaign_wall_time_ms,
            "maximum_deliveries": self.maximum_deliveries,
            "maximum_model_network_requests_per_attempt": (
                self.maximum_model_network_requests_per_attempt
            ),
            "maximum_model_tool_calls_per_attempt": (
                self.maximum_model_tool_calls_per_attempt
            ),
            "worker_poll_interval_ms": self.worker_poll_interval_ms,
        }

    @classmethod
    def from_dict(cls, value: object) -> "PinnedSingleVMBudgets":
        raw = _exact_dict(value, cls._FIELDS, "single-VM budgets")
        try:
            return cls(**raw)
        except TypeError as exc:
            raise PinnedSingleVMLaunchError("single-VM budgets are malformed") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMPathLayout:
    """Exact authority, broker, UI, worker, and credential paths for one run."""

    run_id: str

    def __post_init__(self) -> None:
        if type(self.run_id) is not str or _RUN_ID.fullmatch(self.run_id) is None:
            _fail("single-VM run ID is not a bounded slug")
        roots = (
            self.authority_root,
            self.coordinator_root,
            self.workers_root,
            self.ui_root,
            self.secrets_root,
        )
        if any(
            _paths_overlap(first, second)
            for index, first in enumerate(roots)
            for second in roots[index + 1 :]
        ):
            _fail("single-VM mutable authority roots overlap")
        if _paths_overlap(self.run_root, PINNED_REPOSITORY_ROOT) or _paths_overlap(
            self.run_root, PINNED_CODEX_AUTH_FILE
        ):
            _fail("single-VM run root overlaps repository or model credentials")

    @property
    def run_root(self) -> Path:
        return PINNED_RUNS_ROOT / self.run_id

    @property
    def authority_root(self) -> Path:
        return self.run_root / "authority"

    @property
    def authority_ledger_path(self) -> Path:
        return self.authority_root / "research-ledger.sqlite3"

    @property
    def authority_store_root(self) -> Path:
        return self.authority_root / "objects"

    @property
    def observation_index_path(self) -> Path:
        return self.authority_root / "observer.sqlite3"

    @property
    def runtime_activity_path(self) -> Path:
        return self.authority_root / "runtime-activity.json"

    @property
    def coordinator_root(self) -> Path:
        return self.run_root / "coordinator"

    @property
    def broker_database_path(self) -> Path:
        return self.coordinator_root / "broker.sqlite3"

    @property
    def control_database_path(self) -> Path:
        # Durable worker/campaign control and broker claims intentionally share
        # one SQLite transaction boundary.  This is identity, not an accidental
        # overlap: a separate path would reintroduce a claim/admission race.
        return self.broker_database_path

    @property
    def distributed_activity_path(self) -> Path:
        return self.coordinator_root / "distributed-activity.sqlite3"

    @property
    def fence_root(self) -> Path:
        return self.coordinator_root / "fence"

    @property
    def workers_root(self) -> Path:
        return self.run_root / "workers"

    def worker_root(self, slot: int) -> Path:
        _worker_slot(slot)
        return self.workers_root / f"worker-{slot:03d}"

    def worker_cache_root(self, slot: int) -> Path:
        return self.worker_root(slot) / "cache"

    def worker_spool_root(self, slot: int) -> Path:
        return self.worker_root(slot) / "spool"

    def worker_activity_path(self, slot: int) -> Path:
        return self.worker_root(slot) / "runtime-activity.json"

    @property
    def ui_root(self) -> Path:
        return self.run_root / "ui"

    @property
    def secrets_root(self) -> Path:
        return self.run_root / "secrets"

    @property
    def tls_root(self) -> Path:
        return self.secrets_root / "mtls"

    @property
    def ca_certificate_path(self) -> Path:
        return self.tls_root / "ca.pem"

    @property
    def ca_private_key_path(self) -> Path:
        return self.tls_root / "ca.key"

    @property
    def server_certificate_path(self) -> Path:
        return self.tls_root / "server.pem"

    @property
    def server_private_key_path(self) -> Path:
        return self.tls_root / "server.key"

    def worker_certificate_path(self, slot: int) -> Path:
        _worker_slot(slot)
        return self.tls_root / f"worker-{slot:03d}.pem"

    def worker_private_key_path(self, slot: int) -> Path:
        _worker_slot(slot)
        return self.tls_root / f"worker-{slot:03d}.key"

    @property
    def launch_manifest_path(self) -> Path:
        return self.run_root / "launch-manifest.json"

    @property
    def topology_path(self) -> Path:
        return self.run_root / "topology.json"

    @property
    def runtime_secrets_path(self) -> Path:
        return self.secrets_root / "runtime-secrets.json"

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "authority": {
                "ledger_path": self.authority_ledger_path.as_posix(),
                "observation_index_path": self.observation_index_path.as_posix(),
                "object_store_root": self.authority_store_root.as_posix(),
                "root": self.authority_root.as_posix(),
                "runtime_activity_path": self.runtime_activity_path.as_posix(),
            },
            "codex_auth_file": PINNED_CODEX_AUTH_FILE.as_posix(),
            "coordinator": {
                "broker_database_path": self.broker_database_path.as_posix(),
                "control_database_path": self.control_database_path.as_posix(),
                "distributed_activity_path": self.distributed_activity_path.as_posix(),
                "fence_root": self.fence_root.as_posix(),
                "root": self.coordinator_root.as_posix(),
            },
            "launch_manifest_path": self.launch_manifest_path.as_posix(),
            "repository_root": PINNED_REPOSITORY_ROOT.as_posix(),
            "run_root": self.run_root.as_posix(),
            "runtime_secrets_path": self.runtime_secrets_path.as_posix(),
            "tls": {
                "ca_certificate_path": self.ca_certificate_path.as_posix(),
                "ca_private_key_path": self.ca_private_key_path.as_posix(),
                "root": self.tls_root.as_posix(),
                "server_certificate_path": self.server_certificate_path.as_posix(),
                "server_private_key_path": self.server_private_key_path.as_posix(),
            },
            "topology_path": self.topology_path.as_posix(),
            "ui_root": self.ui_root.as_posix(),
            "workers": [
                {
                    "activity_path": self.worker_activity_path(slot).as_posix(),
                    "cache_root": self.worker_cache_root(slot).as_posix(),
                    "certificate_path": self.worker_certificate_path(slot).as_posix(),
                    "private_key_path": self.worker_private_key_path(slot).as_posix(),
                    "principal_id": worker_principal_id(slot),
                    "root": self.worker_root(slot).as_posix(),
                    "slot": slot,
                    "spool_root": self.worker_spool_root(slot).as_posix(),
                }
                for slot in range(PINNED_WORKER_COUNT)
            ],
        }

    @classmethod
    def from_dict(cls, value: object, *, run_id: str) -> "PinnedSingleVMPathLayout":
        result = cls(run_id=run_id)
        if value != result.to_dict():
            _fail("single-VM paths differ from the pinned operator layout")
        return result


def _worker_slot(slot: object) -> int:
    if type(slot) is not int or not 0 <= slot < PINNED_WORKER_COUNT:
        _fail("single-VM worker slot is outside the frozen fleet")
    return slot


def worker_principal_id(slot: int) -> str:
    return f"proofgraph-worker-{_worker_slot(slot):03d}"


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMLaunchRequest:
    """Target-supplied identities needed to provision the fixed machine."""

    run_id: str
    coordinator_identity_digest: str
    bootstrap_manifest_digest: str
    campaign_digests: tuple[str, ...]
    route_inventory: tuple[tuple[str, str], ...]
    worker_route_assignments: tuple[tuple[tuple[str, str], ...], ...]

    def __post_init__(self) -> None:
        PinnedSingleVMPathLayout(run_id=self.run_id)
        _digest(self.coordinator_identity_digest, "coordinator identity")
        _digest(self.bootstrap_manifest_digest, "worker bootstrap manifest")
        campaigns = _campaigns(self.campaign_digests)
        routes = _route_inventory(self.route_inventory)
        del campaigns
        if (
            type(self.worker_route_assignments) is not tuple
            or len(self.worker_route_assignments) != PINNED_WORKER_COUNT
        ):
            _fail("single-VM route assignments do not cover four worker slots")
        assignments = tuple(
            _route_inventory(assignment) for assignment in self.worker_route_assignments
        )
        if any(not set(assignment).issubset(routes) for assignment in assignments):
            _fail("single-VM worker assignment contains an undeclared route")
        if set().union(*(set(item) for item in assignments)) != set(routes):
            _fail("single-VM route inventory is not covered by the worker fleet")

    @classmethod
    def uniform_routes(
        cls,
        *,
        run_id: str,
        coordinator_identity_digest: str,
        bootstrap_manifest_digest: str,
        campaign_digests: tuple[str, ...],
        route_inventory: tuple[tuple[str, str], ...],
    ) -> "PinnedSingleVMLaunchRequest":
        routes = _route_inventory(route_inventory)
        return cls(
            run_id=run_id,
            coordinator_identity_digest=coordinator_identity_digest,
            bootstrap_manifest_digest=bootstrap_manifest_digest,
            campaign_digests=campaign_digests,
            route_inventory=routes,
            worker_route_assignments=tuple(
                routes for _slot in range(PINNED_WORKER_COUNT)
            ),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMPreflightReport:
    """Secret-free measured evidence that one host passed the launch gate."""

    cpu_count: int
    allowed_cpu_ids: tuple[int, ...]
    available_memory_bytes: int
    free_disk_bytes: int
    binary_bindings: tuple[tuple[str, str], ...]
    coordinator_port_available: bool
    ui_port_available: bool

    def __post_init__(self) -> None:
        if self.cpu_count != PINNED_CPU_COUNT:
            _fail("preflight report records another CPU count")
        if self.allowed_cpu_ids != tuple(range(PINNED_CPU_COUNT)):
            _fail("preflight report records another CPU affinity set")
        if self.available_memory_bytes < PINNED_MIN_AVAILABLE_MEMORY_BYTES:
            _fail("preflight report records insufficient available memory")
        if self.free_disk_bytes < PINNED_MIN_FREE_DISK_BYTES:
            _fail("preflight report records insufficient free disk")
        names = tuple(name for name, _path in self.binary_bindings)
        if names != PINNED_REQUIRED_BINARIES:
            _fail("preflight report binary inventory changed")
        for name, path in self.binary_bindings:
            if _BINARY.fullmatch(name) is None:
                _fail("preflight report contains an invalid binary name")
            _absolute_path(path, "preflight binary path")
        if self.coordinator_port_available is not True or self.ui_port_available is not True:
            _fail("preflight report records an occupied service port")


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMLaunchManifest:
    """Canonical secret-free identity of the complete single-machine launch."""

    run_id: str
    topology_digest: str
    coordinator_identity_digest: str
    bootstrap_manifest_digest: str
    campaign_digests: tuple[str, ...]
    route_inventory: tuple[tuple[str, str], ...]
    worker_route_assignments: tuple[tuple[tuple[str, str], ...], ...]
    binary_bindings: tuple[tuple[str, str], ...]
    paths: PinnedSingleVMPathLayout
    budgets: PinnedSingleVMBudgets = PinnedSingleVMBudgets()
    profile: str = PINNED_SINGLE_VM_LAUNCH_PROFILE
    host_profile: str = PINNED_SINGLE_VM_HOST_PROFILE
    authority_effect: str = "none"
    auth_mode: str = PINNED_SINGLE_VM_AUTH_MODE

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "auth_mode",
            "authority_effect",
            "binary_bindings",
            "bootstrap_manifest_digest",
            "budgets",
            "campaign_digests",
            "coordinator",
            "coordinator_identity_digest",
            "cpu_role_bindings",
            "host_profile",
            "model_network_policy",
            "operator",
            "paths",
            "profile",
            "resource_floors",
            "route_inventory",
            "run_id",
            "topology_digest",
            "ui",
            "worker_count",
            "worker_route_assignments",
        }
    )

    def __post_init__(self) -> None:
        request = PinnedSingleVMLaunchRequest(
            run_id=self.run_id,
            coordinator_identity_digest=self.coordinator_identity_digest,
            bootstrap_manifest_digest=self.bootstrap_manifest_digest,
            campaign_digests=self.campaign_digests,
            route_inventory=self.route_inventory,
            worker_route_assignments=self.worker_route_assignments,
        )
        del request
        _digest(self.topology_digest, "static topology")
        if type(self.paths) is not PinnedSingleVMPathLayout or self.paths.run_id != self.run_id:
            _fail("single-VM manifest paths do not belong to the run")
        self.paths.__post_init__()
        if type(self.budgets) is not PinnedSingleVMBudgets:
            _fail("single-VM manifest has another budget type")
        self.budgets.__post_init__()
        names = tuple(name for name, _path in self.binary_bindings)
        if names != PINNED_REQUIRED_BINARIES:
            _fail("single-VM manifest required binary inventory changed")
        for name, path in self.binary_bindings:
            if _BINARY.fullmatch(name) is None:
                _fail("single-VM manifest binary name is invalid")
            _absolute_path(path, "single-VM binary path")
        if (
            self.profile != PINNED_SINGLE_VM_LAUNCH_PROFILE
            or self.host_profile != PINNED_SINGLE_VM_HOST_PROFILE
            or self.authority_effect != "none"
            or self.auth_mode != PINNED_SINGLE_VM_AUTH_MODE
        ):
            _fail("single-VM manifest operational constants changed")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "auth_mode": self.auth_mode,
            "authority_effect": self.authority_effect,
            "binary_bindings": [
                {"name": name, "resolved_path": path}
                for name, path in self.binary_bindings
            ],
            "bootstrap_manifest_digest": self.bootstrap_manifest_digest,
            "budgets": self.budgets.to_dict(),
            "campaign_digests": list(self.campaign_digests),
            "coordinator": {
                "host": PINNED_COORDINATOR_HOST,
                "port": PINNED_COORDINATOR_PORT,
                "transport": "https-mtls",
            },
            "coordinator_identity_digest": self.coordinator_identity_digest,
            "cpu_role_bindings": [
                {"cpu_ids": list(cpu_ids), "role": role}
                for role, cpu_ids in PINNED_CPU_ROLE_BINDINGS
            ],
            "host_profile": self.host_profile,
            "model_network_policy": PINNED_SINGLE_VM_NETWORK_POLICY,
            "operator": {
                "principal_id": PINNED_OPERATOR_PRINCIPAL_ID,
                "scopes": list(PINNED_OPERATOR_SCOPES),
            },
            "paths": self.paths.to_dict(),
            "profile": self.profile,
            "resource_floors": {
                "available_memory_bytes": PINNED_MIN_AVAILABLE_MEMORY_BYTES,
                "free_disk_bytes": PINNED_MIN_FREE_DISK_BYTES,
                "logical_cpu_count": PINNED_CPU_COUNT,
            },
            "route_inventory": [
                {
                    "checker_identity_digest": checker,
                    "worker_identity_digest": worker,
                }
                for worker, checker in self.route_inventory
            ],
            "run_id": self.run_id,
            "topology_digest": self.topology_digest,
            "ui": {
                "host": PINNED_UI_HOST,
                "port": PINNED_UI_PORT,
                "transport": "http-loopback",
            },
            "worker_count": PINNED_WORKER_COUNT,
            "worker_route_assignments": [
                {
                    "principal_id": worker_principal_id(slot),
                    "routes": [
                        {
                            "checker_identity_digest": checker,
                            "worker_identity_digest": worker,
                        }
                        for worker, checker in assignment
                    ],
                    "slot": slot,
                }
                for slot, assignment in enumerate(self.worker_route_assignments)
            ],
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_PINNED_SINGLE_VM_MANIFEST_BYTES:
            _fail("single-VM launch manifest exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "PinnedSingleVMLaunchManifest":
        raw = _exact_dict(
            _canonical_object(
                payload,
                maximum=MAX_PINNED_SINGLE_VM_MANIFEST_BYTES,
                label="single-VM launch manifest",
            ),
            cls._FIELDS,
            "single-VM launch manifest",
        )
        run_id = raw["run_id"]
        if type(run_id) is not str:
            _fail("single-VM manifest run ID is malformed")
        _require_literal_sections(raw)
        routes = _routes_from_wire(raw["route_inventory"], "route inventory")
        assignments_raw = raw["worker_route_assignments"]
        if type(assignments_raw) is not list or len(assignments_raw) != PINNED_WORKER_COUNT:
            _fail("single-VM worker route assignments are malformed")
        assignments: list[tuple[tuple[str, str], ...]] = []
        for slot, item in enumerate(assignments_raw):
            entry = _exact_dict(
                item,
                frozenset({"principal_id", "routes", "slot"}),
                "single-VM worker route assignment",
            )
            if entry["slot"] != slot or entry["principal_id"] != worker_principal_id(slot):
                _fail("single-VM worker route assignment changed slots")
            assignments.append(
                _routes_from_wire(entry["routes"], "worker route assignment")
            )
        binaries_raw = raw["binary_bindings"]
        if type(binaries_raw) is not list:
            _fail("single-VM binary bindings are malformed")
        binaries: list[tuple[str, str]] = []
        for item in binaries_raw:
            entry = _exact_dict(
                item,
                frozenset({"name", "resolved_path"}),
                "single-VM binary binding",
            )
            if type(entry["name"]) is not str or type(entry["resolved_path"]) is not str:
                _fail("single-VM binary binding is malformed")
            binaries.append((entry["name"], entry["resolved_path"]))
        campaigns_raw = raw["campaign_digests"]
        if type(campaigns_raw) is not list:
            _fail("single-VM campaigns are malformed")
        result = cls(
            run_id=run_id,
            topology_digest=raw["topology_digest"],  # type: ignore[arg-type]
            coordinator_identity_digest=raw["coordinator_identity_digest"],  # type: ignore[arg-type]
            bootstrap_manifest_digest=raw["bootstrap_manifest_digest"],  # type: ignore[arg-type]
            campaign_digests=tuple(campaigns_raw),  # type: ignore[arg-type]
            route_inventory=routes,
            worker_route_assignments=tuple(assignments),
            binary_bindings=tuple(binaries),
            paths=PinnedSingleVMPathLayout.from_dict(raw["paths"], run_id=run_id),
            budgets=PinnedSingleVMBudgets.from_dict(raw["budgets"]),
            profile=raw["profile"],  # type: ignore[arg-type]
            host_profile=raw["host_profile"],  # type: ignore[arg-type]
            authority_effect=raw["authority_effect"],  # type: ignore[arg-type]
            auth_mode=raw["auth_mode"],  # type: ignore[arg-type]
        )
        if result.to_bytes() != payload:
            _fail("single-VM launch manifest canonical bytes changed")
        return result


def _require_literal_sections(raw: dict[str, Any]) -> None:
    expected = {
        "coordinator": {
            "host": PINNED_COORDINATOR_HOST,
            "port": PINNED_COORDINATOR_PORT,
            "transport": "https-mtls",
        },
        "cpu_role_bindings": [
            {"cpu_ids": list(cpu_ids), "role": role}
            for role, cpu_ids in PINNED_CPU_ROLE_BINDINGS
        ],
        "model_network_policy": PINNED_SINGLE_VM_NETWORK_POLICY,
        "operator": {
            "principal_id": PINNED_OPERATOR_PRINCIPAL_ID,
            "scopes": list(PINNED_OPERATOR_SCOPES),
        },
        "resource_floors": {
            "available_memory_bytes": PINNED_MIN_AVAILABLE_MEMORY_BYTES,
            "free_disk_bytes": PINNED_MIN_FREE_DISK_BYTES,
            "logical_cpu_count": PINNED_CPU_COUNT,
        },
        "ui": {
            "host": PINNED_UI_HOST,
            "port": PINNED_UI_PORT,
            "transport": "http-loopback",
        },
        "worker_count": PINNED_WORKER_COUNT,
    }
    for key, value in expected.items():
        if raw[key] != value:
            _fail(f"single-VM manifest {key} differs from its pinned value")


def _routes_from_wire(value: object, label: str) -> tuple[tuple[str, str], ...]:
    if type(value) is not list:
        _fail(f"single-VM {label} is malformed")
    result: list[tuple[str, str]] = []
    for item in value:
        raw = _exact_dict(
            item,
            frozenset({"checker_identity_digest", "worker_identity_digest"}),
            f"single-VM {label} route",
        )
        result.append(
            (
                raw["worker_identity_digest"],  # type: ignore[arg-type]
                raw["checker_identity_digest"],  # type: ignore[arg-type]
            )
        )
    return _route_inventory(tuple(result))


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMRuntimeSecrets:
    """Process credentials retained only in one owner-readable local file."""

    operator_bearer_token: str
    worker_bearer_tokens: tuple[tuple[str, str], ...]
    profile: str = PINNED_SINGLE_VM_SECRETS_PROFILE

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"operator_bearer_token", "profile", "worker_bearer_tokens"}
    )

    def __post_init__(self) -> None:
        if self.profile != PINNED_SINGLE_VM_SECRETS_PROFILE:
            _fail("single-VM secrets profile changed")
        if type(self.operator_bearer_token) is not str or _TOKEN.fullmatch(
            self.operator_bearer_token
        ) is None:
            _fail("single-VM operator bearer token is invalid")
        expected_principals = tuple(
            worker_principal_id(slot) for slot in range(PINNED_WORKER_COUNT)
        )
        if (
            type(self.worker_bearer_tokens) is not tuple
            or tuple(principal for principal, _token in self.worker_bearer_tokens)
            != expected_principals
        ):
            _fail("single-VM worker secrets do not cover the frozen fleet")
        tokens = [self.operator_bearer_token]
        for principal, token in self.worker_bearer_tokens:
            if type(principal) is not str or type(token) is not str or _TOKEN.fullmatch(token) is None:
                _fail("single-VM worker bearer token is invalid")
            tokens.append(token)
        if len(set(tokens)) != len(tokens):
            _fail("single-VM bearer credentials are not unique")

    def to_bytes(self) -> bytes:
        self.__post_init__()
        payload = canonical_json_bytes(
            {
                "operator_bearer_token": self.operator_bearer_token,
                "profile": self.profile,
                "worker_bearer_tokens": [
                    {"bearer_token": token, "principal_id": principal}
                    for principal, token in self.worker_bearer_tokens
                ],
            }
        )
        if len(payload) > MAX_PINNED_SINGLE_VM_SECRETS_BYTES:
            _fail("single-VM runtime secrets exceed their byte cap")
        return payload

    @classmethod
    def generate(cls) -> "PinnedSingleVMRuntimeSecrets":
        return cls(
            operator_bearer_token=secrets.token_urlsafe(48),
            worker_bearer_tokens=tuple(
                (worker_principal_id(slot), secrets.token_urlsafe(48))
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "PinnedSingleVMRuntimeSecrets":
        raw = _exact_dict(
            _canonical_object(
                payload,
                maximum=MAX_PINNED_SINGLE_VM_SECRETS_BYTES,
                label="single-VM runtime secrets",
            ),
            cls._FIELDS,
            "single-VM runtime secrets",
        )
        entries = raw["worker_bearer_tokens"]
        if type(entries) is not list:
            _fail("single-VM worker secrets are malformed")
        tokens: list[tuple[str, str]] = []
        for item in entries:
            entry = _exact_dict(
                item,
                frozenset({"bearer_token", "principal_id"}),
                "single-VM worker secret",
            )
            if type(entry["principal_id"]) is not str or type(entry["bearer_token"]) is not str:
                _fail("single-VM worker secret is malformed")
            tokens.append((entry["principal_id"], entry["bearer_token"]))
        result = cls(
            operator_bearer_token=raw["operator_bearer_token"],  # type: ignore[arg-type]
            worker_bearer_tokens=tuple(tokens),
            profile=raw["profile"],  # type: ignore[arg-type]
        )
        if result.to_bytes() != payload:
            _fail("single-VM runtime secret bytes changed")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class PreparedPinnedSingleVMLaunch:
    """Validated local material ready for target-specific process construction."""

    manifest: PinnedSingleVMLaunchManifest
    topology: StaticDistributedTopology
    runtime_secrets: PinnedSingleVMRuntimeSecrets

    def __post_init__(self) -> None:
        if type(self.manifest) is not PinnedSingleVMLaunchManifest:
            _fail("prepared single-VM launch has another manifest type")
        if type(self.topology) is not StaticDistributedTopology:
            _fail("prepared single-VM launch has another topology type")
        if type(self.runtime_secrets) is not PinnedSingleVMRuntimeSecrets:
            _fail("prepared single-VM launch has another secret type")
        self.manifest.__post_init__()
        self.topology.__post_init__()
        self.runtime_secrets.__post_init__()
        if (
            self.manifest.topology_digest != self.topology.topology_digest
            or self.topology.coordinator.coordinator_identity_digest
            != self.manifest.coordinator_identity_digest
            or self.topology.campaign_digests != self.manifest.campaign_digests
            or self.topology.coordinator.base_url
            != f"https://{PINNED_COORDINATOR_HOST}:{PINNED_COORDINATOR_PORT}"
        ):
            _fail("prepared single-VM topology differs from its launch manifest")
        for slot, enrollment in enumerate(self.topology.workers):
            if (
                enrollment.principal_id != worker_principal_id(slot)
                or enrollment.bootstrap_manifest_digest
                != self.manifest.bootstrap_manifest_digest
                or enrollment.capabilities
                != self.manifest.worker_route_assignments[slot]
            ):
                _fail("prepared single-VM worker enrollment changed")

    @property
    def paths(self) -> PinnedSingleVMPathLayout:
        return self.manifest.paths

    def worker_client(self, slot: int, *, timeout_seconds: float | None = None):  # type: ignore[no-untyped-def]
        """Construct one pinned mTLS worker client through the static API."""

        index = _worker_slot(slot)
        principal = worker_principal_id(index)
        token = dict(self.runtime_secrets.worker_bearer_tokens)[principal]
        return build_static_worker_client(
            self.topology,
            principal_id=principal,
            bearer_token=token,
            bootstrap_manifest_digest=self.manifest.bootstrap_manifest_digest,
            server_ca_file=self.paths.ca_certificate_path,
            certificate_file=self.paths.worker_certificate_path(index),
            private_key_file=self.paths.worker_private_key_path(index),
            timeout_seconds=(
                self.manifest.budgets.client_timeout_ms / 1000
                if timeout_seconds is None
                else timeout_seconds
            ),
        )

    def coordinator_server(
        self,
        *,
        broker: DistributedLeaseBrokerBackend,
        fence: CoordinatorFence,
        object_service: DistributedObjectService | None,
        activity_recorder: DistributedActivityRecorder | None = None,
        control_plane: ExperimentalDistributedControlPlane | None = None,
    ):
        """Construct the one pinned mTLS coordinator through the static API."""

        return create_static_coordinator_server(
            self.topology,
            bind_host=PINNED_COORDINATOR_HOST,
            broker=broker,
            fence=fence,
            object_service=object_service,
            broker_backend_identity_digest=(
                self.topology.broker_backend_identity_digest
            ),
            object_service_identity_digest=(
                self.topology.object_service_identity_digest
            ),
            campaign_digests=self.topology.campaign_digests,
            bearer_tokens=self.runtime_secrets.worker_bearer_tokens,
            certificate_file=self.paths.server_certificate_path,
            private_key_file=self.paths.server_private_key_path,
            client_ca_file=self.paths.ca_certificate_path,
            activity_recorder=activity_recorder,
            control_plane=control_plane,
        )

    def durable_control_plane(
        self,
        *,
        fence: CoordinatorFence,
        busy_timeout_ms: int = 30_000,
    ) -> ExperimentalDistributedControlPlane:
        """Open restart-safe control on the broker's SQLite transaction boundary.

        The broker must be constructed against ``broker_database_path`` too.
        ``FencedBrokerService`` verifies that equality before serving claims.
        """

        operator = DistributedControlOperator(
            principal_id=PINNED_OPERATOR_PRINCIPAL_ID,
            scopes=tuple(sorted(CONTROL_SCOPES)),
        )
        return ExperimentalDistributedControlPlane(
            coordinator_id=self.topology.coordinator.coordinator_id,
            fence=fence,
            operator_credentials=(
                DistributedControlOperatorCredential(
                    operator,
                    self.runtime_secrets.operator_bearer_token,
                ),
            ),
            static_enrollments=self.topology.workers,
            static_worker_credentials=dict(
                self.runtime_secrets.worker_bearer_tokens
            ),
            campaign_digests=self.topology.campaign_digests,
            database_path=self.paths.broker_database_path,
            busy_timeout_ms=busy_timeout_ms,
        )

    def web_ui_kwargs(self, primary_campaign_digest: str) -> dict[str, object]:
        primary = _digest(primary_campaign_digest, "primary UI campaign")
        if primary not in self.manifest.campaign_digests:
            _fail("primary UI campaign is outside the frozen portfolio")
        return {
            "ledger_path": self.paths.authority_ledger_path,
            "store_path": self.paths.authority_store_root,
            "campaign_digest": primary,
            "portfolio_campaign_digests": self.manifest.campaign_digests,
            "observation_index_path": self.paths.observation_index_path,
            "runtime_activity_path": self.paths.runtime_activity_path,
            "distributed_state_path": self.paths.broker_database_path,
            "distributed_activity_path": self.paths.distributed_activity_path,
            "host": PINNED_UI_HOST,
            "port": PINNED_UI_PORT,
        }

    def web_ui_argv(self, primary_campaign_digest: str) -> tuple[str, ...]:
        values = self.web_ui_kwargs(primary_campaign_digest)
        primary = values["campaign_digest"]
        result = [
            sys.executable,
            "-m",
            "proofgraph_research.web_ui",
            "--ledger",
            self.paths.authority_ledger_path.as_posix(),
            "--store",
            self.paths.authority_store_root.as_posix(),
            "--campaign",
            str(primary),
        ]
        for campaign in self.manifest.campaign_digests:
            if campaign != primary:
                result.extend(("--portfolio-campaign", campaign))
        result.extend(
            (
                "--observation-index",
                self.paths.observation_index_path.as_posix(),
                "--runtime-activity",
                self.paths.runtime_activity_path.as_posix(),
                "--distributed-state",
                self.paths.broker_database_path.as_posix(),
                "--distributed-activity",
                self.paths.distributed_activity_path.as_posix(),
                "--host",
                PINNED_UI_HOST,
                "--port",
                str(PINNED_UI_PORT),
            )
        )
        return tuple(result)


def _available_memory_bytes() -> int:
    try:
        fields = Path("/proc/meminfo").read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError) as exc:
        raise PinnedSingleVMPreflightError(
            ("cannot read Linux MemAvailable",)
        ) from exc
    for line in fields:
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) == 3 and parts[2] == "kB" and parts[1].isdigit():
                return int(parts[1]) * 1024
    raise PinnedSingleVMPreflightError(("Linux MemAvailable is missing",))


def _strict_auth_file(path: Path) -> None:
    try:
        metadata = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise PinnedSingleVMPreflightError(("Codex auth file is unavailable",)) from exc
    if (
        path.is_symlink()
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or not 0 < metadata.st_size <= MAX_PINNED_SINGLE_VM_AUTH_BYTES
    ):
        raise PinnedSingleVMPreflightError(
            ("Codex auth file must be an owner-only non-symlink regular file",)
        )
    parent = path.parent
    try:
        parent_metadata = parent.stat(follow_symlinks=False)
    except OSError as exc:
        raise PinnedSingleVMPreflightError(("Codex auth directory is unavailable",)) from exc
    if (
        parent.is_symlink()
        or not stat.S_ISDIR(parent_metadata.st_mode)
        or parent_metadata.st_uid != os.geteuid()
        or stat.S_IMODE(parent_metadata.st_mode) != 0o700
    ):
        raise PinnedSingleVMPreflightError(
            ("Codex auth directory must be owner-only and non-symlink",)
        )


def _canonical_existing_directory(path: Path, label: str) -> None:
    try:
        metadata = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise PinnedSingleVMPreflightError((f"{label} is unavailable",)) from exc
    if (
        path.is_symlink()
        or not stat.S_ISDIR(metadata.st_mode)
        or path.resolve(strict=True) != path
    ):
        raise PinnedSingleVMPreflightError(
            (f"{label} must be a canonical non-symlink directory",)
        )


def _port_available(host: str, port: int) -> bool:
    """Check whether the pinned service can bind to this IPv4 endpoint."""

    candidate = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        candidate.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        candidate.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        candidate.close()


def preflight_pinned_single_vm_launch(
    request: PinnedSingleVMLaunchRequest,
    *,
    require_fresh_run_root: bool = True,
) -> PinnedSingleVMPreflightReport:
    """Inspect the exact VM without changing launch state or opening services."""

    if type(request) is not PinnedSingleVMLaunchRequest:
        raise TypeError("single-VM preflight requires an exact launch request")
    request.__post_init__()
    paths = PinnedSingleVMPathLayout(run_id=request.run_id)
    issues: list[str] = []

    cpu_count = os.cpu_count()
    if type(cpu_count) is not int or cpu_count != PINNED_CPU_COUNT:
        issues.append(f"requires exactly {PINNED_CPU_COUNT} visible logical CPUs")
        observed_cpu_count = -1 if cpu_count is None else cpu_count
    else:
        observed_cpu_count = cpu_count
    try:
        allowed_cpu_ids = tuple(sorted(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        allowed_cpu_ids = ()
        issues.append("Linux CPU affinity is unavailable")
    if allowed_cpu_ids != tuple(range(PINNED_CPU_COUNT)):
        issues.append("requires the visible CPU affinity set 0-7")

    try:
        available_memory = _available_memory_bytes()
    except PinnedSingleVMPreflightError as exc:
        available_memory = 0
        issues.extend(exc.issues)
    if available_memory < PINNED_MIN_AVAILABLE_MEMORY_BYTES:
        issues.append("requires at least 16 GiB MemAvailable")

    try:
        _canonical_existing_directory(PINNED_RUNS_ROOT, "ProofGraph runs root")
        free_disk = shutil.disk_usage(PINNED_RUNS_ROOT).free
    except (PinnedSingleVMPreflightError, OSError) as exc:
        free_disk = 0
        if isinstance(exc, PinnedSingleVMPreflightError):
            issues.extend(exc.issues)
        else:
            issues.append("cannot measure ProofGraph run disk")
    if free_disk < PINNED_MIN_FREE_DISK_BYTES:
        issues.append("requires at least 40 GiB free below /root/proofgraph-runs")

    try:
        _canonical_existing_directory(PINNED_REPOSITORY_ROOT, "ProofGraph repository")
    except PinnedSingleVMPreflightError as exc:
        issues.extend(exc.issues)
    if not (PINNED_REPOSITORY_ROOT / "pyproject.toml").is_file():
        issues.append("ProofGraph repository lacks pyproject.toml")
    try:
        _strict_auth_file(PINNED_CODEX_AUTH_FILE)
    except PinnedSingleVMPreflightError as exc:
        issues.extend(exc.issues)

    binary_bindings: list[tuple[str, str]] = []
    for name in PINNED_REQUIRED_BINARIES:
        command = shutil.which(name)
        if command is None:
            issues.append(f"required binary is unavailable: {name}")
            continue
        try:
            resolved = Path(command).resolve(strict=True)
            metadata = resolved.stat()
        except OSError:
            issues.append(f"required binary cannot be resolved: {name}")
            continue
        if not stat.S_ISREG(metadata.st_mode) or not os.access(resolved, os.X_OK):
            issues.append(f"required binary is not executable: {name}")
            continue
        binary_bindings.append((name, resolved.as_posix()))

    coordinator_port_available = _port_available(
        PINNED_COORDINATOR_HOST, PINNED_COORDINATOR_PORT
    )
    ui_port_available = _port_available(PINNED_UI_HOST, PINNED_UI_PORT)
    if not coordinator_port_available:
        issues.append("pinned coordinator port 127.0.0.1:8443 is occupied")
    if not ui_port_available:
        issues.append("pinned UI port 127.0.0.1:8787 is occupied")
    if require_fresh_run_root and (paths.run_root.exists() or paths.run_root.is_symlink()):
        issues.append("pinned run root already exists")

    if issues:
        raise PinnedSingleVMPreflightError(tuple(dict.fromkeys(issues)))
    return PinnedSingleVMPreflightReport(
        cpu_count=observed_cpu_count,
        allowed_cpu_ids=allowed_cpu_ids,
        available_memory_bytes=available_memory,
        free_disk_bytes=free_disk,
        binary_bindings=tuple(binary_bindings),
        coordinator_port_available=coordinator_port_available,
        ui_port_available=ui_port_available,
    )


def cpu_affinity_for_single_vm_role(role: str) -> tuple[int, ...]:
    if type(role) is not str:
        _fail("single-VM CPU role is invalid")
    bindings = dict(PINNED_CPU_ROLE_BINDINGS)
    if role == "reserve" or role not in bindings:
        _fail("single-VM CPU role is not an assignable process role")
    return bindings[role]


def apply_pinned_single_vm_cpu_affinity(role: str, *, pid: int = 0) -> tuple[int, ...]:
    """Pin a coordinator, UI, or worker process and verify the kernel result."""

    if type(pid) is not int or pid < 0:
        _fail("single-VM affinity PID is invalid")
    cpu_ids = cpu_affinity_for_single_vm_role(role)
    try:
        visible = set(os.sched_getaffinity(pid))
        if not set(cpu_ids).issubset(visible):
            _fail("single-VM process cannot see its pinned CPUs")
        os.sched_setaffinity(pid, set(cpu_ids))
        observed = tuple(sorted(os.sched_getaffinity(pid)))
    except (AttributeError, OSError) as exc:
        raise PinnedSingleVMLaunchError(
            "single-VM process affinity could not be applied"
        ) from exc
    if observed != cpu_ids:
        _fail("single-VM process affinity did not take effect")
    return observed


def _create_owner_directory(path: Path, label: str) -> None:
    try:
        path.mkdir(mode=0o700)
        metadata = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise PinnedSingleVMLaunchError(f"cannot create {label}") from exc
    if (
        path.is_symlink()
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
        or path.resolve(strict=True) != path
    ):
        _fail(f"{label} is not a canonical owner-only directory")


def _write_new_owner_file(path: Path, payload: bytes, label: str) -> None:
    if type(payload) is not bytes or not payload:
        _fail(f"{label} payload is empty")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(path, flags, 0o600)
        os.fchmod(descriptor, 0o600)
        remaining = memoryview(payload)
        while remaining:
            count = os.write(descriptor, remaining)
            if count <= 0:
                raise OSError("short owner-file write")
            remaining = remaining[count:]
        os.fsync(descriptor)
    except OSError as exc:
        raise PinnedSingleVMLaunchError(f"cannot create {label}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _read_owner_file(path: Path, *, maximum: int, label: str) -> bytes:
    descriptor = -1
    try:
        metadata = path.stat(follow_symlinks=False)
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or not 0 < metadata.st_size <= maximum
        ):
            _fail(f"{label} is not an owner-only bounded regular file")
        flags = os.O_RDONLY | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if (
            opened.st_dev != metadata.st_dev
            or opened.st_ino != metadata.st_ino
            or stat.S_IMODE(opened.st_mode) != 0o600
            or opened.st_uid != os.geteuid()
            or opened.st_size != metadata.st_size
        ):
            _fail(f"{label} changed while opening")
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                _fail(f"{label} ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            _fail(f"{label} grew while reading")
        return b"".join(chunks)
    except PinnedSingleVMLaunchError:
        raise
    except OSError as exc:
        raise PinnedSingleVMLaunchError(f"cannot read {label}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _openssl(binary: str, root: Path, *arguments: str) -> None:
    try:
        subprocess.run(
            (binary, *arguments),
            cwd=root,
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PinnedSingleVMLaunchError("OpenSSL mTLS provisioning failed") from exc


def _provision_mtls(paths: PinnedSingleVMPathLayout, openssl_binary: str) -> None:
    """Issue one short-lived private CA, server leaf, and four client leaves."""

    root = paths.tls_root
    _openssl(
        openssl_binary,
        root,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-nodes",
        "-days",
        "30",
        "-subj",
        f"/CN=ProofGraph {paths.run_id} Private CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        paths.ca_private_key_path.name,
        "-out",
        paths.ca_certificate_path.name,
    )
    identities = (
        ("server", PINNED_COORDINATOR_HOST, "serverAuth", True),
        *tuple(
            (
                f"worker-{slot:03d}",
                worker_principal_id(slot),
                "clientAuth",
                False,
            )
            for slot in range(PINNED_WORKER_COUNT)
        ),
    )
    for filename, common_name, purpose, is_server in identities:
        key = f"{filename}.key"
        csr = f"{filename}.csr"
        certificate = f"{filename}.pem"
        extension = root / f"{filename}.ext"
        _openssl(
            openssl_binary,
            root,
            "req",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-nodes",
            "-subj",
            f"/CN={common_name}",
            "-keyout",
            key,
            "-out",
            csr,
        )
        lines = [
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            f"extendedKeyUsage={purpose}",
        ]
        if is_server:
            lines.append(f"subjectAltName=IP:{PINNED_COORDINATOR_HOST}")
        _write_new_owner_file(
            extension,
            ("\n".join(lines) + "\n").encode("ascii"),
            f"{filename} certificate extension",
        )
        _openssl(
            openssl_binary,
            root,
            "x509",
            "-req",
            "-sha256",
            "-days",
            "30",
            "-in",
            csr,
            "-CA",
            paths.ca_certificate_path.name,
            "-CAkey",
            paths.ca_private_key_path.name,
            "-CAserial",
            "ca.srl",
            "-CAcreateserial",
            "-out",
            certificate,
            "-extfile",
            extension.name,
        )
    try:
        children = tuple(root.iterdir())
    except OSError as exc:
        raise PinnedSingleVMLaunchError("cannot inspect provisioned mTLS material") from exc
    for path in children:
        try:
            if path.is_symlink() or not path.is_file():
                _fail("mTLS provisioning created a non-regular path")
            path.chmod(0o600)
            metadata = path.stat(follow_symlinks=False)
        except OSError as exc:
            raise PinnedSingleVMLaunchError("cannot seal mTLS material") from exc
        if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o600:
            _fail("mTLS material is not owner-only")


def _certificate_digest(path: Path) -> str:
    payload = _read_owner_file(
        path,
        maximum=4 * 1024 * 1024,
        label="mTLS certificate",
    )
    try:
        der = ssl.PEM_cert_to_DER_cert(payload.decode("ascii", errors="strict"))
    except (UnicodeError, ValueError, ssl.SSLError) as exc:
        raise PinnedSingleVMLaunchError("mTLS certificate is not valid PEM") from exc
    if type(der) is str:  # pragma: no cover - older Python compatibility
        der = der.encode("latin1")
    if type(der) is not bytes or not der:
        _fail("mTLS certificate has no DER identity")
    return sha256_digest(der)


def _backend_identity(profile: str, path: Path) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "path": path.as_posix(),
                "profile": profile,
                "single_writer_coordinator": True,
            }
        )
    )


def _create_runtime_directories(paths: PinnedSingleVMPathLayout) -> None:
    _create_owner_directory(paths.run_root, "single-VM run root")
    for path, label in (
        (paths.authority_root, "authority root"),
        (paths.authority_store_root, "authority object store"),
        (paths.coordinator_root, "coordinator root"),
        (paths.fence_root, "coordinator fence root"),
        (paths.workers_root, "workers root"),
        (paths.ui_root, "UI state root"),
        (paths.secrets_root, "secrets root"),
        (paths.tls_root, "mTLS root"),
    ):
        _create_owner_directory(path, label)
    for slot in range(PINNED_WORKER_COUNT):
        _create_owner_directory(paths.worker_root(slot), "worker root")
        _create_owner_directory(paths.worker_cache_root(slot), "worker cache root")
        _create_owner_directory(paths.worker_spool_root(slot), "worker spool root")


def provision_pinned_single_vm_launch(
    request: PinnedSingleVMLaunchRequest,
) -> PreparedPinnedSingleVMLaunch:
    """Preflight and provision a new pinned run without starting any process.

    A failed provision is intentionally not auto-deleted.  The operator gets a
    fail-closed, inspectable partial run root rather than a cleanup routine that
    might erase state after a path or identity mismatch.
    """

    report = preflight_pinned_single_vm_launch(request)
    paths = PinnedSingleVMPathLayout(run_id=request.run_id)
    _create_runtime_directories(paths)
    binary_by_name = dict(report.binary_bindings)
    _provision_mtls(paths, binary_by_name["openssl"])
    runtime_secrets = PinnedSingleVMRuntimeSecrets.generate()

    endpoint = StaticCoordinatorEndpoint(
        coordinator_id=PINNED_COORDINATOR_ID,
        base_url=f"https://{PINNED_COORDINATOR_HOST}:{PINNED_COORDINATOR_PORT}",
        coordinator_identity_digest=request.coordinator_identity_digest,
        server_certificate_digest=_certificate_digest(
            paths.server_certificate_path
        ),
    )
    topology = StaticDistributedTopology(
        coordinator=endpoint,
        broker_backend_identity_digest=_backend_identity(
            "proofgraph.research/sqlite-broker-config/1",
            paths.broker_database_path,
        ),
        object_service_identity_digest=_backend_identity(
            "proofgraph/filesystem-cas-config/1",
            paths.authority_store_root,
        ),
        campaign_digests=request.campaign_digests,
        workers=tuple(
            StaticWorkerEnrollment(
                principal_id=worker_principal_id(slot),
                bootstrap_manifest_digest=request.bootstrap_manifest_digest,
                client_certificate_digest=_certificate_digest(
                    paths.worker_certificate_path(slot)
                ),
                capabilities=request.worker_route_assignments[slot],
            )
            for slot in range(PINNED_WORKER_COUNT)
        ),
    )
    manifest = PinnedSingleVMLaunchManifest(
        run_id=request.run_id,
        topology_digest=topology.topology_digest,
        coordinator_identity_digest=request.coordinator_identity_digest,
        bootstrap_manifest_digest=request.bootstrap_manifest_digest,
        campaign_digests=request.campaign_digests,
        route_inventory=request.route_inventory,
        worker_route_assignments=request.worker_route_assignments,
        binary_bindings=report.binary_bindings,
        paths=paths,
    )
    _write_new_owner_file(
        paths.topology_path,
        topology.to_bytes(),
        "static distributed topology",
    )
    _write_new_owner_file(
        paths.launch_manifest_path,
        manifest.to_bytes(),
        "single-VM launch manifest",
    )
    _write_new_owner_file(
        paths.runtime_secrets_path,
        runtime_secrets.to_bytes(),
        "single-VM runtime secrets",
    )
    return load_pinned_single_vm_launch(paths.run_root)


def load_pinned_single_vm_launch(run_root: str | Path) -> PreparedPinnedSingleVMLaunch:
    """Load and revalidate an already provisioned pinned run for restart."""

    configured = Path(run_root)
    if (
        not configured.is_absolute()
        or configured.parent != PINNED_RUNS_ROOT
        or configured.name == ""
    ):
        _fail("single-VM load root is outside /root/proofgraph-runs")
    paths = PinnedSingleVMPathLayout(run_id=configured.name)
    if paths.run_root != configured or configured.is_symlink() or not configured.is_dir():
        _fail("single-VM load root differs from the pinned run")
    manifest = PinnedSingleVMLaunchManifest.from_bytes(
        _read_owner_file(
            paths.launch_manifest_path,
            maximum=MAX_PINNED_SINGLE_VM_MANIFEST_BYTES,
            label="single-VM launch manifest",
        )
    )
    topology = StaticDistributedTopology.from_bytes(
        _read_owner_file(
            paths.topology_path,
            maximum=MAX_PINNED_SINGLE_VM_MANIFEST_BYTES,
            label="static distributed topology",
        )
    )
    runtime_secrets = PinnedSingleVMRuntimeSecrets.from_bytes(
        _read_owner_file(
            paths.runtime_secrets_path,
            maximum=MAX_PINNED_SINGLE_VM_SECRETS_BYTES,
            label="single-VM runtime secrets",
        )
    )
    if manifest.paths != paths:
        _fail("single-VM manifest points to another run root")
    if _certificate_digest(paths.server_certificate_path) != (
        topology.coordinator.server_certificate_digest
    ):
        _fail("installed server certificate differs from the topology")
    for slot, enrollment in enumerate(topology.workers):
        if _certificate_digest(paths.worker_certificate_path(slot)) != (
            enrollment.client_certificate_digest
        ):
            _fail("installed worker certificate differs from the topology")
        _read_owner_file(
            paths.worker_private_key_path(slot),
            maximum=4 * 1024 * 1024,
            label="worker private key",
        )
    _read_owner_file(
        paths.server_private_key_path,
        maximum=4 * 1024 * 1024,
        label="server private key",
    )
    _read_owner_file(
        paths.ca_private_key_path,
        maximum=4 * 1024 * 1024,
        label="CA private key",
    )
    return PreparedPinnedSingleVMLaunch(
        manifest=manifest,
        topology=topology,
        runtime_secrets=runtime_secrets,
    )


__all__ = [
    "MAX_PINNED_SINGLE_VM_AUTH_BYTES",
    "MAX_PINNED_SINGLE_VM_MANIFEST_BYTES",
    "MAX_PINNED_SINGLE_VM_SECRETS_BYTES",
    "PINNED_CODEX_AUTH_FILE",
    "PINNED_COORDINATOR_HOST",
    "PINNED_COORDINATOR_PORT",
    "PINNED_CPU_COUNT",
    "PINNED_CPU_ROLE_BINDINGS",
    "PINNED_MIN_AVAILABLE_MEMORY_BYTES",
    "PINNED_MIN_FREE_DISK_BYTES",
    "PINNED_REPOSITORY_ROOT",
    "PINNED_REQUIRED_BINARIES",
    "PINNED_RUNS_ROOT",
    "PINNED_SINGLE_VM_HOST_PROFILE",
    "PINNED_SINGLE_VM_LAUNCH_PROFILE",
    "PINNED_SINGLE_VM_NETWORK_POLICY",
    "PINNED_UI_HOST",
    "PINNED_UI_PORT",
    "PINNED_WORKER_COUNT",
    "PinnedSingleVMBudgets",
    "PinnedSingleVMLaunchError",
    "PinnedSingleVMLaunchManifest",
    "PinnedSingleVMLaunchRequest",
    "PinnedSingleVMPathLayout",
    "PinnedSingleVMPreflightError",
    "PinnedSingleVMPreflightReport",
    "PinnedSingleVMRuntimeSecrets",
    "PreparedPinnedSingleVMLaunch",
    "apply_pinned_single_vm_cpu_affinity",
    "cpu_affinity_for_single_vm_role",
    "load_pinned_single_vm_launch",
    "preflight_pinned_single_vm_launch",
    "provision_pinned_single_vm_launch",
    "worker_principal_id",
]
