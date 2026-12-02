"""Pinned four-worker Total Coloring theorem-frontier campaign driver.

The generic distributed runtime deliberately does not know how to construct a
mathematical campaign.  This module is the target-owned composition boundary
for the first theorem-scale POC: it freezes four exact maximum-degree-six
graphs, a credential-free live Codex boundary, the candidate/handoff/lemma/
skeptic routes, and the resulting four campaign identities before the static
single-VM launch is provisioned.

The live subcommands are intentionally suitable for
``PinnedSingleVMProcessSupervisor``.  Their argv contains only a run root and a
worker slot.  TLS keys, bearer tokens, and Codex authentication are loaded from
owner-only files below the provisioned run root (or the already pinned Codex
auth directory), never from argv or the public bootstrap.

All outputs from the lemma and skeptic stages remain authority-inert research
records.  Negative solver/theorem authority is not implemented here.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, ClassVar, Final, Sequence

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research._experimental_distributed_runtime import (
    ExperimentalDistributedResearchCoordinator,
)
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.campaign import ResearchCampaignResult, ResearchCampaignRunner
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import CodexCliResearchWorker
from proofgraph_research.components import InProcessResearchExecutor, ResearchComponentRegistry
from proofgraph_research.distributed_activity import (
    ExperimentalDistributedActivityStore,
)
from proofgraph_research.distributed_campaign_fleet import (
    DistributedCampaignSlot,
    ExperimentalDistributedCampaignFleet,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.distributed_runtime import (
    CoordinatorFence,
    FencedDistributedResearchCoordinator,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPError,
    DistributedHTTPClient,
    DistributedWorkerPrincipal,
    FencedBrokerService,
    create_distributed_server,
)
from proofgraph_research.distributed_worker import (
    DistributedWorkerAgent,
    DistributedWorkerRetryableError,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.live_readiness_canary import LIVE_READINESS_MAX_REPORT_BYTES
from proofgraph_research.routing import ResearchAttemptExecutorRouter
from proofgraph_research.runtime_activity import ResearchRuntimeActivitySink
from proofgraph_research.single_vm_launch import (
    PINNED_CODEX_AUTH_FILE,
    PINNED_REPOSITORY_ROOT,
    PINNED_RUNS_ROOT,
    PINNED_WORKER_COUNT,
    PinnedSingleVMBudgets,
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
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_HANDOFF_ACTION_KIND,
    TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
    TotalColoringCandidateChecker,
    TotalColoringCandidateRoute,
    TotalColoringHandoffExecutor,
    TotalColoringResearchCampaignAdapter,
    fixture_total_coloring_candidate_route,
    prepare_total_coloring_campaign_seed,
    total_coloring_candidate_checker_identity,
    total_coloring_codex_output_role_specs,
    total_coloring_handoff_checker_identity,
    total_coloring_handoff_worker_identity,
)
from .models import TotalColoringCertificate
from .live_launch_permit import (
    TotalColoringLiveLaunchPermit,
    TotalColoringLiveLaunchPermitError,
    bind_total_coloring_live_launch_permit,
    prepare_total_coloring_live_launch_permit,
    verify_total_coloring_live_launch_permit,
    write_total_coloring_live_launch_permit,
)
from .research import TotalColoringRecoloringHandoff
from .research import TotalColoringResearchTask
from .theorem import (
    LEMMA_STAGE,
    SKEPTIC_STAGE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaChecker,
    TotalColoringLemmaTask,
    TotalColoringSkepticChecker,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
    TotalColoringTheoremRouteTemplate,
    fixture_total_coloring_theorem_route_template,
    total_coloring_theorem_checker_identity,
    total_coloring_theorem_output_role_specs,
)


TOTAL_COLORING_DISTRIBUTED_BOOTSTRAP_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringDistributedBootstrap@1"
)
TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringDistributedCampaignReport@1"
)
TOTAL_COLORING_DISTRIBUTED_REOPEN_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringDistributedReopenReport@1"
)
TOTAL_COLORING_BOOTSTRAP_FILENAME: Final[str] = "total-coloring-bootstrap.json"
TOTAL_COLORING_BOUNDARY_FILENAME: Final[str] = "total-coloring-model-boundary.json"
TOTAL_COLORING_REPORT_FILENAME: Final[str] = "total-coloring-campaign-report.json"
TOTAL_COLORING_LIVE_READINESS_DIRECTORY: Final[str] = "live-readiness-reports"
TOTAL_COLORING_LIVE_PERMIT_DIRECTORY: Final[str] = "live-launch-permits"
MAX_TOTAL_COLORING_LIVE_READINESS_REPORTS: Final[int] = 64
DEFAULT_TOTAL_COLORING_MODEL: Final[str] = "gpt-5.6-sol"
DEFAULT_TOTAL_COLORING_NATIVE_CODEX: Final[Path] = Path(
    "/usr/local/lib/node_modules/@openai/codex/node_modules/"
    "@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
)
DEFAULT_TOTAL_COLORING_MODEL_SCRATCH: Final[Path] = (
    PINNED_RUNS_ROOT / "total-coloring-live-codex-scratch"
)
DEFAULT_TOTAL_COLORING_TARGET: Final[Path] = (
    PINNED_REPOSITORY_ROOT
    / "problems"
    / "total_coloring_delta6_pilot"
    / "target.json"
)
MAX_TOTAL_COLORING_BOOTSTRAP_BYTES: Final[int] = 4 * 1024 * 1024
MAX_TOTAL_COLORING_BOUNDARY_BYTES: Final[int] = 16 * 1024 * 1024
MAX_TOTAL_COLORING_REPORT_BYTES: Final[int] = 16 * 1024 * 1024
TOTAL_COLORING_FIXTURE_CONFIG_FILENAME: Final[str] = "fixture-config.json"
TOTAL_COLORING_FIXTURE_SECRETS_FILENAME: Final[str] = "fixture-secrets.json"
TOTAL_COLORING_FIXTURE_REPORT_FILENAME: Final[str] = "fixture-report.json"
TOTAL_COLORING_FIXTURE_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringDistributedFixture@1"
)
TOTAL_COLORING_FIXTURE_REPORT_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringDistributedFixtureReport@1"
)
TOTAL_COLORING_CHILD_COUNT: Final[int] = 4
TOTAL_COLORING_CAUSAL_STAGES: Final[tuple[str, ...]] = (
    TOTAL_COLORING_CANDIDATE_ACTION_KIND,
    TOTAL_COLORING_HANDOFF_ACTION_KIND,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
)
TOTAL_COLORING_FIXTURE_PERMIT_DIGEST: Final[str] = sha256_digest(
    b"proofgraph-total-coloring-distributed-fixture-permit"
)
TOTAL_COLORING_FIXTURE_READINESS_DIGEST: Final[str] = sha256_digest(
    b"proofgraph-total-coloring-distributed-fixture-readiness"
)
TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND: Final[str] = (
    "operator-or-supervisor-stop"
)
TOTAL_COLORING_WALL_TIME_FAILURE_KIND: Final[str] = "campaign-wall-time-exceeded"
_TOTAL_COLORING_OPERATIONAL_FAILURE_KINDS: Final[frozenset[str]] = frozenset(
    {
        TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND,
        TOTAL_COLORING_WALL_TIME_FAILURE_KIND,
    }
)


class TotalColoringDistributedCampaignError(RuntimeError):
    """The target deployment is ambiguous, cross-wired, or cannot proceed."""


def _fail(message: str) -> None:
    raise TotalColoringDistributedCampaignError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringDistributedCampaignError(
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
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise TotalColoringDistributedCampaignError(
            f"{label} is not canonical JSON"
        ) from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        _fail(f"{label} is not canonical JSON")
    return value


def _owner_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        _fail(f"owner directory is unsafe: {path}")
    path.chmod(0o700)


def _write_new_owner_file(path: Path, payload: bytes) -> None:
    _owner_directory(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise TotalColoringDistributedCampaignError(
            f"owner file already exists or is unsafe: {path}"
        ) from exc
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as target:
            target.write(payload)
            target.flush()
            os.fsync(target.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def _replace_owner_file(path: Path, payload: bytes) -> None:
    _owner_directory(path.parent)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    _write_new_owner_file(temporary, payload)
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_owner_file(path: Path, maximum: int, label: str) -> bytes:
    if path.is_symlink():
        _fail(f"{label} must not be a symbolic link")
    try:
        metadata = path.stat(follow_symlinks=False)
        payload = path.read_bytes()
    except OSError as exc:
        raise TotalColoringDistributedCampaignError(f"{label} is unavailable") from exc
    if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
        _fail(f"{label} must be owner-only")
    if not 0 < len(payload) <= maximum:
        _fail(f"{label} is empty or exceeds its byte cap")
    return payload


def _target_snapshot(path: Path) -> bytes:
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise TotalColoringDistributedCampaignError(
            "Total Coloring target snapshot is unavailable"
        ) from exc
    if payload.endswith(b"\n"):
        payload = payload[:-1]
    _canonical_object(payload, 1024 * 1024, "Total Coloring target snapshot")
    return payload


def total_coloring_distributed_graphs() -> tuple[tuple[str, SimpleGraph], ...]:
    """Return the four exact, complementary degree-at-most-six child graphs."""

    result = (
        ("k2-calibration", SimpleGraph(vertex_count=2, edges=((0, 1),))),
        (
            "k1-6-degree-six-star",
            SimpleGraph(
                vertex_count=7,
                edges=tuple((0, leaf) for leaf in range(1, 7)),
            ),
        ),
        (
            "k7-dense-degree-six",
            SimpleGraph(
                vertex_count=7,
                edges=tuple(
                    (left, right)
                    for left in range(7)
                    for right in range(left + 1, 7)
                ),
            ),
        ),
        (
            "k6-6-bipartite-degree-six",
            SimpleGraph(
                vertex_count=12,
                edges=tuple(
                    (left, right)
                    for left in range(6)
                    for right in range(6, 12)
                ),
            ),
        ),
    )
    for _label, graph in result:
        degrees = [0] * graph.vertex_count
        for left, right in graph.edges:
            degrees[left] += 1
            degrees[right] += 1
        if degrees and max(degrees) > 6:
            _fail("frozen Total Coloring child exceeds maximum degree six")
    return result


def fixture_total_coloring_certificates() -> dict[str, TotalColoringCertificate]:
    """Return independently replayed positive fixture candidates for the children."""

    children = dict(total_coloring_distributed_graphs())
    values = {
        "k2-calibration": TotalColoringCertificate(
            graph_payload_digest=children["k2-calibration"].payload_digest,
            vertex_colors=(0, 1),
            edge_colors=(2,),
        ),
        "k1-6-degree-six-star": TotalColoringCertificate(
            graph_payload_digest=children["k1-6-degree-six-star"].payload_digest,
            vertex_colors=(0, 1, 1, 1, 1, 1, 1),
            edge_colors=(2, 3, 4, 5, 6, 7),
        ),
        "k7-dense-degree-six": TotalColoringCertificate(
            graph_payload_digest=children["k7-dense-degree-six"].payload_digest,
            vertex_colors=(0, 1, 2, 3, 4, 5, 6),
            edge_colors=(2, 1, 4, 3, 6, 5, 0, 5, 6, 3, 4, 6, 5, 4, 3, 0, 1, 2, 2, 1, 0),
        ),
        "k6-6-bipartite-degree-six": TotalColoringCertificate(
            graph_payload_digest=children["k6-6-bipartite-degree-six"].payload_digest,
            vertex_colors=(3, 3, 5, 5, 7, 7, 2, 2, 4, 4, 6, 6),
            edge_colors=(0, 1, 6, 7, 4, 5, 1, 0, 7, 6, 5, 4, 6, 7, 0, 1, 2, 3, 7, 6, 1, 0, 3, 2, 4, 5, 2, 3, 0, 1, 5, 4, 3, 2, 1, 0),
        ),
    }
    return values


def _worker_identity(stage: str, boundary_manifest_digest: str) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "boundary_manifest_digest": _digest(
                    boundary_manifest_digest, "model boundary"
                ),
                "profile": "proofgraph.targets/total-coloring-worker-identity@1",
                "stage": stage,
            }
        )
    )


def _coordinator_identity(boundary_manifest_digest: str) -> str:
    sources = tuple(
        sorted(
            sha256_digest(path.read_bytes())
            for path in (
                Path(__file__),
                Path(__file__).with_name("campaign.py"),
                Path(__file__).with_name("theorem.py"),
            )
        )
    )
    return sha256_digest(
        canonical_json_bytes(
            {
                "boundary_manifest_digest": boundary_manifest_digest,
                "profile": "proofgraph.targets/total-coloring-distributed-coordinator@1",
                "source_digests": list(sources),
            }
        )
    )


def total_coloring_worker_route_assignments(
    bootstrap: "TotalColoringDistributedBootstrap",
) -> tuple[tuple[tuple[str, str], ...], ...]:
    """Split model and bridge stages to force two cross-principal handoffs."""

    bootstrap.__post_init__()
    route_by_worker = {
        worker: (worker, checker) for worker, checker in bootstrap.route_inventory
    }
    try:
        model_routes = tuple(
            sorted(
                (
                    route_by_worker[bootstrap.candidate_worker_identity_digest],
                    route_by_worker[bootstrap.skeptic_worker_identity_digest],
                )
            )
        )
        bridge_routes = tuple(
            sorted(
                (
                    route_by_worker[total_coloring_handoff_worker_identity()],
                    route_by_worker[bootstrap.lemma_worker_identity_digest],
                )
            )
        )
    except KeyError as exc:
        raise TotalColoringDistributedCampaignError(
            "bootstrap route inventory cannot be split across worker roles"
        ) from exc
    if set(model_routes).intersection(bridge_routes) or set(model_routes).union(
        bridge_routes
    ) != set(bootstrap.route_inventory):
        _fail("worker role assignments do not exactly partition target routes")
    return (model_routes, model_routes, bridge_routes, bridge_routes)


@dataclass(frozen=True, slots=True)
class TotalColoringDistributedChild:
    child_id: str
    graph: SimpleGraph
    graph_payload_digest: str
    task_payload_digest: str
    formula_payload_digest: str
    initial_state_digest: str
    root_question_digest: str
    campaign_digest: str

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "campaign_digest",
            "child_id",
            "formula_payload_digest",
            "graph",
            "graph_payload_digest",
            "initial_state_digest",
            "root_question_digest",
            "task_payload_digest",
        }
    )

    def __post_init__(self) -> None:
        if type(self.child_id) is not str or not self.child_id:
            _fail("distributed child ID is empty")
        if type(self.graph) is not SimpleGraph:
            _fail("distributed child graph has another type")
        self.graph.__post_init__()
        for value, label in (
            (self.graph_payload_digest, "child graph"),
            (self.task_payload_digest, "child task"),
            (self.formula_payload_digest, "child formula"),
            (self.initial_state_digest, "child initial state"),
            (self.root_question_digest, "child root question"),
            (self.campaign_digest, "child campaign"),
        ):
            _digest(value, label)
        if self.graph.payload_digest != self.graph_payload_digest:
            _fail("distributed child graph bytes changed")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "campaign_digest": self.campaign_digest,
            "child_id": self.child_id,
            "formula_payload_digest": self.formula_payload_digest,
            "graph": self.graph.to_dict(),
            "graph_payload_digest": self.graph_payload_digest,
            "initial_state_digest": self.initial_state_digest,
            "root_question_digest": self.root_question_digest,
            "task_payload_digest": self.task_payload_digest,
        }

    @classmethod
    def from_dict(cls, value: object) -> "TotalColoringDistributedChild":
        raw = _exact_dict(value, cls._FIELDS, "distributed child")
        graph = raw["graph"]
        if type(graph) is not dict:
            _fail("distributed child graph is not an object")
        return cls(
            child_id=raw["child_id"],  # type: ignore[arg-type]
            graph=SimpleGraph.from_dict(graph),
            graph_payload_digest=raw["graph_payload_digest"],  # type: ignore[arg-type]
            task_payload_digest=raw["task_payload_digest"],  # type: ignore[arg-type]
            formula_payload_digest=raw["formula_payload_digest"],  # type: ignore[arg-type]
            initial_state_digest=raw["initial_state_digest"],  # type: ignore[arg-type]
            root_question_digest=raw["root_question_digest"],  # type: ignore[arg-type]
            campaign_digest=raw["campaign_digest"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class TotalColoringDistributedBootstrap:
    model: str
    model_boundary_profile: str
    model_boundary_manifest_digest: str
    target_snapshot_digest: str
    candidate_worker_identity_digest: str
    lemma_worker_identity_digest: str
    skeptic_worker_identity_digest: str
    coordinator_identity_digest: str
    candidate_strategy_ids: tuple[str, ...]
    lemma_strategy_ids: tuple[str, ...]
    skeptic_strategy_ids: tuple[str, ...]
    maximum_attempt_wall_time_ms: int
    maximum_model_tool_calls_per_attempt: int
    maximum_model_network_requests_per_attempt: int
    route_inventory: tuple[tuple[str, str], ...]
    children: tuple[TotalColoringDistributedChild, ...]
    schema_version: int = 1
    profile: str = TOTAL_COLORING_DISTRIBUTED_BOOTSTRAP_PROFILE
    authority_effect: str = "none"
    mathematical_authority: bool = False
    negative_claims_enabled: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "candidate_worker_identity_digest",
            "candidate_strategy_ids",
            "children",
            "coordinator_identity_digest",
            "lemma_worker_identity_digest",
            "lemma_strategy_ids",
            "maximum_attempt_wall_time_ms",
            "maximum_model_network_requests_per_attempt",
            "maximum_model_tool_calls_per_attempt",
            "mathematical_authority",
            "model",
            "model_boundary_manifest_digest",
            "model_boundary_profile",
            "negative_claims_enabled",
            "profile",
            "route_inventory",
            "schema_version",
            "skeptic_worker_identity_digest",
            "skeptic_strategy_ids",
            "target_snapshot_digest",
        }
    )

    def __post_init__(self) -> None:
        if self.profile != TOTAL_COLORING_DISTRIBUTED_BOOTSTRAP_PROFILE or self.schema_version != 1:
            _fail("distributed bootstrap profile changed")
        if self.authority_effect != "none" or self.mathematical_authority is not False:
            _fail("distributed bootstrap cannot grant authority")
        if self.negative_claims_enabled is not False:
            _fail("distributed bootstrap cannot enable negative claims")
        if type(self.model) is not str or not self.model:
            _fail("distributed bootstrap model is empty")
        if type(self.model_boundary_profile) is not str or not self.model_boundary_profile:
            _fail("distributed bootstrap boundary profile is empty")
        for value, label in (
            (self.model_boundary_manifest_digest, "bootstrap boundary"),
            (self.target_snapshot_digest, "bootstrap target"),
            (self.candidate_worker_identity_digest, "candidate worker"),
            (self.lemma_worker_identity_digest, "lemma worker"),
            (self.skeptic_worker_identity_digest, "skeptic worker"),
            (self.coordinator_identity_digest, "coordinator"),
        ):
            _digest(value, label)
        for values, label in (
            (self.candidate_strategy_ids, "candidate strategies"),
            (self.lemma_strategy_ids, "lemma strategies"),
            (self.skeptic_strategy_ids, "skeptic strategies"),
        ):
            if (
                type(values) is not tuple
                or not 1 <= len(values) <= 2
                or len(values) != len(set(values))
                or any(type(item) is not str or not item for item in values)
            ):
                _fail(f"distributed bootstrap {label} are invalid")
        limits = (
            self.maximum_attempt_wall_time_ms,
            self.maximum_model_tool_calls_per_attempt,
            self.maximum_model_network_requests_per_attempt,
        )
        if any(type(item) is not int or item < 0 for item in limits):
            _fail("distributed bootstrap route budget is invalid")
        if type(self.children) is not tuple or len(self.children) != TOTAL_COLORING_CHILD_COUNT:
            _fail("distributed bootstrap must contain four children")
        for child in self.children:
            if type(child) is not TotalColoringDistributedChild:
                _fail("distributed bootstrap child has another type")
            child.__post_init__()
        child_ids = tuple(item.child_id for item in self.children)
        if child_ids != tuple(sorted(set(child_ids))):
            _fail("distributed bootstrap children are not canonical")
        routes: list[tuple[str, str]] = []
        if type(self.route_inventory) is not tuple:
            _fail("distributed bootstrap routes are malformed")
        for route in self.route_inventory:
            if type(route) is not tuple or len(route) != 2:
                _fail("distributed bootstrap route has another shape")
            routes.append((_digest(route[0], "route worker"), _digest(route[1], "route checker")))
        if tuple(routes) != tuple(sorted(set(routes))) or len(routes) != 4:
            _fail("distributed bootstrap must contain four exact routes")

    @property
    def campaign_digests(self) -> tuple[str, ...]:
        return tuple(sorted(item.campaign_digest for item in self.children))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "candidate_worker_identity_digest": self.candidate_worker_identity_digest,
            "candidate_strategy_ids": list(self.candidate_strategy_ids),
            "children": [item.to_dict() for item in self.children],
            "coordinator_identity_digest": self.coordinator_identity_digest,
            "lemma_worker_identity_digest": self.lemma_worker_identity_digest,
            "lemma_strategy_ids": list(self.lemma_strategy_ids),
            "maximum_attempt_wall_time_ms": self.maximum_attempt_wall_time_ms,
            "maximum_model_network_requests_per_attempt": self.maximum_model_network_requests_per_attempt,
            "maximum_model_tool_calls_per_attempt": self.maximum_model_tool_calls_per_attempt,
            "mathematical_authority": self.mathematical_authority,
            "model": self.model,
            "model_boundary_manifest_digest": self.model_boundary_manifest_digest,
            "model_boundary_profile": self.model_boundary_profile,
            "negative_claims_enabled": self.negative_claims_enabled,
            "profile": self.profile,
            "route_inventory": [
                {"checker_identity_digest": checker, "worker_identity_digest": worker}
                for worker, checker in self.route_inventory
            ],
            "schema_version": self.schema_version,
            "skeptic_worker_identity_digest": self.skeptic_worker_identity_digest,
            "skeptic_strategy_ids": list(self.skeptic_strategy_ids),
            "target_snapshot_digest": self.target_snapshot_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringDistributedBootstrap":
        raw = _canonical_object(
            payload, MAX_TOTAL_COLORING_BOOTSTRAP_BYTES, "distributed bootstrap"
        )
        _exact_dict(raw, cls._FIELDS, "distributed bootstrap")
        children = raw["children"]
        routes = raw["route_inventory"]
        strategy_arrays = (
            raw["candidate_strategy_ids"],
            raw["lemma_strategy_ids"],
            raw["skeptic_strategy_ids"],
        )
        if (
            type(children) is not list
            or type(routes) is not list
            or any(type(values) is not list for values in strategy_arrays)
        ):
            _fail("distributed bootstrap arrays are malformed")
        pairs: list[tuple[str, str]] = []
        for value in routes:
            item = _exact_dict(
                value,
                frozenset({"checker_identity_digest", "worker_identity_digest"}),
                "distributed bootstrap route",
            )
            pairs.append(
                (
                    item["worker_identity_digest"],  # type: ignore[arg-type]
                    item["checker_identity_digest"],  # type: ignore[arg-type]
                )
            )
        result = cls(
            model=raw["model"],  # type: ignore[arg-type]
            model_boundary_profile=raw["model_boundary_profile"],  # type: ignore[arg-type]
            model_boundary_manifest_digest=raw["model_boundary_manifest_digest"],  # type: ignore[arg-type]
            target_snapshot_digest=raw["target_snapshot_digest"],  # type: ignore[arg-type]
            candidate_worker_identity_digest=raw["candidate_worker_identity_digest"],  # type: ignore[arg-type]
            lemma_worker_identity_digest=raw["lemma_worker_identity_digest"],  # type: ignore[arg-type]
            skeptic_worker_identity_digest=raw["skeptic_worker_identity_digest"],  # type: ignore[arg-type]
            coordinator_identity_digest=raw["coordinator_identity_digest"],  # type: ignore[arg-type]
            candidate_strategy_ids=tuple(raw["candidate_strategy_ids"]),  # type: ignore[arg-type]
            lemma_strategy_ids=tuple(raw["lemma_strategy_ids"]),  # type: ignore[arg-type]
            skeptic_strategy_ids=tuple(raw["skeptic_strategy_ids"]),  # type: ignore[arg-type]
            maximum_attempt_wall_time_ms=raw["maximum_attempt_wall_time_ms"],  # type: ignore[arg-type]
            maximum_model_tool_calls_per_attempt=raw["maximum_model_tool_calls_per_attempt"],  # type: ignore[arg-type]
            maximum_model_network_requests_per_attempt=raw["maximum_model_network_requests_per_attempt"],  # type: ignore[arg-type]
            route_inventory=tuple(pairs),
            children=tuple(TotalColoringDistributedChild.from_dict(item) for item in children),
            schema_version=raw["schema_version"],  # type: ignore[arg-type]
            profile=raw["profile"],  # type: ignore[arg-type]
            authority_effect=raw["authority_effect"],  # type: ignore[arg-type]
            mathematical_authority=raw["mathematical_authority"],  # type: ignore[arg-type]
            negative_claims_enabled=raw["negative_claims_enabled"],  # type: ignore[arg-type]
        )
        if result.to_bytes() != payload:
            _fail("distributed bootstrap bytes changed")
        return result


@dataclass(frozen=True, slots=True)
class PreparedTotalColoringDistributedCampaign:
    launch: PreparedPinnedSingleVMLaunch
    bootstrap: TotalColoringDistributedBootstrap
    boundary_manifest: SpiderLiveCodexBoundaryManifest

    def __post_init__(self) -> None:
        if type(self.launch) is not PreparedPinnedSingleVMLaunch:
            _fail("target deployment launch has another type")
        if type(self.bootstrap) is not TotalColoringDistributedBootstrap:
            _fail("target deployment bootstrap has another type")
        if type(self.boundary_manifest) is not SpiderLiveCodexBoundaryManifest:
            _fail("target deployment model boundary has another type")
        self.launch.__post_init__()
        self.bootstrap.__post_init__()
        self.boundary_manifest.__post_init__()
        if (
            self.launch.manifest.bootstrap_manifest_digest != self.bootstrap.payload_digest
            or self.launch.manifest.campaign_digests != self.bootstrap.campaign_digests
            or self.launch.manifest.route_inventory != self.bootstrap.route_inventory
            or self.launch.manifest.coordinator_identity_digest != self.bootstrap.coordinator_identity_digest
            or self.boundary_manifest.payload_digest != self.bootstrap.model_boundary_manifest_digest
            or self.boundary_manifest.model != self.bootstrap.model
            or self.boundary_manifest.boundary_profile != self.bootstrap.model_boundary_profile
            or self.launch.manifest.budgets.maximum_attempt_wall_time_ms
            != self.bootstrap.maximum_attempt_wall_time_ms
            or self.launch.manifest.budgets.maximum_model_tool_calls_per_attempt
            != self.bootstrap.maximum_model_tool_calls_per_attempt
            or self.launch.manifest.budgets.maximum_model_network_requests_per_attempt
            != self.bootstrap.maximum_model_network_requests_per_attempt
        ):
            _fail("target deployment components differ")

    @property
    def bootstrap_path(self) -> Path:
        return self.launch.paths.run_root / TOTAL_COLORING_BOOTSTRAP_FILENAME

    @property
    def boundary_path(self) -> Path:
        return self.launch.paths.run_root / TOTAL_COLORING_BOUNDARY_FILENAME

    @property
    def report_path(self) -> Path:
        return self.launch.paths.run_root / TOTAL_COLORING_REPORT_FILENAME

    @property
    def live_readiness_root(self) -> Path:
        return self.launch.paths.run_root / TOTAL_COLORING_LIVE_READINESS_DIRECTORY

    @property
    def live_permit_root(self) -> Path:
        return self.launch.paths.run_root / TOTAL_COLORING_LIVE_PERMIT_DIRECTORY

    def live_permit_path(self, permit_digest: str) -> Path:
        digest = _digest(permit_digest, "live launch permit")
        return self.live_permit_root / f"{digest.removeprefix('sha256:')}.json"


class _NoCoordinatorExecution:
    """The distributed coordinator never executes a selected action locally."""

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        del action, resolved_inputs
        raise TotalColoringDistributedCampaignError(
            "distributed coordinator cannot execute worker actions"
        )


def _build_bootstrap(
    *,
    model: str,
    boundary_manifest: SpiderLiveCodexBoundaryManifest,
    target_snapshot_payload: bytes,
    store: FilesystemContentAddressedStore,
    live: bool,
) -> tuple[TotalColoringDistributedBootstrap, tuple[DistributedCampaignSlot, ...]]:
    boundary_digest = boundary_manifest.payload_digest
    pinned = PinnedSingleVMBudgets()
    if live:
        maximum_attempt_wall_time_ms = pinned.maximum_attempt_wall_time_ms
        maximum_tool_calls = pinned.maximum_model_tool_calls_per_attempt
        maximum_network_requests = pinned.maximum_model_network_requests_per_attempt
        candidate_strategy_ids = (
            "codex-total-coloring-v1",
            "codex-total-coloring-solver-assisted-v1",
        )
        lemma_strategy_ids = (
            "codex-total-coloring-lemma-v1",
            "codex-total-coloring-lemma-independent-v1",
        )
        skeptic_strategy_ids = (
            "codex-total-coloring-skeptic-v1",
            "codex-total-coloring-skeptic-independent-v1",
        )
    else:
        maximum_attempt_wall_time_ms = 10_000
        maximum_tool_calls = 0
        maximum_network_requests = 0
        candidate_strategy_ids = ("fixture-total-coloring-v1",)
        lemma_strategy_ids = ("fixture-total-coloring-lemma-v1",)
        skeptic_strategy_ids = ("fixture-total-coloring-skeptic-v1",)
    candidate_worker = _worker_identity("candidate", boundary_digest)
    lemma_worker = _worker_identity(LEMMA_STAGE, boundary_digest)
    skeptic_worker = _worker_identity(SKEPTIC_STAGE, boundary_digest)
    children: list[TotalColoringDistributedChild] = []
    slots: list[DistributedCampaignSlot] = []
    for child_id, graph in total_coloring_distributed_graphs():
        seed = prepare_total_coloring_campaign_seed(
            target_snapshot_payload=target_snapshot_payload,
            graph=graph,
            store=store,
            max_steps=8,
            max_failures=4,
            max_wall_time_ms=7 * 24 * 60 * 60 * 1000,
        )
        if live:
            primary_candidate = TotalColoringCandidateRoute.live_codex(
                seed.task,
                worker_identity_digest=candidate_worker,
                strategy_id=candidate_strategy_ids[0],
                boundary_manifest_digest=boundary_digest,
                max_wall_time_ms=maximum_attempt_wall_time_ms,
                max_tool_calls=maximum_tool_calls,
                max_network_requests=maximum_network_requests,
            )
            candidate_routes = (
                primary_candidate,
                TotalColoringCandidateRoute.live_codex(
                    seed.task,
                    worker_identity_digest=candidate_worker,
                    strategy_id=candidate_strategy_ids[1],
                    instruction=(
                        primary_candidate.instruction
                        + "\n\nFallback strategy: prioritize direct deterministic SAT or "
                        "constraint solving and independently re-read every color index."
                    ),
                    boundary_manifest_digest=boundary_digest,
                    max_wall_time_ms=maximum_attempt_wall_time_ms,
                    max_tool_calls=maximum_tool_calls,
                    max_network_requests=maximum_network_requests,
                ),
            )
            lemma_routes = tuple(
                TotalColoringTheoremRouteTemplate.live_codex(
                    stage=LEMMA_STAGE,
                    worker_identity_digest=lemma_worker,
                    strategy_id=strategy_id,
                    boundary_manifest_digest=boundary_digest,
                    max_wall_time_ms=maximum_attempt_wall_time_ms,
                    max_tool_calls=maximum_tool_calls,
                    max_network_requests=maximum_network_requests,
                )
                for strategy_id in lemma_strategy_ids
            )
            skeptic_routes = tuple(
                TotalColoringTheoremRouteTemplate.live_codex(
                    stage=SKEPTIC_STAGE,
                    worker_identity_digest=skeptic_worker,
                    strategy_id=strategy_id,
                    boundary_manifest_digest=boundary_digest,
                    max_wall_time_ms=maximum_attempt_wall_time_ms,
                    max_tool_calls=maximum_tool_calls,
                    max_network_requests=maximum_network_requests,
                )
                for strategy_id in skeptic_strategy_ids
            )
        else:
            candidate_routes = (
                fixture_total_coloring_candidate_route(
                worker_identity_digest=candidate_worker
                ),
            )
            lemma_routes = (
                fixture_total_coloring_theorem_route_template(
                    stage=LEMMA_STAGE, worker_identity_digest=lemma_worker
                ),
            )
            skeptic_routes = (
                fixture_total_coloring_theorem_route_template(
                    stage=SKEPTIC_STAGE, worker_identity_digest=skeptic_worker
                ),
            )
        adapter = TotalColoringResearchCampaignAdapter(
            seed,
            candidate_routes,
            lemma_route_templates=lemma_routes,
            skeptic_route_templates=skeptic_routes,
        )
        children.append(
            TotalColoringDistributedChild(
                child_id=child_id,
                graph=graph,
                graph_payload_digest=graph.payload_digest,
                task_payload_digest=seed.task.task_digest,
                formula_payload_digest=seed.task.formula_payload_digest,
                initial_state_digest=seed.initial_graph.initial_state_digest,
                root_question_digest=seed.initial_graph.root_question_digest,
                campaign_digest=seed.spec.campaign_digest,
            )
        )
        slots.append(
            DistributedCampaignSlot(
                spec=seed.spec,
                initial_graph=seed.initial_graph,
                adapter=adapter,
            )
        )
    routes = tuple(
        sorted(
            (
                (candidate_worker, total_coloring_candidate_checker_identity()),
                (
                    total_coloring_handoff_worker_identity(),
                    total_coloring_handoff_checker_identity(),
                ),
                (lemma_worker, total_coloring_theorem_checker_identity(LEMMA_STAGE)),
                (skeptic_worker, total_coloring_theorem_checker_identity(SKEPTIC_STAGE)),
            )
        )
    )
    bootstrap = TotalColoringDistributedBootstrap(
        model=model,
        model_boundary_profile=boundary_manifest.boundary_profile,
        model_boundary_manifest_digest=boundary_digest,
        target_snapshot_digest=sha256_digest(target_snapshot_payload),
        candidate_worker_identity_digest=candidate_worker,
        lemma_worker_identity_digest=lemma_worker,
        skeptic_worker_identity_digest=skeptic_worker,
        coordinator_identity_digest=_coordinator_identity(boundary_digest),
        candidate_strategy_ids=candidate_strategy_ids,
        lemma_strategy_ids=lemma_strategy_ids,
        skeptic_strategy_ids=skeptic_strategy_ids,
        maximum_attempt_wall_time_ms=maximum_attempt_wall_time_ms,
        maximum_model_tool_calls_per_attempt=maximum_tool_calls,
        maximum_model_network_requests_per_attempt=maximum_network_requests,
        route_inventory=routes,
        children=tuple(sorted(children, key=lambda item: item.child_id)),
    )
    return bootstrap, tuple(sorted(slots, key=lambda item: item.campaign_digest))


def _materialize_slots(
    deployment: PreparedTotalColoringDistributedCampaign,
    store: FilesystemContentAddressedStore,
    *,
    live: bool,
) -> tuple[DistributedCampaignSlot, ...]:
    target_payload = _target_snapshot(DEFAULT_TOTAL_COLORING_TARGET)
    if sha256_digest(target_payload) != deployment.bootstrap.target_snapshot_digest:
        _fail("installed Total Coloring target snapshot changed")
    rebuilt, slots = _build_bootstrap(
        model=deployment.bootstrap.model,
        boundary_manifest=deployment.boundary_manifest,
        target_snapshot_payload=target_payload,
        store=store,
        live=live,
    )
    if rebuilt != deployment.bootstrap:
        _fail("reconstructed Total Coloring campaign differs from bootstrap")
    return slots


def build_total_coloring_live_boundary_config(
    *,
    model: str = DEFAULT_TOTAL_COLORING_MODEL,
    codex_executable: Path | None = None,
    model_scratch_root: Path = DEFAULT_TOTAL_COLORING_MODEL_SCRATCH,
) -> SpiderLiveCodexBoundaryConfig:
    """Resolve the same native, credential-private model boundary as readiness."""

    _owner_directory(model_scratch_root)
    selected_codex = (
        DEFAULT_TOTAL_COLORING_NATIVE_CODEX
        if codex_executable is None
        else codex_executable
    )
    if type(selected_codex) is not type(Path()) or not selected_codex.is_absolute():
        _fail("Codex executable could not be resolved")
    try:
        selected_codex = selected_codex.resolve(strict=True)
    except OSError as exc:
        raise TotalColoringDistributedCampaignError(
            "native Codex executable is unavailable"
        ) from exc
    return build_spider_live_codex_boundary_config(
        model=model,
        codex_executable=selected_codex,
        codex_home=PINNED_CODEX_AUTH_FILE.parent,
        scratch_root=model_scratch_root,
    )


def provision_total_coloring_distributed_campaign(
    *,
    run_id: str,
    model: str = DEFAULT_TOTAL_COLORING_MODEL,
    codex_executable: Path | None = None,
    model_scratch_root: Path = DEFAULT_TOTAL_COLORING_MODEL_SCRATCH,
) -> PreparedTotalColoringDistributedCampaign:
    """Freeze and provision the real four-worker mTLS campaign without starting it."""

    boundary = build_total_coloring_live_boundary_config(
        model=model,
        codex_executable=codex_executable,
        model_scratch_root=model_scratch_root,
    )
    boundary_manifest = boundary.manifest()
    target_payload = _target_snapshot(DEFAULT_TOTAL_COLORING_TARGET)
    with tempfile.TemporaryDirectory(prefix="proofgraph-total-distributed-plan-") as raw:
        planning_store = FilesystemContentAddressedStore(Path(raw) / "objects")
        bootstrap, _slots = _build_bootstrap(
            model=model,
            boundary_manifest=boundary_manifest,
            target_snapshot_payload=target_payload,
            store=planning_store,
            live=True,
        )
    request = PinnedSingleVMLaunchRequest(
        run_id=run_id,
        coordinator_identity_digest=bootstrap.coordinator_identity_digest,
        bootstrap_manifest_digest=bootstrap.payload_digest,
        campaign_digests=bootstrap.campaign_digests,
        route_inventory=bootstrap.route_inventory,
        worker_route_assignments=total_coloring_worker_route_assignments(bootstrap),
    )
    launch = provision_pinned_single_vm_launch(request)
    deployment = PreparedTotalColoringDistributedCampaign(
        launch=launch,
        bootstrap=bootstrap,
        boundary_manifest=boundary_manifest,
    )
    _write_new_owner_file(deployment.bootstrap_path, bootstrap.to_bytes())
    _write_new_owner_file(deployment.boundary_path, boundary_manifest.to_bytes())
    _owner_directory(deployment.live_readiness_root)
    _owner_directory(deployment.live_permit_root)
    store = FilesystemContentAddressedStore(launch.paths.authority_store_root)
    store.put(bootstrap.to_bytes(), expected_id=bootstrap.payload_digest)
    store.put(
        boundary_manifest.to_bytes(), expected_id=boundary_manifest.payload_digest
    )
    store.put(target_payload, expected_id=bootstrap.target_snapshot_digest)
    _materialize_slots(deployment, store, live=True)
    return load_total_coloring_distributed_campaign(launch.paths.run_root)


def load_total_coloring_distributed_campaign(
    run_root: str | Path,
) -> PreparedTotalColoringDistributedCampaign:
    launch = load_pinned_single_vm_launch(run_root)
    root = launch.paths.run_root
    bootstrap = TotalColoringDistributedBootstrap.from_bytes(
        _read_owner_file(
            root / TOTAL_COLORING_BOOTSTRAP_FILENAME,
            MAX_TOTAL_COLORING_BOOTSTRAP_BYTES,
            "Total Coloring distributed bootstrap",
        )
    )
    boundary_payload = _read_owner_file(
        root / TOTAL_COLORING_BOUNDARY_FILENAME,
        MAX_TOTAL_COLORING_BOUNDARY_BYTES,
        "Total Coloring model boundary",
    )
    boundary = SpiderLiveCodexBoundaryManifest.from_bytes(boundary_payload)
    return PreparedTotalColoringDistributedCampaign(
        launch=launch,
        bootstrap=bootstrap,
        boundary_manifest=boundary,
    )


def _find_total_coloring_live_readiness_report(
    deployment: PreparedTotalColoringDistributedCampaign,
    expected_digest: str,
) -> Path:
    """Resolve one retained report by digest without trusting its filename."""

    digest = _digest(expected_digest, "live readiness report")
    root = deployment.live_readiness_root
    try:
        metadata = root.lstat()
        children = tuple(root.iterdir())
    except OSError as exc:
        raise TotalColoringDistributedCampaignError(
            "live readiness report directory is unavailable"
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
        or root.resolve(strict=True) != root
    ):
        _fail("live readiness report directory is not canonical and owner-only")
    if not 0 < len(children) <= MAX_TOTAL_COLORING_LIVE_READINESS_REPORTS:
        _fail("live readiness report inventory is empty or exceeds its bound")
    matches: list[Path] = []
    for child in children:
        payload = _read_owner_file(
            child, LIVE_READINESS_MAX_REPORT_BYTES, "live readiness report"
        )
        if sha256_digest(payload) == digest:
            matches.append(child)
    if len(matches) != 1:
        _fail("retained digest does not select exactly one live readiness report")
    return matches[0]


def verify_total_coloring_distributed_live_launch(
    deployment: PreparedTotalColoringDistributedCampaign,
    *,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> TotalColoringLiveLaunchPermit:
    """Revalidate the exact launch evidence immediately before a process starts."""

    deployment.__post_init__()
    permit_digest = _digest(
        expected_live_launch_permit_digest, "live launch permit"
    )
    report_digest = _digest(
        expected_live_readiness_report_digest, "live readiness report"
    )
    report_path = _find_total_coloring_live_readiness_report(
        deployment, report_digest
    )
    return verify_total_coloring_live_launch_permit(
        deployment.live_permit_path(permit_digest),
        report_path,
        expected_permit_digest=permit_digest,
        expected_live_readiness_report_digest=report_digest,
        expected_model=deployment.bootstrap.model,
        target_snapshot_payload=_target_snapshot(DEFAULT_TOTAL_COLORING_TARGET),
        bootstrap_digest=deployment.bootstrap.payload_digest,
        bootstrap_model=deployment.bootstrap.model,
    )


def authorize_total_coloring_distributed_campaign(
    run_root: str | Path,
    *,
    live_readiness_report_path: Path,
    expected_live_readiness_report_digest: str,
) -> TotalColoringLiveLaunchPermit:
    """Create one versioned permit for a fresh report under the run root."""

    deployment = load_total_coloring_distributed_campaign(run_root)
    if type(live_readiness_report_path) is not type(Path()) or not live_readiness_report_path.is_absolute():
        raise TypeError("live_readiness_report_path must be an absolute Path")
    try:
        selected_report = live_readiness_report_path.resolve(strict=True)
        readiness_root = deployment.live_readiness_root.resolve(strict=True)
    except OSError as exc:
        raise TotalColoringDistributedCampaignError(
            "live readiness report path is unavailable"
        ) from exc
    if selected_report.parent != readiness_root:
        _fail("live readiness report must be a direct child of the provisioned report directory")
    target_payload = _target_snapshot(DEFAULT_TOTAL_COLORING_TARGET)
    prepared = prepare_total_coloring_live_launch_permit(
        selected_report,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
        expected_model=deployment.bootstrap.model,
        target_snapshot_payload=target_payload,
    )
    permit = bind_total_coloring_live_launch_permit(
        prepared,
        bootstrap_digest=deployment.bootstrap.payload_digest,
        bootstrap_model=deployment.bootstrap.model,
    )
    permit_path = deployment.live_permit_path(permit.payload_digest)
    written_digest = write_total_coloring_live_launch_permit(permit, permit_path)
    if written_digest != permit.payload_digest:
        _fail("written live launch permit identity changed")
    verified = verify_total_coloring_distributed_live_launch(
        deployment,
        expected_live_launch_permit_digest=permit.payload_digest,
        expected_live_readiness_report_digest=prepared.live_readiness_report_digest,
    )
    if verified != permit:
        _fail("live launch permit changed during immediate verification")
    return permit


def total_coloring_distributed_process_commands(
    deployment: PreparedTotalColoringDistributedCampaign,
    *,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> PinnedSingleVMProcessCommands:
    """Build six credential-free argv vectors for the pinned supervisor."""

    deployment.__post_init__()
    permit_digest = _digest(
        expected_live_launch_permit_digest, "live launch permit"
    )
    report_digest = _digest(
        expected_live_readiness_report_digest, "live readiness report"
    )
    environment = Path(shutil.which("env") or "")
    python = Path(sys.executable).resolve(strict=True)
    if not environment.is_absolute():
        _fail("absolute env executable is unavailable")
    base = (
        environment.resolve(strict=True).as_posix(),
        "PYTHONPATH=src",
        python.as_posix(),
        "-m",
        "proofgraph_target_pilots.distributed_campaign",
    )
    root = deployment.launch.paths.run_root.as_posix()
    launch_evidence = (
        "--live-launch-permit-digest",
        permit_digest,
        "--live-readiness-report-digest",
        report_digest,
    )
    return PinnedSingleVMProcessCommands(
        coordinator_argv=(
            *base,
            "coordinator",
            "--run-root",
            root,
            *launch_evidence,
        ),
        worker_argvs=tuple(
            (
                *base,
                "worker",
                "--run-root",
                root,
                "--slot",
                str(slot),
                *launch_evidence,
            )
            for slot in range(PINNED_WORKER_COUNT)
        ),
        ui_argv=(*base, "ui", "--run-root", root, *launch_evidence),
    )


def _boundary_config(
    deployment: PreparedTotalColoringDistributedCampaign,
) -> SpiderLiveCodexBoundaryConfig:
    manifest = deployment.boundary_manifest
    config = build_spider_live_codex_boundary_config(
        model=manifest.model,
        codex_executable=Path(manifest.codex_executable_path),
        codex_home=Path(manifest.codex_home_path),
        scratch_root=Path(manifest.scratch_root_path),
    )
    if config.manifest() != manifest:
        _fail("installed live Codex boundary differs from the frozen manifest")
    return config


class _TargetCodexExecutor:
    def __init__(
        self,
        *,
        boundary: SpiderLiveCodexBoundaryConfig,
        worker_identity_digest: str,
        checker_identity_digest: str,
        checker: object,
        output_roles: tuple,
        store: FilesystemContentAddressedStore,
        activity_path: Path,
        campaign_by_graph_digest: dict[str, str],
        campaign_by_root_question_digest: dict[str, str],
    ) -> None:
        self.boundary = boundary
        self.worker_identity_digest = worker_identity_digest
        self.checker_identity_digest = checker_identity_digest
        self.checker = checker
        self.output_roles = output_roles
        self.store = store
        self.activity_path = activity_path
        self.campaign_by_graph_digest = campaign_by_graph_digest
        self.campaign_by_root_question_digest = campaign_by_root_question_digest

    def _campaign_digest(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        task_payload = resolved_inputs[action.envelope.target_digest]
        if kind == TOTAL_COLORING_CANDIDATE_ACTION_KIND:
            task = TotalColoringResearchTask.from_bytes(task_payload)
            mapping = self.campaign_by_graph_digest
            key = task.graph_payload_digest
        elif kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
            task = TotalColoringLemmaTask.from_bytes(task_payload)
            mapping = self.campaign_by_root_question_digest
            key = task.root_claim_digest
        elif kind == TOTAL_COLORING_SKEPTIC_ACTION_KIND:
            task = TotalColoringSkepticTask.from_bytes(task_payload)
            mapping = self.campaign_by_root_question_digest
            key = task.root_claim_digest
        else:
            _fail("live target executor received another action kind")
        try:
            return mapping[key]
        except KeyError as exc:
            raise TotalColoringDistributedCampaignError(
                "live target action is outside the frozen campaign portfolio"
            ) from exc

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        if action.binding.worker_identity_digest != self.worker_identity_digest:
            _fail("live target executor received another worker identity")
        base = self.boundary.worker_config_for_role(CODEX_ROLE_CONSTRUCTOR)
        config = replace(
            base,
            output_role_specs=self.output_roles,
            max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
        )
        progress = ResearchRuntimeActivitySink(
            self.activity_path,
            campaign_digest=self._campaign_digest(action, resolved_inputs),
            action_digest=action.binding.action_digest,
        )
        worker = CodexCliResearchWorker(
            config, environment={}, progress_sink=progress
        )
        executor = CodexCliResearchExecutor(
            worker,
            worker_identity_digest=self.worker_identity_digest,
            store=self.store,
            checkers={self.checker_identity_digest: self.checker},
        )
        return executor.execute(action, dict(resolved_inputs))


def _live_executor_router(
    deployment: PreparedTotalColoringDistributedCampaign,
    cache: FilesystemContentAddressedStore,
    activity_path: Path,
) -> ResearchAttemptExecutorRouter:
    bootstrap = deployment.bootstrap
    boundary = _boundary_config(deployment)
    campaign_by_graph = {
        item.graph_payload_digest: item.campaign_digest
        for item in bootstrap.children
    }
    campaign_by_root = {
        item.root_question_digest: item.campaign_digest
        for item in bootstrap.children
    }

    def model_executor(
        *,
        worker_identity_digest: str,
        checker_identity_digest: str,
        checker: object,
        output_roles: tuple,
    ) -> _TargetCodexExecutor:
        return _TargetCodexExecutor(
            boundary=boundary,
            worker_identity_digest=worker_identity_digest,
            checker_identity_digest=checker_identity_digest,
            checker=checker,
            output_roles=output_roles,
            store=cache,
            activity_path=activity_path,
            campaign_by_graph_digest=campaign_by_graph,
            campaign_by_root_question_digest=campaign_by_root,
        )

    return ResearchAttemptExecutorRouter(
        {
            bootstrap.candidate_worker_identity_digest: model_executor(
                worker_identity_digest=bootstrap.candidate_worker_identity_digest,
                checker_identity_digest=total_coloring_candidate_checker_identity(),
                checker=TotalColoringCandidateChecker(),
                output_roles=total_coloring_codex_output_role_specs(),
            ),
            total_coloring_handoff_worker_identity(): TotalColoringHandoffExecutor(),
            bootstrap.lemma_worker_identity_digest: model_executor(
                worker_identity_digest=bootstrap.lemma_worker_identity_digest,
                checker_identity_digest=total_coloring_theorem_checker_identity(LEMMA_STAGE),
                checker=TotalColoringLemmaChecker(),
                output_roles=total_coloring_theorem_output_role_specs(LEMMA_STAGE),
            ),
            bootstrap.skeptic_worker_identity_digest: model_executor(
                worker_identity_digest=bootstrap.skeptic_worker_identity_digest,
                checker_identity_digest=total_coloring_theorem_checker_identity(SKEPTIC_STAGE),
                checker=TotalColoringSkepticChecker(),
                output_roles=total_coloring_theorem_output_role_specs(SKEPTIC_STAGE),
            ),
        }
    )


def _campaign_action_kinds(result: ResearchCampaignResult) -> tuple[str, ...]:
    by_digest = {
        binding.action_digest: binding for binding in result.state.completed_actions
    }
    return tuple(
        by_digest[item.selected_action_digest].action_kind
        for item in result.journal_state.decisions
    )


def _compressed_action_kinds(stages: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(
        stage
        for index, stage in enumerate(stages)
        if index == 0 or stages[index - 1] != stage
    )


def _complete_causal_result(result: ResearchCampaignResult) -> bool:
    """Classify a terminal child without granting its artifacts authority."""

    if type(result) is not ResearchCampaignResult:
        raise TypeError("result must be an exact ResearchCampaignResult")
    stages = _campaign_action_kinds(result)
    required_media = (
        TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
        TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
        TOTAL_COLORING_LEMMA_MEDIA_TYPE,
        TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    )
    return (
        _compressed_action_kinds(stages) == TOTAL_COLORING_CAUSAL_STAGES
        and len(stages) == result.state.completed_steps
        and 4 <= result.state.completed_steps <= 8
        and result.state.failed_steps == result.state.completed_steps - 4
        and all(
            sum(item.media_type == media_type for item in result.state.artifacts) == 1
            for media_type in required_media
        )
    )


def _journal_action_kinds(state: Any, journal: ResearchJournal) -> tuple[str, ...]:
    stages: list[str] = []
    for decision in state.decisions:
        action = journal.load_proposed_action(decision.selected_action_digest)
        # Binding the work revalidates the decision/action identity even for a
        # partial diagnostic row.  The report never trusts an action kind read
        # from an unbound object.
        ResearchWorkOrder.bind(decision, action)
        stages.append(action.binding.action_kind)
    return tuple(stages)


def _single_artifact(result: ResearchCampaignResult, media_type: str):  # type: ignore[no-untyped-def]
    matches = tuple(item for item in result.state.artifacts if item.media_type == media_type)
    if len(matches) != 1:
        _fail(f"terminal campaign lacks exactly one {media_type} artifact")
    return matches[0]


def _terminal_report(
    bootstrap: TotalColoringDistributedBootstrap,
    results: tuple[ResearchCampaignResult, ...],
    store: FilesystemContentAddressedStore,
    broker: ExperimentalSQLiteResearchBroker,
    journal: ResearchJournal,
    *,
    coordinator_epoch: int,
    started_ns: int,
    live_launch_permit_digest: str,
    live_readiness_report_digest: str,
) -> bytes:
    permit_digest = _digest(live_launch_permit_digest, "live launch permit")
    readiness_digest = _digest(
        live_readiness_report_digest, "live readiness report"
    )
    by_campaign = {item.spec.campaign_digest: item for item in results}
    rows: list[dict[str, Any]] = []
    for child in bootstrap.children:
        result = by_campaign.get(child.campaign_digest)
        if result is None:
            _fail("terminal fleet omitted a configured child")
        stages = _campaign_action_kinds(result)
        principals: list[str] = []
        for decision in result.journal_state.decisions:
            action = journal.load_proposed_action(decision.selected_action_digest)
            work = ResearchWorkOrder.bind(decision, action)
            consumer = broker.state(work.work_digest).lease_consumer_id
            if type(consumer) is not str or ":" not in consumer:
                _fail("terminal work lost its authenticated consumer attribution")
            principals.append(consumer.split(":", 1)[0])
        if (
            not _complete_causal_result(result)
            or len(principals) != len(stages)
        ):
            _fail("terminal child did not complete the four causal stages")
        handoff_index = stages.index(TOTAL_COLORING_HANDOFF_ACTION_KIND)
        skeptic_index = stages.index(TOTAL_COLORING_SKEPTIC_ACTION_KIND)
        if (
            principals[handoff_index - 1] == principals[handoff_index]
            or principals[skeptic_index - 1] == principals[skeptic_index]
        ):
            _fail("terminal child did not cross principals at causal boundaries")
        certificate_artifact = _single_artifact(
            result, TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
        )
        handoff_artifact = _single_artifact(result, TOTAL_COLORING_HANDOFF_MEDIA_TYPE)
        lemma_artifact = _single_artifact(result, TOTAL_COLORING_LEMMA_MEDIA_TYPE)
        skeptic_artifact = _single_artifact(result, TOTAL_COLORING_SKEPTIC_MEDIA_TYPE)
        handoff = TotalColoringRecoloringHandoff.from_bytes(
            store.get(handoff_artifact.payload_digest)
        )
        lemma = TotalColoringLemmaCandidate.from_bytes(
            store.get(lemma_artifact.payload_digest)
        )
        skeptic = TotalColoringSkepticReport.from_bytes(
            store.get(skeptic_artifact.payload_digest)
        )
        if (
            handoff.certificate_payload_digest != certificate_artifact.payload_digest
            or lemma.source_handoff_payload_digests != (handoff_artifact.payload_digest,)
            or skeptic.lemma_candidate_payload_digest != lemma_artifact.payload_digest
        ):
            _fail("terminal child causal payload binding changed")
        rows.append(
            {
                "action_kinds_in_order": list(stages),
                "campaign_digest": child.campaign_digest,
                "child_id": child.child_id,
                "completed_steps": result.state.completed_steps,
                "failed_steps": result.state.failed_steps,
                "execution_principals_in_order": principals,
                "cross_principal_handoffs_observed": True,
                "final_frontier_digest": result.state.frontier_digest,
                "graph_payload_digest": child.graph_payload_digest,
                "payload_chain": {
                    "candidate": certificate_artifact.payload_digest,
                    "handoff": handoff_artifact.payload_digest,
                    "lemma": lemma_artifact.payload_digest,
                    "skeptic": skeptic_artifact.payload_digest,
                },
                "stop_reason": result.terminal.stop_reason.value,
            }
        )
    return canonical_json_bytes(
        {
            "authority_effect": "none",
            "bootstrap_digest": bootstrap.payload_digest,
            "campaigns": rows,
            "coordinator_epoch": coordinator_epoch,
            "live_launch_permit_digest": permit_digest,
            "live_readiness_report_digest": readiness_digest,
            "mathematical_authority": False,
            "negative_claims_enabled": False,
            "profile": TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE,
            "schema_version": 1,
            "wall_time_ms": (time.monotonic_ns() - started_ns + 999_999) // 1_000_000,
        }
    )


def _partial_failure_report(
    bootstrap: TotalColoringDistributedBootstrap,
    results: tuple[ResearchCampaignResult, ...],
    broker: ExperimentalSQLiteResearchBroker,
    journal: ResearchJournal,
    *,
    coordinator_epoch: int,
    started_ns: int,
    live_launch_permit_digest: str,
    live_readiness_report_digest: str,
    operational_failure_kind: str | None = None,
) -> bytes | None:
    """Return a fail-fast snapshot when a child cannot continue.

    A transport dead letter cannot become a checked campaign terminal: its
    journal still has the open decision whose final lease expired.  Waiting for
    ``fleet.all_terminal`` would therefore wait until the seven-day campaign
    wall-time limit.  A naturally terminal child can likewise stop after its
    strategies are exhausted without producing the four checked artifacts.

    This report is only an authority-inert operational snapshot.  It does not
    synthesize a journal terminal, mark a theorem false, or turn transport
    exhaustion into mathematical evidence.
    """

    if (
        operational_failure_kind is not None
        and operational_failure_kind not in _TOTAL_COLORING_OPERATIONAL_FAILURE_KINDS
    ):
        _fail("operational failure kind is outside the bounded lifecycle")
    permit_digest = _digest(live_launch_permit_digest, "live launch permit")
    readiness_digest = _digest(
        live_readiness_report_digest, "live readiness report"
    )
    by_campaign = {item.spec.campaign_digest: item for item in results}
    if len(by_campaign) != len(results):
        _fail("failure snapshot contains duplicate terminal campaigns")

    rows: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for child in bootstrap.children:
        state = journal.resume(child.campaign_digest)
        result = by_campaign.get(child.campaign_digest)
        if (state.campaign_terminal is None) != (result is None):
            _fail("fleet terminal result differs from retained journal state")
        stages = _journal_action_kinds(state, journal)
        open_work: dict[str, Any] | None = None
        state_label = "in_progress"
        stop_reason: str | None = None
        if result is not None:
            stop_reason = result.terminal.stop_reason.value
            if _complete_causal_result(result):
                state_label = "complete_causal_chain"
            else:
                state_label = "campaign_terminal_failure"
                failures.append(
                    {
                        "action_kind": None,
                        "campaign_digest": child.campaign_digest,
                        "child_id": child.child_id,
                        "dead_letter_reason": None,
                        "decision_digest": None,
                        "delivery_count": None,
                        "failure_kind": "campaign_terminal_without_causal_chain",
                        "max_deliveries": None,
                        "stop_reason": stop_reason,
                        "work_digest": None,
                    }
                )
        elif state.open_decision is None:
            state_label = "not_started"
        else:
            decision = state.open_decision
            action = journal.load_proposed_action(decision.selected_action_digest)
            work = ResearchWorkOrder.bind(decision, action)
            work_state = broker.state(work.work_digest)
            if (
                work_state.campaign_digest != child.campaign_digest
                or work_state.decision_digest != decision.decision_digest
            ):
                _fail("failure snapshot broker work is cross-wired")
            open_work = {
                "action_kind": action.binding.action_kind,
                "decision_digest": decision.decision_digest,
                "status": work_state.status,
                "work_digest": work.work_digest,
            }
            if work_state.status == "dead_letter":
                state_label = "transport_dead_letter"
                failures.append(
                    {
                        "action_kind": action.binding.action_kind,
                        "campaign_digest": child.campaign_digest,
                        "child_id": child.child_id,
                        "dead_letter_reason": work_state.dead_letter_reason,
                        "decision_digest": decision.decision_digest,
                        "delivery_count": work_state.delivery_count,
                        "failure_kind": "transport_dead_letter",
                        "max_deliveries": work_state.max_deliveries,
                        "stop_reason": None,
                        "work_digest": work.work_digest,
                    }
                )
        rows.append(
            {
                "action_kinds_in_order": list(stages),
                "campaign_digest": child.campaign_digest,
                "child_id": child.child_id,
                "completed_steps": state.completed_steps,
                "failed_steps": state.failed_steps,
                "final_frontier_digest": state.frontier_digest,
                "graph_payload_digest": child.graph_payload_digest,
                "open_work": open_work,
                "state": state_label,
                "stop_reason": stop_reason,
            }
        )

    if not failures and operational_failure_kind is not None:
        selected = next(
            (
                row
                for row in rows
                if row["state"] != "complete_causal_chain"
            ),
            None,
        )
        if selected is None:
            return None
        open_work = selected["open_work"]
        failures.append(
            {
                "action_kind": (
                    None if open_work is None else open_work["action_kind"]
                ),
                "campaign_digest": selected["campaign_digest"],
                "child_id": selected["child_id"],
                "dead_letter_reason": None,
                "decision_digest": (
                    None if open_work is None else open_work["decision_digest"]
                ),
                "delivery_count": None,
                "failure_kind": operational_failure_kind,
                "max_deliveries": None,
                "stop_reason": selected["stop_reason"],
                "work_digest": (
                    None if open_work is None else open_work["work_digest"]
                ),
            }
        )
        selected["state"] = operational_failure_kind
    if not failures:
        return None
    return canonical_json_bytes(
        {
            "authority_effect": "none",
            "bootstrap_digest": bootstrap.payload_digest,
            "campaigns": rows,
            "coordinator_epoch": coordinator_epoch,
            "failures": sorted(
                failures,
                key=lambda item: (item["campaign_digest"], item["failure_kind"]),
            ),
            "live_launch_permit_digest": permit_digest,
            "live_readiness_report_digest": readiness_digest,
            "mathematical_authority": False,
            "negative_claims_enabled": False,
            "outcome": "partial_failure",
            "profile": TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE,
            "schema_version": 1,
            "wall_time_ms": (
                time.monotonic_ns() - started_ns + 999_999
            )
            // 1_000_000,
        }
    )


def _coordinator_report_for_tick(
    bootstrap: TotalColoringDistributedBootstrap,
    tick: Any,
    store: FilesystemContentAddressedStore,
    broker: ExperimentalSQLiteResearchBroker,
    journal: ResearchJournal,
    *,
    coordinator_epoch: int,
    started_ns: int,
    live_launch_permit_digest: str,
    live_readiness_report_digest: str,
) -> tuple[bytes, int] | None:
    """Map one fleet tick to an exact report and process exit disposition."""

    failure = _partial_failure_report(
        bootstrap,
        tick.terminal_results,
        broker,
        journal,
        coordinator_epoch=coordinator_epoch,
        started_ns=started_ns,
        live_launch_permit_digest=live_launch_permit_digest,
        live_readiness_report_digest=live_readiness_report_digest,
    )
    if failure is not None:
        return failure, 2
    if not tick.all_terminal:
        return None
    return (
        _terminal_report(
            bootstrap,
            tick.terminal_results,
            store,
            broker,
            journal,
            coordinator_epoch=coordinator_epoch,
            started_ns=started_ns,
            live_launch_permit_digest=live_launch_permit_digest,
            live_readiness_report_digest=live_readiness_report_digest,
        ),
        0,
    )


def _retained_terminal_results(
    slots: tuple[DistributedCampaignSlot, ...],
    journal: ResearchJournal,
    runner: ResearchCampaignRunner,
) -> tuple[ResearchCampaignResult, ...]:
    """Reconstruct only already-sealed children without opening new work."""

    results: list[ResearchCampaignResult] = []
    for slot in slots:
        if journal.resume(slot.campaign_digest).campaign_terminal is None:
            continue
        result = runner.advance_to_open_decision(
            slot.spec, slot.initial_graph, slot.adapter
        )
        if type(result) is not ResearchCampaignResult:
            _fail("sealed Total Coloring child did not replay to a terminal result")
        results.append(result)
    return tuple(sorted(results, key=lambda item: item.spec.campaign_digest))


def _preserve_or_write_terminal_report(
    path: Path,
    payload: bytes,
) -> None:
    generated = _canonical_object(
        payload, MAX_TOTAL_COLORING_REPORT_BYTES, "generated terminal report"
    )
    if not path.exists():
        _write_new_owner_file(path, payload)
        return
    retained_payload = _read_owner_file(
        path, MAX_TOTAL_COLORING_REPORT_BYTES, "retained terminal report"
    )
    retained = _canonical_object(
        retained_payload, MAX_TOTAL_COLORING_REPORT_BYTES, "retained terminal report"
    )
    retained_failure = retained.get("outcome") == "partial_failure"
    generated_failure = generated.get("outcome") == "partial_failure"
    stable_fields = frozenset(
        {
            "authority_effect",
            "bootstrap_digest",
            "live_launch_permit_digest",
            "live_readiness_report_digest",
            "mathematical_authority",
            "negative_claims_enabled",
            "outcome",
            "profile",
            "schema_version",
        }
    )
    if any(retained.get(field) != generated.get(field) for field in stable_fields):
        _fail("retained terminal report differs from replayed campaign facts")
    if retained_failure or generated_failure:
        if not retained_failure or not generated_failure:
            _fail("retained terminal report outcome changed on replay")
        retained_failures = retained.get("failures")
        generated_failures = generated.get("failures")
        if (
            type(retained_failures) is not list
            or not retained_failures
            or type(generated_failures) is not list
            or any(item not in generated_failures for item in retained_failures)
        ):
            _fail("retained failure causes changed on replay")
    elif retained.get("campaigns") != generated.get("campaigns"):
        _fail("retained terminal report differs from replayed campaign facts")
    for value, label in (
        (retained.get("coordinator_epoch"), "retained report coordinator epoch"),
        (retained.get("wall_time_ms"), "retained report wall time"),
    ):
        if type(value) is not int or value < 0:
            _fail(f"{label} is invalid")


def run_total_coloring_coordinator(
    run_root: str | Path,
    *,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> int:
    deployment = load_total_coloring_distributed_campaign(run_root)
    verify_total_coloring_distributed_live_launch(
        deployment,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
    )
    paths = deployment.launch.paths
    started = time.monotonic_ns()
    store = FilesystemContentAddressedStore(paths.authority_store_root)
    slots = _materialize_slots(deployment, store, live=True)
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
    # Seed all four journal identities before opening the network listener, so
    # the separately supervised portfolio UI cannot race campaign creation.
    for slot in slots:
        journal.persist_initial_graph(slot.initial_graph)
        journal.append_campaign(slot.spec)
    runner = ResearchCampaignRunner(journal, _NoCoordinatorExecution())
    coordinator = FencedDistributedResearchCoordinator(
        ExperimentalDistributedResearchCoordinator(runner, broker), fence
    )
    fleet = ExperimentalDistributedCampaignFleet(
        coordinator,
        slots,
        max_deliveries=deployment.launch.manifest.budgets.maximum_deliveries,
        # This report binds an expired delivery to its still-open decision.
        record_exhausted_attempts=False,
    )
    # Nothing network-reachable is opened until both durable arbitration
    # surfaces have passed their full retained-state checks.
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
            _fail("Total Coloring coordinator server did not quiesce")
        server_quiesced = True

    def finalize_stable(
        operational_failure_kind: str | None = None,
    ) -> int:
        """Stop admission, drain accepted mutations, and retain one exact report."""

        quiesce_server()
        with fence.guard():
            try:
                terminal_results = _retained_terminal_results(
                    slots, journal, runner
                )
                failure = _partial_failure_report(
                    deployment.bootstrap,
                    terminal_results,
                    broker,
                    journal,
                    coordinator_epoch=fence.epoch.epoch,
                    started_ns=started,
                    live_launch_permit_digest=expected_live_launch_permit_digest,
                    live_readiness_report_digest=(
                        expected_live_readiness_report_digest
                    ),
                    operational_failure_kind=operational_failure_kind,
                )
                if failure is not None:
                    payload = failure
                    exit_code = 2
                elif len(terminal_results) == len(slots):
                    payload = _terminal_report(
                        deployment.bootstrap,
                        terminal_results,
                        store,
                        broker,
                        journal,
                        coordinator_epoch=fence.epoch.epoch,
                        started_ns=started,
                        live_launch_permit_digest=(
                            expected_live_launch_permit_digest
                        ),
                        live_readiness_report_digest=(
                            expected_live_readiness_report_digest
                        ),
                    )
                    exit_code = 0
                else:
                    _fail(
                        "stable Total Coloring snapshot has no terminal disposition"
                    )
                broker.check_integrity()
                _preserve_or_write_terminal_report(deployment.report_path, payload)
                return exit_code
            finally:
                # Reject every handler which was accepted before listener
                # shutdown but had not yet entered its fence-guarded mutation.
                fence.close()

    try:
        deadline = started + (
            deployment.launch.manifest.budgets.maximum_campaign_wall_time_ms
            * 1_000_000
        )
        while True:
            if stop_requested.is_set():
                return finalize_stable(TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND)
            if time.monotonic_ns() >= deadline:
                return finalize_stable(TOTAL_COLORING_WALL_TIME_FAILURE_KIND)
            tick = fleet.tick()
            disposition = _coordinator_report_for_tick(
                deployment.bootstrap,
                tick,
                store,
                broker,
                journal,
                coordinator_epoch=fence.epoch.epoch,
                started_ns=started,
                live_launch_permit_digest=expected_live_launch_permit_digest,
                live_readiness_report_digest=(
                    expected_live_readiness_report_digest
                ),
            )
            if disposition is not None:
                return finalize_stable()
            if stop_requested.is_set():
                continue
            time.sleep(
                deployment.launch.manifest.budgets.coordinator_poll_interval_ms
                / 1000
            )
    finally:
        try:
            quiesce_server()
        finally:
            try:
                control.close()
                fence.close()
                broker.close()
                ledger.close()
            finally:
                for selected, previous in previous_signal_handlers:
                    signal.signal(selected, previous)


def run_total_coloring_worker(
    run_root: str | Path,
    slot: int,
    *,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> int:
    deployment = load_total_coloring_distributed_campaign(run_root)
    verify_total_coloring_distributed_live_launch(
        deployment,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
    )
    if type(slot) is not int or not 0 <= slot < PINNED_WORKER_COUNT:
        _fail("worker slot is outside the pinned fleet")
    enrollment = deployment.launch.topology.workers[slot]
    cache = FilesystemContentAddressedStore(deployment.launch.paths.worker_cache_root(slot))
    router = _live_executor_router(
        deployment,
        cache,
        deployment.launch.paths.worker_activity_path(slot),
    )
    if enrollment.capabilities != total_coloring_worker_route_assignments(
        deployment.bootstrap
    )[slot]:
        _fail("worker enrollment differs from the target route inventory")
    agent = DistributedWorkerAgent(
        deployment.launch.worker_client(slot),
        consumer_id=f"total-coloring-worker-{slot:03d}",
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
                deployment.launch.manifest.budgets.worker_poll_interval_ms / 1000
            )
            continue
        except OSError:
            time.sleep(
                deployment.launch.manifest.budgets.worker_poll_interval_ms / 1000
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
                deployment.launch.manifest.budgets.worker_poll_interval_ms / 1000
            )


def run_total_coloring_ui(
    run_root: str | Path,
    *,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> int:
    deployment = load_total_coloring_distributed_campaign(run_root)
    verify_total_coloring_distributed_live_launch(
        deployment,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
    )
    from proofgraph_research.web_ui import serve

    values = deployment.launch.web_ui_kwargs(
        deployment.bootstrap.campaign_digests[0]
    )
    # Worker-specific progress is relayed into distributed_activity_path.  A
    # single central sidecar cannot correctly represent four campaigns.  The
    # UI owns its ordinary derived observation index at the journal default.
    values["observation_index_path"] = None
    values["runtime_activity_path"] = None
    serve(**values)  # type: ignore[arg-type]
    return 0


def run_total_coloring_distributed_campaign(
    run_root: str | Path,
    *,
    timeout_seconds: float,
    expected_live_launch_permit_digest: str,
    expected_live_readiness_report_digest: str,
) -> PinnedSingleVMProcessRun:
    deployment = load_total_coloring_distributed_campaign(run_root)
    verify_total_coloring_distributed_live_launch(
        deployment,
        expected_live_launch_permit_digest=expected_live_launch_permit_digest,
        expected_live_readiness_report_digest=expected_live_readiness_report_digest,
    )
    supervisor = PinnedSingleVMProcessSupervisor(
        deployment.launch,
        total_coloring_distributed_process_commands(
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


def reopen_total_coloring_distributed_campaign(
    run_root: str | Path,
) -> dict[str, Any]:
    deployment = load_total_coloring_distributed_campaign(run_root)
    store = FilesystemContentAddressedStore(deployment.launch.paths.authority_store_root)
    ledger = SQLiteLedger(deployment.launch.paths.authority_ledger_path)
    broker = ExperimentalSQLiteResearchBroker(
        deployment.launch.paths.broker_database_path, store
    )
    try:
        slots = _materialize_slots(deployment, store, live=True)
        journal = ResearchJournal(ledger, store)
        rows = []
        for slot in slots:
            state = journal.resume(slot.campaign_digest)
            rows.append(
                {
                    "campaign_digest": slot.campaign_digest,
                    "completed_steps": state.completed_steps,
                    "failed_steps": state.failed_steps,
                    "terminal": state.campaign_terminal is not None,
                }
            )
        broker.check_integrity()
        counts = broker.counts
        report_digest = None
        if deployment.report_path.exists():
            payload = _read_owner_file(
                deployment.report_path,
                MAX_TOTAL_COLORING_REPORT_BYTES,
                "Total Coloring campaign report",
            )
            raw = _canonical_object(
                payload, MAX_TOTAL_COLORING_REPORT_BYTES, "Total Coloring campaign report"
            )
            if raw.get("profile") != TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE:
                _fail("Total Coloring campaign report profile changed")
            report_digest = sha256_digest(payload)
        return {
            "authority_effect": "none",
            "bootstrap_digest": deployment.bootstrap.payload_digest,
            "broker_counts": {
                "acknowledged": counts.acknowledged,
                "completed": counts.completed,
                "dead_letter": counts.dead_letter,
                "leased": counts.leased,
                "pending": counts.pending,
                "total": counts.total,
            },
            "campaigns": rows,
            "mathematical_authority": False,
            "profile": TOTAL_COLORING_DISTRIBUTED_REOPEN_PROFILE,
            "report_digest": report_digest,
            "schema_version": 1,
        }
    finally:
        broker.close()
        ledger.close()


def _fixture_paths(root: Path) -> dict[str, Path]:
    return {
        "activity": root / "distributed-activity.sqlite3",
        "barrier": root / "candidate-lease-barrier",
        "bootstrap": root / TOTAL_COLORING_BOOTSTRAP_FILENAME,
        "boundary": root / TOTAL_COLORING_BOUNDARY_FILENAME,
        "broker": root / "broker.sqlite3",
        "config": root / TOTAL_COLORING_FIXTURE_CONFIG_FILENAME,
        "fence": root / "fence",
        "ledger": root / "authority.sqlite3",
        "objects": root / "objects",
        "report": root / TOTAL_COLORING_FIXTURE_REPORT_FILENAME,
        "secrets": root / TOTAL_COLORING_FIXTURE_SECRETS_FILENAME,
        "target": root / "target.json",
        "workers": root / "workers",
    }


def _fixture_config(root: Path) -> dict[str, Any]:
    paths = _fixture_paths(root)
    raw = _canonical_object(
        _read_owner_file(
            paths["config"],
            MAX_TOTAL_COLORING_BOOTSTRAP_BYTES,
            "distributed fixture config",
        ),
        MAX_TOTAL_COLORING_BOOTSTRAP_BYTES,
        "distributed fixture config",
    )
    expected = frozenset(
        {
            "authority_effect",
            "bootstrap_digest",
            "coordinator_port",
            "mathematical_authority",
            "profile",
            "schema_version",
            "ui_port",
        }
    )
    _exact_dict(raw, expected, "distributed fixture config")
    if (
        raw["profile"] != TOTAL_COLORING_FIXTURE_PROFILE
        or raw["schema_version"] != 1
        or raw["authority_effect"] != "none"
        or raw["mathematical_authority"] is not False
    ):
        _fail("distributed fixture constants changed")
    _digest(raw["bootstrap_digest"], "fixture bootstrap")
    for name in ("coordinator_port", "ui_port"):
        if type(raw[name]) is not int or not 1 <= raw[name] <= 65535:
            _fail(f"distributed fixture {name} is invalid")
    return raw


def _fixture_secrets(root: Path) -> tuple[str, ...]:
    raw = _canonical_object(
        _read_owner_file(
            _fixture_paths(root)["secrets"],
            64 * 1024,
            "distributed fixture secrets",
        ),
        64 * 1024,
        "distributed fixture secrets",
    )
    _exact_dict(raw, frozenset({"profile", "tokens"}), "distributed fixture secrets")
    tokens = raw["tokens"]
    if raw["profile"] != "proofgraph.targets/total-coloring-fixture-secrets@1" or type(tokens) is not list or len(tokens) != 4:
        _fail("distributed fixture secrets are malformed")
    if any(type(item) is not str or len(item) != 64 for item in tokens):
        _fail("distributed fixture token is malformed")
    return tuple(tokens)


def prepare_total_coloring_distributed_fixture(
    root: str | Path,
    *,
    coordinator_port: int,
    ui_port: int,
    boundary_manifest: SpiderLiveCodexBoundaryManifest,
    target_snapshot_payload: bytes,
) -> TotalColoringDistributedBootstrap:
    """Prepare a secret-on-disk, no-model process rehearsal below ``root``."""

    selected = Path(root).resolve()
    if selected == Path("/") or selected.is_symlink():
        _fail("distributed fixture root is unsafe")
    _owner_directory(selected)
    paths = _fixture_paths(selected)
    for key in ("barrier", "fence", "objects", "workers"):
        _owner_directory(paths[key])
    store = FilesystemContentAddressedStore(paths["objects"])
    bootstrap, _slots = _build_bootstrap(
        model=boundary_manifest.model,
        boundary_manifest=boundary_manifest,
        target_snapshot_payload=target_snapshot_payload,
        store=store,
        live=False,
    )
    _write_new_owner_file(paths["bootstrap"], bootstrap.to_bytes())
    _write_new_owner_file(paths["boundary"], boundary_manifest.to_bytes())
    _write_new_owner_file(paths["target"], target_snapshot_payload)
    _write_new_owner_file(
        paths["config"],
        canonical_json_bytes(
            {
                "authority_effect": "none",
                "bootstrap_digest": bootstrap.payload_digest,
                "coordinator_port": coordinator_port,
                "mathematical_authority": False,
                "profile": TOTAL_COLORING_FIXTURE_PROFILE,
                "schema_version": 1,
                "ui_port": ui_port,
            }
        ),
    )
    _write_new_owner_file(
        paths["secrets"],
        canonical_json_bytes(
            {
                "profile": "proofgraph.targets/total-coloring-fixture-secrets@1",
                "tokens": [secrets.token_hex(32) for _slot in range(4)],
            }
        ),
    )
    return bootstrap


def _load_fixture(
    root: str | Path,
) -> tuple[
    Path,
    dict[str, Any],
    TotalColoringDistributedBootstrap,
    SpiderLiveCodexBoundaryManifest,
    FilesystemContentAddressedStore,
    tuple[DistributedCampaignSlot, ...],
]:
    selected = Path(root).resolve(strict=True)
    config = _fixture_config(selected)
    paths = _fixture_paths(selected)
    bootstrap = TotalColoringDistributedBootstrap.from_bytes(
        _read_owner_file(
            paths["bootstrap"],
            MAX_TOTAL_COLORING_BOOTSTRAP_BYTES,
            "distributed fixture bootstrap",
        )
    )
    if bootstrap.payload_digest != config["bootstrap_digest"]:
        _fail("distributed fixture bootstrap differs from config")
    boundary = SpiderLiveCodexBoundaryManifest.from_bytes(
        _read_owner_file(
            paths["boundary"],
            MAX_TOTAL_COLORING_BOUNDARY_BYTES,
            "distributed fixture boundary",
        )
    )
    target = _read_owner_file(paths["target"], 1024 * 1024, "fixture target")
    store = FilesystemContentAddressedStore(paths["objects"])
    rebuilt, slots = _build_bootstrap(
        model=bootstrap.model,
        boundary_manifest=boundary,
        target_snapshot_payload=target,
        store=store,
        live=False,
    )
    if rebuilt != bootstrap:
        _fail("distributed fixture reconstruction differs")
    return selected, config, bootstrap, boundary, store, slots


class _FixtureModelStageExecutor:
    """Structured fixed-output control for routing and causal-plumbing only."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.certificates = {
            item.graph_payload_digest: item.to_bytes()
            for item in fixture_total_coloring_certificates().values()
        }

    def _barrier(self, action_digest: str) -> None:
        directory = _fixture_paths(self.root)["barrier"]
        marker = directory / f"{action_digest.removeprefix('sha256:')}.lease"
        if not marker.exists():
            _write_new_owner_file(marker, b"leased\n")
        deadline = time.monotonic() + 10
        while len(tuple(directory.glob("*.lease"))) < 2:
            if time.monotonic() >= deadline:
                _fail("fixture workers did not hold two overlapping candidate leases")
            time.sleep(0.01)

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        if kind == TOTAL_COLORING_CANDIDATE_ACTION_KIND:
            self._barrier(action.binding.action_digest)
            task = TotalColoringResearchTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            try:
                payload = self.certificates[task.graph_payload_digest]
            except KeyError as exc:
                raise TotalColoringDistributedCampaignError(
                    "fixture candidate graph is not frozen"
                ) from exc
            media_type = TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE
            checker = TotalColoringCandidateChecker()
        elif kind == TOTAL_COLORING_LEMMA_ACTION_KIND:
            task = TotalColoringLemmaTask.from_bytes(
                resolved_inputs[action.envelope.target_digest]
            )
            payload = TotalColoringLemmaCandidate(
                task_payload_digest=task.payload_digest,
                source_handoff_payload_digests=task.source_handoff_payload_digests,
                candidate_id="fixture-missing-color-fan-extension",
                hypotheses=(
                    "A checked degree-at-most-six local coloring profile is available.",
                ),
                conclusion=(
                    "A bounded fan rotation either extends the partial total "
                    "coloring or isolates an obstruction."
                ),
                mechanism=(
                    "Fixture-only causal control consuming the exact checked "
                    "recoloring handoff."
                ),
                proof_obligations=(
                    "Prove conflict preservation for every fan rotation.",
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
                    "The fixture does not prove descent of the obstruction measure.",
                ),
                generalization_risks=(
                    "Four finite graphs do not establish the universal theorem.",
                ),
                recommended_next_actions=(
                    "Use live discovery to resolve the explicit fan-rotation obligations.",
                ),
            ).to_bytes()
            media_type = TOTAL_COLORING_SKEPTIC_MEDIA_TYPE
            checker = TotalColoringSkepticChecker()
        else:
            _fail("fixture model stage received an unsupported action")

        def worker(_envelope):  # type: ignore[no-untyped-def]
            return ((media_type, payload),)

        return InProcessResearchExecutor(
            ResearchComponentRegistry(
                workers={action.binding.worker_identity_digest: worker},
                checkers={action.binding.checker_identity_digest: checker},
            )
        ).execute(action, resolved_inputs)


def _fixture_router(
    root: Path, bootstrap: TotalColoringDistributedBootstrap
) -> ResearchAttemptExecutorRouter:
    model = _FixtureModelStageExecutor(root)
    return ResearchAttemptExecutorRouter(
        {
            bootstrap.candidate_worker_identity_digest: model,
            total_coloring_handoff_worker_identity(): TotalColoringHandoffExecutor(),
            bootstrap.lemma_worker_identity_digest: model,
            bootstrap.skeptic_worker_identity_digest: model,
        }
    )


def run_total_coloring_fixture_coordinator(root: str | Path) -> int:
    selected, config, bootstrap, _boundary, store, slots = _load_fixture(root)
    paths = _fixture_paths(selected)
    started = time.monotonic_ns()
    ledger = SQLiteLedger(paths["ledger"])
    broker = ExperimentalSQLiteResearchBroker(
        paths["broker"], store, lease_duration_ns=30_000_000_000, max_deliveries=3
    )
    fence = CoordinatorFence.acquire(paths["fence"])
    runner = ResearchCampaignRunner(ResearchJournal(ledger, store), _NoCoordinatorExecution())
    coordinator = FencedDistributedResearchCoordinator(
        ExperimentalDistributedResearchCoordinator(runner, broker), fence
    )
    fleet = ExperimentalDistributedCampaignFleet(coordinator, slots, max_deliveries=3)
    tokens = _fixture_secrets(selected)
    assignments = total_coloring_worker_route_assignments(bootstrap)
    principals = tuple(
        DistributedWorkerPrincipal(
            f"fixture-worker-{slot:03d}",
            tokens[slot],
            bootstrap.payload_digest,
            assignments[slot],
        )
        for slot in range(4)
    )
    server = create_distributed_server(
        "127.0.0.1",
        config["coordinator_port"],
        FencedBrokerService(broker, fence, object_service=store),
        principals,
    )
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
    thread.start()
    report_payload: bytes | None = None
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            tick = fleet.tick()
            if tick.all_terminal:
                broker.check_integrity()
                base = json.loads(
                    _terminal_report(
                        bootstrap,
                        tick.terminal_results,
                        store,
                        broker,
                        runner.journal,
                        coordinator_epoch=fence.epoch.epoch,
                        started_ns=started,
                        live_launch_permit_digest=(
                            TOTAL_COLORING_FIXTURE_PERMIT_DIGEST
                        ),
                        live_readiness_report_digest=(
                            TOTAL_COLORING_FIXTURE_READINESS_DIGEST
                        ),
                    )
                )
                base["profile"] = TOTAL_COLORING_FIXTURE_REPORT_PROFILE
                base["fixture_only"] = True
                base["candidate_lease_barrier_participants"] = len(
                    tuple(paths["barrier"].glob("*.lease"))
                )
                base["overlapping_candidate_leases_observed"] = (
                    base["candidate_lease_barrier_participants"] >= 2
                )
                base["restart_reopen_passed"] = False
                report_payload = canonical_json_bytes(base)
                break
            time.sleep(0.01)
        if report_payload is None:
            _fail("distributed fixture exceeded its bounded coordinator window")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        fence.close()
        broker.close()
        ledger.close()

    # A fresh broker, ledger, journal, and adapter reconstruction must replay
    # the terminal state before the coordinator is allowed to report success.
    _selected, _config, reopened_bootstrap, _boundary, reopened_store, reopened_slots = (
        _load_fixture(selected)
    )
    reopened_ledger = SQLiteLedger(paths["ledger"])
    reopened_broker = ExperimentalSQLiteResearchBroker(paths["broker"], reopened_store)
    try:
        reopened_broker.check_integrity()
        reopened_journal = ResearchJournal(reopened_ledger, reopened_store)
        for slot in reopened_slots:
            state = reopened_journal.resume(slot.campaign_digest)
            if state.campaign_terminal is None or state.completed_steps != 4:
                _fail("distributed fixture terminal state did not survive reopen")
        if reopened_bootstrap != bootstrap:
            _fail("distributed fixture bootstrap changed across reopen")
    finally:
        reopened_broker.close()
        reopened_ledger.close()
    if report_payload is None:
        _fail("distributed fixture lost its terminal report before reopen")
    final = json.loads(report_payload)
    final["restart_reopen_passed"] = True
    _write_new_owner_file(paths["report"], canonical_json_bytes(final))
    return 0


def run_total_coloring_fixture_worker(root: str | Path, slot: int) -> int:
    selected, config, bootstrap, _boundary, _store, _slots = _load_fixture(root)
    if type(slot) is not int or not 0 <= slot < 4:
        _fail("fixture worker slot is invalid")
    paths = _fixture_paths(selected)
    worker_root = paths["workers"] / f"worker-{slot:03d}"
    _owner_directory(worker_root)
    cache = FilesystemContentAddressedStore(worker_root / "cache")
    agent = DistributedWorkerAgent(
        DistributedHTTPClient(
            f"http://127.0.0.1:{config['coordinator_port']}",
            _fixture_secrets(selected)[slot],
            timeout_seconds=5,
        ),
        consumer_id=f"fixture-consumer-{slot:03d}",
        capabilities=total_coloring_worker_route_assignments(bootstrap)[slot],
        attempt_executor=_fixture_router(selected, bootstrap),
        cache=cache,
        spool_directory=worker_root / "spool",
        heartbeat_interval_seconds=0.05,
        runtime_activity_path=worker_root / "activity.json",
        completion_attempts=3,
        retry_delay_seconds=0.01,
    )
    while True:
        try:
            result = agent.run_once()
        except DistributedWorkerRetryableError:
            time.sleep(0.01)
            continue
        except OSError:
            time.sleep(0.01)
            continue
        except DistributedHTTPError as exc:
            if exc.status == 503 and exc.reason_code == "transport_unavailable":
                time.sleep(0.01)
                continue
            raise
        if result.status == "idle":
            time.sleep(0.01)


def run_total_coloring_fixture_ui(root: str | Path) -> int:
    selected, config, bootstrap, _boundary, _store, _slots = _load_fixture(root)
    from proofgraph_research.web_ui import serve

    paths = _fixture_paths(selected)
    serve(
        ledger_path=paths["ledger"],
        store_path=paths["objects"],
        campaign_digest=bootstrap.campaign_digests[0],
        portfolio_campaign_digests=bootstrap.campaign_digests,
        distributed_state_path=paths["broker"],
        host="127.0.0.1",
        port=config["ui_port"],
    )
    return 0


def _wait_for_port(port: int, process: subprocess.Popen[bytes], deadline: float) -> None:
    while time.monotonic() < deadline:
        if process.poll() is not None:
            _fail(f"fixture listener process exited early with {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.05):
                return
        except OSError:
            time.sleep(0.02)
    _fail(f"fixture listener on port {port} did not become ready")


def _stop_fixture_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except (OSError, ProcessLookupError):
        process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            process.kill()
        process.wait(timeout=5)


def run_spawned_total_coloring_distributed_fixture(
    root: str | Path,
    *,
    repository_root: Path,
    coordinator_port: int,
    ui_port: int,
    boundary_manifest: SpiderLiveCodexBoundaryManifest,
    target_snapshot_payload: bytes,
    timeout_seconds: float = 30,
) -> dict[str, Any]:
    """Spawn coordinator, four workers, and UI; return retained rehearsal facts."""

    selected = Path(root).resolve()
    prepare_total_coloring_distributed_fixture(
        selected,
        coordinator_port=coordinator_port,
        ui_port=ui_port,
        boundary_manifest=boundary_manifest,
        target_snapshot_payload=target_snapshot_payload,
    )
    environment = Path(shutil.which("env") or "").resolve(strict=True)
    python = Path(sys.executable).resolve(strict=True)
    base = (
        environment.as_posix(),
        "PYTHONPATH=src",
        python.as_posix(),
        "-m",
        "proofgraph_target_pilots.distributed_campaign",
    )
    commands = [
        (*base, "fixture-coordinator", "--fixture-root", selected.as_posix()),
        *(
            (*base, "fixture-worker", "--fixture-root", selected.as_posix(), "--slot", str(slot))
            for slot in range(4)
        ),
        (*base, "fixture-ui", "--fixture-root", selected.as_posix()),
    ]
    secret_payload = _read_owner_file(
        _fixture_paths(selected)["secrets"], 64 * 1024, "fixture secrets"
    )
    for command in commands:
        joined = "\0".join(command).encode("utf-8")
        for token in _fixture_secrets(selected):
            if token.encode("ascii") in joined:
                _fail("fixture secret appeared in process argv")
        if secret_payload in joined:
            _fail("fixture secret file appeared in process argv")
    logs = selected / "logs"
    _owner_directory(logs)
    processes: list[subprocess.Popen[bytes]] = []
    handles = []
    try:
        for index, command in enumerate(commands):
            handle = (logs / f"process-{index}.log").open("wb")
            handles.append(handle)
            process = subprocess.Popen(
                command,
                cwd=repository_root,
                stdin=subprocess.DEVNULL,
                stdout=handle,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            processes.append(process)
            if index == 0:
                _wait_for_port(
                    coordinator_port, process, time.monotonic() + min(10, timeout_seconds)
                )
            if index == 5:
                _wait_for_port(ui_port, process, time.monotonic() + min(10, timeout_seconds))
        coordinator = processes[0]
        try:
            code = coordinator.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise TotalColoringDistributedCampaignError(
                "fixture coordinator did not finish within its bound"
            ) from exc
        if code != 0:
            _fail(f"fixture coordinator exited with {code}")
        early = [index for index, process in enumerate(processes[1:], start=1) if process.poll() is not None]
        if early:
            _fail(f"fixture persistent processes exited before teardown: {early}")
    finally:
        for process in reversed(processes):
            _stop_fixture_process(process)
        for handle in handles:
            handle.close()
    payload = _read_owner_file(
        _fixture_paths(selected)["report"],
        MAX_TOTAL_COLORING_REPORT_BYTES,
        "distributed fixture report",
    )
    report = _canonical_object(
        payload, MAX_TOTAL_COLORING_REPORT_BYTES, "distributed fixture report"
    )
    if (
        report.get("profile") != TOTAL_COLORING_FIXTURE_REPORT_PROFILE
        or report.get("restart_reopen_passed") is not True
        or type(report.get("candidate_lease_barrier_participants")) is not int
        or report["candidate_lease_barrier_participants"] < 2
        or report.get("overlapping_candidate_leases_observed") is not True
    ):
        _fail("distributed fixture report did not pass its process gates")
    if len(processes) != 6 or any(process.poll() is None for process in processes):
        _fail("distributed fixture did not cleanly reap all six processes")
    report["clean_teardown_passed"] = True
    report["process_count"] = len(processes)
    report["process_exit_codes"] = [process.returncode for process in processes]
    _replace_owner_file(
        _fixture_paths(selected)["report"], canonical_json_bytes(report)
    )
    return report


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pinned Total Coloring distributed theorem-frontier campaign"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    provision = subparsers.add_parser("provision")
    provision.add_argument("--run-id", required=True)
    provision.add_argument("--model", default=DEFAULT_TOTAL_COLORING_MODEL)
    provision.add_argument("--codex-executable", type=Path)
    provision.add_argument(
        "--model-scratch-root", type=Path, default=DEFAULT_TOTAL_COLORING_MODEL_SCRATCH
    )
    authorize = subparsers.add_parser("authorize")
    authorize.add_argument("--run-root", required=True, type=Path)
    authorize.add_argument(
        "--live-readiness-report", required=True, type=Path
    )
    authorize.add_argument(
        "--live-readiness-report-digest", required=True
    )
    run = subparsers.add_parser("run")
    run.add_argument("--run-root", required=True, type=Path)
    run.add_argument("--timeout-seconds", type=float, default=7 * 24 * 60 * 60)
    run.add_argument("--live-launch-permit-digest", required=True)
    run.add_argument("--live-readiness-report-digest", required=True)
    reopen = subparsers.add_parser("reopen")
    reopen.add_argument("--run-root", required=True, type=Path)
    archive = subparsers.add_parser("archive")
    archive.add_argument("--run-root", required=True, type=Path)
    archive.add_argument("--archive-root", required=True, type=Path)
    restore_replay = subparsers.add_parser("restore-replay")
    restore_replay.add_argument("--archive-root", required=True, type=Path)
    restore_replay.add_argument("--restore-root", required=True, type=Path)
    restore_replay.add_argument("--expected-manifest-digest", required=True)
    coordinator = subparsers.add_parser("coordinator")
    coordinator.add_argument("--run-root", required=True, type=Path)
    coordinator.add_argument("--live-launch-permit-digest", required=True)
    coordinator.add_argument("--live-readiness-report-digest", required=True)
    worker = subparsers.add_parser("worker")
    worker.add_argument("--run-root", required=True, type=Path)
    worker.add_argument("--slot", required=True, type=int)
    worker.add_argument("--live-launch-permit-digest", required=True)
    worker.add_argument("--live-readiness-report-digest", required=True)
    ui = subparsers.add_parser("ui")
    ui.add_argument("--run-root", required=True, type=Path)
    ui.add_argument("--live-launch-permit-digest", required=True)
    ui.add_argument("--live-readiness-report-digest", required=True)
    fixture_coordinator = subparsers.add_parser("fixture-coordinator")
    fixture_coordinator.add_argument("--fixture-root", required=True, type=Path)
    fixture_worker = subparsers.add_parser("fixture-worker")
    fixture_worker.add_argument("--fixture-root", required=True, type=Path)
    fixture_worker.add_argument("--slot", required=True, type=int)
    fixture_ui = subparsers.add_parser("fixture-ui")
    fixture_ui.add_argument("--fixture-root", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    from proofgraph_research.distributed_archive import (
        DistributedArchiveError,
        capture_git_identity,
        restore_campaign_archive,
    )
    from .archive import (
        TotalColoringArchiveError,
        create_total_coloring_campaign_archive,
        reopen_total_coloring_campaign_archive,
    )

    args = _parser().parse_args(argv)
    try:
        if args.command == "provision":
            deployment = provision_total_coloring_distributed_campaign(
                run_id=args.run_id,
                model=args.model,
                codex_executable=args.codex_executable,
                model_scratch_root=args.model_scratch_root,
            )
            print(
                canonical_json_bytes(
                    {
                        "bootstrap_digest": deployment.bootstrap.payload_digest,
                        "campaign_digests": list(deployment.bootstrap.campaign_digests),
                        "live_readiness_root": deployment.live_readiness_root.as_posix(),
                        "run_root": deployment.launch.paths.run_root.as_posix(),
                    }
                ).decode("utf-8")
            )
            return 0
        if args.command == "authorize":
            permit = authorize_total_coloring_distributed_campaign(
                args.run_root,
                live_readiness_report_path=args.live_readiness_report,
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
            deployment = load_total_coloring_distributed_campaign(args.run_root)
            print(
                canonical_json_bytes(
                    {
                        "expires_at_unix_ms": permit.expires_at_unix_ms,
                        "live_launch_permit_digest": permit.payload_digest,
                        "live_launch_permit_path": deployment.live_permit_path(
                            permit.payload_digest
                        ).as_posix(),
                        "live_readiness_report_digest": (
                            permit.live_readiness_report_digest
                        ),
                    }
                ).decode("utf-8")
            )
            return 0
        if args.command == "run":
            result = run_total_coloring_distributed_campaign(
                args.run_root,
                timeout_seconds=args.timeout_seconds,
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
            print(canonical_json_bytes({"completed": result.completed_successfully, "generation": result.generation}).decode("utf-8"))
            return 0 if result.completed_successfully else 2
        if args.command == "reopen":
            print(canonical_json_bytes(reopen_total_coloring_distributed_campaign(args.run_root)).decode("utf-8"))
            return 0
        if args.command == "archive":
            created = create_total_coloring_campaign_archive(
                args.run_root,
                args.archive_root,
                git_identity=capture_git_identity(PINNED_REPOSITORY_ROOT),
            )
            print(
                canonical_json_bytes(
                    {
                        "archive_index_digest": created.index.payload_digest,
                        "archive_manifest_digest": created.manifest.manifest_digest,
                        "campaign_count": len(created.target_replay.campaigns),
                        "live_launch_permit_digest": (
                            created.index.live_launch_permit_digest
                        ),
                        "live_readiness_report_digest": (
                            created.index.live_readiness_report_digest
                        ),
                        "process_generation": created.index.process_generation,
                    }
                ).decode("utf-8")
            )
            return 0
        if args.command == "restore-replay":
            restored = restore_campaign_archive(
                args.archive_root,
                args.restore_root,
                expected_manifest_digest=args.expected_manifest_digest,
            )
            replay = reopen_total_coloring_campaign_archive(
                args.restore_root,
                expected_manifest_digest=args.expected_manifest_digest,
            )
            print(
                canonical_json_bytes(
                    {
                        "archive_index_digest": replay.archive_index_digest,
                        "archive_manifest_digest": restored.manifest_digest,
                        "broker_integrity_passed": replay.broker_integrity_passed,
                        "campaign_count": len(replay.campaigns),
                        "live_launch_permit_digest": (
                            replay.live_launch_permit_digest
                        ),
                        "live_readiness_report_digest": (
                            replay.live_readiness_report_digest
                        ),
                        "process_generation": replay.process_generation,
                    }
                ).decode("utf-8")
            )
            return 0
        if args.command == "coordinator":
            return run_total_coloring_coordinator(
                args.run_root,
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
        if args.command == "worker":
            return run_total_coloring_worker(
                args.run_root,
                args.slot,
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
        if args.command == "ui":
            return run_total_coloring_ui(
                args.run_root,
                expected_live_launch_permit_digest=(
                    args.live_launch_permit_digest
                ),
                expected_live_readiness_report_digest=(
                    args.live_readiness_report_digest
                ),
            )
        if args.command == "fixture-coordinator":
            return run_total_coloring_fixture_coordinator(args.fixture_root)
        if args.command == "fixture-worker":
            return run_total_coloring_fixture_worker(args.fixture_root, args.slot)
        if args.command == "fixture-ui":
            return run_total_coloring_fixture_ui(args.fixture_root)
        _fail("unsupported Total Coloring distributed subcommand")
    except (
        OSError,
        TypeError,
        ValueError,
        RuntimeError,
        TotalColoringDistributedCampaignError,
        TotalColoringLiveLaunchPermitError,
        TotalColoringArchiveError,
        DistributedArchiveError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "DEFAULT_TOTAL_COLORING_MODEL",
    "DEFAULT_TOTAL_COLORING_NATIVE_CODEX",
    "PreparedTotalColoringDistributedCampaign",
    "TOTAL_COLORING_CAUSAL_STAGES",
    "TOTAL_COLORING_DISTRIBUTED_BOOTSTRAP_PROFILE",
    "TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE",
    "TotalColoringDistributedBootstrap",
    "TotalColoringDistributedCampaignError",
    "TotalColoringDistributedChild",
    "authorize_total_coloring_distributed_campaign",
    "fixture_total_coloring_certificates",
    "build_total_coloring_live_boundary_config",
    "load_total_coloring_distributed_campaign",
    "main",
    "provision_total_coloring_distributed_campaign",
    "prepare_total_coloring_distributed_fixture",
    "reopen_total_coloring_distributed_campaign",
    "run_total_coloring_distributed_campaign",
    "run_spawned_total_coloring_distributed_fixture",
    "total_coloring_distributed_graphs",
    "total_coloring_distributed_process_commands",
    "verify_total_coloring_distributed_live_launch",
]
