"""Direct preparation, reopen, and local execution for an exact-spider batch.

Preparation freezes only inputs and execution identities.  In particular it
does not invoke the graceful finder, render a candidate or Lean certificate,
or start Codex.  Those operations remain behind campaign actions selected by
the adapter after the durable seed has been committed.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import sys
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignResult, ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.observer import ResearchObserver
from proofgraph_spider_research.end_to_end_lean import build_lean_source_archive
from proofgraph_spider_research.end_to_end_live import (
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
)
from proofgraph_spider_research.end_to_end_prebuild import (
    run_spider_lean_clean_prebuild,
)
import proofgraph_spiders.graceful as graceful_module
import proofgraph_spiders.graphs as spider_graphs_module
import proofgraph_spiders.independent as independent_module
import proofgraph_spiders.models as spider_models_module
import proofgraph_spiders.search as search_module

from . import guided_search as guided_search_module
from .guided_search import search_graceful_spider_guided

from .codex import (
    ExactSpiderLiveCodexExecutorFactory,
    exact_spider_codex_implementation_identity,
)
from .components import (
    ExactSpiderBoundedDFSChecker,
    ExactSpiderBoundedDFSWorker,
    ExactSpiderCandidatePromotionChecker,
    ExactSpiderCandidatePromotionWorker,
    ExactSpiderFinalAuditChecker,
    ExactSpiderFinalAuditWorker,
    ExactSpiderLeanPreparationChecker,
    ExactSpiderLeanPreparationWorker,
    ExactSpiderThreeLeafAssemblyChecker,
    ExactSpiderThreeLeafAssemblyWorker,
)
from .executor import ExactSpiderBatchHeterogeneousAttemptExecutor
from .experiment import (
    DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS,
    MAX_EXACT_SPIDER_DFS_WALL_TIME_MS,
    ExactSpiderBatchCampaignPlan,
    ExactSpiderBatchCampaignSeed,
    prepare_exact_spider_batch_campaign_seed,
)
from .inconclusive import (
    ExactSpiderInconclusiveSummaryChecker,
    ExactSpiderInconclusiveSummaryWorker,
)
from .lean import (
    DeterministicLeanAttemptExecutor,
    exact_spider_lean_implementation_identity,
    prepare_exact_spider_lean_base_project,
)
from .package import (
    ExactSpiderFrozenPackage,
    load_exact_spider_frozen_package_directory,
)
from .seed import ExactSpiderBatchSeed, prepare_exact_spider_batch_seed
from .wire import (
    STAGE_LIVE_EXPLORATION,
    STAGE_SKEPTIC,
    ExactSpiderBatchWorkflow,
)


class ExactSpiderBatchLaunchError(ValueError):
    """The exact-spider launch is unsafe, inconsistent, or cannot reopen."""


DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY: Final[str] = (
    "problems/spider_graceful_exact41_fresh_batch1"
)
EXACT_SPIDER_FINDER_IDENTITY_PROFILE: Final[str] = (
    "proofgraph.spiders.exact-batch/bounded-dfs-source-closure@2"
)
EXACT_SPIDER_ADDITIONAL_COORDINATOR_SOURCES: Final[tuple[str, ...]] = (
    "codex.py",
    "executor.py",
    "lean.py",
)

_SNAPSHOT_SOURCE_ROOTS: Final[tuple[str, ...]] = (
    "src/proofgraph",
    "src/proofgraph_graphs",
    "src/proofgraph_research",
    "src/proofgraph_spider_exact_batch",
    "src/proofgraph_spider_research",
    "src/proofgraph_spiders",
)


def _fail(message: str) -> None:
    raise ExactSpiderBatchLaunchError(message)


def _absolute_directory(path: Path, *, create: bool, label: str) -> Path:
    if type(path) is not type(Path()):
        _fail(f"{label} must be an exact Path")
    selected = path.resolve(strict=False)
    if create:
        selected.mkdir(parents=True, exist_ok=True)
    if selected.is_symlink() or not selected.is_dir():
        _fail(f"{label} must be a non-symlink directory")
    return selected.resolve(strict=True)


def _absolute_file(path: Path, *, label: str) -> Path:
    if type(path) is not type(Path()):
        _fail(f"{label} must be an exact Path")
    selected = path.resolve(strict=False)
    selected.parent.mkdir(parents=True, exist_ok=True)
    if selected.is_symlink() or (selected.exists() and not selected.is_file()):
        _fail(f"{label} must be a regular non-symlink file when present")
    return selected


def _relative_package_directory(
    repository: Path,
    value: str | Path,
) -> tuple[str, Path]:
    if not isinstance(value, (str, Path)):
        _fail("frozen package directory must be a relative path")
    raw = value.as_posix() if isinstance(value, Path) else value
    if type(raw) is not str or not raw or "\\" in raw or "\0" in raw:
        _fail("frozen package directory must be a relative POSIX path")
    relative = PurePosixPath(raw)
    if (
        relative.is_absolute()
        or relative.as_posix() != raw
        or any(part in {"", ".", ".."} for part in relative.parts)
    ):
        _fail("frozen package directory must be canonical and repository-relative")
    candidate = repository.joinpath(*relative.parts)
    if candidate.is_symlink() or not candidate.is_dir():
        _fail("frozen package directory is absent or symbolic")
    resolved = candidate.resolve(strict=True)
    try:
        observed = resolved.relative_to(repository).as_posix()
    except ValueError as exc:
        raise ExactSpiderBatchLaunchError(
            "frozen package directory escapes the repository"
        ) from exc
    if observed != raw:
        _fail("frozen package directory changes under canonical resolution")
    return observed, resolved


def _retain(
    store: FilesystemContentAddressedStore,
    payload: bytes,
    digest: str,
    *,
    label: str,
) -> None:
    try:
        retained = store.put(payload, expected_id=digest)
        reopened = store.get(digest)
    except Exception as exc:
        raise ExactSpiderBatchLaunchError(f"could not retain {label}") from exc
    if retained != digest or reopened != payload:
        _fail(f"retained {label} differs from its immutable bytes")


def _source_digest(module: object, *, label: str) -> str:
    path = getattr(module, "__file__", None)
    if type(path) is not str:
        _fail(f"{label} source is not file-backed")
    try:
        return sha256_digest(Path(path).read_bytes())
    except OSError as exc:
        raise ExactSpiderBatchLaunchError(f"could not read {label} source") from exc


def exact_spider_bounded_dfs_implementation_identity(
    frozen_package: ExactSpiderFrozenPackage,
    workflow: ExactSpiderBatchWorkflow,
) -> str:
    """Bind the injected deterministic finder without executing it."""

    if type(frozen_package) is not ExactSpiderFrozenPackage:
        _fail("bounded DFS identity requires an exact frozen package")
    if type(workflow) is not ExactSpiderBatchWorkflow:
        _fail("bounded DFS identity requires an exact workflow")
    frozen_package.__post_init__()
    workflow.require_matches(frozen_package.manifest)
    if (
        search_graceful_spider_guided
        is not guided_search_module.search_graceful_spider_guided
        or guided_search_module._legacy_search_graceful_spider
        is not search_module.search_graceful_spider
    ):
        _fail("bounded DFS callable was substituted")

    return sha256_digest(
        canonical_json_bytes(
            {
                "finder": (
                    "proofgraph_spider_exact_batch.guided_search."
                    "search_graceful_spider_guided"
                ),
                "graceful_source_digest": _source_digest(
                    graceful_module, label="primary graceful verifier"
                ),
                "graphs_source_digest": _source_digest(
                    spider_graphs_module, label="spider graph derivation"
                ),
                "guided_search_source_digest": _source_digest(
                    guided_search_module, label="guided bounded DFS"
                ),
                "independent_source_digest": _source_digest(
                    independent_module, label="independent graceful verifier"
                ),
                "models_source_digest": _source_digest(
                    spider_models_module, label="spider models"
                ),
                "coordinator_derivation_identity_digest": (
                    workflow.coordinator_derivation_identity_digest
                ),
                "manifest_payload_digest": frozen_package.manifest.payload_digest,
                "profile": EXACT_SPIDER_FINDER_IDENTITY_PROFILE,
                "legacy_search_source_digest": _source_digest(
                    search_module, label="legacy bounded DFS schema and fallback"
                ),
                "selection_payload_digest": frozen_package.selection.payload_digest,
                "selection_pool_payload_digest": frozen_package.pool.payload_digest,
                "workflow_payload_digest": workflow.payload_digest,
            }
        )
    )


def build_exact_spider_batch_repository_snapshot(
    repository_root: Path,
    *,
    frozen_package_directory: str | Path = (
        DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY
    ),
) -> bytes:
    """Capture the selected frozen package and executable Python source tree."""

    repository = _absolute_directory(repository_root, create=False, label="repository")
    package_relative, package_root = _relative_package_directory(
        repository, frozen_package_directory
    )
    frozen = load_exact_spider_frozen_package_directory(package_root)
    sources: dict[str, bytes] = {}
    roots = (*_SNAPSHOT_SOURCE_ROOTS, package_relative)
    for relative_root in roots:
        root = repository / relative_root
        if root.is_symlink() or not root.is_dir():
            _fail(f"repository snapshot root is absent: {relative_root}")
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(repository)
            if any(part in {"__pycache__", ".lake", ".git"} for part in relative.parts):
                continue
            if path.is_symlink():
                _fail("repository snapshot contains a symbolic link")
            if path.is_dir():
                continue
            if not path.is_file():
                _fail("repository snapshot contains a special entry")
            sources[relative.as_posix()] = path.read_bytes()
    expected_package_files = {
        "selection_pool.json": frozen.pool.to_bytes(),
        "selection_ancestry.json": frozen.selection.to_bytes(),
        "instances.json": frozen.manifest.to_bytes(),
    }
    for filename, payload in expected_package_files.items():
        if sources.get(f"{package_relative}/{filename}") != payload + b"\n":
            _fail(f"repository snapshot {filename} differs from the frozen package")
    if not sources:
        _fail("repository snapshot is empty")
    return build_lean_source_archive(dict(sorted(sources.items())))


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderBatchLaunchLocator:
    """Durable paths and identities sufficient for observation and UI reopen."""

    store_root: Path
    ledger_path: Path
    observation_index_path: Path
    campaign_digest: str
    initial_state_digest: str
    plan_payload_digest: str
    repository_snapshot_digest: str
    lean_base_project_payload_digest: str
    codex_boundary_manifest_digest: str
    workflow_payload_digest: str
    coordinator_derivation_identity_digest: str

    def __post_init__(self) -> None:
        for value, label in (
            (self.campaign_digest, "campaign"),
            (self.initial_state_digest, "initial state"),
            (self.plan_payload_digest, "campaign plan"),
            (self.repository_snapshot_digest, "repository snapshot"),
            (self.lean_base_project_payload_digest, "Lean base project"),
            (self.codex_boundary_manifest_digest, "Codex boundary manifest"),
            (self.workflow_payload_digest, "workflow"),
            (
                self.coordinator_derivation_identity_digest,
                "coordinator derivation",
            ),
        ):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise ExactSpiderBatchLaunchError(f"{label} identity is invalid") from exc
        if any(
            type(path) is not type(Path()) or not path.is_absolute()
            for path in (self.store_root, self.ledger_path, self.observation_index_path)
        ):
            _fail("exact-spider locator paths must be absolute Paths")

    @property
    def runtime_activity_path(self) -> Path:
        return self.ledger_path.with_name(
            f"{self.ledger_path.name}.runtime-activity.json"
        )

    def web_ui_kwargs(self) -> dict[str, object]:
        return {
            "ledger_path": self.ledger_path,
            "store_path": self.store_root,
            "campaign_digest": self.campaign_digest,
            "observation_index_path": self.observation_index_path,
            "runtime_activity_path": self.runtime_activity_path,
        }

    def web_ui_argv(self) -> tuple[str, ...]:
        return (
            sys.executable,
            "-m",
            "proofgraph_research.web_ui",
            "--ledger",
            self.ledger_path.as_posix(),
            "--store",
            self.store_root.as_posix(),
            "--campaign",
            self.campaign_digest,
            "--observation-index",
            self.observation_index_path.as_posix(),
            "--runtime-activity",
            self.runtime_activity_path.as_posix(),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class PreparedExactSpiderBatchLaunch:
    repository_root: Path
    frozen_package_directory: str
    locator: ExactSpiderBatchLaunchLocator
    repository_snapshot: bytes
    lean_base_project_archive: bytes
    live_codex_config: SpiderLiveCodexBoundaryConfig
    codex_boundary_manifest: SpiderLiveCodexBoundaryManifest
    frozen_package: ExactSpiderFrozenPackage
    campaign_seed: ExactSpiderBatchCampaignSeed
    adapter: Any
    store: FilesystemContentAddressedStore
    registry: ResearchComponentRegistry
    in_process_executor: InProcessResearchExecutor
    lean_executor: DeterministicLeanAttemptExecutor
    codex_executor_factory: ExactSpiderLiveCodexExecutorFactory
    attempt_executor: ExactSpiderBatchHeterogeneousAttemptExecutor
    max_dfs_wall_time_ms: int
    max_codex_wall_time_ms: int
    max_codex_tool_calls: int
    max_codex_network_requests: int

    @property
    def seed(self) -> ExactSpiderBatchCampaignSeed:
        return self.campaign_seed

    @property
    def plan(self) -> ExactSpiderBatchCampaignPlan:
        return self.campaign_seed.plan

    @property
    def store_root(self) -> Path:
        return self.locator.store_root

    @property
    def ledger_path(self) -> Path:
        return self.locator.ledger_path

    @property
    def observation_index_path(self) -> Path:
        return self.locator.observation_index_path


def _adapter_for(
    campaign_seed: ExactSpiderBatchCampaignSeed,
    store: FilesystemContentAddressedStore,
    *,
    boundary_profile: str,
) -> Any:
    # Kept as a narrow import seam so importing/preflighting the result-free
    # shell does not itself import or execute any target-producing behavior.
    try:
        from .adapter import ExactSpiderBatchResearchCampaignAdapter
    except ImportError as exc:
        raise ExactSpiderBatchLaunchError(
            "exact-spider campaign adapter is not installed"
        ) from exc
    return ExactSpiderBatchResearchCampaignAdapter(
        campaign_seed,
        store,
        boundary_profile=boundary_profile,
    )


def _attempt_execution_stack(
    *,
    store: FilesystemContentAddressedStore,
    campaign_seed: ExactSpiderBatchCampaignSeed,
    base_project_payload_digest: str,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    expected_manifest: SpiderLiveCodexBoundaryManifest,
    runtime_activity_path: Path,
    max_dfs_wall_time_ms: int,
    max_codex_wall_time_ms: int,
    max_codex_tool_calls: int,
    max_codex_network_requests: int,
) -> tuple[
    ResearchComponentRegistry,
    InProcessResearchExecutor,
    DeterministicLeanAttemptExecutor,
    ExactSpiderLiveCodexExecutorFactory,
    ExactSpiderBatchHeterogeneousAttemptExecutor,
]:
    workflow = campaign_seed.workflow
    plan = campaign_seed.plan
    if (
        base_project_payload_digest != plan.lean_base_project_payload_digest
        or max_dfs_wall_time_ms != plan.max_dfs_wall_time_ms
        or max_codex_wall_time_ms != plan.max_codex_wall_time_ms
        or max_codex_tool_calls != plan.max_codex_tool_calls
        or max_codex_network_requests != plan.max_codex_network_requests
    ):
        _fail("runtime Lean base or action budgets differ from the campaign plan")
    if plan.finder_implementation_digest != (
        exact_spider_bounded_dfs_implementation_identity(
            campaign_seed.frozen_package,
            workflow,
        )
    ):
        _fail("runtime bounded DFS implementation differs from the campaign plan")
    try:
        from .adapter import (
            ExactSpiderBatchFallbackChecker,
            ExactSpiderBatchFallbackWorker,
        )
    except ImportError as exc:
        raise ExactSpiderBatchLaunchError(
            "exact-spider fallback components are not installed"
        ) from exc
    factory = ExactSpiderLiveCodexExecutorFactory(
        live_codex_config,
        expected_boundary_profile=expected_manifest.boundary_profile,
        frozen_package=campaign_seed.frozen_package,
        workflow=workflow,
        campaign_digest=campaign_seed.spec.campaign_digest,
        runtime_activity_path=runtime_activity_path,
    )
    if factory.manifest != expected_manifest:
        _fail("current live Codex boundary differs from preparation")

    workers: dict[str, object] = {}
    checkers: dict[str, object] = {}
    routes: dict[str, str] = {}

    def register(worker: object, checker: object) -> None:
        worker_identity = getattr(worker, "worker_identity_digest", None)
        checker_identity = getattr(checker, "checker_identity_digest", None)
        if type(worker_identity) is not str or type(checker_identity) is not str:
            _fail("exact-spider runtime component lacks an identity")
        workers[worker_identity] = worker
        checkers[checker_identity] = checker
        routes[worker_identity] = checker_identity

    register(
        ExactSpiderCandidatePromotionWorker(store, workflow),
        ExactSpiderCandidatePromotionChecker(workflow),
    )
    register(
        ExactSpiderBoundedDFSWorker(
            store,
            workflow,
            search_graceful_spider_guided,
            plan.finder_implementation_digest,
        ),
        ExactSpiderBoundedDFSChecker(
            workflow,
            plan.finder_implementation_digest,
        ),
    )
    register(
        ExactSpiderLeanPreparationWorker(store, workflow),
        ExactSpiderLeanPreparationChecker(store, workflow),
    )
    register(
        ExactSpiderThreeLeafAssemblyWorker(store, workflow),
        ExactSpiderThreeLeafAssemblyChecker(store, workflow),
    )
    register(
        ExactSpiderFinalAuditWorker(store, workflow),
        ExactSpiderFinalAuditChecker(workflow),
    )
    register(
        ExactSpiderInconclusiveSummaryWorker(store, workflow),
        ExactSpiderInconclusiveSummaryChecker(workflow),
    )
    for stage in (STAGE_LIVE_EXPLORATION, STAGE_SKEPTIC):
        register(
            ExactSpiderBatchFallbackWorker(store, workflow, stage=stage),
            ExactSpiderBatchFallbackChecker(workflow, stage=stage),
        )
    registry = ResearchComponentRegistry(
        workers=workers,  # type: ignore[arg-type]
        checkers=checkers,  # type: ignore[arg-type]
    )
    in_process = InProcessResearchExecutor(registry)
    lean_executor = DeterministicLeanAttemptExecutor(store)
    attempt = ExactSpiderBatchHeterogeneousAttemptExecutor(
        store=store,
        in_process_executor=in_process,
        lean_executor=lean_executor,
        static_routes=routes,
        codex_executor_factory=factory,
    )
    return registry, in_process, lean_executor, factory, attempt


def build_exact_spider_batch_attempt_executor(
    *,
    store: FilesystemContentAddressedStore,
    campaign_seed: ExactSpiderBatchCampaignSeed,
    base_project_payload_digest: str,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    expected_manifest: SpiderLiveCodexBoundaryManifest,
    runtime_activity_path: Path,
    max_dfs_wall_time_ms: int,
    max_codex_wall_time_ms: int,
    max_codex_tool_calls: int,
    max_codex_network_requests: int,
) -> ExactSpiderBatchHeterogeneousAttemptExecutor:
    """Build the pinned attempt routes without constructing an adapter.

    This is the narrow worker-side construction seam.  Unlike the coordinator
    stack, it does not reopen seed payloads or create graph-derivation objects;
    action inputs arrive through the worker's ordinary CAS as they are leased.
    """

    return _attempt_execution_stack(
        store=store,
        campaign_seed=campaign_seed,
        base_project_payload_digest=base_project_payload_digest,
        live_codex_config=live_codex_config,
        expected_manifest=expected_manifest,
        runtime_activity_path=runtime_activity_path,
        max_dfs_wall_time_ms=max_dfs_wall_time_ms,
        max_codex_wall_time_ms=max_codex_wall_time_ms,
        max_codex_tool_calls=max_codex_tool_calls,
        max_codex_network_requests=max_codex_network_requests,
    )[-1]


def _execution_stack(
    *,
    store: FilesystemContentAddressedStore,
    campaign_seed: ExactSpiderBatchCampaignSeed,
    base_project_payload_digest: str,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    expected_manifest: SpiderLiveCodexBoundaryManifest,
    runtime_activity_path: Path,
    max_dfs_wall_time_ms: int,
    max_codex_wall_time_ms: int,
    max_codex_tool_calls: int,
    max_codex_network_requests: int,
) -> tuple[
    Any,
    ResearchComponentRegistry,
    InProcessResearchExecutor,
    DeterministicLeanAttemptExecutor,
    ExactSpiderLiveCodexExecutorFactory,
    ExactSpiderBatchHeterogeneousAttemptExecutor,
]:
    registry, in_process, lean_executor, factory, attempt = (
        _attempt_execution_stack(
            store=store,
            campaign_seed=campaign_seed,
            base_project_payload_digest=base_project_payload_digest,
            live_codex_config=live_codex_config,
            expected_manifest=expected_manifest,
            runtime_activity_path=runtime_activity_path,
            max_dfs_wall_time_ms=max_dfs_wall_time_ms,
            max_codex_wall_time_ms=max_codex_wall_time_ms,
            max_codex_tool_calls=max_codex_tool_calls,
            max_codex_network_requests=max_codex_network_requests,
        )
    )
    adapter = _adapter_for(
        campaign_seed,
        store,
        boundary_profile=expected_manifest.boundary_profile,
    )
    return adapter, registry, in_process, lean_executor, factory, attempt


def prepare_exact_spider_batch_launch(
    repository_root: Path,
    store_root: Path,
    ledger_path: Path,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    *,
    frozen_package_directory: str | Path = (
        DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY
    ),
    classification: str = "full-exact-spider-discovery-poc",
    observation_index_path: Path | None = None,
    lean_build_step: Callable[[Path], None] | None = None,
    dfs_node_limit: int = 10_000_000,
    max_steps: int = 32,
    max_failures: int = 8,
    max_wall_time_ms: int = 24 * 60 * 60 * 1000,
    max_total_output_bytes: int = 256 * 1024 * 1024,
    max_dfs_wall_time_ms: int = DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS,
    max_codex_wall_time_ms: int = 60 * 60 * 1000,
    max_codex_tool_calls: int = 256,
    max_codex_network_requests: int = 256,
) -> PreparedExactSpiderBatchLaunch:
    """Prepare and seed the full campaign without touching any target result."""

    repository = _absolute_directory(repository_root, create=False, label="repository")
    package_relative, package_root = _relative_package_directory(
        repository, frozen_package_directory
    )
    frozen_package = load_exact_spider_frozen_package_directory(package_root)
    durable_store_root = _absolute_directory(store_root, create=True, label="CAS root")
    durable_ledger_path = _absolute_file(ledger_path, label="research ledger")
    selected_observation = (
        durable_ledger_path.with_name(
            f"{durable_ledger_path.name}.observation.sqlite3"
        )
        if observation_index_path is None
        else observation_index_path
    )
    durable_observation_path = _absolute_file(
        selected_observation, label="observation index"
    )
    if durable_ledger_path == durable_observation_path:
        _fail("research ledger and observation index must be separate")
    if type(live_codex_config) is not SpiderLiveCodexBoundaryConfig:
        _fail("exact-spider launch requires the exact live Codex configuration")
    live_codex_config.__post_init__()
    if (
        type(max_dfs_wall_time_ms) is not int
        or type(max_wall_time_ms) is not int
        or not 0 < max_dfs_wall_time_ms < max_wall_time_ms
        or max_dfs_wall_time_ms > MAX_EXACT_SPIDER_DFS_WALL_TIME_MS
    ):
        _fail(
            "bounded DFS wall-time budget must be positive and below "
            "campaign wall time"
        )

    store = FilesystemContentAddressedStore(durable_store_root)
    repository_snapshot = build_exact_spider_batch_repository_snapshot(
        repository,
        frozen_package_directory=package_relative,
    )
    repository_snapshot_digest = sha256_digest(repository_snapshot)
    _retain(
        store,
        repository_snapshot,
        repository_snapshot_digest,
        label="exact-spider repository snapshot",
    )
    selected_build_step = (
        run_spider_lean_clean_prebuild
        if lean_build_step is None
        else lean_build_step
    )
    if not callable(selected_build_step):
        _fail("Lean build step must be callable")
    lean_base = prepare_exact_spider_lean_base_project(
        repository,
        build_step=selected_build_step,
    )
    lean_base_digest = sha256_digest(lean_base)
    _retain(
        store,
        lean_base,
        lean_base_digest,
        label="clean prebuilt exact-spider Lean base project",
    )
    boundary_manifest = live_codex_config.manifest()
    _retain(
        store,
        boundary_manifest.to_bytes(),
        boundary_manifest.payload_digest,
        label="credential-free live Codex boundary manifest",
    )

    domain_seed = prepare_exact_spider_batch_seed(
        pool=frozen_package.pool,
        selection=frozen_package.selection,
        manifest=frozen_package.manifest,
        dfs_node_limit=dfs_node_limit,
        store=store,
        additional_coordinator_source_filenames=(
            EXACT_SPIDER_ADDITIONAL_COORDINATOR_SOURCES
        ),
    )
    workflow = domain_seed.workflow
    exploration_identity = exact_spider_codex_implementation_identity(
        stage=STAGE_LIVE_EXPLORATION,
        model=boundary_manifest.model,
        boundary_manifest_digest=boundary_manifest.payload_digest,
        boundary_profile=boundary_manifest.boundary_profile,
        frozen_package=frozen_package,
        workflow=workflow,
    )
    skeptic_identity = exact_spider_codex_implementation_identity(
        stage=STAGE_SKEPTIC,
        model=boundary_manifest.model,
        boundary_manifest_digest=boundary_manifest.payload_digest,
        boundary_profile=boundary_manifest.boundary_profile,
        frozen_package=frozen_package,
        workflow=workflow,
    )
    plan = ExactSpiderBatchCampaignPlan(
        classification=classification,
        model=boundary_manifest.model,
        frozen_package_directory=package_relative,
        selection_pool_payload_digest=frozen_package.pool.payload_digest,
        selection_payload_digest=frozen_package.selection.payload_digest,
        manifest_payload_digest=frozen_package.manifest.payload_digest,
        workflow_payload_digest=workflow.payload_digest,
        coordinator_derivation_identity_digest=(
            workflow.coordinator_derivation_identity_digest
        ),
        repository_snapshot_digest=repository_snapshot_digest,
        lean_base_project_payload_digest=lean_base_digest,
        codex_boundary_manifest_digest=boundary_manifest.payload_digest,
        exploration_implementation_digest=exploration_identity,
        finder_implementation_digest=(
            exact_spider_bounded_dfs_implementation_identity(
                frozen_package,
                workflow,
            )
        ),
        lean_implementation_digest=exact_spider_lean_implementation_identity(
            manifest=frozen_package.manifest,
            workflow=workflow,
            base_project_payload_digest=lean_base_digest,
        ),
        skeptic_implementation_digest=skeptic_identity,
        max_dfs_wall_time_ms=max_dfs_wall_time_ms,
        max_codex_wall_time_ms=max_codex_wall_time_ms,
        max_codex_tool_calls=max_codex_tool_calls,
        max_codex_network_requests=max_codex_network_requests,
    )
    campaign_seed = prepare_exact_spider_batch_campaign_seed(
        frozen_package=frozen_package,
        domain_seed=domain_seed,
        plan=plan,
        store=store,
        max_steps=max_steps,
        max_failures=max_failures,
        max_wall_time_ms=max_wall_time_ms,
        max_total_output_bytes=max_total_output_bytes,
    )
    runtime_activity_path = durable_ledger_path.with_name(
        f"{durable_ledger_path.name}.runtime-activity.json"
    )
    adapter, registry, in_process, lean_executor, factory, attempt = _execution_stack(
        store=store,
        campaign_seed=campaign_seed,
        base_project_payload_digest=lean_base_digest,
        live_codex_config=live_codex_config,
        expected_manifest=boundary_manifest,
        runtime_activity_path=runtime_activity_path,
        max_dfs_wall_time_ms=max_dfs_wall_time_ms,
        max_codex_wall_time_ms=max_codex_wall_time_ms,
        max_codex_tool_calls=max_codex_tool_calls,
        max_codex_network_requests=max_codex_network_requests,
    )
    with SQLiteLedger(durable_ledger_path) as ledger:
        journal = ResearchJournal(ledger, store)
        journal.persist_initial_graph(campaign_seed.initial_graph)
        journal.append_campaign(campaign_seed.spec)

    locator = ExactSpiderBatchLaunchLocator(
        store_root=durable_store_root,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
        campaign_digest=campaign_seed.spec.campaign_digest,
        initial_state_digest=campaign_seed.initial_graph.initial_state_digest,
        plan_payload_digest=plan.payload_digest,
        repository_snapshot_digest=repository_snapshot_digest,
        lean_base_project_payload_digest=lean_base_digest,
        codex_boundary_manifest_digest=boundary_manifest.payload_digest,
        workflow_payload_digest=workflow.payload_digest,
        coordinator_derivation_identity_digest=(
            workflow.coordinator_derivation_identity_digest
        ),
    )
    return PreparedExactSpiderBatchLaunch(
        repository_root=repository,
        frozen_package_directory=package_relative,
        locator=locator,
        repository_snapshot=repository_snapshot,
        lean_base_project_archive=lean_base,
        live_codex_config=live_codex_config,
        codex_boundary_manifest=boundary_manifest,
        frozen_package=frozen_package,
        campaign_seed=campaign_seed,
        adapter=adapter,
        store=store,
        registry=registry,
        in_process_executor=in_process,
        lean_executor=lean_executor,
        codex_executor_factory=factory,
        attempt_executor=attempt,
        max_dfs_wall_time_ms=max_dfs_wall_time_ms,
        max_codex_wall_time_ms=max_codex_wall_time_ms,
        max_codex_tool_calls=max_codex_tool_calls,
        max_codex_network_requests=max_codex_network_requests,
    )


@dataclass(slots=True, kw_only=True)
class OpenedExactSpiderBatchObservation:
    locator: ExactSpiderBatchLaunchLocator
    store: FilesystemContentAddressedStore
    ledger: SQLiteLedger
    journal: ResearchJournal
    observer: ResearchObserver
    _closed: bool = field(default=False, init=False, repr=False)

    def __enter__(self) -> "OpenedExactSpiderBatchObservation":
        if self._closed:
            _fail("exact-spider observation handle is already closed")
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self.ledger.close()
            self._closed = True


def open_exact_spider_batch_observation(
    launch_or_locator: PreparedExactSpiderBatchLaunch | ExactSpiderBatchLaunchLocator,
) -> OpenedExactSpiderBatchObservation:
    locator = (
        launch_or_locator.locator
        if type(launch_or_locator) is PreparedExactSpiderBatchLaunch
        else launch_or_locator
    )
    if type(locator) is not ExactSpiderBatchLaunchLocator:
        _fail("exact-spider observation requires a launch or exact locator")
    locator.__post_init__()
    store_root = _absolute_directory(locator.store_root, create=False, label="CAS root")
    ledger_path = _absolute_file(locator.ledger_path, label="research ledger")
    if not ledger_path.is_file():
        _fail("seeded exact-spider research ledger is absent")
    store = FilesystemContentAddressedStore(store_root)
    ledger = SQLiteLedger(ledger_path)
    try:
        journal = ResearchJournal(ledger, store)
        state = journal.resume(locator.campaign_digest)
        if state.spec.initial_state_digest != locator.initial_state_digest:
            _fail("seeded campaign differs from the exact-spider locator")
        observer = ResearchObserver(
            journal,
            campaign_digest=locator.campaign_digest,
            observation_index_path=locator.observation_index_path,
        )
        return OpenedExactSpiderBatchObservation(
            locator=locator,
            store=store,
            ledger=ledger,
            journal=journal,
            observer=observer,
        )
    except BaseException:
        ledger.close()
        raise


@dataclass(slots=True, kw_only=True)
class OpenedExactSpiderBatchExecution:
    observation: OpenedExactSpiderBatchObservation
    campaign_seed: ExactSpiderBatchCampaignSeed
    adapter: Any
    registry: ResearchComponentRegistry
    in_process_executor: InProcessResearchExecutor
    lean_executor: DeterministicLeanAttemptExecutor
    codex_executor_factory: ExactSpiderLiveCodexExecutorFactory
    attempt_executor: ExactSpiderBatchHeterogeneousAttemptExecutor
    runner: ResearchCampaignRunner

    @property
    def observer(self) -> ResearchObserver:
        return self.observation.observer

    @property
    def seed(self) -> ExactSpiderBatchCampaignSeed:
        return self.campaign_seed

    def __enter__(self) -> "OpenedExactSpiderBatchExecution":
        self.observation.__enter__()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        self.observation.close()

    def run(self) -> ResearchCampaignResult:
        if self.observation._closed:
            _fail("cannot run a closed exact-spider launch")
        return self.runner.run(
            self.campaign_seed.spec,
            self.campaign_seed.initial_graph,
            self.adapter,
        )


def open_exact_spider_batch_execution(
    launch: PreparedExactSpiderBatchLaunch,
) -> OpenedExactSpiderBatchExecution:
    """Reconstruct the frozen seed and local backends without doing research."""

    if type(launch) is not PreparedExactSpiderBatchLaunch:
        _fail("exact-spider execution requires an exact prepared launch")
    store = FilesystemContentAddressedStore(launch.store_root)
    retained = (
        (
            launch.locator.repository_snapshot_digest,
            launch.repository_snapshot,
            "repository snapshot",
        ),
        (
            launch.locator.plan_payload_digest,
            launch.plan.to_bytes(),
            "campaign plan",
        ),
        (
            launch.locator.lean_base_project_payload_digest,
            launch.lean_base_project_archive,
            "Lean base project",
        ),
        (
            launch.locator.codex_boundary_manifest_digest,
            launch.codex_boundary_manifest.to_bytes(),
            "Codex boundary manifest",
        ),
    )
    for digest, expected, label in retained:
        try:
            observed = store.get(digest)
        except Exception as exc:
            raise ExactSpiderBatchLaunchError(f"retained {label} is absent") from exc
        if observed != expected:
            _fail(f"retained {label} bytes changed")
    current_repository_snapshot = build_exact_spider_batch_repository_snapshot(
        launch.repository_root,
        frozen_package_directory=launch.frozen_package_directory,
    )
    if (
        current_repository_snapshot != launch.repository_snapshot
        or sha256_digest(current_repository_snapshot)
        != launch.locator.repository_snapshot_digest
    ):
        _fail("current repository snapshot differs from preparation")
    current_package = load_exact_spider_frozen_package_directory(
        launch.repository_root / launch.frozen_package_directory
    )
    if current_package != launch.frozen_package:
        _fail("frozen package directory differs from preparation")
    current_manifest = launch.live_codex_config.manifest()
    if current_manifest != launch.codex_boundary_manifest:
        _fail("current live Codex boundary differs from preparation")
    domain_seed = prepare_exact_spider_batch_seed(
        pool=current_package.pool,
        selection=current_package.selection,
        manifest=current_package.manifest,
        dfs_node_limit=launch.campaign_seed.workflow.dfs_node_limit,
        store=store,
        additional_coordinator_source_filenames=(
            EXACT_SPIDER_ADDITIONAL_COORDINATOR_SOURCES
        ),
    )
    limits = launch.campaign_seed.spec.limits
    campaign_seed = prepare_exact_spider_batch_campaign_seed(
        frozen_package=current_package,
        domain_seed=domain_seed,
        plan=launch.plan,
        store=store,
        max_steps=limits.max_steps,
        max_failures=limits.max_failures,
        max_wall_time_ms=limits.max_wall_time_ms,
        max_total_output_bytes=limits.max_total_output_bytes,
    )
    if (
        campaign_seed.spec != launch.campaign_seed.spec
        or campaign_seed.initial_graph != launch.campaign_seed.initial_graph
    ):
        _fail("exact-spider campaign seed reconstruction changed at reopen")
    adapter, registry, in_process, lean_executor, factory, attempt = _execution_stack(
        store=store,
        campaign_seed=campaign_seed,
        base_project_payload_digest=(
            launch.locator.lean_base_project_payload_digest
        ),
        live_codex_config=launch.live_codex_config,
        expected_manifest=current_manifest,
        runtime_activity_path=launch.locator.runtime_activity_path,
        max_dfs_wall_time_ms=launch.max_dfs_wall_time_ms,
        max_codex_wall_time_ms=launch.max_codex_wall_time_ms,
        max_codex_tool_calls=launch.max_codex_tool_calls,
        max_codex_network_requests=launch.max_codex_network_requests,
    )
    if (
        adapter.coordinator_derivation_identity_digest
        != launch.locator.coordinator_derivation_identity_digest
    ):
        _fail("reconstructed coordinator derivation identity changed")
    observation = open_exact_spider_batch_observation(launch.locator)
    try:
        return OpenedExactSpiderBatchExecution(
            observation=observation,
            campaign_seed=campaign_seed,
            adapter=adapter,
            registry=registry,
            in_process_executor=in_process,
            lean_executor=lean_executor,
            codex_executor_factory=factory,
            attempt_executor=attempt,
            runner=ResearchCampaignRunner(observation.journal, attempt),
        )
    except BaseException:
        observation.close()
        raise


def run_exact_spider_batch_launch(
    launch: PreparedExactSpiderBatchLaunch,
) -> ResearchCampaignResult:
    """Open, run or resume, and close one prepared exact-spider campaign."""

    with open_exact_spider_batch_execution(launch) as opened:
        return opened.run()


__all__ = [
    "DEFAULT_EXACT_SPIDER_DFS_WALL_TIME_MS",
    "DEFAULT_EXACT_SPIDER_FROZEN_PACKAGE_DIRECTORY",
    "EXACT_SPIDER_ADDITIONAL_COORDINATOR_SOURCES",
    "EXACT_SPIDER_FINDER_IDENTITY_PROFILE",
    "ExactSpiderBatchLaunchError",
    "ExactSpiderBatchLaunchLocator",
    "OpenedExactSpiderBatchExecution",
    "OpenedExactSpiderBatchObservation",
    "PreparedExactSpiderBatchLaunch",
    "build_exact_spider_batch_attempt_executor",
    "build_exact_spider_batch_repository_snapshot",
    "exact_spider_bounded_dfs_implementation_identity",
    "open_exact_spider_batch_execution",
    "open_exact_spider_batch_observation",
    "prepare_exact_spider_batch_launch",
    "run_exact_spider_batch_launch",
]
