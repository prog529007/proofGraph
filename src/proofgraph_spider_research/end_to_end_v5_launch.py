"""Small durable launch composition for the live FourTwos v5 campaign.

The v5 experiment and its workers remain implemented in their versioned
modules.  This module only joins those public APIs to the existing durable
journal, observer, and runner.  It deliberately does not reproduce the v4
deployment descriptor/audit layer: the POC launch object is process-local,
while all campaign inputs, graph state, and observations are retained in the
ordinary CAS and SQLite ledger.

Preparation does not invoke Codex.  The required ``source_build_step`` runs in
the fresh source staging tree created by :func:`prepare_spider_v5_lean_sources`;
for a real launch it should run the pinned clean Lean build so validated cache
products are retained in the immutable base-project archive.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
import sys

from proofgraph.canonical import validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignResult, ResearchCampaignRunner
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.observer import ResearchObserver

from .end_to_end_experiment import FULL_TERMINAL_STAGE, KNOWLEDGE_CONTROLLED
from .end_to_end_lean import resolved_lean_toolchain_digest
from .end_to_end_live import (
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
)
from .end_to_end_runtime import SpiderLeanRuntimeConfig
from .end_to_end_sources import SPIDER_LEAN_CANDIDATE_CHECK_COMMAND
from .end_to_end_v5_executor import FourTwosV5HeterogeneousAttemptExecutor
from .end_to_end_v5_experiment import (
    PreparedSpiderV5Experiment,
    SpiderV5ExperimentConfig,
    deterministic_v5_backend_manifest_digest,
    prepare_spider_v5_experiment,
)
from .end_to_end_v5_lean import (
    V5DeterministicLeanAttemptExecutor,
)
from .end_to_end_v5_live import FourTwosV5LiveCodexExecutorFactory
from .end_to_end_v5_sources import (
    PreparedSpiderV5LeanSources,
    prepare_spider_v5_lean_sources,
)
from .end_to_end_wire import lean_command_digest
from .frontier_workbench import SpiderFrontierPlan


class SpiderV5LaunchError(ValueError):
    """The compact v5 launch composition is inconsistent or cannot reopen."""


def _fail(message: str) -> None:
    raise SpiderV5LaunchError(message)


def _absolute_directory(path: Path, *, create: bool, label: str) -> Path:
    if not isinstance(path, Path):
        _fail(f"{label} must be an exact Path")
    selected = path.resolve(strict=False)
    if create:
        selected.mkdir(parents=True, exist_ok=True)
    if selected.is_symlink() or not selected.is_dir():
        _fail(f"{label} must be a non-symlink directory")
    return selected.resolve(strict=True)


def _absolute_file(path: Path, *, label: str) -> Path:
    if not isinstance(path, Path):
        _fail(f"{label} must be an exact Path")
    selected = path.resolve(strict=False)
    selected.parent.mkdir(parents=True, exist_ok=True)
    if selected.is_symlink() or (selected.exists() and not selected.is_file()):
        _fail(f"{label} must be a regular non-symlink file when present")
    return selected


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
        raise SpiderV5LaunchError(f"could not retain {label}") from exc
    if retained != digest or reopened != payload:
        _fail(f"retained {label} differs from its immutable bytes")


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderV5LaunchLocator:
    """Paths and stable identities needed by an observer or the web UI."""

    store_root: Path
    ledger_path: Path
    observation_index_path: Path
    campaign_digest: str
    initial_state_digest: str
    experiment_config_payload_digest: str
    plan_payload_digest: str
    repository_snapshot_digest: str
    lean_base_project_payload_digest: str
    lean_runtime_payload_digest: str
    codex_boundary_manifest_digest: str

    def __post_init__(self) -> None:
        for value, label in (
            (self.campaign_digest, "campaign"),
            (self.initial_state_digest, "initial state"),
            (self.experiment_config_payload_digest, "experiment config"),
            (self.plan_payload_digest, "frontier plan"),
            (self.repository_snapshot_digest, "repository snapshot"),
            (self.lean_base_project_payload_digest, "Lean base project"),
            (self.lean_runtime_payload_digest, "Lean runtime"),
            (self.codex_boundary_manifest_digest, "Codex boundary manifest"),
        ):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise SpiderV5LaunchError(f"{label} identity is invalid") from exc
        if any(not isinstance(path, Path) or not path.is_absolute() for path in (
            self.store_root,
            self.ledger_path,
            self.observation_index_path,
        )):
            _fail("v5 launch locator paths must be absolute Paths")

    def web_ui_kwargs(self) -> dict[str, object]:
        """Arguments accepted directly by ``proofgraph_research.web_ui``."""

        return {
            "ledger_path": self.ledger_path,
            "store_path": self.store_root,
            "campaign_digest": self.campaign_digest,
            "observation_index_path": self.observation_index_path,
            "runtime_activity_path": self.runtime_activity_path,
        }

    @property
    def runtime_activity_path(self) -> Path:
        """Disposable worker heartbeat paired with, but outside, the ledger."""

        return self.ledger_path.with_name(
            f"{self.ledger_path.name}.runtime-activity.json"
        )

    def web_ui_argv(self) -> tuple[str, ...]:
        """A ready-to-run localhost UI command for this exact campaign."""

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
class PreparedSpiderV5Launch:
    """Prepared experiment, durable location, and exact local live stack."""

    repository_root: Path
    locator: SpiderV5LaunchLocator
    sources: PreparedSpiderV5LeanSources
    lean_runtime: SpiderLeanRuntimeConfig
    live_codex_config: SpiderLiveCodexBoundaryConfig
    codex_boundary_manifest: SpiderLiveCodexBoundaryManifest
    experiment: PreparedSpiderV5Experiment
    store: FilesystemContentAddressedStore
    codex_executor_factory: FourTwosV5LiveCodexExecutorFactory
    in_process_executor: InProcessResearchExecutor
    lean_executor: V5DeterministicLeanAttemptExecutor
    attempt_executor: FourTwosV5HeterogeneousAttemptExecutor

    @property
    def store_root(self) -> Path:
        return self.locator.store_root

    @property
    def ledger_path(self) -> Path:
        return self.locator.ledger_path

    @property
    def observation_index_path(self) -> Path:
        return self.locator.observation_index_path


def _execution_stack(
    *,
    store: FilesystemContentAddressedStore,
    experiment: PreparedSpiderV5Experiment,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    expected_manifest: SpiderLiveCodexBoundaryManifest,
    runtime_activity_path: Path,
) -> tuple[
    FourTwosV5LiveCodexExecutorFactory,
    InProcessResearchExecutor,
    V5DeterministicLeanAttemptExecutor,
    FourTwosV5HeterogeneousAttemptExecutor,
]:
    factory = FourTwosV5LiveCodexExecutorFactory(
        live_codex_config,
        expected_boundary_profile=expected_manifest.boundary_profile,
        campaign_digest=experiment.spec.campaign_digest,
        runtime_activity_path=runtime_activity_path,
    )
    if factory.manifest != expected_manifest:
        _fail("current live Codex boundary differs from preparation")
    in_process = InProcessResearchExecutor(experiment.registry)
    lean = V5DeterministicLeanAttemptExecutor(store)
    attempt = FourTwosV5HeterogeneousAttemptExecutor(
        store=store,
        in_process_executor=in_process,
        static_routes=experiment.static_routes,
        codex_executor_factory=factory,
        lean_executor=lean,
    )
    return factory, in_process, lean, attempt


def prepare_spider_v5_launch(
    repository_root: Path,
    store_root: Path,
    ledger_path: Path,
    plan: SpiderFrontierPlan,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    *,
    source_build_step: Callable[[Path], None],
    observation_index_path: Path | None = None,
    lean_command: tuple[str, ...] = SPIDER_LEAN_CANDIDATE_CHECK_COMMAND,
    lean_max_wall_time_ms: int = 120_000,
    lean_max_peak_memory_bytes: int = 8 * 1024 * 1024 * 1024,
    max_repair_rounds: int = 3,
) -> PreparedSpiderV5Launch:
    """Prepare, retain, and seed one live v5 campaign without invoking Codex."""

    repository = _absolute_directory(repository_root, create=False, label="repository")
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
        selected_observation,
        label="observation index",
    )
    if durable_ledger_path == durable_observation_path:
        _fail("research ledger and observation index must be separate")
    if not callable(source_build_step):
        _fail("source_build_step must populate a fresh staged Lean project")
    if type(plan) is not SpiderFrontierPlan:
        _fail("v5 launch requires an exact SpiderFrontierPlan")
    if type(live_codex_config) is not SpiderLiveCodexBoundaryConfig:
        _fail("v5 launch requires an exact live Codex boundary configuration")
    plan.__post_init__()
    live_codex_config.__post_init__()

    store = FilesystemContentAddressedStore(durable_store_root)
    sources = prepare_spider_v5_lean_sources(
        repository,
        build_step=source_build_step,
    )
    _retain(
        store,
        sources.base_project_archive,
        sources.base_project_payload_digest,
        label="clean prebuilt Lean base project",
    )
    _retain(
        store,
        sources.model_source_snapshot,
        sources.model_source_snapshot_digest,
        label="model source snapshot",
    )

    lean_runtime = SpiderLeanRuntimeConfig(
        base_project_payload_digest=sources.base_project_payload_digest,
        command=lean_command,
        command_digest=lean_command_digest(lean_command),
        toolchain_digest=resolved_lean_toolchain_digest(lean_command),
        max_wall_time_ms=lean_max_wall_time_ms,
        max_peak_memory_bytes=lean_max_peak_memory_bytes,
    )
    _retain(
        store,
        lean_runtime.to_bytes(),
        lean_runtime.payload_digest,
        label="Lean runtime",
    )

    boundary_manifest = live_codex_config.manifest()
    codex_factory = FourTwosV5LiveCodexExecutorFactory(
        live_codex_config,
        expected_boundary_profile=boundary_manifest.boundary_profile,
    )
    _retain(
        store,
        boundary_manifest.to_bytes(),
        boundary_manifest.payload_digest,
        label="credential-free live Codex boundary manifest",
    )

    backend_manifest_digest = deterministic_v5_backend_manifest_digest(
        plan,
        model=live_codex_config.model,
        lean_runtime=lean_runtime,
        codex_boundary_profile=codex_factory.boundary_profile,
    )
    experiment_config = SpiderV5ExperimentConfig(
        experiment_id=plan.experiment_id,
        classification=plan.classification,
        mode=KNOWLEDGE_CONTROLLED,
        plan_payload_digest=plan.payload_digest,
        repository_snapshot_digest=sources.model_source_snapshot_digest,
        backend_manifest_digest=backend_manifest_digest,
        model=live_codex_config.model,
        max_repair_rounds=max_repair_rounds,
        terminal_stage=FULL_TERMINAL_STAGE,
    )
    experiment = prepare_spider_v5_experiment(
        repository,
        store,
        experiment_config,
        plan,
        lean_runtime=lean_runtime,
        codex_boundary_profile=codex_factory.boundary_profile,
    )
    factory, in_process, lean, attempt = _execution_stack(
        store=store,
        experiment=experiment,
        live_codex_config=live_codex_config,
        expected_manifest=boundary_manifest,
        runtime_activity_path=durable_ledger_path.with_name(
            f"{durable_ledger_path.name}.runtime-activity.json"
        ),
    )

    with SQLiteLedger(durable_ledger_path) as ledger:
        journal = ResearchJournal(ledger, store)
        journal.persist_initial_graph(experiment.initial_graph)
        journal.append_campaign(experiment.spec)

    locator = SpiderV5LaunchLocator(
        store_root=durable_store_root,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
        campaign_digest=experiment.spec.campaign_digest,
        initial_state_digest=experiment.initial_graph.initial_state_digest,
        experiment_config_payload_digest=experiment.config.payload_digest,
        plan_payload_digest=experiment.plan.payload_digest,
        repository_snapshot_digest=sources.model_source_snapshot_digest,
        lean_base_project_payload_digest=sources.base_project_payload_digest,
        lean_runtime_payload_digest=lean_runtime.payload_digest,
        codex_boundary_manifest_digest=boundary_manifest.payload_digest,
    )
    return PreparedSpiderV5Launch(
        repository_root=repository,
        locator=locator,
        sources=sources,
        lean_runtime=lean_runtime,
        live_codex_config=live_codex_config,
        codex_boundary_manifest=boundary_manifest,
        experiment=experiment,
        store=store,
        codex_executor_factory=factory,
        in_process_executor=in_process,
        lean_executor=lean,
        attempt_executor=attempt,
    )


@dataclass(slots=True, kw_only=True)
class OpenedSpiderV5Observation:
    """Observer-only handle that can be opened from the durable locator."""

    locator: SpiderV5LaunchLocator
    store: FilesystemContentAddressedStore
    ledger: SQLiteLedger
    journal: ResearchJournal
    observer: ResearchObserver
    _closed: bool = field(default=False, init=False, repr=False)

    def __enter__(self) -> "OpenedSpiderV5Observation":
        if self._closed:
            _fail("v5 observation handle is already closed")
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self.ledger.close()
            self._closed = True


def open_spider_v5_observation(
    launch_or_locator: PreparedSpiderV5Launch | SpiderV5LaunchLocator,
) -> OpenedSpiderV5Observation:
    """Open a durable campaign for observation without touching live workers."""

    locator = (
        launch_or_locator.locator
        if type(launch_or_locator) is PreparedSpiderV5Launch
        else launch_or_locator
    )
    if type(locator) is not SpiderV5LaunchLocator:
        _fail("v5 observation requires a prepared launch or exact locator")
    locator.__post_init__()
    store_root = _absolute_directory(locator.store_root, create=False, label="CAS root")
    ledger_path = _absolute_file(locator.ledger_path, label="research ledger")
    if not ledger_path.is_file():
        _fail("seeded research ledger is absent")
    store = FilesystemContentAddressedStore(store_root)
    ledger = SQLiteLedger(ledger_path)
    try:
        journal = ResearchJournal(ledger, store)
        state = journal.resume(locator.campaign_digest)
        if state.spec.initial_state_digest != locator.initial_state_digest:
            _fail("seeded campaign differs from the v5 launch locator")
        observer = ResearchObserver(
            journal,
            campaign_digest=locator.campaign_digest,
            observation_index_path=locator.observation_index_path,
        )
        return OpenedSpiderV5Observation(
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
class OpenedSpiderV5Execution:
    """Runnable handle; ``run`` resumes from the last committed journal step."""

    observation: OpenedSpiderV5Observation
    experiment: PreparedSpiderV5Experiment
    codex_executor_factory: FourTwosV5LiveCodexExecutorFactory
    in_process_executor: InProcessResearchExecutor
    lean_executor: V5DeterministicLeanAttemptExecutor
    attempt_executor: FourTwosV5HeterogeneousAttemptExecutor
    runner: ResearchCampaignRunner

    @property
    def observer(self) -> ResearchObserver:
        return self.observation.observer

    def __enter__(self) -> "OpenedSpiderV5Execution":
        self.observation.__enter__()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        self.observation.close()

    def run(self) -> ResearchCampaignResult:
        if self.observation._closed:
            _fail("cannot run a closed v5 launch")
        return self.runner.run(
            self.experiment.spec,
            self.experiment.initial_graph,
            self.experiment.adapter,
        )


def open_spider_v5_execution(
    launch: PreparedSpiderV5Launch,
) -> OpenedSpiderV5Execution:
    """Recapture the live boundary and open a runnable or resumable campaign."""

    if type(launch) is not PreparedSpiderV5Launch:
        _fail("v5 execution requires an exact prepared launch")
    store = FilesystemContentAddressedStore(launch.store_root)
    for digest, label in (
        (launch.locator.repository_snapshot_digest, "repository snapshot"),
        (launch.locator.lean_base_project_payload_digest, "Lean base project"),
        (launch.locator.lean_runtime_payload_digest, "Lean runtime"),
        (launch.locator.codex_boundary_manifest_digest, "Codex boundary manifest"),
    ):
        try:
            store.get(digest)
        except Exception as exc:
            raise SpiderV5LaunchError(f"retained {label} is absent") from exc
    current_manifest = launch.live_codex_config.manifest()
    if current_manifest != launch.codex_boundary_manifest:
        _fail("current live Codex boundary differs from preparation")
    experiment = prepare_spider_v5_experiment(
        launch.repository_root,
        store,
        launch.experiment.config,
        launch.experiment.plan,
        lean_runtime=launch.lean_runtime,
        codex_boundary_profile=current_manifest.boundary_profile,
    )
    if (
        experiment.spec != launch.experiment.spec
        or experiment.initial_graph != launch.experiment.initial_graph
        or dict(experiment.static_routes) != dict(launch.experiment.static_routes)
    ):
        _fail("v5 experiment reconstruction changed at execution reopen")
    factory, in_process, lean, attempt = _execution_stack(
        store=store,
        experiment=experiment,
        live_codex_config=launch.live_codex_config,
        expected_manifest=current_manifest,
        runtime_activity_path=launch.locator.runtime_activity_path,
    )
    observation = open_spider_v5_observation(launch.locator)
    try:
        return OpenedSpiderV5Execution(
            observation=observation,
            experiment=experiment,
            codex_executor_factory=factory,
            in_process_executor=in_process,
            lean_executor=lean,
            attempt_executor=attempt,
            runner=ResearchCampaignRunner(observation.journal, attempt),
        )
    except BaseException:
        observation.close()
        raise


def run_spider_v5_launch(launch: PreparedSpiderV5Launch) -> ResearchCampaignResult:
    """Open, run or resume, and close one prepared v5 campaign."""

    with open_spider_v5_execution(launch) as opened:
        return opened.run()


__all__ = [
    "OpenedSpiderV5Execution",
    "OpenedSpiderV5Observation",
    "PreparedSpiderV5Launch",
    "SpiderV5LaunchError",
    "SpiderV5LaunchLocator",
    "open_spider_v5_execution",
    "open_spider_v5_observation",
    "prepare_spider_v5_launch",
    "run_spider_v5_launch",
]
