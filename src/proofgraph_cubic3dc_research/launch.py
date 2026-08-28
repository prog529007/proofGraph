"""Small durable launch composition for the exact cubic 3DC experiment.

Preparation captures the result-free problem inputs, validates the real Lean
base with one clean build, records the credential-free live boundary manifest,
and seeds the ordinary research journal.  Running or reopening uses only the
existing campaign runner, observer, filesystem CAS, and SQLite ledger.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignResult, ResearchCampaignRunner
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.observer import ResearchObserver
from proofgraph_spider_research.end_to_end_lean import (
    build_lean_source_archive,
    extract_lean_project_archive,
)
from proofgraph_spider_research.end_to_end_live import (
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
)

from .adapter import (
    Cubic3DCResearchCampaignAdapter,
    VerifiedLazyCubic3DCFinder,
    cubic3dc_fallback_implementation_identity,
    cubic3dc_fallback_stage_body,
    cubic3dc_finder_implementation_identity,
)
from .codex import (
    Cubic3DCLiveCodexExecutorFactory,
    cubic3dc_codex_implementation_identity,
)
from .components import (
    EXPLORE_ACTION_KIND,
    Cubic3DCCertificateFallbackChecker,
    Cubic3DCCertificateFallbackWorker,
    Cubic3DCCertificatePromotionChecker,
    Cubic3DCCertificatePromotionWorker,
    Cubic3DCFinalAuditChecker,
    Cubic3DCFinalAuditWorker,
    Cubic3DCSkepticFallbackChecker,
    Cubic3DCSkepticFallbackWorker,
    Cubic3DCStageChecker,
    Cubic3DCStageWorker,
)
from .executor import Cubic3DCHeterogeneousAttemptExecutor
from .experiment import (
    Cubic3DCCampaignPlan,
    Cubic3DCSeed,
    prepare_cubic3dc_seed,
)
from .lean import (
    CUBIC3DC_LEAN_COMMAND,
    build_cubic3dc_lean_base_archive,
    cubic3dc_lean_executor_identity,
)
from .lean_components import (
    LEAN_ASSEMBLY_ACTION_KIND,
    LEAN_LEAF_ACTION_KIND,
    Cubic3DCLeanResearchChecker,
    Cubic3DCLeanResearchWorker,
)
from .problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
)
from .wire import STAGE_EXPLORATION, STAGE_SKEPTIC


class Cubic3DCLaunchError(ValueError):
    """The compact launch composition is inconsistent or cannot reopen."""


_SNAPSHOT_ROOTS = (
    "cubic3dc_lean_pack",
    "src/proofgraph_cubic3dc",
    "src/proofgraph_cubic3dc_research",
)


def _fail(message: str) -> None:
    raise Cubic3DCLaunchError(message)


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
        raise Cubic3DCLaunchError(f"could not retain {label}") from exc
    if retained != digest or reopened != payload:
        _fail(f"retained {label} differs from its immutable bytes")


def build_cubic3dc_repository_snapshot(
    repository_root: Path,
    *,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> bytes:
    """Capture the exact problem, domain, research, and Lean source inputs."""

    repository = _absolute_directory(
        repository_root, create=False, label="repository"
    )
    package = (
        default_cubic3dc_problem_package()
        if problem_package is None
        else problem_package
    )
    if type(package) is not Cubic3DCProblemPackage:
        _fail("repository snapshot requires an exact problem package")
    package.__post_init__()
    sources: dict[str, bytes] = {}
    for relative_root in (*_SNAPSHOT_ROOTS, package.repository_relative_root):
        root = repository / relative_root
        if root.is_symlink() or not root.is_dir():
            _fail(f"repository snapshot root is absent: {relative_root}")
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(repository)
            if "__pycache__" in relative.parts or ".lake" in relative.parts:
                continue
            if path.is_symlink():
                _fail("repository snapshot contains a symbolic link")
            if path.is_dir():
                continue
            if not path.is_file():
                _fail("repository snapshot contains a special entry")
            sources[relative.as_posix()] = path.read_bytes()
    manifest_path = f"{package.repository_relative_root}/instances.json"
    if sources.get(manifest_path) not in {
        package.manifest_payload,
        package.manifest_payload + b"\n",
    }:
        _fail("repository snapshot problem manifest differs from selected package")
    if not sources:
        _fail("repository snapshot is empty")
    return build_lean_source_archive(dict(sorted(sources.items())))


def _default_lean_prebuild(staging: Path) -> None:
    environment = dict(os.environ)
    environment["LEAN_NUM_THREADS"] = "1"
    try:
        completed = subprocess.run(
            CUBIC3DC_LEAN_COMMAND,
            cwd=staging,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=600,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Cubic3DCLaunchError("clean cubic Lean prebuild could not run") from exc
    if completed.returncode != 0:
        _fail("clean cubic Lean prebuild failed")


def prepare_cubic3dc_lean_base_archive(
    repository_root: Path,
    *,
    build_step: Callable[[Path], None] | None = None,
) -> bytes:
    """Validate the exact source archive with a fresh real build, then retain it.

    The sealed cubic executor intentionally creates a fresh writable ``.lake``
    directory for every attempt, so its base contract is source-only.  The
    clean prebuild verifies those exact bytes before they become campaign
    identity; generated cache products are deliberately not copied into it.
    """

    repository = _absolute_directory(
        repository_root, create=False, label="repository"
    )
    selected_build = _default_lean_prebuild if build_step is None else build_step
    if not callable(selected_build):
        _fail("Lean build step must be callable")
    archive = build_cubic3dc_lean_base_archive(
        repository / "cubic3dc_lean_pack"
    )
    with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-base-") as tmp:
        staging = Path(tmp) / "project"
        paths = extract_lean_project_archive(archive, staging)
        baseline = {relative: (staging / relative).read_bytes() for relative in paths}
        try:
            selected_build(staging)
        except Cubic3DCLaunchError:
            raise
        except Exception as exc:
            raise Cubic3DCLaunchError("clean cubic Lean prebuild failed") from exc
        for relative, expected in baseline.items():
            path = staging / relative
            if path.is_symlink() or not path.is_file() or path.read_bytes() != expected:
                _fail("clean cubic Lean prebuild modified a frozen input")
        for path in staging.rglob("*"):
            if path.is_dir():
                continue
            relative = path.relative_to(staging)
            if relative.as_posix() in baseline:
                continue
            if not relative.parts or relative.parts[0] != ".lake":
                _fail("clean cubic Lean prebuild wrote outside .lake")
    return archive


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCLaunchLocator:
    """Paths and stable identities needed by the observer and web UI."""

    store_root: Path
    ledger_path: Path
    observation_index_path: Path
    campaign_digest: str
    initial_state_digest: str
    plan_payload_digest: str
    repository_snapshot_digest: str
    lean_base_project_payload_digest: str
    codex_boundary_manifest_digest: str

    def __post_init__(self) -> None:
        for value, label in (
            (self.campaign_digest, "campaign"),
            (self.initial_state_digest, "initial state"),
            (self.plan_payload_digest, "campaign plan"),
            (self.repository_snapshot_digest, "repository snapshot"),
            (self.lean_base_project_payload_digest, "Lean base project"),
            (self.codex_boundary_manifest_digest, "Codex boundary manifest"),
        ):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise Cubic3DCLaunchError(f"{label} identity is invalid") from exc
        if any(
            type(path) is not type(Path()) or not path.is_absolute()
            for path in (
                self.store_root,
                self.ledger_path,
                self.observation_index_path,
            )
        ):
            _fail("cubic3dc launch locator paths must be absolute Paths")

    def web_ui_kwargs(self) -> dict[str, object]:
        return {
            "ledger_path": self.ledger_path,
            "store_path": self.store_root,
            "campaign_digest": self.campaign_digest,
            "observation_index_path": self.observation_index_path,
            "runtime_activity_path": self.runtime_activity_path,
        }

    @property
    def runtime_activity_path(self) -> Path:
        return self.ledger_path.with_name(
            f"{self.ledger_path.name}.runtime-activity.json"
        )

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
class PreparedCubic3DCLaunch:
    """Prepared seed, live boundary, and exact process-local execution stack."""

    repository_root: Path
    locator: Cubic3DCLaunchLocator
    repository_snapshot: bytes
    lean_base_project_archive: bytes
    live_codex_config: SpiderLiveCodexBoundaryConfig
    codex_boundary_manifest: SpiderLiveCodexBoundaryManifest
    plan: Cubic3DCCampaignPlan
    problem_package: Cubic3DCProblemPackage
    seed: Cubic3DCSeed
    adapter: Cubic3DCResearchCampaignAdapter
    store: FilesystemContentAddressedStore
    registry: ResearchComponentRegistry
    in_process_executor: InProcessResearchExecutor
    codex_executor_factory: Cubic3DCLiveCodexExecutorFactory
    attempt_executor: Cubic3DCHeterogeneousAttemptExecutor
    max_codex_wall_time_ms: int
    max_codex_tool_calls: int
    max_codex_network_requests: int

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
    seed: Cubic3DCSeed,
    base_project_payload_digest: str,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    expected_manifest: SpiderLiveCodexBoundaryManifest,
    runtime_activity_path: Path,
    max_codex_wall_time_ms: int,
    max_codex_tool_calls: int,
    max_codex_network_requests: int,
) -> tuple[
    Cubic3DCResearchCampaignAdapter,
    ResearchComponentRegistry,
    InProcessResearchExecutor,
    Cubic3DCLiveCodexExecutorFactory,
    Cubic3DCHeterogeneousAttemptExecutor,
]:
    plan = Cubic3DCCampaignPlan.from_bytes(seed.plan_payload)
    package = seed.problem_package
    factory = Cubic3DCLiveCodexExecutorFactory(
        live_codex_config,
        expected_boundary_profile=expected_manifest.boundary_profile,
        campaign_digest=seed.spec.campaign_digest,
        runtime_activity_path=runtime_activity_path,
        problem_package=package,
    )
    if factory.manifest != expected_manifest:
        _fail("current live Codex boundary differs from preparation")

    workers: dict[str, object] = {}
    checkers: dict[str, object] = {}
    routes: dict[str, str] = {}

    def register(worker: object, checker: object, *, static: bool) -> None:
        worker_identity = getattr(worker, "worker_identity_digest", None)
        checker_identity = getattr(checker, "checker_identity_digest", None)
        if type(worker_identity) is not str or type(checker_identity) is not str:
            _fail("cubic3dc runtime component lacks an identity")
        workers[worker_identity] = worker
        checkers[checker_identity] = checker
        if static:
            routes[worker_identity] = checker_identity

    promotion_worker = Cubic3DCCertificatePromotionWorker(
        store, problem_package=package
    )
    promotion_checker = Cubic3DCCertificatePromotionChecker(package)
    register(promotion_worker, promotion_checker, static=True)

    # NumPy and SciPy belong only to execution of the explicit deterministic
    # finder route. Launch construction and live candidate promotion do not
    # import them; the callable verifies its bound source when first invoked.
    fallback_worker = Cubic3DCCertificateFallbackWorker(
        store,
        VerifiedLazyCubic3DCFinder(
            plan.finder_implementation_digest,
            package,
        ),
        plan.finder_implementation_digest,
        package,
    )
    fallback_checker = Cubic3DCCertificateFallbackChecker(
        plan.finder_implementation_digest,
        package,
    )
    register(fallback_worker, fallback_checker, static=True)

    exploration_fallback_identity = cubic3dc_fallback_implementation_identity(
        STAGE_EXPLORATION
    )
    register(
        Cubic3DCStageWorker(
            EXPLORE_ACTION_KIND,
            store,
            cubic3dc_fallback_stage_body,
            exploration_fallback_identity,
            package,
        ),
        Cubic3DCStageChecker(
            EXPLORE_ACTION_KIND,
            exploration_fallback_identity,
            package,
        ),
        static=True,
    )

    skeptic_fallback_identity = cubic3dc_fallback_implementation_identity(
        STAGE_SKEPTIC
    )
    register(
        Cubic3DCSkepticFallbackWorker(
            store,
            cubic3dc_fallback_stage_body,
            skeptic_fallback_identity,
            package,
        ),
        Cubic3DCSkepticFallbackChecker(
            skeptic_fallback_identity, package
        ),
        static=True,
    )

    for action_kind in (LEAN_LEAF_ACTION_KIND, LEAN_ASSEMBLY_ACTION_KIND):
        register(
            Cubic3DCLeanResearchWorker(action_kind, store, package),
            Cubic3DCLeanResearchChecker(action_kind, store, package),
            static=False,
        )

    register(
        Cubic3DCFinalAuditWorker(store, package),
        Cubic3DCFinalAuditChecker(package),
        static=True,
    )
    registry = ResearchComponentRegistry(workers=workers, checkers=checkers)  # type: ignore[arg-type]
    in_process = InProcessResearchExecutor(registry)
    attempt = Cubic3DCHeterogeneousAttemptExecutor(
        store=store,
        in_process_executor=in_process,
        static_routes=routes,
        codex_executor_factory=factory,
        problem_package=package,
    )
    adapter = Cubic3DCResearchCampaignAdapter(
        seed,
        store,
        base_project_payload_digest=base_project_payload_digest,
        boundary_profile=expected_manifest.boundary_profile,
        max_codex_wall_time_ms=max_codex_wall_time_ms,
        max_codex_tool_calls=max_codex_tool_calls,
        max_codex_network_requests=max_codex_network_requests,
    )
    return adapter, registry, in_process, factory, attempt


def prepare_cubic3dc_launch(
    repository_root: Path,
    store_root: Path,
    ledger_path: Path,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    *,
    classification: str = "full-exact-discovery-poc",
    observation_index_path: Path | None = None,
    lean_build_step: Callable[[Path], None] | None = None,
    max_steps: int = 32,
    max_failures: int = 8,
    max_wall_time_ms: int = 24 * 60 * 60 * 1000,
    max_total_output_bytes: int = 256 * 1024 * 1024,
    max_codex_wall_time_ms: int = 60 * 60 * 1000,
    max_codex_tool_calls: int = 256,
    max_codex_network_requests: int = 256,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> PreparedCubic3DCLaunch:
    """Prepare and seed one full campaign without invoking a live Codex node."""

    repository = _absolute_directory(repository_root, create=False, label="repository")
    package = (
        default_cubic3dc_problem_package()
        if problem_package is None
        else problem_package
    )
    if type(package) is not Cubic3DCProblemPackage:
        _fail("cubic3dc launch requires an exact problem package")
    package.__post_init__()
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
        _fail("cubic3dc launch requires the exact live Codex configuration")
    live_codex_config.__post_init__()

    store = FilesystemContentAddressedStore(durable_store_root)
    repository_snapshot = build_cubic3dc_repository_snapshot(
        repository, problem_package=package
    )
    repository_snapshot_digest = sha256_digest(repository_snapshot)
    _retain(
        store,
        repository_snapshot,
        repository_snapshot_digest,
        label="cubic3dc repository snapshot",
    )
    base_archive = prepare_cubic3dc_lean_base_archive(
        repository, build_step=lean_build_step
    )
    base_digest = sha256_digest(base_archive)
    _retain(
        store,
        base_archive,
        base_digest,
        label="clean prebuilt cubic Lean base project",
    )

    manifest = live_codex_config.manifest()
    _retain(
        store,
        manifest.to_bytes(),
        manifest.payload_digest,
        label="credential-free live Codex boundary manifest",
    )
    exploration_identity = cubic3dc_codex_implementation_identity(
        stage=STAGE_EXPLORATION,
        model=manifest.model,
        boundary_manifest_digest=manifest.payload_digest,
        boundary_profile=manifest.boundary_profile,
        problem_package=package,
    )
    skeptic_identity = cubic3dc_codex_implementation_identity(
        stage=STAGE_SKEPTIC,
        model=manifest.model,
        boundary_manifest_digest=manifest.payload_digest,
        boundary_profile=manifest.boundary_profile,
        problem_package=package,
    )
    plan = Cubic3DCCampaignPlan(
        classification=classification,
        model=manifest.model,
        repository_snapshot_digest=repository_snapshot_digest,
        manifest_payload_digest=package.manifest_payload_digest,
        problem_package_identity_digest=package.package_identity_digest,
        codex_boundary_manifest_digest=manifest.payload_digest,
        exploration_implementation_digest=exploration_identity,
        finder_implementation_digest=cubic3dc_finder_implementation_identity(
            package
        ),
        lean_implementation_digest=cubic3dc_lean_executor_identity(package),
        skeptic_implementation_digest=skeptic_identity,
    )
    seed = prepare_cubic3dc_seed(
        plan,
        store,
        max_steps=max_steps,
        max_failures=max_failures,
        max_wall_time_ms=max_wall_time_ms,
        max_total_output_bytes=max_total_output_bytes,
        problem_package=package,
    )
    adapter, registry, in_process, factory, attempt = _execution_stack(
        store=store,
        seed=seed,
        base_project_payload_digest=base_digest,
        live_codex_config=live_codex_config,
        expected_manifest=manifest,
        runtime_activity_path=durable_ledger_path.with_name(
            f"{durable_ledger_path.name}.runtime-activity.json"
        ),
        max_codex_wall_time_ms=max_codex_wall_time_ms,
        max_codex_tool_calls=max_codex_tool_calls,
        max_codex_network_requests=max_codex_network_requests,
    )

    with SQLiteLedger(durable_ledger_path) as ledger:
        journal = ResearchJournal(ledger, store)
        journal.persist_initial_graph(seed.initial_graph)
        journal.append_campaign(seed.spec)

    locator = Cubic3DCLaunchLocator(
        store_root=durable_store_root,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
        campaign_digest=seed.spec.campaign_digest,
        initial_state_digest=seed.initial_graph.initial_state_digest,
        plan_payload_digest=plan.payload_digest,
        repository_snapshot_digest=repository_snapshot_digest,
        lean_base_project_payload_digest=base_digest,
        codex_boundary_manifest_digest=manifest.payload_digest,
    )
    return PreparedCubic3DCLaunch(
        repository_root=repository,
        locator=locator,
        repository_snapshot=repository_snapshot,
        lean_base_project_archive=base_archive,
        live_codex_config=live_codex_config,
        codex_boundary_manifest=manifest,
        plan=plan,
        problem_package=package,
        seed=seed,
        adapter=adapter,
        store=store,
        registry=registry,
        in_process_executor=in_process,
        codex_executor_factory=factory,
        attempt_executor=attempt,
        max_codex_wall_time_ms=max_codex_wall_time_ms,
        max_codex_tool_calls=max_codex_tool_calls,
        max_codex_network_requests=max_codex_network_requests,
    )


@dataclass(slots=True, kw_only=True)
class OpenedCubic3DCObservation:
    locator: Cubic3DCLaunchLocator
    store: FilesystemContentAddressedStore
    ledger: SQLiteLedger
    journal: ResearchJournal
    observer: ResearchObserver
    _closed: bool = field(default=False, init=False, repr=False)

    def __enter__(self) -> "OpenedCubic3DCObservation":
        if self._closed:
            _fail("cubic3dc observation handle is already closed")
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._closed:
            self.ledger.close()
            self._closed = True


def open_cubic3dc_observation(
    launch_or_locator: PreparedCubic3DCLaunch | Cubic3DCLaunchLocator,
) -> OpenedCubic3DCObservation:
    locator = (
        launch_or_locator.locator
        if type(launch_or_locator) is PreparedCubic3DCLaunch
        else launch_or_locator
    )
    if type(locator) is not Cubic3DCLaunchLocator:
        _fail("cubic3dc observation requires a launch or exact locator")
    locator.__post_init__()
    store_root = _absolute_directory(locator.store_root, create=False, label="CAS root")
    ledger_path = _absolute_file(locator.ledger_path, label="research ledger")
    if not ledger_path.is_file():
        _fail("seeded cubic3dc research ledger is absent")
    store = FilesystemContentAddressedStore(store_root)
    ledger = SQLiteLedger(ledger_path)
    try:
        journal = ResearchJournal(ledger, store)
        state = journal.resume(locator.campaign_digest)
        if state.spec.initial_state_digest != locator.initial_state_digest:
            _fail("seeded campaign differs from the cubic3dc launch locator")
        observer = ResearchObserver(
            journal,
            campaign_digest=locator.campaign_digest,
            observation_index_path=locator.observation_index_path,
        )
        return OpenedCubic3DCObservation(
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
class OpenedCubic3DCExecution:
    observation: OpenedCubic3DCObservation
    seed: Cubic3DCSeed
    adapter: Cubic3DCResearchCampaignAdapter
    registry: ResearchComponentRegistry
    in_process_executor: InProcessResearchExecutor
    codex_executor_factory: Cubic3DCLiveCodexExecutorFactory
    attempt_executor: Cubic3DCHeterogeneousAttemptExecutor
    runner: ResearchCampaignRunner

    @property
    def observer(self) -> ResearchObserver:
        return self.observation.observer

    def __enter__(self) -> "OpenedCubic3DCExecution":
        self.observation.__enter__()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        self.observation.close()

    def run(self) -> ResearchCampaignResult:
        if self.observation._closed:
            _fail("cannot run a closed cubic3dc launch")
        return self.runner.run(self.seed.spec, self.seed.initial_graph, self.adapter)


def open_cubic3dc_execution(
    launch: PreparedCubic3DCLaunch,
) -> OpenedCubic3DCExecution:
    """Reopen the durable campaign and recapture the live execution boundary."""

    if type(launch) is not PreparedCubic3DCLaunch:
        _fail("cubic3dc execution requires an exact prepared launch")
    store = FilesystemContentAddressedStore(launch.store_root)
    for digest, label in (
        (launch.locator.repository_snapshot_digest, "repository snapshot"),
        (launch.locator.plan_payload_digest, "campaign plan"),
        (launch.locator.lean_base_project_payload_digest, "Lean base project"),
        (launch.locator.codex_boundary_manifest_digest, "Codex boundary manifest"),
    ):
        try:
            store.get(digest)
        except Exception as exc:
            raise Cubic3DCLaunchError(f"retained {label} is absent") from exc
    current_manifest = launch.live_codex_config.manifest()
    if current_manifest != launch.codex_boundary_manifest:
        _fail("current live Codex boundary differs from preparation")
    seed = prepare_cubic3dc_seed(
        launch.plan,
        store,
        max_steps=launch.seed.spec.limits.max_steps,
        max_failures=launch.seed.spec.limits.max_failures,
        max_wall_time_ms=launch.seed.spec.limits.max_wall_time_ms,
        max_total_output_bytes=launch.seed.spec.limits.max_total_output_bytes,
        problem_package=launch.problem_package,
    )
    if seed.spec != launch.seed.spec or seed.initial_graph != launch.seed.initial_graph:
        _fail("cubic3dc seed reconstruction changed at execution reopen")
    adapter, registry, in_process, factory, attempt = _execution_stack(
        store=store,
        seed=seed,
        base_project_payload_digest=launch.locator.lean_base_project_payload_digest,
        live_codex_config=launch.live_codex_config,
        expected_manifest=current_manifest,
        runtime_activity_path=launch.locator.runtime_activity_path,
        max_codex_wall_time_ms=launch.max_codex_wall_time_ms,
        max_codex_tool_calls=launch.max_codex_tool_calls,
        max_codex_network_requests=launch.max_codex_network_requests,
    )
    observation = open_cubic3dc_observation(launch.locator)
    try:
        return OpenedCubic3DCExecution(
            observation=observation,
            seed=seed,
            adapter=adapter,
            registry=registry,
            in_process_executor=in_process,
            codex_executor_factory=factory,
            attempt_executor=attempt,
            runner=ResearchCampaignRunner(observation.journal, attempt),
        )
    except BaseException:
        observation.close()
        raise


def run_cubic3dc_launch(launch: PreparedCubic3DCLaunch) -> ResearchCampaignResult:
    """Open, run or resume, and close one prepared cubic3dc campaign."""

    with open_cubic3dc_execution(launch) as opened:
        return opened.run()


__all__ = [
    "Cubic3DCLaunchError",
    "Cubic3DCLaunchLocator",
    "OpenedCubic3DCExecution",
    "OpenedCubic3DCObservation",
    "PreparedCubic3DCLaunch",
    "build_cubic3dc_repository_snapshot",
    "open_cubic3dc_execution",
    "open_cubic3dc_observation",
    "prepare_cubic3dc_lean_base_archive",
    "prepare_cubic3dc_launch",
    "run_cubic3dc_launch",
]
