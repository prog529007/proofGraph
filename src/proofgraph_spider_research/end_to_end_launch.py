"""Unified launch composition for the live end-to-end Spider campaign.

This module is deliberately an assembly boundary, not another experiment
implementation.  It prepares the two controlled source archives, binds the
exact live Codex boundary profile and Lean runtime into the full backend
manifest, and wires the existing heterogeneous executor, journal, runner, and
observer implementations.

Preparation never invokes Codex.  Codex authentication remains local
operational state: the launch object retains only its path-bearing boundary
configuration in memory and stores only the credential-free canonical
boundary manifest.  Reopening reconstructs the experiment from ordinary CAS
bytes and therefore does not require the original repository checkout.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.campaign import (
    ResearchCampaignResult,
    ResearchCampaignRunner,
)
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.observer import ResearchObserver

from .end_to_end_executor import SpiderHeterogeneousAttemptExecutor
from .end_to_end_experiment import (
    FULL_TERMINAL_STAGE,
    KNOWLEDGE_CONTROLLED,
    PreparedSpiderEndToEndExperiment,
    SpiderEndToEndExperimentConfig,
    deterministic_full_backend_manifest_digest,
    prepare_spider_end_to_end_experiment,
)
from .end_to_end_lean import (
    DeterministicLeanAttemptExecutor,
    resolved_lean_toolchain_digest,
)
from .end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
    SpiderLiveCodexExecutorFactory,
)
from .end_to_end_runtime import SpiderLeanRuntimeConfig
from .end_to_end_sources import (
    PreparedSpiderLeanSources,
    SPIDER_LEAN_CANDIDATE_CHECK_COMMAND,
    prepare_spider_lean_sources,
)
from .end_to_end_wire import lean_command_digest
from .frontier_workbench import SpiderFrontierPlan
from .sweep import exact_six_arm_edge_layer


class SpiderEndToEndLaunchError(ValueError):
    """A durable launch path or cross-bound launch component differs."""


_PATH_TYPE: Final[type[Path]] = type(Path())
SPIDER_END_TO_END_LAUNCH_DESCRIPTOR_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderEndToEndLaunchDescriptor@1"
)
SPIDER_END_TO_END_LAUNCH_PROFILE: Final[str] = (
    "proofgraph.spiders.research.exact-21-live-launch/1"
)
_EXACT_FULL_FRONTIER = exact_six_arm_edge_layer(21)
_EXACT_FULL_TARGET_DIGESTS: Final[tuple[str, ...]] = tuple(
    target.payload_digest for target in _EXACT_FULL_FRONTIER
)
_DESCRIPTOR_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authority_effect",
        "backend_manifest_digest",
        "campaign_digest",
        "codex_boundary_manifest_digest",
        "codex_boundary_profile",
        "credential_contents_hashed",
        "credential_contents_retained",
        "experiment_config_payload_digest",
        "initial_state_digest",
        "lean_base_project_payload_digest",
        "lean_runtime_payload_digest",
        "model",
        "plan_payload_digest",
        "profile",
        "repository_snapshot_digest",
        "schema_version",
        "target_payload_digests",
        "type",
    }
)


def _fail(message: str) -> None:
    raise SpiderEndToEndLaunchError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SpiderEndToEndLaunchError(
            f"{label} must be a canonical digest"
        ) from exc


def _require_exact_full_frontier(plan: SpiderFrontierPlan) -> None:
    if type(plan) is not SpiderFrontierPlan:
        _fail("live launch requires an exact SpiderFrontierPlan")
    plan.__post_init__()
    if plan.targets != _EXACT_FULL_FRONTIER:
        _fail(
            "live launch requires the complete exact-21 frontier of 26 targets"
        )


def _require_current_lean_runtime(runtime: SpiderLeanRuntimeConfig) -> None:
    if type(runtime) is not SpiderLeanRuntimeConfig:
        _fail("live launch requires an exact Lean runtime")
    runtime.__post_init__()
    if resolved_lean_toolchain_digest(runtime.command) != runtime.toolchain_digest:
        _fail("current Lean toolchain differs from the launch runtime")


def _absolute_path(value: object, label: str) -> Path:
    if type(value) is not _PATH_TYPE or not value.is_absolute():
        _fail(f"{label} must be an exact absolute Path")
    assert isinstance(value, Path)
    if value != value.resolve(strict=False):
        _fail(f"{label} must be canonical")
    return value


def _existing_directory(value: object, label: str) -> Path:
    path = _absolute_path(value, label)
    if path.is_symlink():
        _fail(f"{label} cannot be a symbolic link")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderEndToEndLaunchError(f"{label} does not resolve") from exc
    if resolved != path or not path.is_dir():
        _fail(f"{label} must be a canonical directory")
    return path


def _durable_directory(value: object, label: str) -> Path:
    path = _absolute_path(value, label)
    if path.exists() or path.is_symlink():
        return _existing_directory(path, label)
    parent = _existing_directory(path.parent, f"{label} parent")
    try:
        path.mkdir(mode=0o700)
    except OSError as exc:
        raise SpiderEndToEndLaunchError(f"{label} could not be created") from exc
    if path.parent != parent:
        _fail(f"{label} parent changed while it was created")
    return _existing_directory(path, label)


def _durable_file_path(value: object, label: str) -> Path:
    path = _absolute_path(value, label)
    _existing_directory(path.parent, f"{label} parent")
    if path.is_symlink():
        _fail(f"{label} cannot be a symbolic link")
    if path.exists() and not path.is_file():
        _fail(f"{label} must be a regular file when it exists")
    return path


def _is_within(path: Path, directory: Path) -> bool:
    return path == directory or directory in path.parents


def _require_disjoint_launch_paths(
    *,
    repository_root: Path,
    store_root: Path,
    ledger_path: Path,
    observation_index_path: Path,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
) -> None:
    if _is_within(ledger_path, store_root) or _is_within(
        observation_index_path, store_root
    ):
        _fail("the ledger and observation index must remain outside the CAS")
    if ledger_path == observation_index_path:
        _fail("the observation index must be separate from the canonical ledger")
    for durable_path, durable_label in (
        (store_root, "CAS root"),
        (ledger_path, "ledger"),
        (observation_index_path, "observation index"),
    ):
        for private_root, private_label in (
            (live_codex_config.codex_home, "Codex home"),
            (live_codex_config.scratch_root, "Codex scratch root"),
        ):
            if _is_within(durable_path, private_root) or _is_within(
                private_root, durable_path
            ):
                _fail(
                    f"{durable_label} must not overlap the live {private_label}"
                )
    protected_paths = (
        (repository_root, "repository root"),
        (store_root, "CAS root"),
        (ledger_path, "ledger"),
        (observation_index_path, "observation index"),
        (live_codex_config.codex_home, "Codex home"),
        (live_codex_config.scratch_root, "Codex scratch root"),
    )
    role_runtime_roots = live_codex_config.read_only_runtime_roots
    if live_codex_config.lean_toolchain_root is not None:
        role_runtime_roots = (
            *role_runtime_roots,
            live_codex_config.lean_toolchain_root,
        )
    if live_codex_config.lean_launcher_root is not None:
        role_runtime_roots = (
            *role_runtime_roots,
            live_codex_config.lean_launcher_root,
        )
    for runtime_root in role_runtime_roots:
        resolved_runtime = runtime_root.resolve(strict=True)
        for protected, label in protected_paths:
            resolved_protected = protected.resolve(strict=False)
            if _is_within(
                resolved_runtime, resolved_protected
            ) or _is_within(resolved_protected, resolved_runtime):
                _fail(
                    "live Codex runtime roots must not expose or overlap the "
                    f"{label}"
                )


def _retain_exact(
    store: FilesystemContentAddressedStore,
    payload: bytes,
    digest: str,
    label: str,
) -> None:
    try:
        retained_digest = store.put(payload, expected_id=digest)
        reopened = store.get(digest)
    except Exception as exc:
        raise SpiderEndToEndLaunchError(
            f"{label} could not be retained in the ordinary CAS"
        ) from exc
    if retained_digest != digest or reopened != payload:
        _fail(f"{label} changed across CAS retention")


def _require_exact_retained_launch_inputs(
    launch: "PreparedSpiderEndToEndLaunch",
    store: FilesystemContentAddressedStore,
) -> None:
    for payload, digest, label in (
        (
            launch.sources.base_project_archive,
            launch.sources.base_project_payload_digest,
            "Lean base-project archive",
        ),
        (
            launch.sources.model_source_snapshot,
            launch.sources.model_source_snapshot_digest,
            "model source snapshot",
        ),
        (
            launch.lean_runtime_payload,
            launch.descriptor.lean_runtime_payload_digest,
            "Lean runtime configuration",
        ),
        (
            launch.codex_boundary_manifest.to_bytes(),
            launch.codex_boundary_manifest.payload_digest,
            "live Codex boundary manifest",
        ),
        (
            launch.descriptor.to_bytes(),
            launch.descriptor.payload_digest,
            "launch descriptor",
        ),
    ):
        try:
            reopened = store.get(digest)
        except Exception as exc:
            raise SpiderEndToEndLaunchError(
                f"{label} is absent from the immutable launch CAS"
            ) from exc
        if reopened != payload:
            _fail(f"{label} differs from its prepared launch bytes")


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderEndToEndLaunchDescriptor:
    """Credential-free immutable locator for one exact live campaign."""

    experiment_config_payload_digest: str
    plan_payload_digest: str
    campaign_digest: str
    initial_state_digest: str
    repository_snapshot_digest: str
    lean_base_project_payload_digest: str
    lean_runtime_payload_digest: str
    codex_boundary_manifest_digest: str
    codex_boundary_profile: str
    backend_manifest_digest: str
    model: str
    target_payload_digests: tuple[str, ...] = _EXACT_FULL_TARGET_DIGESTS
    schema_version: int = 1

    def __post_init__(self) -> None:
        for value, label in (
            (
                self.experiment_config_payload_digest,
                "launch experiment config",
            ),
            (self.plan_payload_digest, "launch plan"),
            (self.campaign_digest, "launch campaign"),
            (self.initial_state_digest, "launch initial state"),
            (self.repository_snapshot_digest, "launch repository snapshot"),
            (
                self.lean_base_project_payload_digest,
                "launch Lean base project",
            ),
            (self.lean_runtime_payload_digest, "launch Lean runtime"),
            (
                self.codex_boundary_manifest_digest,
                "launch Codex boundary manifest",
            ),
            (self.backend_manifest_digest, "launch backend manifest"),
        ):
            _digest(value, label)
        expected_profile = (
            f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}"
            f"@{self.codex_boundary_manifest_digest}"
        )
        if self.codex_boundary_profile != expected_profile:
            _fail("launch Codex profile differs from its manifest digest")
        if (
            type(self.model) is not str
            or not self.model
            or len(self.model.encode("utf-8")) > 128
            or "\x00" in self.model
        ):
            _fail("launch model is invalid")
        if (
            type(self.target_payload_digests) is not tuple
            or self.target_payload_digests != _EXACT_FULL_TARGET_DIGESTS
        ):
            _fail("launch descriptor is not the complete exact-21 frontier")
        if type(self.schema_version) is not int or self.schema_version != 1:
            _fail("launch descriptor schema version is unsupported")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "authority_effect": "none",
            "backend_manifest_digest": self.backend_manifest_digest,
            "campaign_digest": self.campaign_digest,
            "codex_boundary_manifest_digest": (
                self.codex_boundary_manifest_digest
            ),
            "codex_boundary_profile": self.codex_boundary_profile,
            "credential_contents_hashed": False,
            "credential_contents_retained": False,
            "experiment_config_payload_digest": (
                self.experiment_config_payload_digest
            ),
            "initial_state_digest": self.initial_state_digest,
            "lean_base_project_payload_digest": (
                self.lean_base_project_payload_digest
            ),
            "lean_runtime_payload_digest": self.lean_runtime_payload_digest,
            "model": self.model,
            "plan_payload_digest": self.plan_payload_digest,
            "profile": SPIDER_END_TO_END_LAUNCH_PROFILE,
            "repository_snapshot_digest": self.repository_snapshot_digest,
            "schema_version": self.schema_version,
            "target_payload_digests": list(self.target_payload_digests),
            "type": SPIDER_END_TO_END_LAUNCH_DESCRIPTOR_TYPE,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderEndToEndLaunchDescriptor":
        if type(payload) is not bytes or not 0 < len(payload) <= 128 * 1024:
            _fail("launch descriptor bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="launch descriptor")
            require_exact_keys(value, _DESCRIPTOR_FIELDS, label="launch descriptor")
        except ValueError as exc:
            raise SpiderEndToEndLaunchError(str(exc)) from exc
        assert type(value) is dict
        if (
            value.get("authority_effect") != "none"
            or value.get("credential_contents_hashed") is not False
            or value.get("credential_contents_retained") is not False
            or value.get("profile") != SPIDER_END_TO_END_LAUNCH_PROFILE
            or value.get("type") != SPIDER_END_TO_END_LAUNCH_DESCRIPTOR_TYPE
            or type(value.get("target_payload_digests")) is not list
            or any(
                type(item) is not str
                for item in value.get("target_payload_digests", [])
            )
        ):
            _fail("launch descriptor constants or array fields changed")
        result = cls(
            experiment_config_payload_digest=value[
                "experiment_config_payload_digest"
            ],
            plan_payload_digest=value["plan_payload_digest"],
            campaign_digest=value["campaign_digest"],
            initial_state_digest=value["initial_state_digest"],
            repository_snapshot_digest=value["repository_snapshot_digest"],
            lean_base_project_payload_digest=value[
                "lean_base_project_payload_digest"
            ],
            lean_runtime_payload_digest=value["lean_runtime_payload_digest"],
            codex_boundary_manifest_digest=value[
                "codex_boundary_manifest_digest"
            ],
            codex_boundary_profile=value["codex_boundary_profile"],
            backend_manifest_digest=value["backend_manifest_digest"],
            model=value["model"],
            target_payload_digests=tuple(value["target_payload_digests"]),
            schema_version=value["schema_version"],
        )
        if result.to_bytes() != payload:
            _fail("launch descriptor is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class PreparedSpiderEndToEndLaunch:
    """Prepared full experiment plus its exact local execution stack.

    The object is intentionally not serialized.  In particular,
    ``live_codex_config`` is operational configuration naming a private auth
    home; only ``codex_boundary_manifest`` is stored in campaign CAS data.
    """

    repository_root: Path
    store_root: Path
    ledger_path: Path
    observation_index_path: Path
    descriptor: SpiderEndToEndLaunchDescriptor
    sources: PreparedSpiderLeanSources
    lean_runtime: SpiderLeanRuntimeConfig
    lean_runtime_payload: bytes
    live_codex_config: SpiderLiveCodexBoundaryConfig
    codex_boundary_manifest: SpiderLiveCodexBoundaryManifest
    experiment: PreparedSpiderEndToEndExperiment
    store: FilesystemContentAddressedStore
    codex_executor_factory: SpiderLiveCodexExecutorFactory
    in_process_executor: InProcessResearchExecutor
    lean_executor: DeterministicLeanAttemptExecutor
    attempt_executor: SpiderHeterogeneousAttemptExecutor

    def __post_init__(self) -> None:
        for value, label in (
            (self.repository_root, "prepared repository root"),
            (self.store_root, "prepared store root"),
            (self.ledger_path, "prepared ledger path"),
            (self.observation_index_path, "prepared observation index path"),
        ):
            _absolute_path(value, label)
        exact_values = (
            (self.sources, PreparedSpiderLeanSources, "source archives"),
            (
                self.descriptor,
                SpiderEndToEndLaunchDescriptor,
                "launch descriptor",
            ),
            (self.lean_runtime, SpiderLeanRuntimeConfig, "Lean runtime"),
            (
                self.live_codex_config,
                SpiderLiveCodexBoundaryConfig,
                "live Codex configuration",
            ),
            (
                self.codex_boundary_manifest,
                SpiderLiveCodexBoundaryManifest,
                "live Codex boundary manifest",
            ),
            (
                self.experiment,
                PreparedSpiderEndToEndExperiment,
                "prepared experiment",
            ),
            (self.store, FilesystemContentAddressedStore, "content store"),
            (
                self.codex_executor_factory,
                SpiderLiveCodexExecutorFactory,
                "live Codex executor factory",
            ),
            (
                self.in_process_executor,
                InProcessResearchExecutor,
                "in-process executor",
            ),
            (
                self.lean_executor,
                DeterministicLeanAttemptExecutor,
                "deterministic Lean executor",
            ),
            (
                self.attempt_executor,
                SpiderHeterogeneousAttemptExecutor,
                "heterogeneous attempt executor",
            ),
        )
        for value, expected_type, label in exact_values:
            if type(value) is not expected_type:
                _fail(f"prepared {label} has the wrong exact type")
        if (
            self.store.layout.root != self.store_root
            or self.lean_executor.store is not self.store
            or self.attempt_executor.store is not self.store
            or self.codex_executor_factory.config != self.live_codex_config
            or self.codex_executor_factory.manifest
            != self.codex_boundary_manifest
            or self.codex_executor_factory.boundary_profile
            != self.codex_boundary_manifest.boundary_profile
        ):
            _fail("prepared launch execution stack is not cross-bound")
        if (
            type(self.lean_runtime_payload) is not bytes
            or self.lean_runtime_payload != self.lean_runtime.to_bytes()
            or self.descriptor.lean_runtime_payload_digest
            != sha256_digest(self.lean_runtime_payload)
        ):
            _fail("prepared Lean runtime payload changed")
        _require_exact_full_frontier(self.experiment.plan)
        if (
            self.lean_runtime.base_project_payload_digest
            != self.sources.base_project_payload_digest
            or self.experiment.config.repository_snapshot_digest
            != self.sources.model_source_snapshot_digest
            or self.experiment.config.model != self.live_codex_config.model
            or self.experiment.config.mode != KNOWLEDGE_CONTROLLED
            or self.experiment.config.terminal_stage != FULL_TERMINAL_STAGE
            or self.experiment.config.backend_manifest_digest
            != deterministic_full_backend_manifest_digest(
                self.experiment.plan,
                model=self.live_codex_config.model,
                lean_runtime=self.lean_runtime,
                codex_boundary_profile=(
                    self.codex_executor_factory.boundary_profile
                ),
            )
        ):
            _fail("prepared launch inputs differ from the full campaign binding")
        expected_descriptor = SpiderEndToEndLaunchDescriptor(
            experiment_config_payload_digest=self.experiment.config.payload_digest,
            plan_payload_digest=self.experiment.plan.payload_digest,
            campaign_digest=self.experiment.spec.campaign_digest,
            initial_state_digest=self.experiment.initial_graph.initial_state_digest,
            repository_snapshot_digest=(
                self.sources.model_source_snapshot_digest
            ),
            lean_base_project_payload_digest=(
                self.sources.base_project_payload_digest
            ),
            lean_runtime_payload_digest=self.lean_runtime.payload_digest,
            codex_boundary_manifest_digest=(
                self.codex_boundary_manifest.payload_digest
            ),
            codex_boundary_profile=self.codex_executor_factory.boundary_profile,
            backend_manifest_digest=(
                self.experiment.config.backend_manifest_digest
            ),
            model=self.live_codex_config.model,
        )
        if self.descriptor != expected_descriptor:
            _fail("prepared launch descriptor differs from its exact components")


def _execution_stack(
    *,
    store: FilesystemContentAddressedStore,
    experiment: PreparedSpiderEndToEndExperiment,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    expected_manifest: SpiderLiveCodexBoundaryManifest,
) -> tuple[
    SpiderLiveCodexExecutorFactory,
    InProcessResearchExecutor,
    DeterministicLeanAttemptExecutor,
    SpiderHeterogeneousAttemptExecutor,
]:
    factory = SpiderLiveCodexExecutorFactory(
        live_codex_config,
        expected_boundary_profile=expected_manifest.boundary_profile,
    )
    if factory.manifest != expected_manifest:
        _fail("reconstructed live Codex boundary differs from preparation")
    in_process = InProcessResearchExecutor(experiment.registry)
    lean = DeterministicLeanAttemptExecutor(store)
    attempt = SpiderHeterogeneousAttemptExecutor(
        store=store,
        in_process_executor=in_process,
        static_routes=experiment.static_routes,
        codex_executor_factory=factory,
        lean_executor=lean,
    )
    return factory, in_process, lean, attempt


def prepare_spider_end_to_end_launch(
    repository_root: Path,
    store_root: Path,
    ledger_path: Path,
    plan: SpiderFrontierPlan,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
    *,
    observation_index_path: Path | None = None,
    lean_command: tuple[str, ...] = SPIDER_LEAN_CANDIDATE_CHECK_COMMAND,
    lean_max_wall_time_ms: int = 120_000,
    lean_max_peak_memory_bytes: int = 8 * 1024 * 1024 * 1024,
    max_repair_rounds: int = 3,
    source_build_step: Callable[[Path], None] | None = None,
) -> PreparedSpiderEndToEndLaunch:
    """Prepare and retain every immutable input for a full live campaign.

    ``source_build_step`` may populate clean Lean caches in the fresh staging
    tree supplied by :func:`prepare_spider_lean_sources`.  Omitting it still
    produces the complete source-only checker project; it never reuses a
    repository ``.lake`` tree.
    """

    repository = _existing_directory(repository_root, "repository root")
    durable_store_root = _durable_directory(store_root, "content store root")
    durable_ledger_path = _durable_file_path(ledger_path, "research ledger")
    if observation_index_path is None:
        selected_observation_path = durable_ledger_path.with_name(
            f"{durable_ledger_path.name}.observation.sqlite3"
        )
    else:
        selected_observation_path = observation_index_path
    durable_observation_path = _durable_file_path(
        selected_observation_path,
        "research observation index",
    )
    if type(live_codex_config) is not SpiderLiveCodexBoundaryConfig:
        _fail("launch preparation requires an exact live Codex config")
    _require_exact_full_frontier(plan)
    live_codex_config.__post_init__()
    _require_disjoint_launch_paths(
        repository_root=repository,
        store_root=durable_store_root,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
        live_codex_config=live_codex_config,
    )
    if (
        type(lean_command) is not tuple
        or not lean_command
        or any(type(item) is not str or not item for item in lean_command)
    ):
        _fail("launch Lean command must be a nonempty exact string tuple")
    if source_build_step is not None and not callable(source_build_step):
        _fail("launch source build step must be callable or absent")

    store = FilesystemContentAddressedStore(durable_store_root)
    sources = prepare_spider_lean_sources(
        repository,
        build_step=source_build_step,
    )
    _retain_exact(
        store,
        sources.base_project_archive,
        sources.base_project_payload_digest,
        "Lean base-project archive",
    )
    _retain_exact(
        store,
        sources.model_source_snapshot,
        sources.model_source_snapshot_digest,
        "model source snapshot",
    )

    lean_runtime = SpiderLeanRuntimeConfig(
        base_project_payload_digest=sources.base_project_payload_digest,
        command=lean_command,
        command_digest=lean_command_digest(lean_command),
        toolchain_digest=resolved_lean_toolchain_digest(lean_command),
        max_wall_time_ms=lean_max_wall_time_ms,
        max_peak_memory_bytes=lean_max_peak_memory_bytes,
    )
    lean_runtime_payload = lean_runtime.to_bytes()
    _retain_exact(
        store,
        lean_runtime_payload,
        lean_runtime.payload_digest,
        "Lean runtime configuration",
    )

    boundary_manifest = live_codex_config.manifest()
    codex_factory = SpiderLiveCodexExecutorFactory(
        live_codex_config,
        expected_boundary_profile=boundary_manifest.boundary_profile,
    )
    if codex_factory.manifest != boundary_manifest:
        _fail("live Codex factory did not retain its captured boundary")
    _retain_exact(
        store,
        boundary_manifest.to_bytes(),
        boundary_manifest.payload_digest,
        "live Codex boundary manifest",
    )

    backend_manifest_digest = deterministic_full_backend_manifest_digest(
        plan,
        model=live_codex_config.model,
        lean_runtime=lean_runtime,
        codex_boundary_profile=codex_factory.boundary_profile,
    )
    experiment_config = SpiderEndToEndExperimentConfig(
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
    experiment = prepare_spider_end_to_end_experiment(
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
    )
    descriptor = SpiderEndToEndLaunchDescriptor(
        experiment_config_payload_digest=experiment.config.payload_digest,
        plan_payload_digest=experiment.plan.payload_digest,
        campaign_digest=experiment.spec.campaign_digest,
        initial_state_digest=experiment.initial_graph.initial_state_digest,
        repository_snapshot_digest=sources.model_source_snapshot_digest,
        lean_base_project_payload_digest=sources.base_project_payload_digest,
        lean_runtime_payload_digest=lean_runtime.payload_digest,
        codex_boundary_manifest_digest=boundary_manifest.payload_digest,
        codex_boundary_profile=factory.boundary_profile,
        backend_manifest_digest=experiment.config.backend_manifest_digest,
        model=live_codex_config.model,
    )
    _retain_exact(
        store,
        descriptor.to_bytes(),
        descriptor.payload_digest,
        "launch descriptor",
    )

    # Seed the durable journal during preparation.  This is idempotent and
    # permits an observer-only process to reopen without touching either
    # executable backend or the original source checkout.
    with SQLiteLedger(durable_ledger_path) as seed_ledger:
        seed_journal = ResearchJournal(seed_ledger, store)
        seed_journal.persist_initial_graph(experiment.initial_graph)
        seed_journal.append_campaign(experiment.spec)

    launch = PreparedSpiderEndToEndLaunch(
        repository_root=repository,
        store_root=durable_store_root,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
        descriptor=descriptor,
        sources=sources,
        lean_runtime=lean_runtime,
        lean_runtime_payload=lean_runtime_payload,
        live_codex_config=live_codex_config,
        codex_boundary_manifest=boundary_manifest,
        experiment=experiment,
        store=store,
        codex_executor_factory=factory,
        in_process_executor=in_process,
        lean_executor=lean,
        attempt_executor=attempt,
    )
    _require_exact_retained_launch_inputs(launch, store)
    return launch


def load_spider_end_to_end_launch_descriptor(
    store_root: Path,
    descriptor_digest: str,
) -> SpiderEndToEndLaunchDescriptor:
    """Load one canonical credential-free launch descriptor from CAS."""

    durable_store_root = _existing_directory(store_root, "content store root")
    digest = _digest(descriptor_digest, "launch descriptor")
    store = FilesystemContentAddressedStore(durable_store_root)
    try:
        payload = store.get(digest)
    except Exception as exc:
        raise SpiderEndToEndLaunchError(
            "launch descriptor is absent from the immutable CAS"
        ) from exc
    descriptor = SpiderEndToEndLaunchDescriptor.from_bytes(payload)
    if descriptor.payload_digest != digest:
        _fail("loaded launch descriptor differs from its requested digest")
    return descriptor


def reconstruct_spider_end_to_end_launch(
    descriptor: SpiderEndToEndLaunchDescriptor,
    *,
    repository_root: Path,
    store_root: Path,
    ledger_path: Path,
    observation_index_path: Path,
    live_codex_config: SpiderLiveCodexBoundaryConfig,
) -> PreparedSpiderEndToEndLaunch:
    """Reconstruct a runnable launch in a fresh process from immutable CAS.

    The descriptor and campaign inputs come from ordinary CAS data.  The
    caller supplies only fixed local paths and the operational auth-bearing
    Codex configuration; its credential bytes remain outside this API and are
    never serialized.  Current executable identities are recaptured here.
    """

    if type(descriptor) is not SpiderEndToEndLaunchDescriptor:
        _fail("launch reconstruction requires an exact parsed descriptor")
    descriptor.__post_init__()
    repository = _absolute_path(repository_root, "reopen repository root")
    durable_store_root = _existing_directory(store_root, "content store root")
    durable_ledger_path = _durable_file_path(ledger_path, "research ledger")
    durable_observation_path = _durable_file_path(
        observation_index_path,
        "research observation index",
    )
    if type(live_codex_config) is not SpiderLiveCodexBoundaryConfig:
        _fail("launch reconstruction requires an exact live Codex config")
    live_codex_config.__post_init__()
    _require_disjoint_launch_paths(
        repository_root=repository,
        store_root=durable_store_root,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
        live_codex_config=live_codex_config,
    )
    store = FilesystemContentAddressedStore(durable_store_root)
    reopened_descriptor = SpiderEndToEndLaunchDescriptor.from_bytes(
        store.get(descriptor.payload_digest)
    )
    if reopened_descriptor != descriptor:
        _fail("launch reconstruction descriptor differs from immutable CAS")
    try:
        experiment_config = SpiderEndToEndExperimentConfig.from_bytes(
            store.get(descriptor.experiment_config_payload_digest)
        )
        plan = SpiderFrontierPlan.from_bytes(
            store.get(descriptor.plan_payload_digest)
        )
        lean_runtime_payload = store.get(descriptor.lean_runtime_payload_digest)
        lean_runtime = SpiderLeanRuntimeConfig.from_bytes(lean_runtime_payload)
        boundary_manifest = SpiderLiveCodexBoundaryManifest.from_bytes(
            store.get(descriptor.codex_boundary_manifest_digest)
        )
        sources = PreparedSpiderLeanSources(
            base_project_archive=store.get(
                descriptor.lean_base_project_payload_digest
            ),
            model_source_snapshot=store.get(
                descriptor.repository_snapshot_digest
            ),
        )
    except Exception as exc:
        raise SpiderEndToEndLaunchError(
            "launch reconstruction input is absent or malformed"
        ) from exc
    _require_exact_full_frontier(plan)
    _require_current_lean_runtime(lean_runtime)
    if (
        experiment_config.payload_digest
        != descriptor.experiment_config_payload_digest
        or experiment_config.plan_payload_digest != descriptor.plan_payload_digest
        or experiment_config.repository_snapshot_digest
        != descriptor.repository_snapshot_digest
        or experiment_config.backend_manifest_digest
        != descriptor.backend_manifest_digest
        or experiment_config.model != descriptor.model
        or lean_runtime.base_project_payload_digest
        != descriptor.lean_base_project_payload_digest
        or lean_runtime.payload_digest != descriptor.lean_runtime_payload_digest
        or boundary_manifest.payload_digest
        != descriptor.codex_boundary_manifest_digest
        or boundary_manifest.boundary_profile
        != descriptor.codex_boundary_profile
        or boundary_manifest.model != descriptor.model
        or sources.base_project_payload_digest
        != descriptor.lean_base_project_payload_digest
        or sources.model_source_snapshot_digest
        != descriptor.repository_snapshot_digest
    ):
        _fail("launch reconstruction inputs differ from the descriptor")
    current_factory = SpiderLiveCodexExecutorFactory(
        live_codex_config,
        expected_boundary_profile=descriptor.codex_boundary_profile,
    )
    if current_factory.manifest != boundary_manifest:
        _fail("current live Codex deployment differs from the descriptor")
    experiment = prepare_spider_end_to_end_experiment(
        repository,
        store,
        experiment_config,
        plan,
        lean_runtime=lean_runtime,
        codex_boundary_profile=current_factory.boundary_profile,
    )
    if (
        experiment.spec.campaign_digest != descriptor.campaign_digest
        or experiment.initial_graph.initial_state_digest
        != descriptor.initial_state_digest
    ):
        _fail("reconstructed campaign seed differs from the descriptor")
    factory, in_process, lean, attempt = _execution_stack(
        store=store,
        experiment=experiment,
        live_codex_config=live_codex_config,
        expected_manifest=boundary_manifest,
    )
    launch = PreparedSpiderEndToEndLaunch(
        repository_root=repository,
        store_root=durable_store_root,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
        descriptor=descriptor,
        sources=sources,
        lean_runtime=lean_runtime,
        lean_runtime_payload=lean_runtime_payload,
        live_codex_config=live_codex_config,
        codex_boundary_manifest=boundary_manifest,
        experiment=experiment,
        store=store,
        codex_executor_factory=factory,
        in_process_executor=in_process,
        lean_executor=lean,
        attempt_executor=attempt,
    )
    _require_exact_retained_launch_inputs(launch, store)
    return launch


@dataclass(slots=True, kw_only=True)
class OpenedSpiderEndToEndLaunch:
    """Observer-only reopen of one already-seeded durable campaign."""

    descriptor: SpiderEndToEndLaunchDescriptor
    store_root: Path
    ledger_path: Path
    observation_index_path: Path
    store: FilesystemContentAddressedStore
    ledger: SQLiteLedger
    journal: ResearchJournal
    observer: ResearchObserver
    _closed: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        exact_values = (
            (
                self.descriptor,
                SpiderEndToEndLaunchDescriptor,
                "launch descriptor",
            ),
            (self.store, FilesystemContentAddressedStore, "content store"),
            (self.ledger, SQLiteLedger, "SQLite ledger"),
            (self.journal, ResearchJournal, "research journal"),
            (self.observer, ResearchObserver, "research observer"),
        )
        for value, expected_type, label in exact_values:
            if type(value) is not expected_type:
                _fail(f"opened launch {label} has the wrong exact type")
        for value, label in (
            (self.store_root, "opened store root"),
            (self.ledger_path, "opened ledger path"),
            (self.observation_index_path, "opened observation index path"),
        ):
            _absolute_path(value, label)
        if (
            self.store.layout.root != self.store_root
            or self.ledger.path != self.ledger_path
            or self.journal.store is not self.store
            or self.journal.ledger is not self.ledger
            or self.observer.journal is not self.journal
            or self.observer.campaign_digest
            != self.descriptor.campaign_digest
            or self.observer.observation_index_path
            != self.observation_index_path
        ):
            _fail("opened launch components are not cross-bound")

    def __enter__(self) -> "OpenedSpiderEndToEndLaunch":
        if self._closed:
            _fail("opened launch is already closed")
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self.ledger.close()
        self._closed = True


def _open_observation(
    descriptor: SpiderEndToEndLaunchDescriptor,
    *,
    store: FilesystemContentAddressedStore,
    ledger_path: Path,
    observation_index_path: Path,
) -> OpenedSpiderEndToEndLaunch:
    if type(descriptor) is not SpiderEndToEndLaunchDescriptor:
        _fail("observation opening requires an exact launch descriptor")
    descriptor.__post_init__()
    reopened_descriptor = SpiderEndToEndLaunchDescriptor.from_bytes(
        store.get(descriptor.payload_digest)
    )
    if reopened_descriptor != descriptor:
        _fail("reopened launch descriptor differs from preparation")
    for digest, label in (
        (descriptor.experiment_config_payload_digest, "experiment config"),
        (descriptor.plan_payload_digest, "frontier plan"),
        (descriptor.repository_snapshot_digest, "model source snapshot"),
        (descriptor.lean_base_project_payload_digest, "Lean base project"),
        (descriptor.lean_runtime_payload_digest, "Lean runtime"),
        (descriptor.codex_boundary_manifest_digest, "Codex boundary manifest"),
    ):
        try:
            store.get(digest)
        except Exception as exc:
            raise SpiderEndToEndLaunchError(
                f"reopened {label} is absent from the immutable CAS"
            ) from exc

    ledger = SQLiteLedger(ledger_path)
    try:
        journal = ResearchJournal(ledger, store)
        state = journal.resume(descriptor.campaign_digest)
        if (
            state.spec.initial_state_digest != descriptor.initial_state_digest
            or state.spec.campaign_digest != descriptor.campaign_digest
        ):
            _fail("seeded journal differs from the launch descriptor")
        observer = ResearchObserver(
            journal,
            campaign_digest=descriptor.campaign_digest,
            observation_index_path=observation_index_path,
        )
        return OpenedSpiderEndToEndLaunch(
            descriptor=descriptor,
            store_root=store.layout.root,
            ledger_path=ledger.path,
            observation_index_path=observer.observation_index_path,
            store=store,
            ledger=ledger,
            journal=journal,
            observer=observer,
        )
    except BaseException:
        ledger.close()
        raise


def open_spider_end_to_end_launch(
    launch: PreparedSpiderEndToEndLaunch,
) -> OpenedSpiderEndToEndLaunch:
    """Open observation state without consulting mutable execution backends."""

    if type(launch) is not PreparedSpiderEndToEndLaunch:
        _fail("launch opening requires an exact prepared launch")
    return reopen_spider_end_to_end_launch(
        launch.descriptor,
        store_root=launch.store_root,
        ledger_path=launch.ledger_path,
        observation_index_path=launch.observation_index_path,
    )


def reopen_spider_end_to_end_launch(
    descriptor: SpiderEndToEndLaunchDescriptor,
    *,
    store_root: Path,
    ledger_path: Path,
    observation_index_path: Path,
) -> OpenedSpiderEndToEndLaunch:
    """Process-independent observer reopen from descriptor and fixed paths."""

    if type(descriptor) is not SpiderEndToEndLaunchDescriptor:
        _fail("launch reopen requires an exact parsed descriptor")
    durable_store_root = _existing_directory(store_root, "content store root")
    durable_ledger_path = _durable_file_path(ledger_path, "research ledger")
    durable_observation_path = _durable_file_path(
        observation_index_path,
        "research observation index",
    )
    if (
        _is_within(durable_ledger_path, durable_store_root)
        or _is_within(durable_observation_path, durable_store_root)
        or durable_ledger_path == durable_observation_path
    ):
        _fail("observer paths overlap each other or the immutable CAS")
    store = FilesystemContentAddressedStore(durable_store_root)
    return _open_observation(
        descriptor,
        store=store,
        ledger_path=durable_ledger_path,
        observation_index_path=durable_observation_path,
    )


@dataclass(slots=True, kw_only=True)
class OpenedSpiderEndToEndExecution:
    """Executable reopen after recapturing every current backend identity."""

    observation: OpenedSpiderEndToEndLaunch
    experiment: PreparedSpiderEndToEndExperiment
    codex_executor_factory: SpiderLiveCodexExecutorFactory
    in_process_executor: InProcessResearchExecutor
    lean_executor: DeterministicLeanAttemptExecutor
    attempt_executor: SpiderHeterogeneousAttemptExecutor
    runner: ResearchCampaignRunner

    def __post_init__(self) -> None:
        exact_values = (
            (
                self.observation,
                OpenedSpiderEndToEndLaunch,
                "opened observation",
            ),
            (
                self.experiment,
                PreparedSpiderEndToEndExperiment,
                "prepared experiment",
            ),
            (
                self.codex_executor_factory,
                SpiderLiveCodexExecutorFactory,
                "live Codex executor factory",
            ),
            (
                self.in_process_executor,
                InProcessResearchExecutor,
                "in-process executor",
            ),
            (
                self.lean_executor,
                DeterministicLeanAttemptExecutor,
                "deterministic Lean executor",
            ),
            (
                self.attempt_executor,
                SpiderHeterogeneousAttemptExecutor,
                "heterogeneous attempt executor",
            ),
            (self.runner, ResearchCampaignRunner, "campaign runner"),
        )
        for value, expected_type, label in exact_values:
            if type(value) is not expected_type:
                _fail(f"opened execution {label} has the wrong exact type")
        if (
            self.observation._closed
            or self.runner.journal is not self.observation.journal
            or self.lean_executor.store is not self.observation.store
            or self.attempt_executor.store is not self.observation.store
            or self.codex_executor_factory.boundary_profile
            != self.observation.descriptor.codex_boundary_profile
            or self.experiment.spec.campaign_digest
            != self.observation.descriptor.campaign_digest
        ):
            _fail("opened executable launch components are not cross-bound")

    @property
    def observer(self) -> ResearchObserver:
        return self.observation.observer

    def __enter__(self) -> "OpenedSpiderEndToEndExecution":
        self.observation.__enter__()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    def close(self) -> None:
        self.observation.close()

    def run(self) -> ResearchCampaignResult:
        if self.observation._closed:
            _fail("cannot run a closed launch")
        return self.runner.run(
            self.experiment.spec,
            self.experiment.initial_graph,
            self.experiment.adapter,
        )


def open_spider_end_to_end_execution(
    launch: PreparedSpiderEndToEndLaunch,
    *,
    repository_root: Path | None = None,
) -> OpenedSpiderEndToEndExecution:
    """Recapture exact backends and open a runnable campaign.

    Unlike :func:`open_spider_end_to_end_launch`, this executable seam must
    observe the current Codex executable, live boundary, and Lean toolchain.
    Any drift fails before a worker is selected.
    """

    if type(launch) is not PreparedSpiderEndToEndLaunch:
        _fail("execution opening requires an exact prepared launch")
    selected_repository = (
        launch.repository_root
        if repository_root is None
        else _absolute_path(repository_root, "execution repository root")
    )
    _require_disjoint_launch_paths(
        repository_root=selected_repository,
        store_root=launch.store_root,
        ledger_path=launch.ledger_path,
        observation_index_path=launch.observation_index_path,
        live_codex_config=launch.live_codex_config,
    )
    _require_exact_full_frontier(launch.experiment.plan)
    _require_current_lean_runtime(launch.lean_runtime)
    if launch.lean_runtime.to_bytes() != launch.lean_runtime_payload:
        _fail("current Lean runtime differs from preparation")
    store = FilesystemContentAddressedStore(launch.store_root)
    _require_exact_retained_launch_inputs(launch, store)
    factory = SpiderLiveCodexExecutorFactory(
        launch.live_codex_config,
        expected_boundary_profile=launch.descriptor.codex_boundary_profile,
    )
    if factory.manifest != launch.codex_boundary_manifest:
        _fail("current live Codex deployment differs from preparation")
    experiment = prepare_spider_end_to_end_experiment(
        selected_repository,
        store,
        launch.experiment.config,
        launch.experiment.plan,
        lean_runtime=launch.lean_runtime,
        codex_boundary_profile=factory.boundary_profile,
    )
    if (
        experiment.config != launch.experiment.config
        or experiment.plan != launch.experiment.plan
        or experiment.spec != launch.experiment.spec
        or experiment.initial_graph != launch.experiment.initial_graph
        or dict(experiment.static_routes)
        != dict(launch.experiment.static_routes)
    ):
        _fail("immutable experiment reconstruction changed at execution reopen")
    factory, in_process, lean, attempt = _execution_stack(
        store=store,
        experiment=experiment,
        live_codex_config=launch.live_codex_config,
        expected_manifest=launch.codex_boundary_manifest,
    )
    observation = _open_observation(
        launch.descriptor,
        store=store,
        ledger_path=launch.ledger_path,
        observation_index_path=launch.observation_index_path,
    )
    try:
        runner = ResearchCampaignRunner(observation.journal, attempt)
        return OpenedSpiderEndToEndExecution(
            observation=observation,
            experiment=experiment,
            codex_executor_factory=factory,
            in_process_executor=in_process,
            lean_executor=lean,
            attempt_executor=attempt,
            runner=runner,
        )
    except BaseException:
        observation.close()
        raise


def run_spider_end_to_end_launch(
    launch: PreparedSpiderEndToEndLaunch,
    *,
    repository_root: Path | None = None,
) -> ResearchCampaignResult:
    """Open, run or resume, and close one exact prepared launch."""

    with open_spider_end_to_end_execution(
        launch,
        repository_root=repository_root,
    ) as opened:
        return opened.run()


__all__ = [
    "OpenedSpiderEndToEndExecution",
    "OpenedSpiderEndToEndLaunch",
    "PreparedSpiderEndToEndLaunch",
    "SPIDER_END_TO_END_LAUNCH_DESCRIPTOR_TYPE",
    "SPIDER_END_TO_END_LAUNCH_PROFILE",
    "SpiderEndToEndLaunchError",
    "SpiderEndToEndLaunchDescriptor",
    "load_spider_end_to_end_launch_descriptor",
    "open_spider_end_to_end_execution",
    "open_spider_end_to_end_launch",
    "prepare_spider_end_to_end_launch",
    "reconstruct_spider_end_to_end_launch",
    "reopen_spider_end_to_end_launch",
    "run_spider_end_to_end_launch",
]
