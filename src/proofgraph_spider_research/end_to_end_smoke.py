"""Dedicated one-constructor smoke campaign for the exact-21 Spider run.

The full campaign descriptor, journal, and CAS are immutable reference data.
This module copies only their exact result-free inputs into a disjoint smoke
CAS, derives a new 31-step campaign identity, and permits one live Codex
constructor only after the exact 30-step deterministic prefix has committed
without an inconclusive or failed step.

The generic campaign runner is crash-consistent at committed state, not an
exactly-once external side-effect protocol.  Accordingly, reconstruction
refuses an already-open ordinal-30 decision instead of possibly repeating an
ambiguous live model invocation.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.campaign import ResearchCampaignResult, ResearchCampaignRunner
from proofgraph_research.codex_executor import CodexRunObservation
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.journal import (
    ResearchCampaignSpec,
    ResearchJournal,
    ResearchJournalState,
    ResearchStopReason,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
)
from proofgraph_research.observer import ResearchObserver

from .end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CONSTRUCTOR_MEMO_ROLE,
    EXPLORE_FOUR_TWOS_ACTION_KIND,
    MARKDOWN_MEDIA_TYPE,
    SpiderCodexRoleTask,
)
from .end_to_end_components import (
    DETERMINISTIC_STAGES,
    deterministic_stage_worker_identity,
)
from .end_to_end_executor import SpiderHeterogeneousAttemptExecutor
from .end_to_end_experiment import (
    PreparedSpiderEndToEndExperiment,
    prepare_spider_end_to_end_experiment,
)
from .end_to_end_lean import (
    DeterministicLeanAttemptExecutor,
    deterministic_lean_worker_identity,
)
from .end_to_end_launch import PreparedSpiderEndToEndLaunch
from .end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
    SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG,
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryManifest,
    SpiderLiveCodexExecutorFactory,
)
from .end_to_end_search import CANONICAL_RETAINED_SOURCE_MANIFEST
from .end_to_end_wire import (
    CAMPAIGN_PHASE_EXPLORATION,
    SPIDER_CAMPAIGN_STATE_TYPE,
    SpiderCampaignState,
)
from .frontier_workbench import SpiderFrontierPlan
from .single_experiment import SINGLE_EXPERIMENT_ACTION_KIND
from .sweep import exact_six_arm_edge_layer


class SpiderConstructorSmokeError(ValueError):
    """The constructor smoke identity, prefix, or result differs."""


class SpiderConstructorSmokeAmbiguousExecutionError(SpiderConstructorSmokeError):
    """A live constructor decision is open and cannot safely be repeated."""


SPIDER_CONSTRUCTOR_SMOKE_DESCRIPTOR_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderConstructorSmokeDescriptor@1"
)
SPIDER_CONSTRUCTOR_SMOKE_PROFILE: Final[str] = (
    "proofgraph.spiders.research.exact-21-constructor-smoke/1"
)
SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS: Final[int] = 30
SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS: Final[int] = 31

_PATH_TYPE: Final[type[Path]] = type(Path())
_EXACT_TARGETS = exact_six_arm_edge_layer(21)
_EXACT_TARGET_DIGESTS: Final[tuple[str, ...]] = tuple(
    target.payload_digest for target in _EXACT_TARGETS
)
_MAX_DESCRIPTOR_BYTES = 128 * 1024
_DESCRIPTOR_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authority_effect",
        "backend_manifest_digest",
        "campaign_digest",
        "codex_boundary_manifest_digest",
        "codex_boundary_profile",
        "credential_contents_hashed",
        "credential_contents_retained",
        "expected_pre_live_steps",
        "experiment_config_payload_digest",
        "initial_state_digest",
        "lean_base_project_payload_digest",
        "lean_runtime_payload_digest",
        "max_steps",
        "model",
        "only_live_role",
        "plan_payload_digest",
        "profile",
        "reference_launch_descriptor_digest",
        "repository_snapshot_digest",
        "schema_version",
        "target_payload_digests",
        "type",
    }
)


def _fail(message: str) -> None:
    raise SpiderConstructorSmokeError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise SpiderConstructorSmokeError(
            f"{label} must be a canonical digest"
        ) from exc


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
        raise SpiderConstructorSmokeError(f"{label} does not resolve") from exc
    if resolved != path or not path.is_dir():
        _fail(f"{label} must be a canonical directory")
    return path


def _new_directory(value: object, label: str) -> Path:
    path = _absolute_path(value, label)
    if path.exists() or path.is_symlink():
        _fail(f"{label} must not already exist")
    _existing_directory(path.parent, f"{label} parent")
    try:
        path.mkdir(mode=0o700)
    except OSError as exc:
        raise SpiderConstructorSmokeError(f"{label} could not be created") from exc
    return _existing_directory(path, label)


def _new_file_path(value: object, label: str) -> Path:
    path = _absolute_path(value, label)
    _existing_directory(path.parent, f"{label} parent")
    if path.exists() or path.is_symlink():
        _fail(f"{label} must not already exist")
    return path


def _existing_file_path(value: object, label: str) -> Path:
    path = _absolute_path(value, label)
    _existing_directory(path.parent, f"{label} parent")
    if path.is_symlink() or not path.is_file():
        _fail(f"{label} must be an existing regular file")
    return path


def _contains(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _overlap(first: Path, second: Path) -> bool:
    return _contains(first, second) or _contains(second, first)


def _require_disjoint_paths(
    *,
    reference: PreparedSpiderEndToEndLaunch,
    store_root: Path,
    ledger_path: Path,
    observation_index_path: Path,
) -> None:
    smoke_paths = (store_root, ledger_path, observation_index_path)
    if (
        _contains(ledger_path, store_root)
        or _contains(observation_index_path, store_root)
        or ledger_path == observation_index_path
    ):
        _fail("smoke CAS, ledger, and observation index must be disjoint")
    reference_paths = (
        reference.repository_root,
        reference.store_root,
        reference.ledger_path,
        reference.observation_index_path,
    )
    private_or_visible_roots = (
        reference.live_codex_config.codex_home,
        reference.live_codex_config.scratch_root,
        *(
            root.resolve(strict=True)
            for root in reference.live_codex_config.read_only_runtime_roots
        ),
    )
    for smoke in smoke_paths:
        resolved_smoke = smoke.resolve(strict=False)
        if any(_overlap(resolved_smoke, other) for other in reference_paths):
            _fail("smoke durable paths overlap the frozen reference launch")
        if any(
            _overlap(resolved_smoke, root)
            for root in private_or_visible_roots
        ):
            _fail("smoke durable paths overlap the fixed live Codex boundary")


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderConstructorSmokeDescriptor:
    """Canonical credential-free identity of one constructor-only smoke."""

    reference_launch_descriptor_digest: str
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
    target_payload_digests: tuple[str, ...] = _EXACT_TARGET_DIGESTS
    expected_pre_live_steps: int = SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
    max_steps: int = SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS
    only_live_role: str = CODEX_ROLE_CONSTRUCTOR
    schema_version: int = 1

    def __post_init__(self) -> None:
        for value, label in (
            (self.reference_launch_descriptor_digest, "reference launch"),
            (self.experiment_config_payload_digest, "experiment config"),
            (self.plan_payload_digest, "frontier plan"),
            (self.campaign_digest, "smoke campaign"),
            (self.initial_state_digest, "initial state"),
            (self.repository_snapshot_digest, "repository snapshot"),
            (self.lean_base_project_payload_digest, "Lean base project"),
            (self.lean_runtime_payload_digest, "Lean runtime"),
            (self.codex_boundary_manifest_digest, "Codex boundary manifest"),
            (self.backend_manifest_digest, "backend manifest"),
        ):
            _digest(value, f"constructor smoke {label}")
        if (
            type(self.model) is not str
            or not self.model
            or len(self.model.encode("utf-8")) > 128
            or "\x00" in self.model
        ):
            _fail("constructor smoke model is invalid")
        if self.target_payload_digests != _EXACT_TARGET_DIGESTS:
            _fail("constructor smoke requires the complete exact-21 target tuple")
        if (
            type(self.expected_pre_live_steps) is not int
            or self.expected_pre_live_steps
            != SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
            or type(self.max_steps) is not int
            or self.max_steps != SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS
            or self.only_live_role != CODEX_ROLE_CONSTRUCTOR
            or type(self.schema_version) is not int
            or self.schema_version != 1
        ):
            _fail("constructor smoke fixed scheduling constants changed")
        expected_profile = (
            f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}"
            f"@{self.codex_boundary_manifest_digest}"
        )
        if self.codex_boundary_profile != expected_profile:
            _fail("constructor smoke Codex profile differs from its manifest")

    def to_dict(self) -> dict[str, Any]:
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
            "expected_pre_live_steps": self.expected_pre_live_steps,
            "experiment_config_payload_digest": (
                self.experiment_config_payload_digest
            ),
            "initial_state_digest": self.initial_state_digest,
            "lean_base_project_payload_digest": (
                self.lean_base_project_payload_digest
            ),
            "lean_runtime_payload_digest": self.lean_runtime_payload_digest,
            "max_steps": self.max_steps,
            "model": self.model,
            "only_live_role": self.only_live_role,
            "plan_payload_digest": self.plan_payload_digest,
            "profile": SPIDER_CONSTRUCTOR_SMOKE_PROFILE,
            "reference_launch_descriptor_digest": (
                self.reference_launch_descriptor_digest
            ),
            "repository_snapshot_digest": self.repository_snapshot_digest,
            "schema_version": self.schema_version,
            "target_payload_digests": list(self.target_payload_digests),
            "type": SPIDER_CONSTRUCTOR_SMOKE_DESCRIPTOR_TYPE,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if not 0 < len(payload) <= _MAX_DESCRIPTOR_BYTES:
            _fail("constructor smoke descriptor exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderConstructorSmokeDescriptor":
        if type(payload) is not bytes or not 0 < len(payload) <= _MAX_DESCRIPTOR_BYTES:
            _fail("constructor smoke descriptor bytes are outside their bound")
        try:
            value = decode_canonical_object(
                payload,
                label="constructor smoke descriptor",
            )
            require_exact_keys(
                value,
                _DESCRIPTOR_FIELDS,
                label="constructor smoke descriptor",
            )
        except ValueError as exc:
            raise SpiderConstructorSmokeError(str(exc)) from exc
        assert type(value) is dict
        if (
            value.get("authority_effect") != "none"
            or value.get("credential_contents_hashed") is not False
            or value.get("credential_contents_retained") is not False
            or value.get("profile") != SPIDER_CONSTRUCTOR_SMOKE_PROFILE
            or value.get("type") != SPIDER_CONSTRUCTOR_SMOKE_DESCRIPTOR_TYPE
            or type(value.get("target_payload_digests")) is not list
            or any(
                type(item) is not str
                for item in value.get("target_payload_digests", [])
            )
        ):
            _fail("constructor smoke descriptor constants changed")
        result = cls(
            reference_launch_descriptor_digest=value[
                "reference_launch_descriptor_digest"
            ],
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
            expected_pre_live_steps=value["expected_pre_live_steps"],
            max_steps=value["max_steps"],
            only_live_role=value["only_live_role"],
            schema_version=value["schema_version"],
        )
        if result.to_bytes() != payload:
            _fail("constructor smoke descriptor is not canonical")
        return result


def _require_exact_plan(plan: SpiderFrontierPlan) -> None:
    if type(plan) is not SpiderFrontierPlan:
        _fail("constructor smoke requires an exact SpiderFrontierPlan")
    plan.__post_init__()
    if (
        plan.targets != _EXACT_TARGETS
        or len(plan.targets) + len(DETERMINISTIC_STAGES)
        != SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
    ):
        _fail("constructor smoke requires the complete exact-21 deterministic prefix")


def _smoke_spec(base: ResearchCampaignSpec) -> ResearchCampaignSpec:
    if type(base) is not ResearchCampaignSpec:
        _fail("constructor smoke base spec has the wrong exact type")
    base.require_valid_digest()
    limits = ResearchCampaignLimits(
        max_steps=SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS,
        max_failures=min(
            base.limits.max_failures,
            SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS,
        ),
        max_wall_time_ms=base.limits.max_wall_time_ms,
        max_total_output_bytes=base.limits.max_total_output_bytes,
    )
    return ResearchCampaignSpec(
        root_question_digest=base.root_question_digest,
        initial_state_digest=base.initial_state_digest,
        initial_frontier_digest=base.initial_frontier_digest,
        adapter_id=base.adapter_id,
        limits=limits,
    ).with_digest()


def _smoke_experiment(
    base: PreparedSpiderEndToEndExperiment,
) -> PreparedSpiderEndToEndExperiment:
    if type(base) is not PreparedSpiderEndToEndExperiment:
        _fail("constructor smoke experiment has the wrong exact type")
    return replace(base, spec=_smoke_spec(base.spec))


def _descriptor(
    reference: PreparedSpiderEndToEndLaunch,
    experiment: PreparedSpiderEndToEndExperiment,
) -> SpiderConstructorSmokeDescriptor:
    return SpiderConstructorSmokeDescriptor(
        reference_launch_descriptor_digest=reference.descriptor.payload_digest,
        experiment_config_payload_digest=experiment.config.payload_digest,
        plan_payload_digest=experiment.plan.payload_digest,
        campaign_digest=experiment.spec.campaign_digest,
        initial_state_digest=experiment.initial_graph.initial_state_digest,
        repository_snapshot_digest=(
            experiment.config.repository_snapshot_digest
        ),
        lean_base_project_payload_digest=(
            reference.lean_runtime.base_project_payload_digest
        ),
        lean_runtime_payload_digest=reference.lean_runtime.payload_digest,
        codex_boundary_manifest_digest=(
            reference.codex_boundary_manifest.payload_digest
        ),
        codex_boundary_profile=reference.codex_executor_factory.boundary_profile,
        backend_manifest_digest=experiment.config.backend_manifest_digest,
        model=experiment.config.model,
    )


def _put_exact(
    store: FilesystemContentAddressedStore,
    payload: bytes,
    digest: str,
    label: str,
) -> None:
    try:
        retained = store.put(payload, expected_id=digest)
        reopened = store.get(digest)
    except Exception as exc:
        raise SpiderConstructorSmokeError(
            f"constructor smoke {label} could not be retained"
        ) from exc
    if retained != digest or reopened != payload:
        _fail(f"constructor smoke {label} changed across CAS retention")


def _copy_reference_inputs(
    reference: PreparedSpiderEndToEndLaunch,
    destination: FilesystemContentAddressedStore,
) -> None:
    source = reference.store
    digests = {
        reference.sources.base_project_payload_digest,
        reference.sources.model_source_snapshot_digest,
        reference.lean_runtime.payload_digest,
        reference.codex_boundary_manifest.payload_digest,
        reference.descriptor.payload_digest,
        CANONICAL_RETAINED_SOURCE_MANIFEST.payload_digest,
        *(
            digest
            for entry in CANONICAL_RETAINED_SOURCE_MANIFEST.sources
            for digest in (
                entry.plan_payload_digest,
                entry.report_payload_digest,
            )
        ),
    }
    for digest in sorted(digests):
        try:
            payload = source.get(digest)
        except Exception as exc:
            raise SpiderConstructorSmokeError(
                "frozen reference launch lacks an immutable smoke input"
            ) from exc
        _put_exact(destination, payload, digest, "reference input")


def _require_copied_reference_identity(
    reference: PreparedSpiderEndToEndLaunch,
    store: FilesystemContentAddressedStore,
) -> None:
    expected = (
        (
            reference.sources.base_project_payload_digest,
            reference.sources.base_project_archive,
        ),
        (
            reference.sources.model_source_snapshot_digest,
            reference.sources.model_source_snapshot,
        ),
        (
            reference.lean_runtime.payload_digest,
            reference.lean_runtime_payload,
        ),
        (
            reference.codex_boundary_manifest.payload_digest,
            reference.codex_boundary_manifest.to_bytes(),
        ),
        (
            reference.descriptor.payload_digest,
            reference.descriptor.to_bytes(),
        ),
    )
    for digest, payload in expected:
        try:
            reopened = store.get(digest)
        except Exception as exc:
            raise SpiderConstructorSmokeError(
                "constructor smoke lacks a copied reference identity"
            ) from exc
        if reopened != payload:
            _fail("constructor smoke copied reference identity changed")


@dataclass(frozen=True, slots=True, kw_only=True)
class PreparedSpiderConstructorSmoke:
    """A separately stored, seeded constructor-only campaign."""

    reference: PreparedSpiderEndToEndLaunch
    descriptor: SpiderConstructorSmokeDescriptor
    store_root: Path
    ledger_path: Path
    observation_index_path: Path
    store: FilesystemContentAddressedStore
    experiment: PreparedSpiderEndToEndExperiment
    live_codex_config: SpiderLiveCodexBoundaryConfig
    codex_boundary_manifest: SpiderLiveCodexBoundaryManifest

    def __post_init__(self) -> None:
        exact = (
            (self.reference, PreparedSpiderEndToEndLaunch, "reference launch"),
            (
                self.descriptor,
                SpiderConstructorSmokeDescriptor,
                "descriptor",
            ),
            (self.store, FilesystemContentAddressedStore, "store"),
            (
                self.experiment,
                PreparedSpiderEndToEndExperiment,
                "experiment",
            ),
            (
                self.live_codex_config,
                SpiderLiveCodexBoundaryConfig,
                "live Codex config",
            ),
            (
                self.codex_boundary_manifest,
                SpiderLiveCodexBoundaryManifest,
                "Codex boundary manifest",
            ),
        )
        for value, expected, label in exact:
            if type(value) is not expected:
                _fail(f"constructor smoke {label} has the wrong exact type")
        self.reference.__post_init__()
        for value, label in (
            (self.store_root, "store root"),
            (self.ledger_path, "ledger path"),
            (self.observation_index_path, "observation index path"),
        ):
            _absolute_path(value, f"constructor smoke {label}")
        _require_disjoint_paths(
            reference=self.reference,
            store_root=self.store_root,
            ledger_path=self.ledger_path,
            observation_index_path=self.observation_index_path,
        )
        _require_exact_plan(self.experiment.plan)
        expected_descriptor = _descriptor(self.reference, self.experiment)
        if (
            self.descriptor != expected_descriptor
            or self.store.layout.root != self.store_root
            or self.experiment.spec.limits.max_steps
            != SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS
            or self.experiment.spec.campaign_digest
            == self.reference.experiment.spec.campaign_digest
            or self.live_codex_config != self.reference.live_codex_config
            or self.codex_boundary_manifest
            != self.reference.codex_boundary_manifest
        ):
            _fail("constructor smoke prepared components are not cross-bound")


def _prepare_experiment_in_store(
    reference: PreparedSpiderEndToEndLaunch,
    store: FilesystemContentAddressedStore,
) -> PreparedSpiderEndToEndExperiment:
    # The copied canonical retained-source manifest forces CAS-only reopen;
    # this deliberately absent path must never be consulted.
    absent_repository = store.layout.root.parent / "repository-not-consulted"
    base = prepare_spider_end_to_end_experiment(
        absent_repository,
        store,
        reference.experiment.config,
        reference.experiment.plan,
        lean_runtime=reference.lean_runtime,
        codex_boundary_profile=reference.codex_boundary_manifest.boundary_profile,
    )
    if (
        base.config != reference.experiment.config
        or base.plan != reference.experiment.plan
        or base.initial_graph != reference.experiment.initial_graph
        or base.spec != reference.experiment.spec
        or dict(base.static_routes) != dict(reference.experiment.static_routes)
    ):
        _fail("constructor smoke immutable experiment reconstruction changed")
    return _smoke_experiment(base)


def prepare_spider_constructor_smoke(
    reference: PreparedSpiderEndToEndLaunch,
    *,
    store_root: Path,
    ledger_path: Path,
    observation_index_path: Path,
) -> PreparedSpiderConstructorSmoke:
    """Copy immutable inputs and seed one separate constructor smoke."""

    if type(reference) is not PreparedSpiderEndToEndLaunch:
        _fail("constructor smoke requires an exact prepared reference launch")
    reference.__post_init__()
    _require_exact_plan(reference.experiment.plan)
    store_candidate = _absolute_path(
        store_root,
        "constructor smoke store root",
    )
    _existing_directory(
        store_candidate.parent,
        "constructor smoke store root parent",
    )
    if store_candidate.exists() or store_candidate.is_symlink():
        _fail("constructor smoke store root must not already exist")
    durable_ledger = _new_file_path(ledger_path, "constructor smoke ledger")
    durable_index = _new_file_path(
        observation_index_path,
        "constructor smoke observation index",
    )
    _require_disjoint_paths(
        reference=reference,
        store_root=store_candidate,
        ledger_path=durable_ledger,
        observation_index_path=durable_index,
    )
    durable_store = _new_directory(
        store_candidate,
        "constructor smoke store root",
    )
    current_factory = SpiderLiveCodexExecutorFactory(
        reference.live_codex_config,
        expected_boundary_profile=(
            reference.codex_boundary_manifest.boundary_profile
        ),
    )
    if current_factory.manifest != reference.codex_boundary_manifest:
        _fail("constructor smoke live boundary differs from the frozen reference")
    store = FilesystemContentAddressedStore(durable_store)
    _copy_reference_inputs(reference, store)
    _require_copied_reference_identity(reference, store)
    experiment = _prepare_experiment_in_store(reference, store)
    descriptor = _descriptor(reference, experiment)
    _put_exact(
        store,
        descriptor.to_bytes(),
        descriptor.payload_digest,
        "descriptor",
    )
    with SQLiteLedger(durable_ledger) as ledger:
        journal = ResearchJournal(ledger, store)
        journal.persist_initial_graph(experiment.initial_graph)
        journal.append_campaign(experiment.spec)
    result = PreparedSpiderConstructorSmoke(
        reference=reference,
        descriptor=descriptor,
        store_root=durable_store,
        ledger_path=durable_ledger,
        observation_index_path=durable_index,
        store=store,
        experiment=experiment,
        live_codex_config=reference.live_codex_config,
        codex_boundary_manifest=reference.codex_boundary_manifest,
    )
    return result


def reconstruct_spider_constructor_smoke(
    reference: PreparedSpiderEndToEndLaunch,
    descriptor: SpiderConstructorSmokeDescriptor,
    *,
    store_root: Path,
    ledger_path: Path,
    observation_index_path: Path,
) -> PreparedSpiderConstructorSmoke:
    """Reconstruct a prepared smoke from its descriptor and fixed paths."""

    if type(reference) is not PreparedSpiderEndToEndLaunch:
        _fail("constructor smoke reconstruction requires an exact reference")
    reference.__post_init__()
    if type(descriptor) is not SpiderConstructorSmokeDescriptor:
        _fail("constructor smoke reconstruction requires an exact descriptor")
    durable_store = _existing_directory(
        store_root,
        "constructor smoke store root",
    )
    durable_ledger = _existing_file_path(
        ledger_path,
        "constructor smoke ledger",
    )
    durable_index = _absolute_path(
        observation_index_path,
        "constructor smoke observation index",
    )
    _existing_directory(durable_index.parent, "observation index parent")
    if durable_index.is_symlink() or (
        durable_index.exists() and not durable_index.is_file()
    ):
        _fail("constructor smoke observation index path is unsafe")
    _require_disjoint_paths(
        reference=reference,
        store_root=durable_store,
        ledger_path=durable_ledger,
        observation_index_path=durable_index,
    )
    current_factory = SpiderLiveCodexExecutorFactory(
        reference.live_codex_config,
        expected_boundary_profile=descriptor.codex_boundary_profile,
    )
    if current_factory.manifest != reference.codex_boundary_manifest:
        _fail("reconstructed smoke live boundary differs from its reference")
    store = FilesystemContentAddressedStore(durable_store)
    reopened = SpiderConstructorSmokeDescriptor.from_bytes(
        store.get(descriptor.payload_digest)
    )
    if reopened != descriptor:
        _fail("constructor smoke descriptor differs from immutable CAS")
    _require_copied_reference_identity(reference, store)
    experiment = _prepare_experiment_in_store(reference, store)
    result = PreparedSpiderConstructorSmoke(
        reference=reference,
        descriptor=descriptor,
        store_root=durable_store,
        ledger_path=durable_ledger,
        observation_index_path=durable_index,
        store=store,
        experiment=experiment,
        live_codex_config=reference.live_codex_config,
        codex_boundary_manifest=reference.codex_boundary_manifest,
    )
    with SQLiteLedger(durable_ledger) as ledger:
        state = ResearchJournal(ledger, store).resume(descriptor.campaign_digest)
        _require_seed_identity(result, state)
    return result


def _require_seed_identity(
    prepared: PreparedSpiderConstructorSmoke,
    state: ResearchJournalState,
) -> None:
    if type(state) is not ResearchJournalState:
        _fail("constructor smoke journal state has the wrong exact type")
    if (
        state.spec != prepared.experiment.spec
        or state.initial_graph != prepared.experiment.initial_graph
        or state.spec.campaign_digest != prepared.descriptor.campaign_digest
    ):
        _fail("constructor smoke journal seed differs from its descriptor")


def _expected_prefix_workers(
    experiment: PreparedSpiderEndToEndExperiment,
) -> tuple[str, ...]:
    plan = experiment.plan
    search = tuple(
        plan.config_for(target).worker_identity_digest(plan.payload_digest)
        for target in plan.ordered_targets
    )
    transforms = tuple(
        deterministic_stage_worker_identity(stage) for stage in DETERMINISTIC_STAGES
    )
    result = (*search, *transforms)
    if len(result) != SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS:
        _fail("constructor smoke expected prefix worker count changed")
    return result


def _expected_prefix_action_kinds() -> tuple[str, ...]:
    return (
        *(SINGLE_EXPERIMENT_ACTION_KIND for _ in _EXACT_TARGETS),
        *DETERMINISTIC_STAGES,
    )


class _ConstructorOnlyCodexFactory:
    """Allow one constructor after the exact committed static prefix."""

    __slots__ = (
        "_delegate",
        "_experiment",
        "_journal",
        "_store",
        "call_count",
    )

    def __init__(
        self,
        *,
        delegate: SpiderLiveCodexExecutorFactory,
        experiment: PreparedSpiderEndToEndExperiment,
        journal: ResearchJournal,
        store: FilesystemContentAddressedStore,
    ) -> None:
        if type(delegate) is not SpiderLiveCodexExecutorFactory:
            _fail("constructor gate requires the exact live factory")
        if type(experiment) is not PreparedSpiderEndToEndExperiment:
            _fail("constructor gate requires the exact prepared experiment")
        if type(journal) is not ResearchJournal:
            _fail("constructor gate requires the exact research journal")
        if type(store) is not FilesystemContentAddressedStore:
            _fail("constructor gate requires the exact filesystem store")
        self._delegate = delegate
        self._experiment = experiment
        self._journal = journal
        self._store = store
        self.call_count = 0

    def _require_prefix(self, action: ProposedResearchAction) -> SpiderCodexRoleTask:
        state = self._journal.resume(self._experiment.spec.campaign_digest)
        if (
            state.completed_steps != SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
            or state.failed_steps != 0
            or len(state.decisions) != SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS
            or len(state.step_terminals) != SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
            or state.open_decision is None
            or state.open_decision.ordinal != SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
            or state.open_decision.selected_action_digest
            != action.binding.action_digest
            or self.call_count != 0
        ):
            _fail("constructor gate did not observe one clean exact prefix")
        expected_workers = _expected_prefix_workers(self._experiment)
        expected_kinds = _expected_prefix_action_kinds()
        for ordinal, decision in enumerate(state.decisions[:-1]):
            prefix_action = self._journal.load_proposed_action(
                decision.selected_action_digest
            )
            if (
                decision.ordinal != ordinal
                or prefix_action.binding.worker_identity_digest
                != expected_workers[ordinal]
                or prefix_action.binding.action_kind != expected_kinds[ordinal]
                or prefix_action.envelope.budget.max_tool_calls != 0
                or prefix_action.envelope.network_policy.mode != "disabled"
            ):
                _fail("constructor gate deterministic prefix ordering changed")
        if action.binding.worker_identity_digest in self._experiment.static_routes:
            _fail("constructor gate received a static action")
        if action.binding.worker_identity_digest == deterministic_lean_worker_identity():
            _fail("constructor gate received a Lean action")
        try:
            task = SpiderCodexRoleTask.from_bytes(
                self._store.get(action.envelope.target_digest)
            )
        except Exception as exc:
            raise SpiderConstructorSmokeError(
                "constructor gate target is not a canonical role task"
            ) from exc
        if (
            task.role != CODEX_ROLE_CONSTRUCTOR
            or task.model != self._experiment.config.model
            or task.repair_round != 0
            or action.binding.action_kind != EXPLORE_FOUR_TWOS_ACTION_KIND
        ):
            _fail("constructor gate refuses a non-constructor live action")
        return task

    def __call__(
        self,
        action: ProposedResearchAction,
        store: FilesystemContentAddressedStore,
    ):
        if type(action) is not ProposedResearchAction or store is not self._store:
            _fail("constructor gate action or store differs")
        self._require_prefix(action)
        self.call_count += 1
        return self._delegate(action, store)


def _latest_cursor(
    result: ResearchCampaignResult,
    store: FilesystemContentAddressedStore,
) -> SpiderCampaignState:
    marker = f'"type":"{SPIDER_CAMPAIGN_STATE_TYPE}"'.encode("ascii")
    cursors: list[SpiderCampaignState] = []
    for digest in result.state.opaque_observation_digests:
        payload = store.get(digest)
        if marker in payload:
            cursors.append(SpiderCampaignState.from_bytes(payload))
    if not cursors:
        _fail("constructor smoke result lacks its campaign cursor")
    return max(cursors, key=lambda cursor: cursor.ordinal)


def _require_result(
    prepared: PreparedSpiderConstructorSmoke,
    journal: ResearchJournal,
    result: ResearchCampaignResult,
    gate: _ConstructorOnlyCodexFactory,
    *,
    expected_factory_calls: int,
) -> None:
    state = journal.resume(prepared.experiment.spec.campaign_digest)
    differences: list[str] = []
    if result.spec != prepared.experiment.spec:
        differences.append("result-spec")
    if result.journal_state != state:
        differences.append("result-journal-state")
    if result.terminal.stop_reason is not ResearchStopReason.STEP_LIMIT:
        differences.append(f"stop-reason={result.terminal.stop_reason.value}")
    if state.completed_steps != SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS:
        differences.append(f"completed-steps={state.completed_steps}")
    if state.failed_steps != 0:
        differences.append(f"failed-steps={state.failed_steps}")
    if len(state.decisions) != SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS:
        differences.append(f"decisions={len(state.decisions)}")
    if len(state.step_terminals) != SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS:
        differences.append(f"step-terminals={len(state.step_terminals)}")
    if state.open_decision is not None:
        differences.append(f"open-decision={state.open_decision.ordinal}")
    if gate.call_count != expected_factory_calls:
        differences.append(f"factory-calls={gate.call_count}")
    if differences:
        _fail(
            "constructor smoke terminal invariants differ: "
            + ", ".join(differences)
        )
    expected_workers = _expected_prefix_workers(prepared.experiment)
    expected_kinds = _expected_prefix_action_kinds()
    roles: list[str] = []
    for ordinal, decision in enumerate(state.decisions):
        action = journal.load_proposed_action(decision.selected_action_digest)
        if ordinal < SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS:
            if (
                action.binding.worker_identity_digest != expected_workers[ordinal]
                or action.binding.action_kind != expected_kinds[ordinal]
            ):
                _fail("constructor smoke persisted prefix ordering changed")
            continue
        task = SpiderCodexRoleTask.from_bytes(
            prepared.store.get(action.envelope.target_digest)
        )
        roles.append(task.role)
    if roles != [CODEX_ROLE_CONSTRUCTOR]:
        _fail("constructor smoke persisted another live role")

    terminal = state.step_terminals[-1]
    attempt = journal.load_checked_attempt(
        action_digest=terminal.action_digest,
        submission_digest=terminal.submission_digest,
        telemetry_digest=terminal.telemetry_digest,
        check_result_digest=terminal.check_result_digest,
    )
    if (
        attempt.submission is None
        or attempt.check_result is None
        or attempt.check_result.verdict
        is not ResearchCheckVerdict.VALID_CANDIDATE
        or len(attempt.submission.outputs) != 2
        or attempt.submission.outputs[0].media_type != MARKDOWN_MEDIA_TYPE
    ):
        _fail("constructor smoke live output did not pass its exact checker")
    observation = CodexRunObservation.from_bytes(
        attempt.submission.outputs[-1].payload
    )
    try:
        model_index = observation.invocation_argv.index("--model")
        invoked_model = observation.invocation_argv[model_index + 1]
    except (ValueError, IndexError) as exc:
        raise SpiderConstructorSmokeError(
            "constructor smoke invocation lacks its exact model argument"
        ) from exc
    if (
        observation.telemetry.status != "succeeded"
        or invoked_model != prepared.experiment.config.model
        or "--permission-profile" in observation.invocation_argv
        or "--sandbox" in observation.invocation_argv
        or any(
            observation.invocation_argv.count(f"{key}={value}") != 1
            for key, value in SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG
        )
        or observation.declared_output_digests
        != (attempt.submission.outputs[0].payload_digest,)
        or not any(
            artifact.role == CONSTRUCTOR_MEMO_ROLE
            and artifact.media_type == MARKDOWN_MEDIA_TYPE
            for artifact in observation.retained_artifacts
        )
    ):
        _fail("constructor smoke Codex observation differs from its role contract")
    cursor = _latest_cursor(result, prepared.store)
    if (
        cursor.ordinal != SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS
        or cursor.phase != CAMPAIGN_PHASE_EXPLORATION
        or cursor.role != CODEX_ROLE_FALSIFIER
        or len(cursor.role_payload_digests) != 1
        or cursor.blocker is not None
    ):
        _fail("constructor smoke cursor did not stop immediately before falsifier")


def run_spider_constructor_smoke(
    prepared: PreparedSpiderConstructorSmoke,
) -> ResearchCampaignResult:
    """Run or validate one exact constructor-only smoke campaign."""

    if type(prepared) is not PreparedSpiderConstructorSmoke:
        _fail("constructor smoke run requires an exact prepared smoke")
    prepared.__post_init__()
    store = FilesystemContentAddressedStore(prepared.store_root)
    try:
        retained_descriptor = store.get(prepared.descriptor.payload_digest)
    except Exception as exc:
        raise SpiderConstructorSmokeError(
            "constructor smoke descriptor is absent from its CAS"
        ) from exc
    if retained_descriptor != prepared.descriptor.to_bytes():
        _fail("constructor smoke descriptor differs from its CAS bytes")
    _require_copied_reference_identity(prepared.reference, store)
    with SQLiteLedger(prepared.ledger_path) as ledger:
        journal = ResearchJournal(ledger, store)
        before = journal.resume(prepared.experiment.spec.campaign_digest)
        _require_seed_identity(prepared, before)
        if (
            before.open_decision is not None
            and before.open_decision.ordinal
            == SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
        ):
            raise SpiderConstructorSmokeAmbiguousExecutionError(
                "constructor decision is already open; refusing a possible repeat"
            )
        already_terminal = before.campaign_terminal is not None
        live_factory = SpiderLiveCodexExecutorFactory(
            prepared.live_codex_config,
            expected_boundary_profile=prepared.descriptor.codex_boundary_profile,
        )
        if live_factory.manifest != prepared.codex_boundary_manifest:
            _fail("constructor smoke current live boundary changed")
        in_process = InProcessResearchExecutor(prepared.experiment.registry)
        lean = DeterministicLeanAttemptExecutor(store)
        gate = _ConstructorOnlyCodexFactory(
            delegate=live_factory,
            experiment=prepared.experiment,
            journal=journal,
            store=store,
        )
        executor = SpiderHeterogeneousAttemptExecutor(
            store=store,
            in_process_executor=in_process,
            static_routes=prepared.experiment.static_routes,
            codex_executor_factory=gate,
            lean_executor=lean,
        )
        result = ResearchCampaignRunner(journal, executor).run(
            prepared.experiment.spec,
            prepared.experiment.initial_graph,
            prepared.experiment.adapter,
        )
        _require_result(
            prepared,
            journal,
            result,
            gate,
            expected_factory_calls=0 if already_terminal else 1,
        )
        # Materialize the sidecar now so UI/observer reopen is ready when the
        # execution handle closes.
        ResearchObserver(
            journal,
            campaign_digest=prepared.descriptor.campaign_digest,
            observation_index_path=prepared.observation_index_path,
        ).snapshot()
        return result


__all__ = [
    "PreparedSpiderConstructorSmoke",
    "SPIDER_CONSTRUCTOR_SMOKE_DESCRIPTOR_TYPE",
    "SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS",
    "SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS",
    "SPIDER_CONSTRUCTOR_SMOKE_PROFILE",
    "SpiderConstructorSmokeAmbiguousExecutionError",
    "SpiderConstructorSmokeDescriptor",
    "SpiderConstructorSmokeError",
    "prepare_spider_constructor_smoke",
    "reconstruct_spider_constructor_smoke",
    "run_spider_constructor_smoke",
]
