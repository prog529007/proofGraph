"""Opt-in adaptive coordinator composition over fenced shared state.

No executor, worker private key, or model credential belongs on this host.
Every composition is disposable; only a successful PostgreSQL commit persists.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import base64
import hmac
import json
from pathlib import Path
import threading
import time

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import ResearchNodeTelemetry
from ._experimental_distributed_runtime import ExperimentalDistributedResearchCoordinator
from ._experimental_sqlite_broker import ExperimentalSQLiteResearchBroker
from .adaptive import AdaptiveExplorationBudget, AdaptiveExplorationSpec, AdaptiveJournal, AdaptiveNodeBudget
from .adaptive_codex import AdaptiveCodexToolBinding, AdaptiveDeclaredToolchain
from .adaptive_distributed import ExperimentalAdaptiveDistributedFleet
from .adaptive_local import AdaptiveLocalRunManifest, _CoordinatorMustNotExecute, _root_node
from .adaptive_network import (
    ADAPTIVE_NETWORK_DEPLOYMENT_PROFILE, ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE,
    AdaptiveNetworkDeployment, AdaptiveNetworkHost, AdaptiveNetworkWorkerBootstrap,
)
from .adaptive_node_campaign import AdaptiveCodexNodeCampaignFactory, AdaptivePacketOutcomeProjector
from .adaptive_runtime import AdaptiveExpansionPolicy, AdaptiveExplorationCoordinator
from .adaptive_steering import AdaptiveSteeringJournal, AdaptiveSteeringService
from .campaign import ResearchCampaignRunner
from .deadline_campaign import DeadlineCampaign
from .deadline_synthesis import DeadlineSynthesisPlan
from .distributed_collaboration import DistributedHostBinding
from .distributed_activity import ExperimentalDistributedActivityStore, ExperimentalSQLiteDistributedActivityObserver
from .distributed_control import (
    OPERATOR_SCOPES, DistributedControlOperator, DistributedControlOperatorCredential,
    DistributedControlRequest, DrainWorkerCommand, PauseCampaignCommand, ExperimentalDistributedControlPlane,
)
from .distributed_enrollment import SQLiteDistributedEnrollmentRegistry
from .distributed_http import DistributedHTTPError, FencedBrokerService
from .distributed_recovery import CoordinatorRecoveryFailed, CoordinatorRecoveryManager, SQLiteCoordinatorRecoveryRegistry
from .distributed_runtime import CoordinatorAlreadyRunning, CoordinatorFenceLost, FencedDistributedResearchCoordinator
from .distributed_static import StaticCoordinatorEndpoint
from .journal import ResearchJournal
from .models import CheckedResearchAttempt
from .distributed_contract import ResearchWorkOrder, work_order_for_open_decision
from .network_pki import worker_bearer
from .network_store import IMAGE_NAMES, NetworkStoreError, PostgresRuntimeStore
from .network_placement import NetworkRoutingPlan
from .network_routing import (
    MAX_NETWORK_EXECUTION_PROFILES, NetworkCampaignFactory, NetworkNodeRoute, NetworkOutcomeProjector,
)


NETWORK_CONFIGURATION_PROFILE = "proofgraph.research.network-run-configuration/1"
NETWORK_MULTI_CONFIGURATION_PROFILE = "proofgraph.research.network-run-configuration/2"
NETWORK_ROUTING_CONFIGURATION_PROFILE = "proofgraph.research.network-run-configuration/3"
NETWORK_EXECUTION_PROFILE = "proofgraph.research.network-execution-declaration/1"
NETWORK_PLATFORM_EXECUTION_PROFILE = "proofgraph.research.network-execution-declaration/2"
MAX_CONFIGURATION_BYTES = 1024 * 1024
MAX_ENROLLED_WORKERS = 64


def canonical_object(payload: bytes, *, maximum: int = MAX_CONFIGURATION_BYTES) -> dict:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        raise ValueError("canonical object exceeds its byte bound")
    value = json.loads(payload)
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        raise ValueError("object is not canonical JSON")
    return value


def implementation_digest() -> str:
    """Bind both research orchestration and the underlying core implementation."""
    source = Path(__file__).resolve().parent.parent
    inventory = []
    for package in ("proofgraph", "proofgraph_research"):
        for path in sorted((source / package).rglob("*.py")):
            inventory.append([path.relative_to(source).as_posix(), sha256_digest(path.read_bytes())])
    return sha256_digest(canonical_json_bytes(inventory))


@dataclass(frozen=True)
class NetworkExecutionProfile:
    toolchain: AdaptiveDeclaredToolchain
    worker_identity_digest: str
    checker_identity_digest: str
    checker_implementation_identity_digest: str
    sandbox_policy_digest: str
    execution_implementation_identity_digest: str
    max_peak_memory_bytes: int
    platform: str | None = None
    # Codex declarations keep their historical shape; a Claude Code worker
    # declares its client, model, and effort so routing never mixes clients.
    model_client: str = "codex"
    model: str | None = None
    model_effort: str | None = None

    @property
    def route(self):
        return self.worker_identity_digest, self.checker_identity_digest

    def campaign_model_fields(self):
        """Return the factory keyword arguments that select the declared client."""

        from .adaptive_codex import ADAPTIVE_CODEX_FRONTIER_MODEL
        return {
            "model_client": self.model_client,
            "model": ADAPTIVE_CODEX_FRONTIER_MODEL if self.model is None else self.model,
            "model_effort": self.model_effort,
        }

    def __post_init__(self):
        if type(self.toolchain) is not AdaptiveDeclaredToolchain:
            raise ValueError("network profile requires declaration-only tools")
        self.toolchain.__post_init__()
        for name in ("worker_identity_digest", "checker_identity_digest",
                     "checker_implementation_identity_digest", "sandbox_policy_digest",
                     "execution_implementation_identity_digest"):
            validate_digest(getattr(self, name))
        if type(self.max_peak_memory_bytes) is not int or not 64 * 1024 * 1024 <= self.max_peak_memory_bytes <= 1024 ** 4:
            raise ValueError("network profile memory bound is invalid")
        if self.platform not in (None, "linux-arm64", "linux-x86_64", "darwin-arm64", "darwin-x86_64"):
            raise ValueError("network execution platform is unsupported")
        from .model_client import CLAUDE_CLIENT, MODEL_CLIENTS
        if self.model_client not in MODEL_CLIENTS:
            raise ValueError("network execution model client is unsupported")
        if self.model_client == CLAUDE_CLIENT:
            if type(self.model) is not str or not self.model or type(self.model_effort) is not str:
                raise ValueError("Claude network execution requires a model and effort")
        elif self.model is not None or self.model_effort is not None:
            raise ValueError("Codex network execution declares no separate model fields")

    def to_dict(self):
        result = {
            "profile": NETWORK_EXECUTION_PROFILE if self.platform is None else NETWORK_PLATFORM_EXECUTION_PROFILE,
            "tools": self.toolchain.to_dicts(),
            "read_only_runtime_roots": [path.as_posix() for path in self.toolchain.read_only_runtime_roots],
            **{name: getattr(self, name) for name in (
                "worker_identity_digest", "checker_identity_digest", "checker_implementation_identity_digest",
                "sandbox_policy_digest", "execution_implementation_identity_digest", "max_peak_memory_bytes")},
        }
        if self.platform is not None:
            result["platform"] = self.platform
        if self.model_client != "codex":
            result.update(model_client=self.model_client, model=self.model, model_effort=self.model_effort)
        return result

    @classmethod
    def from_factory(cls, factory, *, platform=None):
        claude = factory.model_client != "codex"
        return cls(
            AdaptiveDeclaredToolchain(factory.toolchain.tools, factory.toolchain.read_only_runtime_roots),
            **{name: getattr(factory, name) for name in (
                "worker_identity_digest", "checker_identity_digest", "checker_implementation_identity_digest",
                "sandbox_policy_digest", "execution_implementation_identity_digest", "max_peak_memory_bytes")}, platform=platform,
            model_client=factory.model_client,
            model=factory.model if claude else None,
            model_effort=factory.model_effort if claude else None,
        )

    @classmethod
    def from_dict(cls, value):
        tools = tuple(AdaptiveCodexToolBinding(
            name=item["name"], executable_path=Path(item["executable_path"]),
            executable_digest=item["executable_digest"], executable_size_bytes=item["executable_size_bytes"],
        ) for item in value["tools"])
        result = cls(
            AdaptiveDeclaredToolchain(tools, tuple(Path(path) for path in value["read_only_runtime_roots"])),
            **{name: value[name] for name in (
                "worker_identity_digest", "checker_identity_digest", "checker_implementation_identity_digest",
                "sandbox_policy_digest", "execution_implementation_identity_digest", "max_peak_memory_bytes")},
            platform=value.get("platform") if value["profile"] == NETWORK_PLATFORM_EXECUTION_PROFILE else None,
            model_client=value.get("model_client", "codex"),
            model=value.get("model"),
            model_effort=value.get("model_effort"),
        )
        if result.to_dict() != value:
            raise ValueError("network execution declaration has inexact fields")
        return result

    def factory(self, adaptive, research, *, deadline_plan=None):
        result = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=adaptive, research_journal=research, toolchain=self.toolchain,
            **{name: getattr(self, name) for name in (
                "worker_identity_digest", "checker_implementation_identity_digest", "sandbox_policy_digest",
                "execution_implementation_identity_digest", "max_peak_memory_bytes")},
            deadline_plan=deadline_plan,
            discovery_memory=True,
            # Fit the 16-MiB CAS object bound and the HTTP base64 envelope.
            memory_archive_bytes=8 * 1024**2,
            **self.campaign_model_fields(),
        )
        if result.checker_identity_digest != self.checker_identity_digest:
            raise ValueError("declared checker does not match this implementation")
        return result


@dataclass(frozen=True)
class NetworkRunConfiguration:
    coordinator: StaticCoordinatorEndpoint
    execution: NetworkExecutionProfile
    node_budget: AdaptiveNodeBudget
    exploration_budget: AdaptiveExplorationBudget
    problem: bytes
    operator_id: str
    operator_token_digest: str
    enrollment_seed_digest: str
    issuer_certificate_digest: str
    implementation_digest: str
    created_at_unix_ms: int
    deadline_unix_ms: int
    maximum_deliveries: int = 3
    additional_executions: tuple[NetworkExecutionProfile, ...] = ()
    node_routes: tuple[NetworkNodeRoute, ...] = ()
    routing_plan: NetworkRoutingPlan | None = None

    def __post_init__(self):
        self.coordinator.__post_init__()
        self.execution.__post_init__()
        if type(self.additional_executions) is not tuple or len(self.additional_executions) >= MAX_NETWORK_EXECUTION_PROFILES:
            raise ValueError("network deployment permits at most eight execution profiles")
        for execution in self.additional_executions:
            if type(execution) is not NetworkExecutionProfile:
                raise ValueError("additional network execution has wrong type")
            execution.__post_init__()
        extra_routes = tuple(item.route for item in self.additional_executions)
        if extra_routes != tuple(sorted(set(extra_routes))):
            raise ValueError("additional execution profiles must be route-sorted and unique")
        profiles = self.execution_profiles
        if (len({item.worker_identity_digest for item in profiles}) != len(profiles)
            or len({item.checker_identity_digest for item in profiles}) != len(profiles)):
            raise ValueError("execution profiles require distinct worker and checker identities")
        if type(self.node_routes) is not tuple or len(self.node_routes) > 16:
            raise ValueError("network node routes must be a bounded tuple")
        for route in self.node_routes:
            if type(route) is not NetworkNodeRoute:
                raise ValueError("network node route has wrong type")
            route.__post_init__()
            self.execution_for_route(route.route)
        kinds = tuple(item.kind.value for item in self.node_routes)
        if kinds != tuple(sorted(set(kinds))):
            raise ValueError("network node routes must be kind-sorted and unique")
        if self.node_routes and not self.additional_executions:
            raise ValueError("node routing requires multiple approved execution profiles")
        self.node_budget.__post_init__()
        if self.routing_plan is not None:
            if type(self.routing_plan) is not NetworkRoutingPlan or not self.additional_executions:
                raise ValueError("routing plans require multiple approved execution profiles")
            self.routing_plan.__post_init__()
            self.routing_plan.require_profiles(self.execution_profiles, self.node_routes, self.node_budget)
        self.exploration_budget.__post_init__()
        for name in ("operator_token_digest", "enrollment_seed_digest", "issuer_certificate_digest", "implementation_digest"):
            validate_digest(getattr(self, name))
        DistributedControlOperator(principal_id=self.operator_id, scopes=tuple(sorted(OPERATOR_SCOPES)))
        if type(self.problem) is not bytes or not 0 < len(self.problem) <= 256 * 1024:
            raise ValueError("network problem must be 1..262144 bytes")
        if type(self.created_at_unix_ms) is not int or type(self.deadline_unix_ms) is not int or not (
            0 <= self.created_at_unix_ms < self.deadline_unix_ms <= self.created_at_unix_ms + 86_400_000
        ):
            raise ValueError("network run requires a fixed deadline within 24 hours")
        budget = self.exploration_budget
        if budget.max_nodes is None or not 1 <= budget.max_nodes <= 100 or budget.max_concurrent_nodes > 8 or budget.handoff_reserve_nodes is not None:
            raise ValueError("prototype requires 1..100 nodes, at most eight concurrent, no reserve allocation")
        if type(self.maximum_deliveries) is not int or not 1 <= self.maximum_deliveries <= 10:
            raise ValueError("prototype delivery count must be 1..10")

    @property
    def execution_profiles(self):
        return (self.execution, *self.additional_executions)

    def execution_for_route(self, route):
        for execution in self.execution_profiles:
            if execution.route == route:
                return execution
        raise ValueError("worker route is not approved by this deployment")

    def to_dict(self):
        result = {
            "profile": NETWORK_ROUTING_CONFIGURATION_PROFILE if self.routing_plan is not None else (
                NETWORK_MULTI_CONFIGURATION_PROFILE if self.additional_executions else NETWORK_CONFIGURATION_PROFILE),
            "coordinator": self.coordinator.to_dict(), "execution": self.execution.to_dict(),
            "node_budget": self.node_budget.to_dict(), "exploration_budget": self.exploration_budget.to_dict(),
            "problem_base64": base64.b64encode(self.problem).decode("ascii"),
            **{name: getattr(self, name) for name in (
                "operator_id", "operator_token_digest", "enrollment_seed_digest", "issuer_certificate_digest",
                "implementation_digest", "created_at_unix_ms", "deadline_unix_ms", "maximum_deliveries")},
        }
        if self.additional_executions:
            result.update(additional_executions=[item.to_dict() for item in self.additional_executions],
                          node_routes=[item.to_dict() for item in self.node_routes])
        if self.routing_plan is not None:
            result["routing_plan"] = self.routing_plan.to_dict()
        return result

    def to_bytes(self):
        payload = canonical_json_bytes(self.to_dict())
        canonical_object(payload)
        return payload

    @property
    def configuration_digest(self):
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload):
        value = canonical_object(payload)
        extra = {}
        if value["profile"] in (NETWORK_MULTI_CONFIGURATION_PROFILE, NETWORK_ROUTING_CONFIGURATION_PROFILE):
            if type(value["additional_executions"]) is not list or type(value["node_routes"]) is not list:
                raise ValueError("network execution profiles and routes must be arrays")
            extra = {"additional_executions": tuple(NetworkExecutionProfile.from_dict(item) for item in value["additional_executions"]),
                     "node_routes": tuple(NetworkNodeRoute.from_dict(item) for item in value["node_routes"])}
        if value["profile"] == NETWORK_ROUTING_CONFIGURATION_PROFILE:
            extra["routing_plan"] = NetworkRoutingPlan.from_dict(value["routing_plan"])
        result = cls(
            coordinator=StaticCoordinatorEndpoint.from_dict(value["coordinator"]),
            execution=NetworkExecutionProfile.from_dict(value["execution"]),
            node_budget=AdaptiveNodeBudget.from_dict(value["node_budget"]),
            exploration_budget=AdaptiveExplorationBudget.from_dict(value["exploration_budget"]),
            problem=base64.b64decode(value["problem_base64"], validate=True),
            **{name: value[name] for name in (
                "operator_id", "operator_token_digest", "enrollment_seed_digest", "issuer_certificate_digest",
                "implementation_digest", "created_at_unix_ms", "deadline_unix_ms", "maximum_deliveries")}, **extra,
        )
        if result.to_bytes() != payload:
            raise ValueError("network configuration has inexact fields")
        return result


class NetworkCoordinator:
    def __init__(self, store: PostgresRuntimeStore, configuration: NetworkRunConfiguration,
                 *, operator_token: str, enrollment_seed: bytes, certificate_issuer, lease_ms: int = 30_000):
        if store.configuration_digest != configuration.configuration_digest:
            raise ValueError("store belongs to another configuration")
        if implementation_digest() != configuration.implementation_digest:
            raise ValueError("network implementation changed; live upgrades are not supported")
        if not hmac.compare_digest(sha256_digest(operator_token.encode("ascii")), configuration.operator_token_digest):
            raise ValueError("operator credential differs from the deployment")
        if len(enrollment_seed) != 32 or sha256_digest(enrollment_seed) != configuration.enrollment_seed_digest:
            raise ValueError("enrollment seed differs from the deployment")
        if certificate_issuer.certificate_digest != configuration.issuer_certificate_digest:
            raise ValueError("certificate issuer differs from the deployment")
        self.store, self.configuration = store, configuration
        self._operator_token, self._enrollment_seed = operator_token, enrollment_seed
        self.issuer, self.lease_ms = certificate_issuer, lease_ms
        self.lease = None
        self._step_lock = threading.Lock()

    def authenticate_operator(self, token: str):
        if type(token) is not str or not hmac.compare_digest(token, self._operator_token):
            raise DistributedHTTPError(401, "authentication_failed")

    @contextmanager
    def session(self):
        lease = self.lease
        if lease is None:
            raise DistributedHTTPError(503, "coordinator_not_active")
        with self.store.transaction(lease) as state:
            with ExitStack() as resources:
                yield NetworkComposition(self, state, resources)

    def step(self):
        """One supervisor iteration: acquire/recover, or renew and advance."""
        with self._step_lock:
            if self.lease is None:
                try:
                    self.lease = self.store.acquire(lease_ms=self.lease_ms)
                except CoordinatorAlreadyRunning:
                    return "standby"
            failure = None
            try:
                self.lease.renew()
                with self.session() as composition:
                    try:
                        composition.recover()
                    except CoordinatorRecoveryFailed as exc:
                        # Retain the failed recovery audit with closed admission.
                        failure = exc
                    if failure is None:
                        composition.tick()
                if failure is not None:
                    raise failure
            except (CoordinatorFenceLost, NetworkStoreError):
                self.lease = None  # Never use uncertain local authority.
                raise
            return "active"

    def close(self):
        with self._step_lock:
            lease, self.lease = self.lease, None
            if lease is not None:
                lease.close()


class NetworkComposition:
    def __init__(self, runtime, state, resources):
        self.runtime, self.state = runtime, state
        self.config, self.fence = runtime.configuration, state.lease
        self.now_ms = lambda: state.store._now(state.connection)
        clock_ns = lambda: self.now_ms() * 1_000_000
        meta = state.metadata
        if "manifest" in meta and set(state._original_images) != set(IMAGE_NAMES):
            raise NetworkStoreError("initialized deployment has missing state images")
        retry = None if self.config.routing_plan is None else self.config.routing_plan.retry
        if retry is not None and retry.retire_after_ms is not None:
            for key in ("work_first_seen", "retired_work"):
                if "manifest" in meta and key not in meta:
                    raise NetworkStoreError("initialized retry deployment lost its retirement audit")
                meta.setdefault(key, {})
        self.ledger = resources.enter_context(SQLiteLedger(state.path("ledger")))
        self.research = ResearchJournal(self.ledger, state.objects)
        self.adaptive = AdaptiveJournal(self.ledger)
        self.steering_journal = AdaptiveSteeringJournal(self.adaptive)
        retained_manifest = (AdaptiveLocalRunManifest.from_bytes(canonical_json_bytes(meta["manifest"]))
                             if "manifest" in meta else None)
        deadline_plan = (retained_manifest.deadline_plan if retained_manifest is not None else
                         DeadlineSynthesisPlan.create(self.config.created_at_unix_ms,
                                                      self.config.deadline_unix_ms).to_dict())
        if deadline_plan is not None and not DeadlineSynthesisPlan.from_dict(deadline_plan).enabled:
            deadline_plan = None
        worker_deadline_plan = (None if deadline_plan is None else {
            key: value for key, value in deadline_plan.items()
            if key.endswith("cutoff_unix_ms") or key == "deadline_unix_ms"})
        self.factory = self.config.execution.factory(self.adaptive, self.research,
                                                     deadline_plan=worker_deadline_plan)
        if self.config.additional_executions:
            if self.config.routing_plan is not None:
                if "manifest" in meta and "placements" not in meta:
                    raise NetworkStoreError("initialized routing deployment lost its placement receipts")
                meta.setdefault("placements", [])
            self.factory = NetworkCampaignFactory(
                (self.factory, *(item.factory(self.adaptive, self.research, deadline_plan=worker_deadline_plan)
                                 for item in self.config.additional_executions)),
                self.config.node_routes, plan=self.config.routing_plan,
                receipt_digests=meta.get("placements"), capacity=self.profile_capacity)
            self.projector = NetworkOutcomeProjector(self.factory, self.config.node_budget)
        else:
            self.projector = AdaptivePacketOutcomeProjector(
                adaptive_journal=self.adaptive, research_journal=self.research,
                checker_identity_digest=self.factory.checker_identity_digest, successor_budget=self.config.node_budget,
                convergence=True)
        self.policy = AdaptiveExpansionPolicy(require_checker_identity=True, outcome_projection_identity_digest=self.projector.identity_digest,
            scheduling_profile="proofgraph.research.adaptive.scheduling.convergence/1",
            allow_operational_retry=self.config.routing_plan is not None and self.config.routing_plan.retry is not None)
        self.adaptive_coordinator = AdaptiveExplorationCoordinator(self.adaptive, self.research, self.policy, self.steering_journal)
        if "manifest" not in meta:
            if state._original_images:
                raise NetworkStoreError("uninitialized deployment contains unexpected images")
            problem_digest = state.objects.put(self.config.problem)
            spec = AdaptiveExplorationSpec(root_question_digest=problem_digest,
                coordinator_policy_digest=self.policy.identity_digest, budget=self.config.exploration_budget).with_digest()
            root = _root_node(spec, checker_identity_digest=self.factory.checker_identity_digest,
                              policy_identity_digest=self.policy.identity_digest, node_budget=self.config.node_budget)
            self.adaptive_coordinator.initialize(spec, root)
            manifest = AdaptiveLocalRunManifest(
                root_question_digest=problem_digest, exploration_digest=spec.exploration_digest,
                root_node_digest=root.node_digest, coordinator_policy_digest=self.policy.identity_digest,
                worker_identity_digest=self.factory.worker_identity_digest, checker_identity_digest=self.factory.checker_identity_digest,
                node_budget=self.config.node_budget, exploration_budget=self.config.exploration_budget,
                created_at_unix_ms=self.config.created_at_unix_ms, deadline_unix_ms=self.config.deadline_unix_ms,
                deadline_plan=deadline_plan)
            meta.update(manifest=manifest.to_dict(), invitations={}, enrollments={}, revoked={}, recovered_epoch=0)
        self.manifest = AdaptiveLocalRunManifest.from_bytes(canonical_json_bytes(meta["manifest"]))
        if (self.manifest.coordinator_policy_digest != self.policy.identity_digest
            or self.manifest.root_question_digest != sha256_digest(self.config.problem)
            or (self.manifest.worker_identity_digest, self.manifest.checker_identity_digest) != self.config.execution.route):
            raise NetworkStoreError("retained adaptive manifest differs from the deployment")
        credentials = (DistributedControlOperatorCredential(
            DistributedControlOperator(principal_id=self.config.operator_id, scopes=tuple(sorted(OPERATOR_SCOPES))),
            runtime._operator_token),)
        self.broker = resources.enter_context(ExperimentalSQLiteResearchBroker(
            state.path("broker"), state.objects, clock_ns=clock_ns,
            lease_duration_ns=120_000_000_000, max_deliveries=self.config.maximum_deliveries))
        self.activity = ExperimentalDistributedActivityStore(state.path("activity"), clock_ns=clock_ns)
        self.control = ExperimentalDistributedControlPlane(
            coordinator_id=self.config.coordinator.coordinator_id, fence=self.fence,
            operator_credentials=credentials, campaign_digests=(), database_path=state.path("broker"), clock_ns=clock_ns)
        resources.callback(self.control.close)
        self.steering = AdaptiveSteeringService(coordinator_id=self.config.coordinator.coordinator_id,
            fence=self.fence, journal=self.steering_journal, operator_credentials=credentials, clock_ns=clock_ns)
        self.enrollment = resources.enter_context(SQLiteDistributedEnrollmentRegistry(
            state.path("enrollment"), certificate_issuer=runtime.issuer, clock_ns=clock_ns))
        self.recovery_registry = resources.enter_context(SQLiteCoordinatorRecoveryRegistry(
            state.path("recovery"), coordinator_id=self.config.coordinator.coordinator_id,
            configuration_digest=self.config.configuration_digest, fence_domain_identity_digest=self.fence.domain_identity_digest))
        self.recovery = CoordinatorRecoveryManager(coordinator_id=self.config.coordinator.coordinator_id,
            configuration_digest=self.config.configuration_digest, fence=self.fence, registry=self.recovery_registry, clock_ns=clock_ns)
        if meta["recovered_epoch"] == self.fence.epoch.epoch:
            self.recovery.gate.open(coordinator_epoch=self.fence.epoch.epoch, coordinator_instance_id=self.fence.instance_id)
        fenced = FencedDistributedResearchCoordinator(ExperimentalDistributedResearchCoordinator(
            ResearchCampaignRunner(self.research, _CoordinatorMustNotExecute()), self.broker), self.fence)
        self.fleet = ExperimentalAdaptiveDistributedFleet(self.adaptive_coordinator, self.factory, fenced,
            self.control, self.projector, max_deliveries=self.config.maximum_deliveries, steering_service=self.steering)
        self.deadline_campaign = None
        if deadline_plan is not None:
            self.deadline_campaign = DeadlineCampaign(
                directory=state.root / "synthesis", plan=DeadlineSynthesisPlan.from_dict(deadline_plan),
                exploration_digest=self.manifest.exploration_digest, fleet=self.fleet,
                store=state.objects, node_budget=self.config.node_budget,
                checker_identity_digest=self.manifest.checker_identity_digest,
                worker_count=self.config.exploration_budget.max_concurrent_nodes,
                retained_state=meta.get("deadline_synthesis"),
                save_state=lambda value: meta.update(deadline_synthesis=value), clock_ms=self.now_ms,
                admission_open=self.admission_open)

    @property
    def deployment(self):
        return AdaptiveNetworkDeployment(
            coordinator=self.config.coordinator, exploration_digest=self.manifest.exploration_digest,
            coordinator_policy_digest=self.manifest.coordinator_policy_digest,
            worker_identity_digest=self.manifest.worker_identity_digest, checker_identity_digest=self.manifest.checker_identity_digest,
            broker_backend_identity_digest=self.state.store.identity_digest, object_service_identity_digest=self.state.objects.backend_identity_digest,
            created_at_unix_ms=self.config.created_at_unix_ms, deadline_unix_ms=self.config.deadline_unix_ms,
            profile=ADAPTIVE_NETWORK_MULTI_DEPLOYMENT_PROFILE if self.config.additional_executions else ADAPTIVE_NETWORK_DEPLOYMENT_PROFILE,
            additional_routes=tuple(item.route for item in self.config.additional_executions))

    def ready(self):
        return self.state.metadata["recovered_epoch"] == self.fence.epoch.epoch and self.recovery.gate()

    def admission_open(self):
        return self.ready() and self.config.created_at_unix_ms <= self.now_ms() < self.config.deadline_unix_ms

    def research_admission_open(self):
        return self.admission_open() and (self.deadline_campaign is None or self.deadline_campaign.new_research_admission_open())

    def _enforce_synthesis_claims(self):
        """Fence off old-phase claims through the durable campaign controls.

        Leased work can still heartbeat and submit.  An operator-paused eligible
        campaign is never automatically resumed.  This also runs inside each
        claim admission callback, so a claim cannot slip across a cutoff while
        waiting for the coordinator's next polling iteration.
        """
        if self.deadline_campaign is None:
            return None
        priorities = self.deadline_campaign.claim_priorities()
        if priorities is None:
            return None
        allowed = {digest for digest, _priority in priorities}
        for campaign in self.control.snapshot(audit_limit=0).campaigns:
            if campaign.campaign_digest in allowed or campaign.state != "active":
                continue
            revision = self.control.snapshot(audit_limit=0).revision
            now = self.now_ms()
            request = DistributedControlRequest.bind(
                coordinator_id=self.config.coordinator.coordinator_id,
                coordinator_epoch=self.fence.epoch.epoch, operator_principal_id=self.config.operator_id,
                idempotency_key=f"deadline-pause-{revision}-{campaign.campaign_digest}",
                expected_revision=revision, issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000,
                command=PauseCampaignCommand(campaign_digest=campaign.campaign_digest))
            self.control.apply_operator_request(request, bearer_token=self.runtime._operator_token)
        return allowed

    def worker_claim_admission_open(self):
        if not self.admission_open():
            return False
        self._enforce_synthesis_claims()
        # Paused campaigns produce an ordinary idle response during handoff.
        # Workers remain available for the subsequent accumulator phase.
        return True

    def _retain_synthesis_exports(self):
        """Only content identities enter shared metadata; files live in CAS."""
        if self.deadline_campaign is None:
            return
        reports = self.state.metadata.setdefault("deadline_synthesis_reports", {})
        retained = False
        for name in ("report.md", "findings.json", "source-snapshot.json",
                     "proof-package/manifest.json", "proof-package/evidence.zip",
                     "proof-package/inspect_evidence.py", "proof-package/README.md"):
            path = self.deadline_campaign.directory / name
            if path.is_file():
                payload = path.read_bytes()
                report = {"payload_digest": sha256_digest(payload), "size_bytes": len(payload)}
                if len(payload) <= 8 * 1024 * 1024:
                    self.state.objects.put(payload)
                else:
                    report["chunks"] = [
                        {"payload_digest": self.state.objects.put(payload[offset:offset + 8 * 1024 * 1024]),
                         "size_bytes": len(payload[offset:offset + 8 * 1024 * 1024])}
                        for offset in range(0, len(payload), 8 * 1024 * 1024)]
                reports[name] = report
                retained = True
        if retained:
            self.state.metadata["deadline_synthesis_exported_terminals"] = self._synthesis_terminal_fingerprint()

    def _synthesis_terminal_fingerprint(self):
        entries = self.deadline_campaign.state["accumulators"] + self.deadline_campaign.state["synthesis"]
        explorations = [self.manifest.exploration_digest, *(item["exploration_digest"] for item in entries)]
        return sha256_digest(canonical_json_bytes([
            [exploration, [terminal.terminal_digest for terminal in self.adaptive.resume(exploration).node_terminals]]
            for exploration in explorations]))

    def recover(self):
        if self.ready():
            return
        self.state.metadata["recovered_epoch"] = 0
        exploration = self.manifest.exploration_digest
        route_checks = (("adaptive.execution-routes", lambda: self.factory.validate_state(exploration)),) if self.config.additional_executions else ()
        self.recovery.recover(trigger_reason="network_term_acquired", integrity_checks=(
            ("ledger.integrity", self.ledger.validate_integrity), ("broker.integrity", self.broker.check_integrity),
            ("control.integrity", self.control.check_durable_integrity), ("enrollment.integrity", self.enrollment.check_integrity),
            ("objects.integrity", self.state.objects.check_integrity),
            ("adaptive.replay", lambda: self.adaptive.resume(exploration)),
            ("steering.replay", lambda: self.steering_journal.resume(exploration)),
            ("network.retirement", self.validate_retirement_state),
        ) + route_checks, reconciliations=(
            ("steering.resolve-pending", lambda: self.steering.recover_pending(exploration)),
            ("completion.import", lambda: self.fleet.reconcile_completed(exploration)),
        ))
        self.state.metadata["recovered_epoch"] = self.fence.epoch.epoch

    def tick(self):
        if self.deadline_campaign is not None and not self.deadline_campaign.research_open():
            self._enforce_synthesis_claims()
            if self.now_ms() >= self.config.deadline_unix_ms:
                if self.deadline_campaign.done and self.broker.counts.completed:
                    entries = self.deadline_campaign.state["accumulators"] + self.deadline_campaign.state["synthesis"]
                    self.fleet.reconcile_completed(self.manifest.exploration_digest)
                    for entry in entries:
                        self.deadline_campaign._fleet(entry["exploration_digest"]).reconcile_completed(entry["exploration_digest"])
                # Recovery may already have imported a late completion before
                # this tick. Compare against the last *export*, not tick entry.
                evidence_changed = (self._synthesis_terminal_fingerprint() !=
                    self.state.metadata.get("deadline_synthesis_exported_terminals"))
                if not self.deadline_campaign.done or evidence_changed:
                    # Model admission is closed, but deterministic export and
                    # import of already completed work must still be possible.
                    self.deadline_campaign.finalize()
                    self.deadline_campaign.state["phase"] = "complete"
                    self.deadline_campaign._save()
            else:
                self.deadline_campaign.tick()
            self._enforce_synthesis_claims()
            self._retain_synthesis_exports()
            return None
        self.retire_unavailable_work()
        result = self.fleet.tick(self.manifest.exploration_digest, admission_open=self.research_admission_open)
        if self.deadline_campaign is not None:
            adaptive = self.adaptive.resume(self.manifest.exploration_digest)
            if not adaptive.pending_proposals and len(adaptive.node_terminals) == len(adaptive.materialized_nodes):
                self.deadline_campaign.tick(early=True)
                self._enforce_synthesis_claims()
                self._retain_synthesis_exports()
        return result

    def retire_unavailable_work(self):
        plan = self.config.routing_plan
        if not self.research_admission_open() or plan is None or plan.retry is None or plan.retry.retire_after_ms is None:
            return
        state = self.adaptive.resume(self.manifest.exploration_digest)
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        terminals = {item.node_digest for item in state.node_terminals}
        active_campaigns = {item.campaign_digest for item in self.control.snapshot(audit_limit=0).campaigns
                            if item.state == "active"}
        first_seen = self.state.metadata.setdefault("work_first_seen", {})
        retired = self.state.metadata.setdefault("retired_work", {})
        runner = ResearchCampaignRunner(self.research, _CoordinatorMustNotExecute())
        for activation in state.activations:
            if activation.node_digest in terminals or activation.node_campaign_digest not in active_campaigns:
                continue
            campaign = self.research.resume(activation.node_campaign_digest)
            if campaign.open_decision is None:
                continue
            slot = self.factory.materialize(nodes[activation.node_digest], activation.prerequisite_terminals)
            work, action = work_order_for_open_decision(self.research, activation.node_campaign_digest, adapter=slot.adapter)
            self.broker.publish(work, action, max_deliveries=self.config.maximum_deliveries)
            observed = first_seen.setdefault(work.work_digest, self.now_ms())
            if type(observed) is not int or not self.config.created_at_unix_ms <= observed <= self.now_ms():
                raise NetworkStoreError("retained work observation time is invalid")
            if not self.broker.retire_unleased_work(work.work_digest,
                not_before_ns=(observed + plan.retry.retire_after_ms) * 1_000_000):
                continue
            # This is coordinator-observed abandonment, with explicitly unknown
            # worker measurements. Existing accounting charges the full budget.
            telemetry = ResearchNodeTelemetry(node_envelope_digest=action.envelope.payload_digest,
                worker_identity_digest=action.binding.worker_identity_digest, outcome="failed", submission_digest=None,
                diagnostic="Coordinator retired an unleased task after the owner timeout; no worker result or execution measurements were received.",
                measurement_state="unmeasured_external_import", wall_time_ms=None, peak_memory_bytes=None,
                tool_calls=None, network_requests=None)
            terminal = runner.accept_checked_attempt(activation.node_campaign_digest, slot.adapter,
                CheckedResearchAttempt(action, None, telemetry, None))
            retired[work.work_digest] = {"node_digest": activation.node_digest, "retired_at_unix_ms": self.now_ms(),
                "coordinator_epoch": self.fence.epoch.epoch, "failure_step_terminal_digest": terminal.terminal_digest}

    def validate_retirement_state(self):
        first_seen = self.state.metadata.get("work_first_seen", {})
        retired = self.state.metadata.get("retired_work", {})
        retry = None if self.config.routing_plan is None else self.config.routing_plan.retry
        if (type(first_seen) is not dict or len(first_seen) > 100 or type(retired) is not dict
            or not set(retired) <= set(first_seen)):
            raise NetworkStoreError("retirement audit inventory is invalid")
        if retry is None or retry.retire_after_ms is None:
            if first_seen or retired:
                raise NetworkStoreError("retirement audit has no owner-approved policy")
            return
        known = set()
        state = self.adaptive.resume(self.manifest.exploration_digest)
        for activation in state.activations:
            campaign = self.research.resume(activation.node_campaign_digest)
            for decision in campaign.decisions:
                action = self.research.load_proposed_action(decision.selected_action_digest)
                work = ResearchWorkOrder.bind(decision, action)
                known.add(work.work_digest)
                broker = self.broker.state(work.work_digest)
                record = retired.get(work.work_digest)
                if record is None:
                    if broker.dead_letter_reason == "coordinator_retired_for_profile_retry":
                        raise NetworkStoreError("retired broker work has no retained failure audit")
                    continue
                if (type(record) is not dict or set(record) != {
                    "node_digest", "retired_at_unix_ms", "coordinator_epoch", "failure_step_terminal_digest"}
                    or record["node_digest"] != activation.node_digest or broker.status != "dead_letter"
                    or type(record["coordinator_epoch"]) is not int or not 1 <= record["coordinator_epoch"] <= self.fence.epoch.epoch
                    or type(record["retired_at_unix_ms"]) is not int
                    or not first_seen[work.work_digest] + retry.retire_after_ms <= record["retired_at_unix_ms"] < self.config.deadline_unix_ms):
                    raise NetworkStoreError("retirement audit differs from the closed broker task or timeout")
                terminal = next((item for item in campaign.step_terminals if item.decision_digest == decision.decision_digest), None)
                if terminal is None or terminal.terminal_digest != record["failure_step_terminal_digest"]:
                    raise NetworkStoreError("retirement audit lacks its exact research terminal")
                attempt = self.research.load_checked_attempt(action_digest=terminal.action_digest,
                    submission_digest=terminal.submission_digest, telemetry_digest=terminal.telemetry_digest,
                    check_result_digest=terminal.check_result_digest)
                if (attempt.submission is not None or attempt.check_result is not None or attempt.telemetry.outcome != "failed"
                    or attempt.telemetry.measurement_state != "unmeasured_external_import"
                    or terminal.charged_wall_time_ms != action.envelope.budget.max_wall_time_ms):
                    raise NetworkStoreError("retirement fabricated worker evidence or failed to charge the bounded attempt")
        if not set(first_seen) <= known:
            raise NetworkStoreError("retirement observation names an unknown task")
        for observed in first_seen.values():
            if type(observed) is not int or not self.config.created_at_unix_ms <= observed < self.config.deadline_unix_ms:
                raise NetworkStoreError("retirement observation time is invalid")

    def profile_capacity(self):
        """Active enrolled worker processes are a placement hint, never admission."""
        result = {}
        revoked = self.state.metadata.get("revoked", {})
        for worker in self.control.snapshot(audit_limit=0).workers:
            if worker.state != "active" or not worker.credential_configured or worker.principal_id in revoked:
                continue
            for capability in worker.capabilities:
                checker = capability.checker_identity_digest
                result[checker] = result.get(checker, 0) + 1
        return result

    def require_worker_admission(self, principal_id, certificate_digest):
        meta = self.state.metadata
        record = meta["enrollments"].get(principal_id)
        if not self.ready() or record is None or principal_id in meta["revoked"] or record["certificate_digest"] != certificate_digest:
            raise DistributedHTTPError(401, "worker_admission_denied")

    def worker_service(self):
        from .discovery_updates import build_update
        return FencedBrokerService(self.broker, self.fence, object_service=self.state.objects,
            discovery_updates=lambda envelope, after: build_update(self.adaptive, self.research, envelope, after),
            activity_recorder=self.activity,
            control_plane=self.control, claim_admission_open=self.worker_claim_admission_open,
            worker_admission_check=self.require_worker_admission, resume_prior_term_leases=True)

    def invite(self, invitation, host: AdaptiveNetworkHost, bootstrap: AdaptiveNetworkWorkerBootstrap, *, label: str, capacity: int):
        if not self.admission_open():
            raise DistributedHTTPError(409, "enrollment_closed")
        invitation.require_valid_digest()
        host.__post_init__()
        bootstrap.__post_init__()
        if (invitation.coordinator_id != self.config.coordinator.coordinator_id or invitation.issuer_principal_id != self.config.operator_id
            or host.deployment_digest != self.deployment.deployment_digest or bootstrap.deployment_digest != host.deployment_digest
            or bootstrap.host_digest != host.host_digest or bootstrap.host_id != host.host_id
            or invitation.host_id != host.host_id or invitation.worker_principal_id != bootstrap.worker_principal_id
            or invitation.bootstrap_manifest_digest != bootstrap.bootstrap_manifest_digest
            or bootstrap.route not in self.deployment.routes
            or tuple((item.worker_identity_digest, item.checker_identity_digest) for item in invitation.capability_ceiling) != bootstrap.capabilities):
            raise DistributedHTTPError(409, "invitation_binding_mismatch")
        # Validate display bounds before consuming any registry capacity.
        DistributedHostBinding(host_id=host.host_id, host_display_label=label, principal_id=bootstrap.worker_principal_id,
            enrollment_digest=invitation.invitation_digest, capacity_slots=capacity)
        record = {"host": host.to_dict(), "bootstrap": bootstrap.to_dict(), "label": label, "capacity": capacity}
        retained = self.state.metadata["invitations"]
        if invitation.invitation_id not in retained and len(retained) >= MAX_ENROLLED_WORKERS:
            raise DistributedHTTPError(409, "enrollment_capacity_reached")
        if invitation.invitation_id in retained and retained[invitation.invitation_id] != record:
            raise DistributedHTTPError(409, "invitation_binding_mismatch")
        for existing in retained.values():
            if existing["host"]["host_id"] == host.host_id and (
                existing["host"] != host.to_dict() or existing["label"] != label or existing["capacity"] != capacity):
                raise DistributedHTTPError(409, "host_binding_mismatch")
        self.enrollment.register_invitation(invitation)
        retained[invitation.invitation_id] = record

    def enroll(self, request, *, invitation_secret: str, csr: bytes):
        if not self.admission_open():
            raise DistributedHTTPError(409, "enrollment_closed")
        if request.worker_principal_id in self.state.metadata["revoked"]:
            raise DistributedHTTPError(401, "worker_admission_denied")
        application = self.enrollment.enroll(request, invitation_secret=invitation_secret, certificate_signing_request_der=csr)
        approved = self.state.metadata["invitations"].get(request.invitation_id)
        if approved is None:
            raise NetworkStoreError("enrollment has no operator-approved host binding")
        join = application.receipt.control_join_command
        token = worker_bearer(self.runtime._enrollment_seed, request.request_digest)
        retained = self.state.metadata["enrollments"]
        if join.principal_id in retained:
            if retained[join.principal_id]["request_digest"] != request.request_digest:
                raise DistributedHTTPError(409, "principal_already_enrolled")
        else:
            now = self.now_ms()
            command = DistributedControlRequest.bind(coordinator_id=self.config.coordinator.coordinator_id,
                coordinator_epoch=self.fence.epoch.epoch, operator_principal_id=self.config.operator_id,
                idempotency_key="enroll-" + request.request_digest, expected_revision=self.control.snapshot(audit_limit=0).revision,
                issued_at_unix_ms=now, expires_at_unix_ms=now + 60_000, command=join)
            self.control.apply_operator_request(command, bearer_token=self.runtime._operator_token, worker_credential_token=token)
            binding = DistributedHostBinding(host_id=request.host_id, host_display_label=approved["label"],
                principal_id=join.principal_id, enrollment_digest=join.enrollment_digest, capacity_slots=approved["capacity"]).with_digest()
            retained[join.principal_id] = {"request_digest": request.request_digest,
                "certificate_digest": join.client_certificate_digest, "host_binding": binding.to_dict()}
        return {"receipt": application.receipt.to_dict(), "certificate_base64": base64.b64encode(application.certificate_der).decode("ascii"),
                "bearer_token": token, "replayed": application.replayed}

    def revoke(self, request: DistributedControlRequest):
        if type(request.command) is not DrainWorkerCommand:
            raise DistributedHTTPError(400, "revocation_requires_drain_command")
        if request.command.principal_id not in self.state.metadata["enrollments"]:
            raise DistributedHTTPError(404, "unknown_worker")
        application = self.control.apply_operator_request(request, bearer_token=self.runtime._operator_token)
        self.state.metadata["revoked"].setdefault(request.command.principal_id, {
            "request_digest": request.request_digest, "operator_id": request.operator_principal_id,
            "revoked_at_unix_ms": self.now_ms(), "coordinator_epoch": self.fence.epoch.epoch})
        return application.receipt.to_dict()

    def status(self):
        from .network_status import campaign_observation
        adaptive = self.adaptive.resume(self.manifest.exploration_digest)
        meta = self.state.metadata
        control = self.control.snapshot()
        observation = campaign_observation(adaptive, self.broker.counts, control,
            self.steering_journal.resume(self.manifest.exploration_digest, adaptive_state=adaptive),
            now_ms=self.now_ms(), deadline_ms=self.config.deadline_unix_ms, ready=self.ready())
        if self.ready() and self.deadline_campaign is not None and self.deadline_campaign.started:
            phase = self.deadline_campaign.state["phase"]
            if phase != "complete" and self.now_ms() < self.config.deadline_unix_ms:
                observation.update(status="running", reason=f"deadline_{phase}", quiescent=False)
            elif phase == "complete":
                observation.update(reason="deadline_synthesis_complete")
        return {
            **observation,
            "profile": "proofgraph.research.network-runtime-status/1", "operational_only": True,
            "authority_effect": "none", "ready": self.ready(), "admission_open": self.admission_open(),
            "deployment": self.deployment.to_dict(), "control": control.to_dict(),
            "deadline_synthesis": (None if self.deadline_campaign is None else {
                "plan": self.deadline_campaign.plan.to_dict(),
                "phase": self.deadline_campaign.state["phase"],
                "research_admission_open": self.research_admission_open(),
                "accumulators": self.deadline_campaign.state["accumulators"],
                "synthesis": self.deadline_campaign.state["synthesis"],
                "reports": meta.get("deadline_synthesis_reports", {}),
                "authority_effect": "none", "closure_created": False,
            }),
            "execution_routing": {
                "default_route": list(self.config.execution.route),
                "approved_routes": [list(item.route) for item in self.config.execution_profiles],
                "node_routes": [item.to_dict() for item in self.config.node_routes],
                "profiles": [{"worker_identity_digest": item.worker_identity_digest,
                    "checker_identity_digest": item.checker_identity_digest, "platform": item.platform}
                    for item in self.config.execution_profiles],
                "routing_plan": None if self.config.routing_plan is None else self.config.routing_plan.to_dict(),
                "placement_receipts": [] if self.config.routing_plan is None else [
                    {"placement_digest": digest, **receipt} for digest, receipt in self.factory.placement.receipts],
                "node_assignments": [{"node_digest": item.node_digest,
                    "worker_identity_digest": next(profile.worker_identity_digest for profile in self.config.execution_profiles
                                                   if profile.checker_identity_digest == item.checker_identity_digest),
                    "checker_identity_digest": item.checker_identity_digest} for item in adaptive.materialized_nodes],
            },
            "recovery": self.recovery.snapshot().to_dict(),
            "steering": self.steering.snapshot(self.manifest.exploration_digest).to_dict(),
            "host_bindings": [meta["enrollments"][key]["host_binding"] for key in sorted(meta["enrollments"])],
            "revocations": [{"principal_id": key, **meta["revoked"][key]} for key in sorted(meta["revoked"])],
            "retired_work": [{"work_digest": key, **meta["retired_work"][key]} for key in sorted(meta.get("retired_work", {}))],
            "materialized_nodes": len(adaptive.materialized_nodes), "activations": len(adaptive.activations),
            "terminals": len(adaptive.node_terminals), "active_nodes": list(adaptive.active_node_digests),
        }

    def web_application(self):
        from ._experimental_fleet_projection import ExperimentalSQLiteFleetObserver
        from .adaptive_observer import AdaptiveExplorationObserver
        from .distributed_collaboration import DistributedCollaborationProjector
        from .observer import ResearchObserver
        from .web_ui import AdaptiveRunWindow, ResearchWebUIApplication
        state = self.adaptive.resume(self.manifest.exploration_digest)
        campaigns = sorted(activation.node_campaign_digest for activation in state.activations)
        if not campaigns or not self.ready():
            raise DistributedHTTPError(503, "coordinator_not_ready")
        observers = tuple(ResearchObserver(self.research, campaign_digest=campaign) for campaign in campaigns)
        bindings = tuple(sorted((DistributedHostBinding.from_dict(record["host_binding"])
            for record in self.state.metadata["enrollments"].values()), key=lambda item: (item.host_id, item.principal_id)))
        return ResearchWebUIApplication(observers[0], portfolio_observers=observers[1:],
            fleet_observer=ExperimentalSQLiteFleetObserver(self.state.path("broker")),
            distributed_activity_observer=ExperimentalSQLiteDistributedActivityObserver(self.state.path("activity")),
            adaptive_observer=AdaptiveExplorationObserver(self.adaptive, exploration_digest=self.manifest.exploration_digest),
            adaptive_run_window=AdaptiveRunWindow(self.config.created_at_unix_ms, self.config.deadline_unix_ms),
            control_plane=self.control, collaboration_projector=DistributedCollaborationProjector(bindings) if bindings else None,
            adaptive_steering_service=self.steering)
