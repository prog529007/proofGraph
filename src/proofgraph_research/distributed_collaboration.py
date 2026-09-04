"""Bounded host/worker collaboration projection for the operator UI.

This module joins three already-public operational views without turning any
of them into proof evidence:

* coordinator-owned worker enrollment state;
* retained broker delivery counters; and
* authenticated, disposable worker activity.

Physical host attribution is accepted only through an explicit digest-bound
``DistributedHostBinding`` supplied by the trusted launcher.  In particular,
the projector never parses a principal or host from a broker consumer label,
and never accepts host metadata from a worker activity body.  Fleet-only
consumer labels and activity for an unbound principal are counted as
unattributed rather than guessed into the topology.

The projection deliberately contains no network endpoint, filesystem path,
bucket/key prefix, bearer, private-key, or credential digest.  Reads span
independent control, broker, and activity snapshots and are therefore always
marked non-atomic and authority-inert.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import ClassVar

from proofgraph.canonical import SCHEMA_VERSION, SchemaValidationError, validate_digest
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from ._experimental_fleet_projection import (
    ExperimentalFleetCounts,
    ExperimentalFleetSnapshot,
    ExperimentalObservedConsumer,
)
from .distributed_activity import (
    DistributedActivityObservation,
    DistributedActivitySnapshot,
)
from .distributed_control import (
    DistributedControlSnapshot,
    DistributedControlWorkerView,
)
from .observer import RESEARCH_OBSERVATION_AUTHORITY


DISTRIBUTED_HOST_BINDING_TYPE = "DistributedHostBinding@1"
DISTRIBUTED_HOST_BINDING_PROFILE = "proofgraph.research.distributed-host-binding/1"
DISTRIBUTED_COLLABORATION_SNAPSHOT_TYPE = "DistributedCollaborationSnapshot@1"
DISTRIBUTED_COLLABORATION_SNAPSHOT_PROFILE = (
    "proofgraph.research.distributed-collaboration-snapshot/1"
)

MAX_COLLABORATION_HOSTS = 256
MAX_COLLABORATION_BINDINGS = 1_024
MAX_COLLABORATION_CONSUMERS = 4_096
MAX_COLLABORATION_ASSIGNMENTS = 4_096
MAX_COLLABORATION_CAPACITY_SLOTS = 1_000_000

_IDENTITY = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")


class DistributedCollaborationError(ValueError):
    """A collaboration binding or projection is invalid."""


class DistributedCollaborationIntegrityError(DistributedCollaborationError):
    """Independent public sources cannot form an unambiguous projection."""


def _identity(value: object, label: str) -> str:
    if type(value) is not str or _IDENTITY.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} is not a bounded identity")
    return value


def _bounded_text(value: object, label: str, maximum: int = 160) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
        or len(value.encode("utf-8")) > maximum
    ):
        raise SchemaValidationError(f"{label} is not bounded canonical text")
    return value


def _nonnegative(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{label} must be a nonnegative integer")
    return value


def _positive_bounded(value: object, label: str, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise SchemaValidationError(f"{label} is outside its bound")
    return value


def _exact_bool(value: object, label: str) -> bool:
    if type(value) is not bool:
        raise SchemaValidationError(f"{label} must be an exact boolean")
    return value


def _authority_constants(
    *,
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if authority != RESEARCH_OBSERVATION_AUTHORITY or authority_effect != NO_AUTHORITY:
        raise SchemaValidationError("collaboration authority constants changed")
    if closure_created is not False or authoritative_status_created is not False:
        raise SchemaValidationError("collaboration cannot create authority")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedHostBinding(StrictModel):
    """Trusted public binding from one enrollment to one physical host.

    A launcher or enrollment authority supplies these records.  Workers do not.
    ``capacity_slots`` is an operator-declared display envelope, not an
    admission promise and not a scheduler input.
    """

    IDENTITY_FIELD: ClassVar[str] = "binding_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = DISTRIBUTED_HOST_BINDING_TYPE
    binding_digest: str = ""
    profile: str = DISTRIBUTED_HOST_BINDING_PROFILE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    host_id: str
    host_display_label: str
    principal_id: str
    enrollment_digest: str
    capacity_slots: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != DISTRIBUTED_HOST_BINDING_TYPE:
            raise SchemaValidationError("host binding type changed")
        if self.profile != DISTRIBUTED_HOST_BINDING_PROFILE:
            raise SchemaValidationError("host binding profile changed")
        if self.binding_digest:
            validate_digest(self.binding_digest)
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )
        _identity(self.host_id, "host binding host ID")
        _bounded_text(self.host_display_label, "host binding display label")
        _identity(self.principal_id, "host binding principal ID")
        validate_digest(self.enrollment_digest)
        _positive_bounded(
            self.capacity_slots,
            "host binding capacity slots",
            MAX_COLLABORATION_CAPACITY_SLOTS,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCollaborationDeliveryCounts(StrictModel):
    """Sanitized delivery counters; no work payload or backend coordinates."""

    schema_version: int = SCHEMA_VERSION
    observed: int
    pending: int
    leased: int
    completed: int
    acknowledged: int
    dead_letter: int
    lease_expired: int
    expiry_transition_due: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "observed",
            "pending",
            "leased",
            "completed",
            "acknowledged",
            "dead_letter",
            "lease_expired",
            "expiry_transition_due",
        ):
            _nonnegative(
                getattr(self, name),
                f"collaboration delivery {name}",
            )
        if self.observed != (
            self.pending
            + self.leased
            + self.completed
            + self.acknowledged
            + self.dead_letter
        ):
            raise SchemaValidationError("collaboration delivery counts do not balance")
        if self.expiry_transition_due > self.leased:
            raise SchemaValidationError(
                "collaboration due expiries exceed retained leases"
            )
        if self.expiry_transition_due > self.lease_expired:
            raise SchemaValidationError(
                "collaboration due expiries exceed expired leases"
            )


def _zero_delivery_counts() -> DistributedCollaborationDeliveryCounts:
    return DistributedCollaborationDeliveryCounts(
        observed=0,
        pending=0,
        leased=0,
        completed=0,
        acknowledged=0,
        dead_letter=0,
        lease_expired=0,
        expiry_transition_due=0,
    )


def _consumer_delivery_counts(
    consumer: ExperimentalObservedConsumer | None,
) -> DistributedCollaborationDeliveryCounts:
    if consumer is None:
        return _zero_delivery_counts()
    return DistributedCollaborationDeliveryCounts(
        observed=consumer.observed_work_count,
        pending=0,
        leased=consumer.leased_work_count,
        completed=consumer.completed_work_count,
        acknowledged=consumer.acknowledged_work_count,
        dead_letter=0,
        lease_expired=consumer.lease_expired_work_count,
        expiry_transition_due=consumer.expiry_transition_due_work_count,
    )


def _fleet_delivery_counts(
    counts: ExperimentalFleetCounts,
) -> DistributedCollaborationDeliveryCounts:
    return DistributedCollaborationDeliveryCounts(
        observed=counts.total,
        pending=counts.pending,
        leased=counts.leased,
        completed=counts.completed,
        acknowledged=counts.acknowledged,
        dead_letter=counts.dead_letter,
        lease_expired=counts.lease_expired,
        expiry_transition_due=counts.expiry_transition_due,
    )


def _sum_delivery_counts(
    values: tuple[DistributedCollaborationDeliveryCounts, ...],
) -> DistributedCollaborationDeliveryCounts:
    return DistributedCollaborationDeliveryCounts(
        observed=sum(item.observed for item in values),
        pending=sum(item.pending for item in values),
        leased=sum(item.leased for item in values),
        completed=sum(item.completed for item in values),
        acknowledged=sum(item.acknowledged for item in values),
        dead_letter=sum(item.dead_letter for item in values),
        lease_expired=sum(item.lease_expired for item in values),
        expiry_transition_due=sum(item.expiry_transition_due for item in values),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCollaborationAssignment(StrictModel):
    """One authenticated activity-to-action association."""

    schema_version: int = SCHEMA_VERSION
    work_digest: str
    generation: int
    action_digest: str
    node_envelope_digest: str
    state: str
    reason: str
    phase: str
    received_at_unix_ms: int
    age_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for digest in (
            self.work_digest,
            self.action_digest,
            self.node_envelope_digest,
        ):
            validate_digest(digest)
        _positive_bounded(self.generation, "assignment generation", (1 << 63) - 1)
        if self.state not in {"active", "finishing", "stale"}:
            raise SchemaValidationError("assignment activity state is unsupported")
        if self.reason not in {
            "worker_heartbeat_fresh",
            "worker_finished_before_import",
            "worker_heartbeat_expired",
        }:
            raise SchemaValidationError("assignment activity reason is unsupported")
        if (
            (self.state == "active" and self.reason != "worker_heartbeat_fresh")
            or (
                self.state == "finishing"
                and self.reason != "worker_finished_before_import"
            )
            or (
                self.state == "stale"
                and self.reason != "worker_heartbeat_expired"
            )
        ):
            raise SchemaValidationError("assignment state and reason differ")
        _bounded_text(self.phase, "assignment phase", maximum=128)
        _nonnegative(self.received_at_unix_ms, "assignment receive time")
        _nonnegative(self.age_ms, "assignment age")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCollaborationConsumer(StrictModel):
    """One consumer instance attributed by authenticated activity only."""

    schema_version: int = SCHEMA_VERSION
    consumer_id: str
    last_seen_at_unix_ms: int
    activity_state: str
    delivery_counts: DistributedCollaborationDeliveryCounts
    assignments: tuple[DistributedCollaborationAssignment, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _identity(self.consumer_id, "collaboration consumer ID")
        _nonnegative(self.last_seen_at_unix_ms, "consumer last-seen time")
        if self.activity_state not in {"active", "finishing", "stale"}:
            raise SchemaValidationError("consumer activity state is unsupported")
        if type(self.delivery_counts) is not DistributedCollaborationDeliveryCounts:
            raise SchemaValidationError("consumer delivery counts have wrong type")
        self.delivery_counts.__post_init__()
        if (
            type(self.assignments) is not tuple
            or not self.assignments
            or len(self.assignments) > MAX_COLLABORATION_ASSIGNMENTS
            or any(
                type(item) is not DistributedCollaborationAssignment
                for item in self.assignments
            )
        ):
            raise SchemaValidationError("consumer assignments are empty or unbounded")
        keys = tuple(
            (item.work_digest, item.generation) for item in self.assignments
        )
        if keys != tuple(sorted(set(keys))):
            raise SchemaValidationError(
                "consumer assignments must be sorted and unique"
            )
        if self.last_seen_at_unix_ms != max(
            item.received_at_unix_ms for item in self.assignments
        ):
            raise SchemaValidationError("consumer last-seen time differs from activity")
        expected_state = _aggregate_activity_state(
            tuple(item.state for item in self.assignments)
        )
        if self.activity_state != expected_state:
            raise SchemaValidationError("consumer activity state differs from assignments")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCollaborationWorker(StrictModel):
    """One enrolled principal placed on an explicitly bound host."""

    schema_version: int = SCHEMA_VERSION
    principal_id: str
    enrollment_digest: str
    enrollment_source: str
    enrollment_state: str
    capability_count: int
    consumer_count: int
    assignment_count: int
    activity_state: str
    delivery_counts: DistributedCollaborationDeliveryCounts
    consumers: tuple[DistributedCollaborationConsumer, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _identity(self.principal_id, "collaboration worker principal")
        validate_digest(self.enrollment_digest)
        if self.enrollment_source not in {"static", "dynamic"}:
            raise SchemaValidationError("worker enrollment source is unsupported")
        if self.enrollment_state not in {
            "pending",
            "active",
            "drain_requested",
            "drained",
            "revoked",
            "expired",
        }:
            raise SchemaValidationError("worker enrollment state is unsupported")
        for name in ("capability_count", "consumer_count", "assignment_count"):
            _nonnegative(getattr(self, name), f"worker {name}")
        if self.activity_state not in {"active", "finishing", "stale", "unobserved"}:
            raise SchemaValidationError("worker activity state is unsupported")
        if type(self.delivery_counts) is not DistributedCollaborationDeliveryCounts:
            raise SchemaValidationError("worker delivery counts have wrong type")
        self.delivery_counts.__post_init__()
        if (
            type(self.consumers) is not tuple
            or len(self.consumers) > MAX_COLLABORATION_CONSUMERS
            or any(type(item) is not DistributedCollaborationConsumer for item in self.consumers)
        ):
            raise SchemaValidationError("worker consumers are malformed or unbounded")
        consumer_ids = tuple(item.consumer_id for item in self.consumers)
        if consumer_ids != tuple(sorted(set(consumer_ids))):
            raise SchemaValidationError("worker consumers must be sorted and unique")
        if self.consumer_count != len(self.consumers):
            raise SchemaValidationError("worker consumer count is inconsistent")
        if self.assignment_count != sum(
            len(item.assignments) for item in self.consumers
        ):
            raise SchemaValidationError("worker assignment count is inconsistent")
        expected_state = (
            "unobserved"
            if not self.consumers
            else _aggregate_activity_state(
                tuple(item.activity_state for item in self.consumers)
            )
        )
        if self.activity_state != expected_state:
            raise SchemaValidationError("worker activity state is inconsistent")
        if self.delivery_counts != _sum_delivery_counts(
            tuple(item.delivery_counts for item in self.consumers)
        ):
            raise SchemaValidationError("worker delivery counts are inconsistent")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCollaborationHost(StrictModel):
    """One explicit host and its currently matched enrollment views."""

    schema_version: int = SCHEMA_VERSION
    host_id: str
    display_label: str
    capacity_slots: int
    binding_count: int
    worker_count: int
    consumer_count: int
    assignment_count: int
    activity_state: str
    delivery_counts: DistributedCollaborationDeliveryCounts
    workers: tuple[DistributedCollaborationWorker, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _identity(self.host_id, "collaboration host ID")
        _bounded_text(self.display_label, "collaboration host display label")
        _positive_bounded(
            self.capacity_slots,
            "collaboration host capacity slots",
            MAX_COLLABORATION_CAPACITY_SLOTS,
        )
        for name in (
            "binding_count",
            "worker_count",
            "consumer_count",
            "assignment_count",
        ):
            _nonnegative(getattr(self, name), f"host {name}")
        if self.binding_count < self.worker_count:
            raise SchemaValidationError("host worker count exceeds bindings")
        if self.activity_state not in {"active", "finishing", "stale", "unobserved"}:
            raise SchemaValidationError("host activity state is unsupported")
        if type(self.delivery_counts) is not DistributedCollaborationDeliveryCounts:
            raise SchemaValidationError("host delivery counts have wrong type")
        self.delivery_counts.__post_init__()
        if (
            type(self.workers) is not tuple
            or len(self.workers) > MAX_COLLABORATION_BINDINGS
            or any(type(item) is not DistributedCollaborationWorker for item in self.workers)
        ):
            raise SchemaValidationError("host workers are malformed or unbounded")
        principals = tuple(item.principal_id for item in self.workers)
        if principals != tuple(sorted(set(principals))):
            raise SchemaValidationError("host workers must be principal-sorted and unique")
        if self.worker_count != len(self.workers):
            raise SchemaValidationError("host worker count is inconsistent")
        if self.consumer_count != sum(item.consumer_count for item in self.workers):
            raise SchemaValidationError("host consumer count is inconsistent")
        if self.assignment_count != sum(item.assignment_count for item in self.workers):
            raise SchemaValidationError("host assignment count is inconsistent")
        expected_state = (
            "unobserved"
            if not self.workers
            else _aggregate_activity_state(
                tuple(item.activity_state for item in self.workers)
            )
        )
        if self.activity_state != expected_state:
            raise SchemaValidationError("host activity state is inconsistent")
        if self.delivery_counts != _sum_delivery_counts(
            tuple(item.delivery_counts for item in self.workers)
        ):
            raise SchemaValidationError("host delivery counts are inconsistent")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCollaborationCoordinator(StrictModel):
    """Recovery-ready coordinator summary using only currently proven fields."""

    schema_version: int = SCHEMA_VERSION
    coordinator_id: str
    coordinator_epoch: int
    control_revision: int
    availability_state: str = "observed"
    recovery_state: str = "not_reported"
    storage_health: str = "not_reported"
    coordinator_instance_id: str | None = None
    leader_lease_expires_at_unix_ms: int | None = None
    last_recovery_at_unix_ms: int | None = None
    last_recovery_reason: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _identity(self.coordinator_id, "collaboration coordinator ID")
        _positive_bounded(
            self.coordinator_epoch,
            "collaboration coordinator epoch",
            (1 << 63) - 1,
        )
        _nonnegative(self.control_revision, "collaboration control revision")
        if self.availability_state != "observed":
            raise SchemaValidationError("coordinator availability state changed")
        if self.recovery_state not in {
            "not_reported",
            "leader",
            "recovering",
            "standby",
        }:
            raise SchemaValidationError("coordinator recovery state is unsupported")
        if self.storage_health not in {
            "not_reported",
            "healthy",
            "degraded",
            "unavailable",
        }:
            raise SchemaValidationError("coordinator storage health is unsupported")
        if self.coordinator_instance_id is not None:
            _identity(
                self.coordinator_instance_id,
                "collaboration coordinator instance ID",
            )
        for name in (
            "leader_lease_expires_at_unix_ms",
            "last_recovery_at_unix_ms",
        ):
            value = getattr(self, name)
            if value is not None:
                _nonnegative(value, f"coordinator {name}")
        if self.last_recovery_reason is not None:
            _bounded_text(
                self.last_recovery_reason,
                "collaboration recovery reason",
                maximum=512,
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCollaborationSnapshot(StrictModel):
    """Detached cross-store host/worker view for one selected campaign."""

    schema_version: int = SCHEMA_VERSION
    type: str = DISTRIBUTED_COLLABORATION_SNAPSHOT_TYPE
    profile: str = DISTRIBUTED_COLLABORATION_SNAPSHOT_PROFILE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    cross_store_atomic: bool = False
    campaign_digest: str
    observed_at_unix_ms: int
    control_observed_at_unix_ms: int
    fleet_observed_at_unix_ms: int
    activity_observed_at_unix_ms: int
    source_rows_truncated: bool
    coordinator: DistributedCollaborationCoordinator
    delivery_counts: DistributedCollaborationDeliveryCounts
    host_count: int
    bound_worker_count: int
    unbound_worker_count: int
    attributed_consumer_count: int
    unattributed_consumer_count: int
    attributed_assignment_count: int
    unattributed_activity_count: int
    hosts: tuple[DistributedCollaborationHost, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != DISTRIBUTED_COLLABORATION_SNAPSHOT_TYPE:
            raise SchemaValidationError("collaboration snapshot type changed")
        if self.profile != DISTRIBUTED_COLLABORATION_SNAPSHOT_PROFILE:
            raise SchemaValidationError("collaboration snapshot profile changed")
        _authority_constants(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )
        if self.operational_only is not True or self.cross_store_atomic is not False:
            raise SchemaValidationError("collaboration operational constants changed")
        validate_digest(self.campaign_digest)
        for name in (
            "observed_at_unix_ms",
            "control_observed_at_unix_ms",
            "fleet_observed_at_unix_ms",
            "activity_observed_at_unix_ms",
            "host_count",
            "bound_worker_count",
            "unbound_worker_count",
            "attributed_consumer_count",
            "unattributed_consumer_count",
            "attributed_assignment_count",
            "unattributed_activity_count",
        ):
            _nonnegative(getattr(self, name), f"collaboration snapshot {name}")
        _exact_bool(self.source_rows_truncated, "collaboration source truncation")
        if self.observed_at_unix_ms != max(
            self.control_observed_at_unix_ms,
            self.fleet_observed_at_unix_ms,
            self.activity_observed_at_unix_ms,
        ):
            raise SchemaValidationError("collaboration observation time is inconsistent")
        if type(self.coordinator) is not DistributedCollaborationCoordinator:
            raise SchemaValidationError("collaboration coordinator has wrong type")
        self.coordinator.__post_init__()
        if type(self.delivery_counts) is not DistributedCollaborationDeliveryCounts:
            raise SchemaValidationError("collaboration delivery counts have wrong type")
        self.delivery_counts.__post_init__()
        if (
            type(self.hosts) is not tuple
            or len(self.hosts) > MAX_COLLABORATION_HOSTS
            or any(type(item) is not DistributedCollaborationHost for item in self.hosts)
        ):
            raise SchemaValidationError("collaboration hosts are malformed or unbounded")
        host_ids = tuple(item.host_id for item in self.hosts)
        if host_ids != tuple(sorted(set(host_ids))):
            raise SchemaValidationError("collaboration hosts must be sorted and unique")
        if self.host_count != len(self.hosts):
            raise SchemaValidationError("collaboration host count is inconsistent")
        if self.bound_worker_count != sum(item.worker_count for item in self.hosts):
            raise SchemaValidationError("collaboration worker count is inconsistent")
        if self.attributed_consumer_count != sum(
            item.consumer_count for item in self.hosts
        ):
            raise SchemaValidationError("collaboration consumer count is inconsistent")
        if self.attributed_assignment_count != sum(
            item.assignment_count for item in self.hosts
        ):
            raise SchemaValidationError("collaboration assignment count is inconsistent")


def _aggregate_activity_state(states: tuple[str, ...]) -> str:
    if "active" in states:
        return "active"
    if "finishing" in states:
        return "finishing"
    if "stale" in states:
        return "stale"
    return "unobserved"


def _assignment(
    activity: DistributedActivityObservation,
) -> DistributedCollaborationAssignment:
    return DistributedCollaborationAssignment(
        work_digest=activity.work_digest,
        generation=activity.generation,
        action_digest=activity.action_digest,
        node_envelope_digest=activity.node_envelope_digest,
        state=activity.state,
        reason=activity.reason,
        phase=activity.phase,
        received_at_unix_ms=activity.received_at_unix_ms,
        age_ms=activity.age_ms,
    )


class DistributedCollaborationProjector:
    """Join explicit host bindings with detached operational snapshots."""

    interface_version = "proofgraph.research.distributed-collaboration-projector/1"

    def __init__(self, host_bindings: tuple[DistributedHostBinding, ...]) -> None:
        if (
            type(host_bindings) is not tuple
            or not host_bindings
            or len(host_bindings) > MAX_COLLABORATION_BINDINGS
            or any(type(item) is not DistributedHostBinding for item in host_bindings)
        ):
            raise DistributedCollaborationError(
                "host bindings are empty, malformed, or unbounded"
            )
        for binding in host_bindings:
            try:
                binding.__post_init__()
                binding.require_valid_digest()
            except (TypeError, ValueError) as exc:
                raise DistributedCollaborationError("host binding is invalid") from exc
        keys = tuple((item.host_id, item.principal_id) for item in host_bindings)
        if keys != tuple(sorted(set(keys))):
            raise DistributedCollaborationError(
                "host bindings must be host/principal-sorted and unique"
            )
        principals = tuple(item.principal_id for item in host_bindings)
        if len(principals) != len(set(principals)):
            raise DistributedCollaborationError(
                "one principal cannot be bound to multiple hosts"
            )
        host_metadata: dict[str, tuple[str, int]] = {}
        for binding in host_bindings:
            metadata = (binding.host_display_label, binding.capacity_slots)
            existing = host_metadata.setdefault(binding.host_id, metadata)
            if existing != metadata:
                raise DistributedCollaborationError(
                    "bindings for one host disagree on public metadata"
                )
        if len(host_metadata) > MAX_COLLABORATION_HOSTS:
            raise DistributedCollaborationError("host count exceeds its bound")
        self.host_bindings = host_bindings

    def project(
        self,
        *,
        campaign_digest: str,
        control: DistributedControlSnapshot,
        fleet: ExperimentalFleetSnapshot,
        activity: DistributedActivitySnapshot,
    ) -> DistributedCollaborationSnapshot:
        """Return one non-atomic projection, failing closed on identity drift."""

        campaign = validate_digest(campaign_digest)
        if type(control) is not DistributedControlSnapshot:
            raise TypeError("collaboration control snapshot has wrong type")
        if type(fleet) is not ExperimentalFleetSnapshot:
            raise TypeError("collaboration fleet snapshot has wrong type")
        if type(activity) is not DistributedActivitySnapshot:
            raise TypeError("collaboration activity snapshot has wrong type")
        control.__post_init__()
        fleet.__post_init__()
        activity.__post_init__()
        if not fleet.campaign_filtered:
            raise DistributedCollaborationIntegrityError(
                "collaboration requires a campaign-filtered fleet snapshot"
            )
        if fleet.campaign_digest != campaign:
            raise DistributedCollaborationIntegrityError(
                "collaboration fleet snapshot belongs to another campaign"
            )
        if activity.campaign_digest != campaign:
            raise DistributedCollaborationIntegrityError(
                "collaboration activity belongs to another campaign"
            )

        workers_by_principal = {
            item.principal_id: item for item in control.workers
        }
        bindings_by_principal = {
            item.principal_id: item for item in self.host_bindings
        }
        matched: dict[str, tuple[DistributedHostBinding, DistributedControlWorkerView]] = {}
        for principal_id, binding in bindings_by_principal.items():
            worker = workers_by_principal.get(principal_id)
            if worker is None:
                continue
            if worker.enrollment_digest != binding.enrollment_digest:
                raise DistributedCollaborationIntegrityError(
                    "host binding enrollment differs from control state"
                )
            matched[principal_id] = (binding, worker)

        activity_by_principal_consumer: dict[
            tuple[str, str], list[DistributedActivityObservation]
        ] = {}
        consumer_principals: dict[str, str] = {}
        unattributed_activity_count = 0
        for row in activity.activity_rows:
            prior = consumer_principals.setdefault(row.consumer_id, row.principal_id)
            if prior != row.principal_id:
                raise DistributedCollaborationIntegrityError(
                    "authenticated activity assigns one consumer to multiple principals"
                )
            if row.principal_id not in matched:
                unattributed_activity_count += 1
                continue
            activity_by_principal_consumer.setdefault(
                (row.principal_id, row.consumer_id), []
            ).append(row)

        fleet_consumers = {
            item.consumer_id: item for item in fleet.observed_consumers
        }
        attributed_consumer_ids = {
            consumer_id
            for _principal_id, consumer_id in activity_by_principal_consumer
        }
        unattributed_consumer_count = len(
            set(fleet_consumers) - attributed_consumer_ids
        )

        hosts: list[DistributedCollaborationHost] = []
        binding_hosts = sorted({item.host_id for item in self.host_bindings})
        for host_id in binding_hosts:
            host_bindings = tuple(
                item for item in self.host_bindings if item.host_id == host_id
            )
            projected_workers: list[DistributedCollaborationWorker] = []
            for binding in host_bindings:
                pair = matched.get(binding.principal_id)
                if pair is None:
                    continue
                _matched_binding, worker = pair
                consumers: list[DistributedCollaborationConsumer] = []
                keys = sorted(
                    key
                    for key in activity_by_principal_consumer
                    if key[0] == worker.principal_id
                )
                for _principal_id, consumer_id in keys:
                    rows = tuple(
                        sorted(
                            activity_by_principal_consumer[
                                (worker.principal_id, consumer_id)
                            ],
                            key=lambda item: (item.work_digest, item.generation),
                        )
                    )
                    assignments = tuple(_assignment(item) for item in rows)
                    consumers.append(
                        DistributedCollaborationConsumer(
                            consumer_id=consumer_id,
                            last_seen_at_unix_ms=max(
                                item.received_at_unix_ms for item in rows
                            ),
                            activity_state=_aggregate_activity_state(
                                tuple(item.state for item in rows)
                            ),
                            delivery_counts=_consumer_delivery_counts(
                                fleet_consumers.get(consumer_id)
                            ),
                            assignments=assignments,
                        )
                    )
                consumer_tuple = tuple(consumers)
                delivery_counts = _sum_delivery_counts(
                    tuple(item.delivery_counts for item in consumer_tuple)
                )
                projected_workers.append(
                    DistributedCollaborationWorker(
                        principal_id=worker.principal_id,
                        enrollment_digest=worker.enrollment_digest,
                        enrollment_source=worker.enrollment_source,
                        enrollment_state=worker.state,
                        capability_count=len(worker.capabilities),
                        consumer_count=len(consumer_tuple),
                        assignment_count=sum(
                            len(item.assignments) for item in consumer_tuple
                        ),
                        activity_state=(
                            "unobserved"
                            if not consumer_tuple
                            else _aggregate_activity_state(
                                tuple(item.activity_state for item in consumer_tuple)
                            )
                        ),
                        delivery_counts=delivery_counts,
                        consumers=consumer_tuple,
                    )
                )
            workers = tuple(sorted(projected_workers, key=lambda item: item.principal_id))
            host_delivery = _sum_delivery_counts(
                tuple(item.delivery_counts for item in workers)
            )
            hosts.append(
                DistributedCollaborationHost(
                    host_id=host_id,
                    display_label=host_bindings[0].host_display_label,
                    capacity_slots=host_bindings[0].capacity_slots,
                    binding_count=len(host_bindings),
                    worker_count=len(workers),
                    consumer_count=sum(item.consumer_count for item in workers),
                    assignment_count=sum(item.assignment_count for item in workers),
                    activity_state=(
                        "unobserved"
                        if not workers
                        else _aggregate_activity_state(
                            tuple(item.activity_state for item in workers)
                        )
                    ),
                    delivery_counts=host_delivery,
                    workers=workers,
                )
            )

        host_tuple = tuple(hosts)
        coordinator = DistributedCollaborationCoordinator(
            coordinator_id=control.coordinator_id,
            coordinator_epoch=control.coordinator_epoch,
            control_revision=control.revision,
        )
        snapshot = DistributedCollaborationSnapshot(
            campaign_digest=campaign,
            observed_at_unix_ms=max(
                control.observed_at_unix_ms,
                fleet.observed_at_unix_ms,
                activity.observed_at_unix_ms,
            ),
            control_observed_at_unix_ms=control.observed_at_unix_ms,
            fleet_observed_at_unix_ms=fleet.observed_at_unix_ms,
            activity_observed_at_unix_ms=activity.observed_at_unix_ms,
            source_rows_truncated=(
                fleet.work_rows_truncated
                or fleet.observed_consumers_truncated
                or activity.activity_rows_truncated
            ),
            coordinator=coordinator,
            delivery_counts=_fleet_delivery_counts(fleet.counts),
            host_count=len(host_tuple),
            bound_worker_count=sum(item.worker_count for item in host_tuple),
            unbound_worker_count=len(set(workers_by_principal) - set(matched)),
            attributed_consumer_count=sum(
                item.consumer_count for item in host_tuple
            ),
            unattributed_consumer_count=unattributed_consumer_count,
            attributed_assignment_count=sum(
                item.assignment_count for item in host_tuple
            ),
            unattributed_activity_count=unattributed_activity_count,
            hosts=host_tuple,
        )
        snapshot.__post_init__()
        return snapshot


__all__ = [
    "DISTRIBUTED_COLLABORATION_SNAPSHOT_PROFILE",
    "DISTRIBUTED_COLLABORATION_SNAPSHOT_TYPE",
    "DISTRIBUTED_HOST_BINDING_PROFILE",
    "DISTRIBUTED_HOST_BINDING_TYPE",
    "DistributedCollaborationAssignment",
    "DistributedCollaborationConsumer",
    "DistributedCollaborationCoordinator",
    "DistributedCollaborationDeliveryCounts",
    "DistributedCollaborationError",
    "DistributedCollaborationHost",
    "DistributedCollaborationIntegrityError",
    "DistributedCollaborationProjector",
    "DistributedCollaborationSnapshot",
    "DistributedCollaborationWorker",
    "DistributedHostBinding",
    "MAX_COLLABORATION_ASSIGNMENTS",
    "MAX_COLLABORATION_BINDINGS",
    "MAX_COLLABORATION_CAPACITY_SLOTS",
    "MAX_COLLABORATION_CONSUMERS",
    "MAX_COLLABORATION_HOSTS",
]
