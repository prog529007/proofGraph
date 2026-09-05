"""Bounded, authority-inert observation of the experimental work broker.

The durable broker is transport bookkeeping, not mathematical authority.  Its
observation surface is narrower still: it exposes only lifecycle facts useful
to an operator.  In particular, it never returns canonical identities,
capabilities, capability hashes, payloads, paths, or worker diagnostics.

Observation is also intentionally *not* a broker operation.  An overdue lease
remains durably ``leased`` until a coordinator/worker broker operation applies
the normal expiry transition.  The projection reports that distinction using
``lease_expired`` and ``expiry_transition_due`` without changing SQLite.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from ._experimental_sqlite_broker import (
    EXPERIMENTAL_SQLITE_BROKER_INTERFACE,
    EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION,
    ExperimentalSQLiteResearchBroker,
)
from .observer import RESEARCH_OBSERVATION_AUTHORITY


EXPERIMENTAL_FLEET_SNAPSHOT_TYPE = "ExperimentalResearchFleetSnapshot@2"
DEFAULT_FLEET_WORK_LIMIT = 200
DEFAULT_FLEET_CONSUMER_LIMIT = 100
MAX_FLEET_WORK_LIMIT = 1_000
MAX_FLEET_CONSUMER_LIMIT = 1_000

_MAX_SQLITE_INTEGER = (1 << 63) - 1
_STATUSES = ("pending", "leased", "completed", "acknowledged", "dead_letter")
_CONSUMER_ID = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
_LIFECYCLE_COLUMNS = (
    "sequence",
    "status",
    "generation",
    "delivery_count",
    "max_deliveries",
    "lease_consumer_id",
    "lease_expires_ns",
    "created_ns",
    "updated_ns",
    "completed_ns",
    "acknowledged_ns",
)


class ExperimentalFleetProjectionError(ValueError):
    """Fleet observation configuration or source state is invalid."""


class ExperimentalFleetProjectionIntegrityError(ExperimentalFleetProjectionError):
    """The broker database cannot form a strict lifecycle projection."""


def _nonnegative(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{label} must be a nonnegative integer")
    return value


def _positive(value: object, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise SchemaValidationError(f"{label} must be a positive integer")
    return value


def _exact_bool(value: object, label: str) -> bool:
    if type(value) is not bool:
        raise SchemaValidationError(f"{label} must be an exact boolean")
    return value


def _authority_constants(
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if authority != RESEARCH_OBSERVATION_AUTHORITY or authority_effect != NO_AUTHORITY:
        raise SchemaValidationError("fleet projection authority constants changed")
    if closure_created is not False or authoritative_status_created is not False:
        raise SchemaValidationError("fleet projection cannot create authority")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExperimentalFleetCounts(StrictModel):
    """Exact counts over the complete (possibly campaign-filtered) snapshot."""

    schema_version: int = SCHEMA_VERSION
    pending: int
    leased: int
    completed: int
    acknowledged: int
    dead_letter: int
    lease_expired: int
    expiry_transition_due: int
    total: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "pending",
            "leased",
            "completed",
            "acknowledged",
            "dead_letter",
            "lease_expired",
            "expiry_transition_due",
            "total",
        ):
            _nonnegative(getattr(self, name), f"fleet count {name}")
        if self.total != (
            self.pending
            + self.leased
            + self.completed
            + self.acknowledged
            + self.dead_letter
        ):
            raise SchemaValidationError("fleet durable status counts do not balance")
        if self.expiry_transition_due > self.leased:
            raise SchemaValidationError(
                "fleet due-expiry count exceeds durable leased work"
            )
        if self.expiry_transition_due > self.lease_expired:
            raise SchemaValidationError(
                "fleet due-expiry count exceeds expired retained leases"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ExperimentalFleetWorkObservation(StrictModel):
    """One sanitized broker lifecycle row, ordered by durable sequence.

    ``lease_expired`` compares the retained lease deadline with observation
    time even after completion.  ``expiry_transition_due`` is narrower: it is
    true only when the *durable* state is still ``leased`` and a future broker
    operation should apply expiry.
    """

    schema_version: int = SCHEMA_VERSION
    sequence: int
    durable_status: str
    generation: int
    delivery_count: int
    max_deliveries: int
    lease_consumer_id: str | None = None
    lease_expires_at_unix_ms: int | None = None
    created_at_unix_ms: int
    updated_at_unix_ms: int
    completed_at_unix_ms: int | None = None
    acknowledged_at_unix_ms: int | None = None
    lease_expired: bool
    expiry_transition_due: bool

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _positive(self.sequence, "fleet work sequence")
        if self.durable_status not in _STATUSES:
            raise SchemaValidationError("fleet work durable status is unsupported")
        for name in (
            "generation",
            "delivery_count",
            "created_at_unix_ms",
            "updated_at_unix_ms",
        ):
            _nonnegative(getattr(self, name), f"fleet work {name}")
        _positive(self.max_deliveries, "fleet work max_deliveries")
        if (
            self.generation != self.delivery_count
            or self.delivery_count > self.max_deliveries
        ):
            raise SchemaValidationError("fleet work delivery counters are inconsistent")
        if self.durable_status == "pending" and (
            self.delivery_count >= self.max_deliveries
        ):
            raise SchemaValidationError("pending fleet work exhausted its deliveries")
        if self.durable_status in {
            "leased",
            "completed",
            "acknowledged",
            "dead_letter",
        } and self.delivery_count == 0:
            raise SchemaValidationError("delivered fleet work has zero generation")
        if self.durable_status == "dead_letter" and (
            self.delivery_count != self.max_deliveries
        ):
            raise SchemaValidationError("dead-letter fleet work has deliveries left")
        for name in (
            "lease_expires_at_unix_ms",
            "completed_at_unix_ms",
            "acknowledged_at_unix_ms",
        ):
            value = getattr(self, name)
            if value is not None:
                _nonnegative(value, f"fleet work {name}")
        has_retained_lease = (
            self.lease_consumer_id is not None
            and self.lease_expires_at_unix_ms is not None
        )
        if self.durable_status in {"leased", "completed", "acknowledged"}:
            if not has_retained_lease:
                raise SchemaValidationError(
                    "leased/completed fleet work lacks retained lease observation"
                )
        elif self.lease_consumer_id is not None or (
            self.lease_expires_at_unix_ms is not None
        ):
            raise SchemaValidationError("unleased fleet work exposes lease material")
        if self.lease_consumer_id is not None and (
            _CONSUMER_ID.fullmatch(self.lease_consumer_id) is None
        ):
            raise SchemaValidationError("fleet consumer identity is malformed")
        completed = self.durable_status in {"completed", "acknowledged"}
        if completed != (self.completed_at_unix_ms is not None):
            raise SchemaValidationError("fleet completion timestamp is inconsistent")
        if (self.durable_status == "acknowledged") != (
            self.acknowledged_at_unix_ms is not None
        ):
            raise SchemaValidationError("fleet acknowledgment timestamp is inconsistent")
        _exact_bool(self.lease_expired, "fleet work lease_expired")
        _exact_bool(
            self.expiry_transition_due,
            "fleet work expiry_transition_due",
        )
        if self.lease_expires_at_unix_ms is None and self.lease_expired:
            raise SchemaValidationError("fleet work without a lease cannot be expired")
        if self.expiry_transition_due != (
            self.durable_status == "leased" and self.lease_expired
        ):
            raise SchemaValidationError("fleet expiry-transition marker is inconsistent")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExperimentalObservedConsumer(StrictModel):
    """A consumer label observed in retained leases, never a registration claim."""

    schema_version: int = SCHEMA_VERSION
    consumer_id: str
    observed_work_count: int
    leased_work_count: int
    completed_work_count: int
    acknowledged_work_count: int
    lease_expired_work_count: int
    expiry_transition_due_work_count: int
    latest_update_at_unix_ms: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if _CONSUMER_ID.fullmatch(self.consumer_id) is None:
            raise SchemaValidationError("observed consumer identity is malformed")
        for name in (
            "observed_work_count",
            "leased_work_count",
            "completed_work_count",
            "acknowledged_work_count",
            "lease_expired_work_count",
            "expiry_transition_due_work_count",
            "latest_update_at_unix_ms",
        ):
            _nonnegative(getattr(self, name), f"observed consumer {name}")
        if self.observed_work_count <= 0:
            raise SchemaValidationError("observed consumer must name retained work")
        if self.observed_work_count != (
            self.leased_work_count
            + self.completed_work_count
            + self.acknowledged_work_count
        ):
            raise SchemaValidationError("observed consumer status counts do not balance")
        if self.expiry_transition_due_work_count > self.leased_work_count:
            raise SchemaValidationError(
                "observed consumer due expiries exceed durable leases"
            )
        if self.expiry_transition_due_work_count > self.lease_expired_work_count:
            raise SchemaValidationError(
                "observed consumer due expiries exceed expired retained leases"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ExperimentalFleetSnapshot(StrictModel):
    """One exact read transaction projected into bounded operator-safe rows."""

    schema_version: int = SCHEMA_VERSION
    type: str = EXPERIMENTAL_FLEET_SNAPSHOT_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    observation_source: str
    observed_at_unix_ms: int
    campaign_filtered: bool
    campaign_digest: str | None
    counts: ExperimentalFleetCounts
    work_limit: int
    work_rows_truncated: bool
    work_rows: tuple[ExperimentalFleetWorkObservation, ...]
    observed_consumer_count: int
    consumer_limit: int
    observed_consumers_truncated: bool
    observed_consumers: tuple[ExperimentalObservedConsumer, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != EXPERIMENTAL_FLEET_SNAPSHOT_TYPE:
            raise SchemaValidationError("fleet snapshot type changed")
        _authority_constants(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        if self.observation_source not in {"in_process", "sqlite_read_only"}:
            raise SchemaValidationError("fleet observation source is unsupported")
        _nonnegative(self.observed_at_unix_ms, "fleet observation timestamp")
        _exact_bool(self.campaign_filtered, "fleet campaign_filtered")
        if self.campaign_filtered != (self.campaign_digest is not None):
            raise SchemaValidationError(
                "fleet campaign filter marker differs from its identity"
            )
        if self.campaign_digest is not None:
            validate_digest(self.campaign_digest)
        if not 0 <= self.work_limit <= MAX_FLEET_WORK_LIMIT:
            raise SchemaValidationError("fleet work limit is outside its bound")
        if not 0 <= self.consumer_limit <= MAX_FLEET_CONSUMER_LIMIT:
            raise SchemaValidationError("fleet consumer limit is outside its bound")
        _exact_bool(self.work_rows_truncated, "fleet work_rows_truncated")
        _exact_bool(
            self.observed_consumers_truncated,
            "fleet observed_consumers_truncated",
        )
        if len(self.work_rows) > self.work_limit:
            raise SchemaValidationError("fleet work rows exceed their bound")
        sequences = tuple(item.sequence for item in self.work_rows)
        if sequences != tuple(sorted(set(sequences))):
            raise SchemaValidationError(
                "fleet work rows must be sequence-sorted and unique"
            )
        if self.work_rows_truncated != (self.counts.total > len(self.work_rows)):
            raise SchemaValidationError("fleet work truncation marker is inconsistent")
        _nonnegative(self.observed_consumer_count, "observed consumer count")
        if len(self.observed_consumers) > self.consumer_limit:
            raise SchemaValidationError("observed consumers exceed their bound")
        consumer_ids = tuple(item.consumer_id for item in self.observed_consumers)
        if consumer_ids != tuple(sorted(set(consumer_ids))):
            raise SchemaValidationError(
                "observed consumers must be identity-sorted and unique"
            )
        if self.observed_consumers_truncated != (
            self.observed_consumer_count > len(self.observed_consumers)
        ):
            raise SchemaValidationError(
                "observed consumer truncation marker is inconsistent"
            )

    def to_bytes(self) -> bytes:
        self.__post_init__()
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExperimentalFleetSnapshot":
        if type(payload) is not bytes:
            raise ExperimentalFleetProjectionError(
                "fleet snapshot must be exact bytes"
            )
        try:
            raw = json.loads(payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ExperimentalFleetProjectionError(
                "fleet snapshot is not canonical JSON"
            ) from exc
        if type(raw) is not dict or canonical_json_bytes(raw) != payload:
            raise ExperimentalFleetProjectionError(
                "fleet snapshot is not a canonical object"
            )
        try:
            parsed = cls.from_dict(raw)
        except (TypeError, ValueError, SchemaValidationError) as exc:
            raise ExperimentalFleetProjectionError(
                "fleet snapshot schema is invalid"
            ) from exc
        if type(parsed) is not cls:
            raise ExperimentalFleetProjectionError(
                "fleet snapshot parser returned another type"
            )
        return parsed


def _bounded_limit(value: object, label: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ExperimentalFleetProjectionError(f"{label} is outside its bound")
    return value


def _clock_value(clock_ns: Callable[[], int]) -> int:
    value = clock_ns()
    if type(value) is not int or not 0 <= value <= _MAX_SQLITE_INTEGER:
        raise ExperimentalFleetProjectionError(
            "fleet observer clock returned an invalid SQLite timestamp"
        )
    return value


def _milliseconds(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_SQLITE_INTEGER:
        raise ExperimentalFleetProjectionIntegrityError(
            f"broker {label} is not an exact timestamp"
        )
    return value // 1_000_000


def _optional_milliseconds(value: object, label: str) -> int | None:
    if value is None:
        return None
    return _milliseconds(value, label)


def _campaign_filter(
    campaign_digest: str | None,
) -> tuple[str, tuple[object, ...], str | None]:
    if campaign_digest is None:
        return "", (), None
    try:
        campaign = validate_digest(campaign_digest)
    except (TypeError, ValueError) as exc:
        raise ExperimentalFleetProjectionError(
            "campaign filter must be a canonical digest"
        ) from exc
    return " WHERE campaign_digest = ?", (campaign,), campaign


def _require_source_profile(connection: sqlite3.Connection) -> None:
    try:
        metadata = connection.execute(
            "SELECT schema_version, interface_version FROM broker_metadata "
            "WHERE singleton = 1"
        ).fetchone()
        columns = tuple(
            row[1] for row in connection.execute("PRAGMA table_info(broker_work)")
        )
    except sqlite3.DatabaseError as exc:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source does not have the broker schema"
        ) from exc
    if (
        metadata is None
        or type(metadata[0]) is not int
        or metadata[0] != EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION
        or type(metadata[1]) is not str
        or metadata[1] != EXPERIMENTAL_SQLITE_BROKER_INTERFACE
    ):
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source broker profile differs"
        )
    if not set(_LIFECYCLE_COLUMNS).issubset(columns):
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source lacks lifecycle columns"
        )


def _row_value(row: sqlite3.Row, name: str) -> Any:
    try:
        return row[name]
    except (IndexError, KeyError) as exc:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source lifecycle row is incomplete"
        ) from exc


def _work_observation(
    row: sqlite3.Row,
    *,
    observed_ns: int,
) -> ExperimentalFleetWorkObservation:
    sequence = _row_value(row, "sequence")
    status = _row_value(row, "status")
    generation = _row_value(row, "generation")
    delivery_count = _row_value(row, "delivery_count")
    max_deliveries = _row_value(row, "max_deliveries")
    consumer = _row_value(row, "lease_consumer_id")
    lease_expires_ns = _row_value(row, "lease_expires_ns")
    if type(sequence) is not int or sequence <= 0:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source sequence is invalid"
        )
    if type(status) is not str or status not in _STATUSES:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source status is invalid"
        )
    for value, label in (
        (generation, "generation"),
        (delivery_count, "delivery count"),
        (max_deliveries, "maximum deliveries"),
    ):
        if type(value) is not int:
            raise ExperimentalFleetProjectionIntegrityError(
                f"fleet source {label} is invalid"
            )
    if consumer is not None and (
        type(consumer) is not str or _CONSUMER_ID.fullmatch(consumer) is None
    ):
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source consumer identity is invalid"
        )
    lease_expired = (
        lease_expires_ns is not None
        and type(lease_expires_ns) is int
        and lease_expires_ns <= observed_ns
    )
    if lease_expires_ns is not None and type(lease_expires_ns) is not int:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source lease expiry is invalid"
        )
    try:
        return ExperimentalFleetWorkObservation(
            sequence=sequence,
            durable_status=status,
            generation=generation,
            delivery_count=delivery_count,
            max_deliveries=max_deliveries,
            lease_consumer_id=consumer,
            lease_expires_at_unix_ms=_optional_milliseconds(
                lease_expires_ns, "lease expiry"
            ),
            created_at_unix_ms=_milliseconds(
                _row_value(row, "created_ns"), "creation time"
            ),
            updated_at_unix_ms=_milliseconds(
                _row_value(row, "updated_ns"), "update time"
            ),
            completed_at_unix_ms=_optional_milliseconds(
                _row_value(row, "completed_ns"), "completion time"
            ),
            acknowledged_at_unix_ms=_optional_milliseconds(
                _row_value(row, "acknowledged_ns"), "acknowledgment time"
            ),
            lease_expired=lease_expired,
            expiry_transition_due=(status == "leased" and lease_expired),
        )
    except SchemaValidationError as exc:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source lifecycle row is inconsistent"
        ) from exc


def _aggregate_integer(row: sqlite3.Row, name: str) -> int:
    value = _row_value(row, name)
    if type(value) is not int or value < 0:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source aggregate is invalid"
        )
    return value


def _project_connection(
    connection: sqlite3.Connection,
    *,
    observation_source: str,
    clock_ns: Callable[[], int],
    campaign_digest: str | None,
    work_limit: int,
    consumer_limit: int,
) -> ExperimentalFleetSnapshot:
    _require_source_profile(connection)
    observed_ns = _clock_value(clock_ns)
    where_sql, parameters, selected_campaign = _campaign_filter(campaign_digest)
    lifecycle_columns = ", ".join(_LIFECYCLE_COLUMNS)
    try:
        count_row = connection.execute(
            "SELECT "
            "COUNT(*) AS total, "
            "COALESCE(SUM(status = 'pending'), 0) AS pending, "
            "COALESCE(SUM(status = 'leased'), 0) AS leased, "
            "COALESCE(SUM(status = 'completed'), 0) AS completed, "
            "COALESCE(SUM(status = 'acknowledged'), 0) AS acknowledged, "
            "COALESCE(SUM(status = 'dead_letter'), 0) AS dead_letter, "
            "COALESCE(SUM(lease_expires_ns IS NOT NULL "
            "AND lease_expires_ns <= ?), 0) AS lease_expired, "
            "COALESCE(SUM(status = 'leased' AND lease_expires_ns IS NOT NULL "
            "AND lease_expires_ns <= ?), 0) AS expiry_transition_due "
            "FROM broker_work" + where_sql,
            (observed_ns, observed_ns, *parameters),
        ).fetchone()
        if count_row is None:
            raise ExperimentalFleetProjectionIntegrityError(
                "fleet source did not return exact counts"
            )
        counts = ExperimentalFleetCounts(
            pending=_aggregate_integer(count_row, "pending"),
            leased=_aggregate_integer(count_row, "leased"),
            completed=_aggregate_integer(count_row, "completed"),
            acknowledged=_aggregate_integer(count_row, "acknowledged"),
            dead_letter=_aggregate_integer(count_row, "dead_letter"),
            lease_expired=_aggregate_integer(count_row, "lease_expired"),
            expiry_transition_due=_aggregate_integer(
                count_row, "expiry_transition_due"
            ),
            total=_aggregate_integer(count_row, "total"),
        )
        raw_work_rows = tuple(
            connection.execute(
                f"SELECT {lifecycle_columns} FROM broker_work"
                + where_sql
                + " ORDER BY sequence LIMIT ?",
                (*parameters, work_limit),
            )
        )
        work_rows = tuple(
            _work_observation(row, observed_ns=observed_ns)
            for row in raw_work_rows
        )
        consumer_count_row = connection.execute(
            "SELECT COUNT(DISTINCT lease_consumer_id) AS consumer_count "
            "FROM broker_work"
            + where_sql
            + (" AND" if where_sql else " WHERE")
            + " lease_consumer_id IS NOT NULL",
            parameters,
        ).fetchone()
        if consumer_count_row is None:
            raise ExperimentalFleetProjectionIntegrityError(
                "fleet source did not return an observed-consumer count"
            )
        observed_consumer_count = _aggregate_integer(
            consumer_count_row, "consumer_count"
        )
        consumer_rows = tuple(
            connection.execute(
                "SELECT lease_consumer_id AS consumer_id, "
                "COUNT(*) AS observed_work_count, "
                "COALESCE(SUM(status = 'leased'), 0) AS leased_work_count, "
                "COALESCE(SUM(status = 'completed'), 0) AS completed_work_count, "
                "COALESCE(SUM(status = 'acknowledged'), 0) "
                "AS acknowledged_work_count, "
                "COALESCE(SUM(lease_expires_ns <= ?), 0) "
                "AS lease_expired_work_count, "
                "COALESCE(SUM(status = 'leased' AND lease_expires_ns <= ?), 0) "
                "AS expiry_transition_due_work_count, "
                "MAX(updated_ns) AS latest_updated_ns FROM broker_work"
                + where_sql
                + (" AND" if where_sql else " WHERE")
                + " lease_consumer_id IS NOT NULL GROUP BY lease_consumer_id "
                "ORDER BY lease_consumer_id LIMIT ?",
                (observed_ns, observed_ns, *parameters, consumer_limit),
            )
        )
        observed_consumers: list[ExperimentalObservedConsumer] = []
        for row in consumer_rows:
            consumer_id = _row_value(row, "consumer_id")
            if type(consumer_id) is not str:
                raise ExperimentalFleetProjectionIntegrityError(
                    "fleet source observed consumer is invalid"
                )
            try:
                observed_consumers.append(
                    ExperimentalObservedConsumer(
                        consumer_id=consumer_id,
                        observed_work_count=_aggregate_integer(
                            row, "observed_work_count"
                        ),
                        leased_work_count=_aggregate_integer(
                            row, "leased_work_count"
                        ),
                        completed_work_count=_aggregate_integer(
                            row, "completed_work_count"
                        ),
                        acknowledged_work_count=_aggregate_integer(
                            row, "acknowledged_work_count"
                        ),
                        lease_expired_work_count=_aggregate_integer(
                            row, "lease_expired_work_count"
                        ),
                        expiry_transition_due_work_count=_aggregate_integer(
                            row, "expiry_transition_due_work_count"
                        ),
                        latest_update_at_unix_ms=_milliseconds(
                            _row_value(row, "latest_updated_ns"),
                            "observed consumer latest update",
                        ),
                    )
                )
            except SchemaValidationError as exc:
                raise ExperimentalFleetProjectionIntegrityError(
                    "fleet source observed-consumer aggregate is inconsistent"
                ) from exc
    except ExperimentalFleetProjectionError:
        raise
    except (sqlite3.DatabaseError, SchemaValidationError) as exc:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source could not form a lifecycle snapshot"
        ) from exc

    try:
        return ExperimentalFleetSnapshot(
            observation_source=observation_source,
            observed_at_unix_ms=observed_ns // 1_000_000,
            campaign_filtered=selected_campaign is not None,
            campaign_digest=selected_campaign,
            counts=counts,
            work_limit=work_limit,
            work_rows_truncated=counts.total > len(work_rows),
            work_rows=work_rows,
            observed_consumer_count=observed_consumer_count,
            consumer_limit=consumer_limit,
            observed_consumers_truncated=(
                observed_consumer_count > len(observed_consumers)
            ),
            observed_consumers=tuple(observed_consumers),
        )
    except SchemaValidationError as exc:
        raise ExperimentalFleetProjectionIntegrityError(
            "fleet source projection is internally inconsistent"
        ) from exc


def observe_experimental_broker_fleet(
    broker: ExperimentalSQLiteResearchBroker,
    *,
    campaign_digest: str | None = None,
    work_limit: int = DEFAULT_FLEET_WORK_LIMIT,
    consumer_limit: int = DEFAULT_FLEET_CONSUMER_LIMIT,
) -> ExperimentalFleetSnapshot:
    """Observe one broker-owned read snapshot without applying lease expiry."""

    if type(broker) is not ExperimentalSQLiteResearchBroker:
        raise TypeError("fleet observation requires an exact experimental broker")
    bounded_work = _bounded_limit(work_limit, "work_limit", MAX_FLEET_WORK_LIMIT)
    bounded_consumers = _bounded_limit(
        consumer_limit,
        "consumer_limit",
        MAX_FLEET_CONSUMER_LIMIT,
    )
    # This private sibling deliberately uses the broker's read-only transaction
    # seam and injected clock.  It never calls state/counts/claim, all of which
    # may perform the broker's durable expiry transition.
    with broker._read_transaction() as connection:
        return _project_connection(
            connection,
            observation_source="in_process",
            clock_ns=broker._clock_ns,
            campaign_digest=campaign_digest,
            work_limit=bounded_work,
            consumer_limit=bounded_consumers,
        )


class ExperimentalSQLiteFleetObserver:
    """Open an independent SQLite ``mode=ro`` snapshot for fleet observation."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if not callable(clock_ns):
            raise TypeError("fleet observer clock must be callable")
        if (
            type(busy_timeout_ms) is not int
            or not 0 <= busy_timeout_ms <= 300_000
        ):
            raise ExperimentalFleetProjectionError(
                "busy_timeout_ms is outside its bound"
            )
        self._database_path = Path(database_path)
        self._clock_ns = clock_ns
        self._busy_timeout_ms = busy_timeout_ms

    def observe(
        self,
        *,
        campaign_digest: str | None = None,
        work_limit: int = DEFAULT_FLEET_WORK_LIMIT,
        consumer_limit: int = DEFAULT_FLEET_CONSUMER_LIMIT,
    ) -> ExperimentalFleetSnapshot:
        """Capture one independent read-only transaction and then close it."""

        bounded_work = _bounded_limit(
            work_limit, "work_limit", MAX_FLEET_WORK_LIMIT
        )
        bounded_consumers = _bounded_limit(
            consumer_limit,
            "consumer_limit",
            MAX_FLEET_CONSUMER_LIMIT,
        )
        try:
            uri = self._database_path.resolve(strict=True).as_uri() + "?mode=ro"
            connection = sqlite3.connect(
                uri,
                uri=True,
                isolation_level=None,
                timeout=self._busy_timeout_ms / 1000,
            )
        except (OSError, sqlite3.Error) as exc:
            raise ExperimentalFleetProjectionError(
                "fleet observer could not open its SQLite source read-only"
            ) from exc
        try:
            connection.row_factory = sqlite3.Row
            connection.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
            connection.execute("PRAGMA query_only = ON")
            query_only = connection.execute("PRAGMA query_only").fetchone()
            if query_only is None or query_only[0] != 1:
                raise ExperimentalFleetProjectionError(
                    "fleet observer could not enforce SQLite query-only mode"
                )
            connection.execute("BEGIN")
            snapshot = _project_connection(
                connection,
                observation_source="sqlite_read_only",
                clock_ns=self._clock_ns,
                campaign_digest=campaign_digest,
                work_limit=bounded_work,
                consumer_limit=bounded_consumers,
            )
            connection.rollback()
            return snapshot
        except ExperimentalFleetProjectionError:
            if connection.in_transaction:
                connection.rollback()
            raise
        except sqlite3.DatabaseError as exc:
            if connection.in_transaction:
                connection.rollback()
            raise ExperimentalFleetProjectionIntegrityError(
                "fleet observer SQLite read failed"
            ) from exc
        finally:
            connection.close()


__all__ = [
    "DEFAULT_FLEET_CONSUMER_LIMIT",
    "DEFAULT_FLEET_WORK_LIMIT",
    "EXPERIMENTAL_FLEET_SNAPSHOT_TYPE",
    "MAX_FLEET_CONSUMER_LIMIT",
    "MAX_FLEET_WORK_LIMIT",
    "ExperimentalFleetCounts",
    "ExperimentalFleetProjectionError",
    "ExperimentalFleetProjectionIntegrityError",
    "ExperimentalFleetSnapshot",
    "ExperimentalFleetWorkObservation",
    "ExperimentalObservedConsumer",
    "ExperimentalSQLiteFleetObserver",
    "observe_experimental_broker_fleet",
]
