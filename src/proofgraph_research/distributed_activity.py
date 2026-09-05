"""Authenticated, authority-inert activity aggregation for remote workers.

The distributed broker and research journal are deliberately not used as an
activity log.  Workers may instead publish their existing bounded
``ResearchRuntimeActivityRecord`` through the authenticated coordinator
transport.  The coordinator validates that report against the exact lease and
then stores it here as disposable operator telemetry.

This store is replace-only per lease generation and worker consumer.  It is
not an event source, cannot affect delivery lifecycle, and is excluded from
campaign replay, closure, certification, and canonical identities.  Losing or
deleting it only removes live UI detail.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
import re
import sqlite3
import time
from typing import Protocol, runtime_checkable

from proofgraph.canonical import SCHEMA_VERSION, SchemaValidationError, validate_digest
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from .observer import RESEARCH_OBSERVATION_AUTHORITY
from .runtime_activity import (
    DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
    MAX_RUNTIME_ACTIVITY_STALE_AFTER_MS,
    ResearchRuntimeActivityError,
    ResearchRuntimeActivityRecord,
)


EXPERIMENTAL_DISTRIBUTED_ACTIVITY_INTERFACE = (
    "proofgraph.research.distributed-activity-store/1"
)
EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SCHEMA_VERSION = 1
EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SNAPSHOT_TYPE = (
    "ExperimentalDistributedActivitySnapshot@1"
)
DEFAULT_DISTRIBUTED_ACTIVITY_LIMIT = 200
MAX_DISTRIBUTED_ACTIVITY_LIMIT = 1_000
MAX_DISTRIBUTED_ACTIVITY_ROWS = 4_096

_MAX_SQLITE_INTEGER = (1 << 63) - 1
_IDENTITY = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")


class DistributedActivityError(ValueError):
    """A distributed activity report, store, or observation is invalid."""


class DistributedActivityConflict(DistributedActivityError):
    """One sequence number was reused for different activity bytes."""


class DistributedActivityIntegrityError(DistributedActivityError):
    """The disposable activity database does not match its strict schema."""


@runtime_checkable
class DistributedActivityRecorder(Protocol):
    """Narrow injected sink used by the authenticated HTTP service."""

    def record(
        self,
        *,
        principal_id: str,
        consumer_id: str,
        work_digest: str,
        generation: int,
        activity: ResearchRuntimeActivityRecord,
    ) -> str:
        ...


def _nonnegative(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{label} must be a nonnegative integer")
    return value


def _positive(value: object, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise SchemaValidationError(f"{label} must be a positive integer")
    return value


def _identity(value: object, label: str) -> str:
    if type(value) is not str or _IDENTITY.fullmatch(value) is None:
        raise DistributedActivityError(f"{label} is not a bounded identity")
    return value


def _clock_value(clock_ns: Callable[[], int]) -> int:
    value = clock_ns()
    if type(value) is not int or not 0 <= value <= _MAX_SQLITE_INTEGER:
        raise DistributedActivityError("activity clock returned an invalid timestamp")
    return value


def _bounded_limit(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_DISTRIBUTED_ACTIVITY_LIMIT:
        raise DistributedActivityError("distributed activity limit is outside its bound")
    return value


def _stale_after(value: object) -> int:
    if (
        type(value) is not int
        or not 1 <= value <= MAX_RUNTIME_ACTIVITY_STALE_AFTER_MS
    ):
        raise DistributedActivityError("activity stale threshold is outside its bound")
    return value


def _authority_constants(
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if authority != RESEARCH_OBSERVATION_AUTHORITY or authority_effect != NO_AUTHORITY:
        raise SchemaValidationError("distributed activity authority constants changed")
    if closure_created is not False or authoritative_status_created is not False:
        raise SchemaValidationError("distributed activity cannot create authority")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedActivityObservation(StrictModel):
    """One coordinator-observed heartbeat for one exact lease generation."""

    schema_version: int = SCHEMA_VERSION
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    principal_id: str
    consumer_id: str
    campaign_digest: str
    work_digest: str
    generation: int
    action_digest: str
    node_envelope_digest: str
    state: str
    reason: str
    received_at_unix_ms: int
    age_ms: int
    sequence: int
    phase: str
    elapsed_ms: int
    event_count: int
    tool_calls: int
    network_requests: int
    stdout_bytes: int
    stderr_bytes: int
    active_tool_types: tuple[str, ...]
    last_event_type: str | None = None
    last_item_type: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _authority_constants(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        _identity(self.principal_id, "activity principal")
        _identity(self.consumer_id, "activity consumer")
        for value in (
            self.campaign_digest,
            self.work_digest,
            self.action_digest,
            self.node_envelope_digest,
        ):
            validate_digest(value)
        _positive(self.generation, "activity generation")
        if self.state not in {"active", "finishing", "stale"}:
            raise SchemaValidationError("distributed activity state is unsupported")
        if self.reason not in {
            "worker_heartbeat_fresh",
            "worker_finished_before_import",
            "worker_heartbeat_expired",
        }:
            raise SchemaValidationError("distributed activity reason is unsupported")
        expected_reason = {
            "active": "worker_heartbeat_fresh",
            "finishing": "worker_finished_before_import",
            "stale": "worker_heartbeat_expired",
        }[self.state]
        if self.reason != expected_reason:
            raise SchemaValidationError("distributed activity state and reason differ")
        for name in (
            "received_at_unix_ms",
            "age_ms",
            "sequence",
            "elapsed_ms",
            "event_count",
            "tool_calls",
            "network_requests",
            "stdout_bytes",
            "stderr_bytes",
        ):
            _nonnegative(getattr(self, name), f"distributed activity {name}")
        # Reconstructing the local record is the narrowest way to keep this
        # projection aligned with the already-reviewed progress vocabulary.
        try:
            ResearchRuntimeActivityRecord(
                campaign_digest=self.campaign_digest,
                action_digest=self.action_digest,
                node_envelope_digest=self.node_envelope_digest,
                phase=self.phase,
                sequence=self.sequence,
                started_at_unix_ms=0,
                updated_at_unix_ms=0,
                elapsed_ms=self.elapsed_ms,
                event_count=self.event_count,
                tool_calls=self.tool_calls,
                network_requests=self.network_requests,
                stdout_bytes=self.stdout_bytes,
                stderr_bytes=self.stderr_bytes,
                active_tool_types=self.active_tool_types,
                last_event_type=self.last_event_type,
                last_item_type=self.last_item_type,
            )
        except (SchemaValidationError, ResearchRuntimeActivityError) as exc:
            raise SchemaValidationError(
                "distributed activity progress fields are invalid"
            ) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedActivityCounts(StrictModel):
    schema_version: int = SCHEMA_VERSION
    active: int
    finishing: int
    stale: int
    total: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in ("active", "finishing", "stale", "total"):
            _nonnegative(getattr(self, name), f"distributed activity count {name}")
        if self.total != self.active + self.finishing + self.stale:
            raise SchemaValidationError("distributed activity counts do not balance")


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedActivitySnapshot(StrictModel):
    """Bounded read projection consumed by the operator UI."""

    schema_version: int = SCHEMA_VERSION
    type: str = EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SNAPSHOT_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    campaign_digest: str
    observed_at_unix_ms: int
    stale_after_ms: int
    counts: DistributedActivityCounts
    activity_limit: int
    activity_rows_truncated: bool
    activity_rows: tuple[DistributedActivityObservation, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SNAPSHOT_TYPE:
            raise SchemaValidationError("distributed activity snapshot type changed")
        _authority_constants(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        validate_digest(self.campaign_digest)
        _nonnegative(self.observed_at_unix_ms, "activity observation time")
        _stale_after(self.stale_after_ms)
        _bounded_limit(self.activity_limit)
        if type(self.activity_rows_truncated) is not bool:
            raise SchemaValidationError("activity truncation marker is not boolean")
        if len(self.activity_rows) > self.activity_limit:
            raise SchemaValidationError("distributed activity rows exceed their bound")
        keys = tuple(
            (row.principal_id, row.consumer_id, row.work_digest, row.generation)
            for row in self.activity_rows
        )
        if len(keys) != len(set(keys)):
            raise SchemaValidationError("distributed activity rows are not unique")
        if any(row.campaign_digest != self.campaign_digest for row in self.activity_rows):
            raise SchemaValidationError("activity snapshot contains another campaign")
        if self.activity_rows_truncated != (self.counts.total > len(self.activity_rows)):
            raise SchemaValidationError("activity truncation marker is inconsistent")


class ExperimentalDistributedActivityStore:
    """Coordinator-owned SQLite sink with monotone replace-only reports."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if not callable(clock_ns):
            raise TypeError("distributed activity clock must be callable")
        if type(busy_timeout_ms) is not int or not 0 <= busy_timeout_ms <= 300_000:
            raise DistributedActivityError("activity busy timeout is outside its bound")
        self.database_path = Path(database_path)
        self._clock_ns = clock_ns
        self._busy_timeout_ms = busy_timeout_ms
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.database_path,
            isolation_level=None,
            timeout=self._busy_timeout_ms / 1000,
        )
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA journal_mode = WAL")
        return connection

    def _initialize(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS activity_metadata ("
                "singleton INTEGER PRIMARY KEY CHECK (singleton = 1), "
                "schema_version INTEGER NOT NULL, interface_version TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS activity_reports ("
                "principal_id TEXT NOT NULL, consumer_id TEXT NOT NULL, "
                "campaign_digest TEXT NOT NULL, work_digest TEXT NOT NULL, "
                "generation INTEGER NOT NULL CHECK (generation > 0), "
                "sequence INTEGER NOT NULL CHECK (sequence >= 0), "
                "received_ns INTEGER NOT NULL CHECK (received_ns >= 0), "
                "record_bytes BLOB NOT NULL, "
                "PRIMARY KEY (principal_id, consumer_id, work_digest, generation))"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS activity_campaign_received "
                "ON activity_reports(campaign_digest, received_ns DESC)"
            )
            metadata = connection.execute(
                "SELECT schema_version, interface_version FROM activity_metadata "
                "WHERE singleton = 1"
            ).fetchone()
            if metadata is None:
                connection.execute(
                    "INSERT INTO activity_metadata "
                    "(singleton, schema_version, interface_version) VALUES (1, ?, ?)",
                    (
                        EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SCHEMA_VERSION,
                        EXPERIMENTAL_DISTRIBUTED_ACTIVITY_INTERFACE,
                    ),
                )
            elif (
                metadata["schema_version"]
                != EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SCHEMA_VERSION
                or metadata["interface_version"]
                != EXPERIMENTAL_DISTRIBUTED_ACTIVITY_INTERFACE
            ):
                raise DistributedActivityIntegrityError(
                    "distributed activity store profile differs"
                )
            connection.commit()
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def record(
        self,
        *,
        principal_id: str,
        consumer_id: str,
        work_digest: str,
        generation: int,
        activity: ResearchRuntimeActivityRecord,
    ) -> str:
        """Store a validated report, returning recorded/duplicate/outdated."""

        principal = _identity(principal_id, "activity principal")
        consumer = _identity(consumer_id, "activity consumer")
        work = validate_digest(work_digest)
        _positive(generation, "activity generation")
        if type(activity) is not ResearchRuntimeActivityRecord:
            raise DistributedActivityError("activity report has the wrong type")
        activity.__post_init__()
        payload = activity.to_bytes()
        received_ns = _clock_value(self._clock_ns)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT sequence, record_bytes FROM activity_reports "
                "WHERE principal_id = ? AND consumer_id = ? AND work_digest = ? "
                "AND generation = ?",
                (principal, consumer, work, generation),
            ).fetchone()
            if current is not None:
                sequence = current["sequence"]
                current_payload = current["record_bytes"]
                if type(sequence) is not int or type(current_payload) is not bytes:
                    raise DistributedActivityIntegrityError(
                        "stored distributed activity row is malformed"
                    )
                if activity.sequence < sequence:
                    connection.rollback()
                    return "outdated"
                if activity.sequence == sequence and current_payload != payload:
                    raise DistributedActivityConflict(
                        "activity sequence was reused for different progress"
                    )
                connection.execute(
                    "UPDATE activity_reports SET received_ns = ?, record_bytes = ? "
                    "WHERE principal_id = ? AND consumer_id = ? AND work_digest = ? "
                    "AND generation = ?",
                    (received_ns, payload, principal, consumer, work, generation),
                )
                status = "duplicate" if activity.sequence == sequence else "recorded"
            else:
                count = connection.execute(
                    "SELECT COUNT(*) AS total FROM activity_reports"
                ).fetchone()
                if count is None or type(count["total"]) is not int:
                    raise DistributedActivityIntegrityError(
                        "activity store row count is malformed"
                    )
                if count["total"] >= MAX_DISTRIBUTED_ACTIVITY_ROWS:
                    raise DistributedActivityError("distributed activity store is full")
                connection.execute(
                    "INSERT INTO activity_reports "
                    "(principal_id, consumer_id, campaign_digest, work_digest, "
                    "generation, sequence, received_ns, record_bytes) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        principal,
                        consumer,
                        activity.campaign_digest,
                        work,
                        generation,
                        activity.sequence,
                        received_ns,
                        payload,
                    ),
                )
                status = "recorded"
            if status == "recorded":
                connection.execute(
                    "UPDATE activity_reports SET sequence = ? "
                    "WHERE principal_id = ? AND consumer_id = ? AND work_digest = ? "
                    "AND generation = ?",
                    (activity.sequence, principal, consumer, work, generation),
                )
            connection.commit()
            return status
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def observe(
        self,
        *,
        campaign_digest: str,
        activity_limit: int = DEFAULT_DISTRIBUTED_ACTIVITY_LIMIT,
        stale_after_ms: int = DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
    ) -> DistributedActivitySnapshot:
        return _observe_path(
            self.database_path,
            campaign_digest=campaign_digest,
            activity_limit=activity_limit,
            stale_after_ms=stale_after_ms,
            clock_ns=self._clock_ns,
            busy_timeout_ms=self._busy_timeout_ms,
        )


class ExperimentalSQLiteDistributedActivityObserver:
    """Independent read-only observer for a coordinator activity database."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        busy_timeout_ms: int = 5_000,
    ) -> None:
        if not callable(clock_ns):
            raise TypeError("distributed activity observer clock must be callable")
        if type(busy_timeout_ms) is not int or not 0 <= busy_timeout_ms <= 300_000:
            raise DistributedActivityError("activity busy timeout is outside its bound")
        self.database_path = Path(database_path)
        self._clock_ns = clock_ns
        self._busy_timeout_ms = busy_timeout_ms

    def observe(
        self,
        *,
        campaign_digest: str,
        activity_limit: int = DEFAULT_DISTRIBUTED_ACTIVITY_LIMIT,
        stale_after_ms: int = DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
    ) -> DistributedActivitySnapshot:
        return _observe_path(
            self.database_path,
            campaign_digest=campaign_digest,
            activity_limit=activity_limit,
            stale_after_ms=stale_after_ms,
            clock_ns=self._clock_ns,
            busy_timeout_ms=self._busy_timeout_ms,
        )


def _observe_path(
    path: Path,
    *,
    campaign_digest: str,
    activity_limit: int,
    stale_after_ms: int,
    clock_ns: Callable[[], int],
    busy_timeout_ms: int,
) -> DistributedActivitySnapshot:
    campaign = validate_digest(campaign_digest)
    limit = _bounded_limit(activity_limit)
    stale_threshold = _stale_after(stale_after_ms)
    observed_ns = _clock_value(clock_ns)
    try:
        uri = path.resolve(strict=True).as_uri() + "?mode=ro"
        connection = sqlite3.connect(
            uri,
            uri=True,
            isolation_level=None,
            timeout=busy_timeout_ms / 1000,
        )
    except (OSError, sqlite3.Error) as exc:
        raise DistributedActivityError(
            "distributed activity observer could not open its source"
        ) from exc
    try:
        connection.row_factory = sqlite3.Row
        connection.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
        connection.execute("PRAGMA query_only = ON")
        connection.execute("BEGIN")
        metadata = connection.execute(
            "SELECT schema_version, interface_version FROM activity_metadata "
            "WHERE singleton = 1"
        ).fetchone()
        if (
            metadata is None
            or metadata["schema_version"]
            != EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SCHEMA_VERSION
            or metadata["interface_version"]
            != EXPERIMENTAL_DISTRIBUTED_ACTIVITY_INTERFACE
        ):
            raise DistributedActivityIntegrityError(
                "distributed activity source profile differs"
            )
        count_row = connection.execute(
            "SELECT COUNT(*) AS total FROM activity_reports "
            "WHERE campaign_digest = ?",
            (campaign,),
        ).fetchone()
        if count_row is None or type(count_row["total"]) is not int:
            raise DistributedActivityIntegrityError(
                "distributed activity source count is malformed"
            )
        if not 0 <= count_row["total"] <= MAX_DISTRIBUTED_ACTIVITY_ROWS:
            raise DistributedActivityIntegrityError(
                "distributed activity source exceeds its row bound"
            )
        raw_rows = tuple(
            connection.execute(
                "SELECT principal_id, consumer_id, campaign_digest, work_digest, "
                "generation, sequence, received_ns, record_bytes "
                "FROM activity_reports WHERE campaign_digest = ? "
                "ORDER BY received_ns DESC, generation DESC, principal_id, "
                "consumer_id, work_digest",
                (campaign,),
            )
        )
        historical_observations = tuple(
            _observation(row, observed_ns=observed_ns, stale_after_ms=stale_threshold)
            for row in raw_rows
        )
        # Retain historical lease generations in the disposable store, but
        # project only the newest report for each worker process identity.
        # Otherwise a redelivery looks like two simultaneous workers and an old
        # stale generation can overwrite a newer live generation in the UI.
        newest: dict[tuple[str, str], DistributedActivityObservation] = {}
        for observation in historical_observations:
            key = (observation.principal_id, observation.consumer_id)
            if key not in newest:
                newest[key] = observation
        all_observations = tuple(newest.values())
        observations = all_observations[:limit]
        counts = DistributedActivityCounts(
            active=sum(item.state == "active" for item in all_observations),
            finishing=sum(item.state == "finishing" for item in all_observations),
            stale=sum(item.state == "stale" for item in all_observations),
            total=len(all_observations),
        )
        snapshot = DistributedActivitySnapshot(
            campaign_digest=campaign,
            observed_at_unix_ms=observed_ns // 1_000_000,
            stale_after_ms=stale_threshold,
            counts=counts,
            activity_limit=limit,
            activity_rows_truncated=len(all_observations) > len(observations),
            activity_rows=observations,
        )
        connection.rollback()
        return snapshot
    except DistributedActivityError:
        if connection.in_transaction:
            connection.rollback()
        raise
    except (sqlite3.DatabaseError, SchemaValidationError, ResearchRuntimeActivityError) as exc:
        if connection.in_transaction:
            connection.rollback()
        raise DistributedActivityIntegrityError(
            "distributed activity source is malformed"
        ) from exc
    finally:
        connection.close()


def _observation(
    row: sqlite3.Row,
    *,
    observed_ns: int,
    stale_after_ms: int,
) -> DistributedActivityObservation:
    try:
        principal = _identity(row["principal_id"], "activity principal")
        consumer = _identity(row["consumer_id"], "activity consumer")
        work_digest = validate_digest(row["work_digest"])
        generation = _positive(row["generation"], "activity generation")
        received_ns = row["received_ns"]
        if type(received_ns) is not int or not 0 <= received_ns <= _MAX_SQLITE_INTEGER:
            raise DistributedActivityIntegrityError(
                "activity received timestamp is malformed"
            )
        payload = row["record_bytes"]
        if type(payload) is not bytes:
            raise DistributedActivityIntegrityError("activity payload is malformed")
        activity = ResearchRuntimeActivityRecord.from_bytes(payload)
        if row["campaign_digest"] != activity.campaign_digest:
            raise DistributedActivityIntegrityError(
                "activity row and payload campaign differ"
            )
        if row["sequence"] != activity.sequence:
            raise DistributedActivityIntegrityError(
                "activity row and payload sequence differ"
            )
        age_ms = max(0, (observed_ns - received_ns) // 1_000_000)
        if age_ms > stale_after_ms:
            state = "stale"
            reason = "worker_heartbeat_expired"
        elif activity.phase == "finished":
            state = "finishing"
            reason = "worker_finished_before_import"
        else:
            state = "active"
            reason = "worker_heartbeat_fresh"
        return DistributedActivityObservation(
            principal_id=principal,
            consumer_id=consumer,
            campaign_digest=activity.campaign_digest,
            work_digest=work_digest,
            generation=generation,
            action_digest=activity.action_digest,
            node_envelope_digest=activity.node_envelope_digest,
            state=state,
            reason=reason,
            received_at_unix_ms=received_ns // 1_000_000,
            age_ms=age_ms,
            sequence=activity.sequence,
            phase=activity.phase,
            elapsed_ms=activity.elapsed_ms,
            event_count=activity.event_count,
            tool_calls=activity.tool_calls,
            network_requests=activity.network_requests,
            stdout_bytes=activity.stdout_bytes,
            stderr_bytes=activity.stderr_bytes,
            active_tool_types=activity.active_tool_types,
            last_event_type=activity.last_event_type,
            last_item_type=activity.last_item_type,
        )
    except (IndexError, KeyError, TypeError, ValueError, SchemaValidationError) as exc:
        raise DistributedActivityIntegrityError(
            "distributed activity row is malformed"
        ) from exc


__all__ = [
    "DEFAULT_DISTRIBUTED_ACTIVITY_LIMIT",
    "EXPERIMENTAL_DISTRIBUTED_ACTIVITY_INTERFACE",
    "EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SCHEMA_VERSION",
    "EXPERIMENTAL_DISTRIBUTED_ACTIVITY_SNAPSHOT_TYPE",
    "MAX_DISTRIBUTED_ACTIVITY_LIMIT",
    "MAX_DISTRIBUTED_ACTIVITY_ROWS",
    "DistributedActivityConflict",
    "DistributedActivityCounts",
    "DistributedActivityError",
    "DistributedActivityIntegrityError",
    "DistributedActivityObservation",
    "DistributedActivityRecorder",
    "DistributedActivitySnapshot",
    "ExperimentalDistributedActivityStore",
    "ExperimentalSQLiteDistributedActivityObserver",
]
