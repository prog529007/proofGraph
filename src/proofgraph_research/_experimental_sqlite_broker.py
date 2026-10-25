"""Experimental durable broker for authority-inert research work.

This module is intentionally private and is not exported from
``proofgraph_research``.  It rehearses the first distributed topology with one
state-writing coordinator and remote, authority-inert worker/checker
execution.  The broker never receives or opens a research journal.

SQLite is the durable arbitration point.  CAS blobs remain immutable: work
inputs are read from the ordinary namespace and worker outputs are written to
and revalidated from quarantine.  Completing broker work never promotes an
output or gives it mathematical authority; only the coordinator can do that.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, replace
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import ClassVar, Iterator

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.research import (
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchSubmission,
)
from proofgraph.storage import ContentAddressedStore, StorageError

from .distributed_backends import (
    ActiveCampaignPriorities,
    require_active_campaign_priorities,
)
from .distributed_contract import ResearchWorkCompletion, ResearchWorkOrder
from .distributed_control_sqlite_schema import (
    DURABLE_CONTROL_REGISTRY_INTERFACE,
    DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION,
    DURABLE_CONTROL_SCHEMA_OBJECT_NAMES,
)
from .distributed_static import DISTRIBUTED_PRINCIPAL_PATTERN
from .models import (
    MAX_CAMPAIGN_STEPS,
    CheckedResearchAttempt,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchCheckResult,
)


EXPERIMENTAL_SQLITE_BROKER_INTERFACE = (
    "proofgraph.research.experimental-sqlite-broker/1"
)
EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION = 1
DEFAULT_LEASE_DURATION_NS = 60 * 1_000_000_000
DEFAULT_MAX_DELIVERIES = 3

_MAX_SQLITE_INTEGER = (1 << 63) - 1
_CONSUMER_ID = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
_PRINCIPAL_ID = re.compile(DISTRIBUTED_PRINCIPAL_PATTERN)
_LEASE_TOKEN = re.compile(r"\A[0-9a-f]{32,128}\Z")
_STATES = ("pending", "leased", "completed", "acknowledged", "dead_letter")


class ExperimentalBrokerError(ValueError):
    """An operation violates the experimental durable-broker contract."""


class ExperimentalBrokerConflict(ExperimentalBrokerError):
    """An immutable broker identity was reused for different material."""


class ExperimentalBrokerLeaseLost(ExperimentalBrokerError):
    """A lease expired, was redelivered, or has another generation/token."""


class ExperimentalBrokerIntegrityError(ExperimentalBrokerError):
    """Durable broker state or referenced CAS bytes failed validation."""


class ExperimentalBrokerAdmissionDenied(ExperimentalBrokerError):
    """The durable control registry denied a new lease to this principal."""


class ExperimentalBrokerControlMismatch(ExperimentalBrokerIntegrityError):
    """Broker and durable control registry are not in one coordinator epoch."""


def _canonical_digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ExperimentalBrokerError(f"{label} must be a canonical digest") from exc


def _consumer_id(value: object) -> str:
    if type(value) is not str or _CONSUMER_ID.fullmatch(value) is None:
        raise ExperimentalBrokerError("consumer_id is not a bounded broker label")
    return value


def _principal_id(value: object) -> str:
    if type(value) is not str or _PRINCIPAL_ID.fullmatch(value) is None:
        raise ExperimentalBrokerError("principal_id is not a bounded identity")
    return value


def _bounded_positive(value: object, label: str) -> int:
    if type(value) is not int or not 1 <= value <= _MAX_SQLITE_INTEGER:
        raise ExperimentalBrokerError(f"{label} must be a positive SQLite integer")
    return value


def _decode_lease_token(value: object) -> bytes:
    if type(value) is not str or _LEASE_TOKEN.fullmatch(value) is None:
        raise ExperimentalBrokerLeaseLost("lease token is malformed")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:  # The expression above is stricter; keep fail-closed.
        raise ExperimentalBrokerLeaseLost("lease token is malformed") from exc


def _decode_canonical_json(payload: object, label: str) -> object:
    if type(payload) is not bytes:
        raise ExperimentalBrokerIntegrityError(f"{label} is not exact bytes")
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ExperimentalBrokerIntegrityError(
            f"{label} is not canonical JSON"
        ) from exc
    if canonical_json_bytes(decoded) != payload:
        raise ExperimentalBrokerIntegrityError(
            f"{label} is not canonically encoded"
        )
    return decoded


def _strict_bytes(record: ResearchActionBinding | ResearchCheckResult) -> bytes:
    record.__post_init__()
    record.require_valid_digest()
    return canonical_json_bytes(record.to_dict())


def _random_token() -> bytes:
    return secrets.token_bytes(32)


@dataclass(frozen=True, slots=True)
class ExperimentalResearchLeaseReference:
    """Authenticated immutable lease metadata, without research payload bytes.

    Heartbeats and advisory traffic only need the durable credential and route.
    Reading every certificate again while renewing a lease makes renewal time
    grow with the research corpus and can itself cause healthy work to expire.
    """

    consumer_id: str
    generation: int
    lease_token: str
    lease_expires_ns: int
    work: ResearchWorkOrder
    action: ProposedResearchAction

    def __post_init__(self) -> None:
        _consumer_id(self.consumer_id)
        _bounded_positive(self.generation, "lease generation")
        _decode_lease_token(self.lease_token)
        _bounded_positive(self.lease_expires_ns, "lease expiry")
        if type(self.work) is not ResearchWorkOrder:
            raise ExperimentalBrokerError("lease work has wrong type")
        if type(self.action) is not ProposedResearchAction:
            raise ExperimentalBrokerError("lease action has wrong type")
        self.work.require_for_action(self.action)


@dataclass(frozen=True, slots=True)
class ExperimentalResearchLease(ExperimentalResearchLeaseReference):
    """Opaque lease capability plus the exact immutable worker request."""

    input_blobs: tuple[tuple[str, bytes], ...]

    def __post_init__(self) -> None:
        ExperimentalResearchLeaseReference.__post_init__(self)
        if type(self.input_blobs) is not tuple:
            raise ExperimentalBrokerError("lease inputs must be an exact tuple")
        actual: list[str] = []
        for item in self.input_blobs:
            if type(item) is not tuple or len(item) != 2:
                raise ExperimentalBrokerError(
                    "lease input must be an exact digest/bytes pair"
                )
            digest_value, payload = item
            canonical = _canonical_digest(digest_value, "lease input digest")
            if type(payload) is not bytes or sha256_digest(payload) != canonical:
                raise ExperimentalBrokerIntegrityError(
                    "lease input bytes differ from their digest"
                )
            actual.append(canonical)
        if tuple(actual) != self.work.input_blob_digests:
            raise ExperimentalBrokerIntegrityError(
                "lease inputs differ from the work order"
            )

    def resolved_inputs(self) -> dict[str, bytes]:
        return dict(self.input_blobs)


@dataclass(frozen=True, slots=True)
class ExperimentalBrokerResult:
    """Strictly reconstructed authority-inert completion material."""

    work: ResearchWorkOrder
    completion: ResearchWorkCompletion
    attempt: CheckedResearchAttempt

    def __post_init__(self) -> None:
        if type(self.work) is not ResearchWorkOrder:
            raise ExperimentalBrokerIntegrityError("broker result work has wrong type")
        if type(self.completion) is not ResearchWorkCompletion:
            raise ExperimentalBrokerIntegrityError(
                "broker result completion has wrong type"
            )
        if type(self.attempt) is not CheckedResearchAttempt:
            raise ExperimentalBrokerIntegrityError(
                "broker result attempt has wrong type"
            )
        self.completion.require_for(self.work, self.attempt)


@dataclass(frozen=True, slots=True, kw_only=True)
class ExperimentalBrokerWorkState:
    work_digest: str
    campaign_digest: str
    decision_digest: str
    status: str
    generation: int
    delivery_count: int
    max_deliveries: int
    lease_consumer_id: str | None
    lease_expires_ns: int | None
    completion_digest: str | None
    dead_letter_reason: str | None


@dataclass(frozen=True, slots=True, kw_only=True)
class ExperimentalBrokerCounts:
    pending: int
    leased: int
    completed: int
    acknowledged: int
    dead_letter: int

    @property
    def total(self) -> int:
        return (
            self.pending
            + self.leased
            + self.completed
            + self.acknowledged
            + self.dead_letter
        )


_SCHEMA = """
CREATE TABLE broker_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    interface_version TEXT NOT NULL
);

CREATE TABLE broker_work (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    work_digest TEXT NOT NULL UNIQUE,
    campaign_digest TEXT NOT NULL,
    decision_digest TEXT NOT NULL,
    work_payload BLOB NOT NULL,
    binding_payload BLOB NOT NULL,
    envelope_payload BLOB NOT NULL,
    worker_identity_digest TEXT NOT NULL,
    checker_identity_digest TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('pending', 'leased', 'completed', 'acknowledged', 'dead_letter')
    ),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    delivery_count INTEGER NOT NULL DEFAULT 0 CHECK (delivery_count >= 0),
    max_deliveries INTEGER NOT NULL CHECK (max_deliveries > 0),
    lease_consumer_id TEXT,
    lease_token_hash TEXT,
    lease_expires_ns INTEGER,
    completion_digest TEXT,
    completion_payload BLOB,
    submission_payload BLOB,
    telemetry_payload BLOB,
    check_result_payload BLOB,
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL,
    completed_ns INTEGER,
    acknowledged_ns INTEGER,
    dead_letter_reason TEXT,
    UNIQUE (campaign_digest, decision_digest)
);

CREATE INDEX broker_work_route
ON broker_work(status, worker_identity_digest, checker_identity_digest, work_digest);
"""


def _normalized_schema_sql(value: str) -> str:
    return " ".join(value.split())


_EXPECTED_SCHEMA_OBJECTS: dict[str, tuple[str, str]] = {}
for _schema_statement in _SCHEMA.split(";"):
    _schema_statement = _schema_statement.strip()
    if not _schema_statement:
        continue
    _schema_match = re.match(
        r"\ACREATE\s+(TABLE|INDEX)\s+([a-z_][a-z0-9_]*)\b",
        _schema_statement,
        flags=re.IGNORECASE,
    )
    if _schema_match is None:  # pragma: no cover - fixed module-owned schema
        raise RuntimeError("experimental broker schema statement is unrecognized")
    _schema_kind, _schema_name = _schema_match.groups()
    _EXPECTED_SCHEMA_OBJECTS[_schema_name] = (
        _schema_kind.lower(),
        _normalized_schema_sql(_schema_statement),
    )

_EXPECTED_COLUMNS = {
    "broker_metadata": (
        "singleton",
        "schema_version",
        "interface_version",
    ),
    "broker_work": (
        "sequence",
        "work_digest",
        "campaign_digest",
        "decision_digest",
        "work_payload",
        "binding_payload",
        "envelope_payload",
        "worker_identity_digest",
        "checker_identity_digest",
        "status",
        "generation",
        "delivery_count",
        "max_deliveries",
        "lease_consumer_id",
        "lease_token_hash",
        "lease_expires_ns",
        "completion_digest",
        "completion_payload",
        "submission_payload",
        "telemetry_payload",
        "check_result_payload",
        "created_ns",
        "updated_ns",
        "completed_ns",
        "acknowledged_ns",
        "dead_letter_reason",
    ),
}

_EXPECTED_WORK_INDEXES = frozenset(
    {
        (
            0,
            "c",
            0,
            (
                "status",
                "worker_identity_digest",
                "checker_identity_digest",
                "work_digest",
            ),
        ),
        (1, "u", 0, ("work_digest",)),
        (1, "u", 0, ("campaign_digest", "decision_digest")),
    }
)


class ExperimentalSQLiteResearchBroker:
    """Private, single-database rehearsal of a distributed work broker.

    Claims use ``BEGIN IMMEDIATE`` so separate broker objects and processes
    contend at SQLite's durable write boundary.  Every delivery gets a strictly
    increasing generation and a random capability; only its SHA-256 hash is
    persisted.  An expired final delivery becomes a permanent dead letter.
    """

    interface_version: ClassVar[str] = EXPERIMENTAL_SQLITE_BROKER_INTERFACE
    schema_version: ClassVar[int] = EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION

    def __init__(
        self,
        database_path: str | Path,
        store: ContentAddressedStore,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        token_source: Callable[[], bytes] = _random_token,
        lease_duration_ns: int = DEFAULT_LEASE_DURATION_NS,
        max_deliveries: int = DEFAULT_MAX_DELIVERIES,
        busy_timeout_ms: int = 30_000,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            raise TypeError("experimental broker requires a ContentAddressedStore")
        if not callable(clock_ns) or not callable(token_source):
            raise TypeError("broker clock and token source must be callable")
        self._lease_duration_ns = _bounded_positive(
            lease_duration_ns, "lease_duration_ns"
        )
        self._max_deliveries = _bounded_positive(
            max_deliveries, "max_deliveries"
        )
        if type(busy_timeout_ms) is not int or not 0 <= busy_timeout_ms <= 300_000:
            raise ExperimentalBrokerError("busy_timeout_ms is outside its bound")
        self.store = store
        self._clock_ns = clock_ns
        self._token_source = token_source
        self._lock = threading.RLock()
        self._closed = False
        path = Path(database_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.database_path = path.resolve()
        # Structural marker used by the HTTP service to require that durable
        # admission and lease arbitration really name the same SQLite file.
        self.durable_control_database_path = str(self.database_path)
        self._connection = sqlite3.connect(
            self.database_path,
            timeout=busy_timeout_ms / 1000,
            isolation_level=None,
            check_same_thread=False,
        )
        try:
            self._connection.row_factory = sqlite3.Row
            self._connection.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA synchronous = FULL")
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._initialize_schema()
        except BaseException:
            self._connection.close()
            self._closed = True
            raise

    def __enter__(self) -> "ExperimentalSQLiteResearchBroker":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:  # type: ignore[no-untyped-def]
        self.close()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def _initialize_schema(self) -> None:
        with self._transaction() as connection:
            names = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                )
            }
            if "broker_metadata" not in names:
                partial_broker = names & frozenset(_EXPECTED_SCHEMA_OBJECTS)
                if partial_broker:
                    raise ExperimentalBrokerIntegrityError(
                        "experimental broker SQLite schema is partial"
                    )
                # ``Connection.executescript`` issues an implicit commit.  Run
                # each fixed statement separately so first-open schema creation
                # remains inside this immediate transaction.  A durable control
                # registry may already occupy the same database; it is an
                # explicitly recognized extension, not a reason to skip broker
                # initialization.
                for statement in _SCHEMA.split(";"):
                    if statement.strip():
                        connection.execute(statement)
                connection.execute(
                    "INSERT INTO broker_metadata "
                    "(singleton, schema_version, interface_version) VALUES (1, ?, ?)",
                    (self.schema_version, self.interface_version),
                )
                connection.execute(f"PRAGMA user_version = {self.schema_version}")
            self._require_schema(connection)

    def _require_schema(self, connection: sqlite3.Connection) -> None:
        user_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if user_version != self.schema_version:
            raise ExperimentalBrokerIntegrityError(
                "experimental broker SQLite schema version differs"
            )
        try:
            metadata = connection.execute(
                "SELECT schema_version, interface_version FROM broker_metadata "
                "WHERE singleton = 1"
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise ExperimentalBrokerIntegrityError(
                "experimental broker metadata is missing"
            ) from exc
        if (
            metadata is None
            or type(metadata["schema_version"]) is not int
            or type(metadata["interface_version"]) is not str
            or metadata["schema_version"] != self.schema_version
            or metadata["interface_version"] != self.interface_version
        ):
            raise ExperimentalBrokerIntegrityError(
                "experimental broker metadata version/profile differs"
            )
        for table, expected in _EXPECTED_COLUMNS.items():
            actual = tuple(
                row["name"]
                for row in connection.execute(f"PRAGMA table_info({table})")
            )
            if actual != expected:
                raise ExperimentalBrokerIntegrityError(
                    f"experimental broker table {table} has another schema"
                )
        all_objects = {
            row["name"]: (row["type"], _normalized_schema_sql(row["sql"]))
            for row in connection.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%'"
            )
            if type(row["sql"]) is str
        }
        unexpected = set(all_objects) - set(_EXPECTED_SCHEMA_OBJECTS) - set(
            DURABLE_CONTROL_SCHEMA_OBJECT_NAMES
        )
        actual_objects = {
            name: value
            for name, value in all_objects.items()
            if name in _EXPECTED_SCHEMA_OBJECTS
        }
        if unexpected or actual_objects != _EXPECTED_SCHEMA_OBJECTS:
            raise ExperimentalBrokerIntegrityError(
                "experimental broker table constraints or indexes differ"
            )
        actual_indexes: set[tuple[int, str, int, tuple[str, ...]]] = set()
        index_count = 0
        for index in connection.execute("PRAGMA index_list(broker_work)"):
            index_count += 1
            if (
                type(index["name"]) is not str
                or type(index["unique"]) is not int
                or type(index["origin"]) is not str
                or type(index["partial"]) is not int
            ):
                raise ExperimentalBrokerIntegrityError(
                    "experimental broker index metadata is malformed"
                )
            columns = tuple(
                item["name"]
                for item in connection.execute(
                    "SELECT name FROM pragma_index_info(?) ORDER BY seqno",
                    (index["name"],),
                )
            )
            if any(type(name) is not str for name in columns):
                raise ExperimentalBrokerIntegrityError(
                    "experimental broker index columns are malformed"
                )
            actual_indexes.add(
                (
                    index["unique"],
                    index["origin"],
                    index["partial"],
                    columns,
                )
            )
        if (
            index_count != len(_EXPECTED_WORK_INDEXES)
            or actual_indexes != _EXPECTED_WORK_INDEXES
        ):
            raise ExperimentalBrokerIntegrityError(
                "experimental broker physical index contract differs"
            )
        self._require_unique_identities(connection)

    @staticmethod
    def _require_unique_identities(connection: sqlite3.Connection) -> None:
        try:
            duplicate_work = connection.execute(
                "SELECT work_digest FROM broker_work GROUP BY work_digest "
                "HAVING COUNT(*) != 1 LIMIT 1"
            ).fetchone()
            duplicate_decision = connection.execute(
                "SELECT campaign_digest, decision_digest FROM broker_work "
                "GROUP BY campaign_digest, decision_digest "
                "HAVING COUNT(*) != 1 LIMIT 1"
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise ExperimentalBrokerIntegrityError(
                "experimental broker identities could not be checked"
            ) from exc
        if duplicate_work is not None or duplicate_decision is not None:
            raise ExperimentalBrokerIntegrityError(
                "broker work or campaign/decision identity is duplicated"
            )

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._closed:
                raise ExperimentalBrokerError("experimental broker is closed")
            try:
                self._connection.execute("BEGIN IMMEDIATE")
                yield self._connection
                self._connection.commit()
            except BaseException:
                if self._connection.in_transaction:
                    try:
                        self._connection.rollback()
                    except sqlite3.Error:
                        pass
                raise

    @contextmanager
    def _read_transaction(self) -> Iterator[sqlite3.Connection]:
        """Read one WAL snapshot without taking SQLite's reserved write lock."""

        with self._lock:
            if self._closed:
                raise ExperimentalBrokerError("experimental broker is closed")
            try:
                self._connection.execute("BEGIN")
                yield self._connection
                self._connection.commit()
            except BaseException:
                if self._connection.in_transaction:
                    try:
                        self._connection.rollback()
                    except sqlite3.Error:
                        pass
                raise

    def _now(self) -> int:
        value = self._clock_ns()
        if type(value) is not int or not 0 <= value <= _MAX_SQLITE_INTEGER:
            raise ExperimentalBrokerError(
                "injected broker clock returned an invalid SQLite timestamp"
            )
        return value

    def _expiry(self, now: int) -> int:
        expiry = now + self._lease_duration_ns
        if not 1 <= expiry <= _MAX_SQLITE_INTEGER:
            raise ExperimentalBrokerError("broker lease expiry overflowed")
        return expiry

    def _next_token(self) -> tuple[str, bytes]:
        raw = self._token_source()
        if type(raw) is not bytes or not 16 <= len(raw) <= 64:
            raise ExperimentalBrokerError(
                "injected token source must return 16 to 64 exact random bytes"
            )
        return raw.hex(), raw

    @staticmethod
    def _lease_hash(
        work_digest: str,
        generation: int,
        consumer_id: str,
        raw_token: bytes,
    ) -> str:
        material = canonical_json_bytes(
            {
                "consumer_id": consumer_id,
                "generation": generation,
                "lease_token_hex": raw_token.hex(),
                "work_digest": work_digest,
            }
        )
        return sha256_digest(material)

    def publish(
        self,
        work: ResearchWorkOrder,
        action: ProposedResearchAction,
        *,
        max_deliveries: int | None = None,
    ) -> ResearchWorkOrder:
        """Durably publish exact canonical components after CAS validation."""

        if type(work) is not ResearchWorkOrder:
            raise ExperimentalBrokerError("published work has wrong type")
        if type(action) is not ProposedResearchAction:
            raise ExperimentalBrokerError("published action has wrong type")
        work.require_for_action(action)
        if action.new_input_blobs:
            raise ExperimentalBrokerError(
                "broker publication requires the persisted action without "
                "coordinator construction blobs"
            )
        persisted_action = action
        input_blobs = self._ordinary_inputs(work.input_blob_digests)
        if tuple(digest for digest, _ in input_blobs) != work.input_blob_digests:
            raise ExperimentalBrokerIntegrityError("published input order changed")
        deliveries = (
            self._max_deliveries
            if max_deliveries is None
            else _bounded_positive(max_deliveries, "max_deliveries")
        )
        work_payload = work.to_bytes()
        binding_payload = _strict_bytes(persisted_action.binding)
        envelope_payload = persisted_action.envelope.to_bytes()
        with self._transaction() as connection:
            now = self._now()
            values = (
                work.work_digest,
                work.campaign_digest,
                work.decision_digest,
                work_payload,
                binding_payload,
                envelope_payload,
                work.worker_identity_digest,
                work.checker_identity_digest,
                "pending",
                deliveries,
                now,
                now,
            )
            try:
                connection.execute(
                    "INSERT INTO broker_work ("
                    "work_digest, campaign_digest, decision_digest, work_payload, "
                    "binding_payload, envelope_payload, worker_identity_digest, "
                    "checker_identity_digest, status, max_deliveries, created_ns, "
                    "updated_ns) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    values,
                )
            except sqlite3.IntegrityError:
                existing = connection.execute(
                    "SELECT * FROM broker_work WHERE work_digest = ? OR "
                    "(campaign_digest = ? AND decision_digest = ?)",
                    (work.work_digest, work.campaign_digest, work.decision_digest),
                ).fetchone()
                if existing is None:
                    raise
                existing_work, existing_action = self._pair_from_row(existing)
                self._validate_row_lifecycle(existing)
                if (
                    existing_work != work
                    or existing_action != persisted_action
                    or existing["max_deliveries"] != deliveries
                ):
                    raise ExperimentalBrokerConflict(
                        "work or campaign/decision identity already names different material"
                    )
                return existing_work
        return work

    def claim(
        self,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
    ) -> ExperimentalResearchLease | None:
        """Atomically lease the lowest-digest work matching both components."""

        return self._claim_selected(
            consumer_id,
            worker_identity_digest,
            checker_identity_digest,
            active_campaign_priorities=None,
        )

    def claim_controlled(
        self,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
        active_campaign_priorities: ActiveCampaignPriorities,
    ) -> ExperimentalResearchLease | None:
        """Lease from active campaigns using priority then digest order.

        The supplied tuple is a canonical, coordinator-owned policy snapshot.
        Omitting a campaign pauses new claims for its pending work; an empty
        tuple grants no new lease.  Existing leases are deliberately untouched.
        """

        try:
            priorities = require_active_campaign_priorities(
                active_campaign_priorities
            )
        except ValueError as exc:
            raise ExperimentalBrokerError(
                "active campaign priorities are not canonical"
            ) from exc
        return self._claim_selected(
            consumer_id,
            worker_identity_digest,
            checker_identity_digest,
            active_campaign_priorities=priorities,
        )

    def claim_durable_controlled(
        self,
        principal_id: str,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
    ) -> ExperimentalResearchLease | None:
        """Atomically recheck durable worker/campaign admission and lease.

        The control tables must live in this broker database.  Worker state,
        campaign state/priority, lease expiry, and the pending-to-leased update
        are all observed under the same ``BEGIN IMMEDIATE`` transaction, so a
        completed pause or drain cannot race a later claim.
        """

        principal = _principal_id(principal_id)
        coordinator = _principal_id(coordinator_id)
        epoch = _bounded_positive(coordinator_epoch, "coordinator_epoch")
        return self._claim_selected(
            consumer_id,
            worker_identity_digest,
            checker_identity_digest,
            active_campaign_priorities=None,
            durable_control=(principal, coordinator, epoch),
        )

    def _claim_selected(
        self,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
        *,
        active_campaign_priorities: ActiveCampaignPriorities | None,
        durable_control: tuple[str, str, int] | None = None,
    ) -> ExperimentalResearchLease | None:
        """Shared atomic claim mutation; ``None`` preserves legacy ordering."""

        if durable_control is not None and active_campaign_priorities is not None:
            raise ExperimentalBrokerError(
                "durable and snapshot control cannot be combined"
            )

        consumer = _consumer_id(consumer_id)
        worker = _canonical_digest(worker_identity_digest, "worker identity")
        checker = _canonical_digest(checker_identity_digest, "checker identity")
        with self._transaction() as connection:
            now = self._now()
            self._expire_leases(connection, now)
            if durable_control is not None:
                principal, coordinator, epoch = durable_control
                self._require_durable_control_admission(
                    connection,
                    principal_id=principal,
                    coordinator_id=coordinator,
                    coordinator_epoch=epoch,
                )
            if active_campaign_priorities == ():
                return None
            token, raw_token = self._next_token()
            if durable_control is not None:
                row = connection.execute(
                    "SELECT broker_work.* FROM broker_work "
                    "JOIN distributed_control_campaigns AS control_campaign "
                    "ON control_campaign.campaign_digest = "
                    "broker_work.campaign_digest "
                    "WHERE broker_work.status = 'pending' "
                    "AND broker_work.worker_identity_digest = ? "
                    "AND broker_work.checker_identity_digest = ? "
                    "AND control_campaign.state = 'active' "
                    "ORDER BY control_campaign.priority DESC, "
                    "broker_work.campaign_digest, broker_work.work_digest LIMIT 1",
                    (worker, checker),
                ).fetchone()
            elif active_campaign_priorities is None:
                row = connection.execute(
                    "SELECT * FROM broker_work WHERE status = 'pending' "
                    "AND worker_identity_digest = ? "
                    "AND checker_identity_digest = ? "
                    "ORDER BY work_digest LIMIT 1",
                    (worker, checker),
                ).fetchone()
            else:
                placeholders = ",".join(
                    "(?, ?)" for _item in active_campaign_priorities
                )
                parameters: list[str | int] = []
                for campaign_digest, priority in active_campaign_priorities:
                    parameters.extend((campaign_digest, priority))
                parameters.extend((worker, checker))
                row = connection.execute(
                    "WITH active_campaigns(campaign_digest, priority) AS "
                    f"(VALUES {placeholders}) "
                    "SELECT broker_work.* FROM broker_work "
                    "JOIN active_campaigns ON active_campaigns.campaign_digest = "
                    "broker_work.campaign_digest "
                    "WHERE broker_work.status = 'pending' "
                    "AND broker_work.worker_identity_digest = ? "
                    "AND broker_work.checker_identity_digest = ? "
                    "ORDER BY active_campaigns.priority DESC, "
                    "broker_work.campaign_digest, broker_work.work_digest LIMIT 1",
                    parameters,
                ).fetchone()
            if row is None:
                return None
            work, action = self._pair_from_row(row)
            self._validate_row_lifecycle(row)
            inputs = self._ordinary_inputs(work.input_blob_digests)
            now = self._now()
            expires = self._expiry(now)
            generation = int(row["generation"]) + 1
            lease_hash = self._lease_hash(
                work.work_digest, generation, consumer, raw_token
            )
            changed = connection.execute(
                "UPDATE broker_work SET status = 'leased', generation = ?, "
                "delivery_count = delivery_count + 1, lease_consumer_id = ?, "
                "lease_token_hash = ?, lease_expires_ns = ?, updated_ns = ?, "
                "dead_letter_reason = NULL WHERE sequence = ? AND status = 'pending'",
                (
                    generation,
                    consumer,
                    lease_hash,
                    expires,
                    now,
                    row["sequence"],
                ),
            ).rowcount
            if changed != 1:
                raise ExperimentalBrokerIntegrityError(
                    "atomic broker claim changed an unexpected row count"
                )
            return ExperimentalResearchLease(
                consumer,
                generation,
                token,
                expires,
                work,
                action,
                inputs,
            )

    @staticmethod
    def _require_durable_control_admission(
        connection: sqlite3.Connection,
        *,
        principal_id: str,
        coordinator_id: str,
        coordinator_epoch: int,
    ) -> None:
        try:
            metadata = connection.execute(
                "SELECT schema_version, interface_version, coordinator_id, "
                "current_epoch FROM distributed_control_metadata "
                "WHERE singleton = 1"
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise ExperimentalBrokerControlMismatch(
                "durable control registry is unavailable in the broker database"
            ) from exc
        if (
            metadata is None
            or metadata["schema_version"]
            != DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION
            or metadata["interface_version"]
            != DURABLE_CONTROL_REGISTRY_INTERFACE
            or metadata["coordinator_id"] != coordinator_id
            or metadata["current_epoch"] != coordinator_epoch
        ):
            raise ExperimentalBrokerControlMismatch(
                "durable control registry coordinator scope differs"
            )
        worker = connection.execute(
            "SELECT state FROM distributed_control_workers WHERE principal_id = ?",
            (principal_id,),
        ).fetchone()
        if worker is None or worker["state"] != "active":
            raise ExperimentalBrokerAdmissionDenied(
                "durable control registry denied a new worker lease"
            )

    def heartbeat(
        self, lease: ExperimentalResearchLease | ExperimentalResearchLeaseReference
    ) -> ExperimentalResearchLease | ExperimentalResearchLeaseReference:
        """Extend one still-current lease without changing its generation."""

        if type(lease) not in (ExperimentalResearchLease, ExperimentalResearchLeaseReference):
            raise ExperimentalBrokerError("heartbeat lease has wrong type")
        lease.__post_init__()
        expired = False
        expires: int | None = None
        with self._transaction() as connection:
            now = self._now()
            row = self._row_for_work(connection, lease.work.work_digest)
            self._pair_from_row(row)
            self._validate_row_lifecycle(row)
            if row["status"] == "leased" and int(row["lease_expires_ns"]) <= now:
                self._expire_row(connection, row, now)
                expired = True
            else:
                self._require_current_lease(row, lease)
                expires = max(
                    int(row["lease_expires_ns"]),
                    self._expiry(now),
                )
                changed = connection.execute(
                    "UPDATE broker_work SET lease_expires_ns = ?, updated_ns = ? "
                    "WHERE sequence = ?",
                    (expires, now, row["sequence"]),
                ).rowcount
                if changed != 1:
                    raise ExperimentalBrokerIntegrityError(
                        "atomic broker heartbeat changed an unexpected row count"
                    )
        if expired:
            raise ExperimentalBrokerLeaseLost("lease expired before heartbeat")
        assert expires is not None
        return replace(lease, lease_expires_ns=expires)

    def resume_lease(
        self,
        consumer_id: str,
        generation: int,
        lease_token: str,
        work_digest: str,
        *,
        allow_completed: bool = False,
    ) -> ExperimentalResearchLease:
        """Reconstruct one current lease from its bounded wire credential.

        Remote heartbeat and completion requests should not have to echo the
        complete action and all input bytes.  The opaque credential identifies
        durable broker state; this method reconstructs and revalidates that
        exact state and its ordinary inputs before returning the normal lease
        object used by ``heartbeat`` and ``complete``.
        """

        lease = self._resume_lease(
            consumer_id, generation, lease_token, work_digest,
            allow_completed=allow_completed, resolve_inputs=True,
        )
        assert type(lease) is ExperimentalResearchLease
        return lease

    def resume_lease_reference(
        self,
        consumer_id: str,
        generation: int,
        lease_token: str,
        work_digest: str,
        *,
        allow_completed: bool = False,
    ) -> ExperimentalResearchLeaseReference:
        """Authenticate current durable metadata without opening any CAS blob.

        This grants no input/execution or completion authority: those paths
        still reconstruct their full payload-bound request independently.
        """
        return self._resume_lease(
            consumer_id, generation, lease_token, work_digest,
            allow_completed=allow_completed, resolve_inputs=False,
        )

    def _resume_lease(
        self,
        consumer_id: str,
        generation: int,
        lease_token: str,
        work_digest: str,
        *,
        allow_completed: bool,
        resolve_inputs: bool,
    ) -> ExperimentalResearchLease | ExperimentalResearchLeaseReference:
        consumer = _consumer_id(consumer_id)
        current_generation = _bounded_positive(generation, "lease generation")
        _decode_lease_token(lease_token)
        work_id = _canonical_digest(work_digest, "work digest")
        if type(allow_completed) is not bool:
            raise ExperimentalBrokerError("allow_completed must be an exact bool")
        expired = False
        lease: ExperimentalResearchLease | ExperimentalResearchLeaseReference | None = None
        with self._transaction() as connection:
            now = self._now()
            row = self._row_for_work(connection, work_id)
            self._validate_row_lifecycle(row)
            if row["status"] == "leased" and int(row["lease_expires_ns"]) <= now:
                self._expire_row(connection, row, now)
                expired = True
            else:
                completed = row["status"] in ("completed", "acknowledged")
                if row["status"] != "leased" and not (
                    allow_completed and completed
                ):
                    raise ExperimentalBrokerLeaseLost(
                        "work is not held by this lease"
                    )
                work, action = self._pair_from_row(row)
                fields = (
                    consumer,
                    current_generation,
                    lease_token,
                    int(row["lease_expires_ns"]),
                    work,
                    action,
                )
                lease = ExperimentalResearchLeaseReference(*fields)
                self._require_current_lease(row, lease, completed=completed)
        if expired:
            raise ExperimentalBrokerLeaseLost("lease expired before reconstruction")
        assert lease is not None
        if resolve_inputs:
            # Opening certificates is neither a lease mutation nor a reason to
            # hold SQLite's write lock. Recheck the exact capability after I/O
            # so expiration/takeover during resolution still rejects it.
            full = ExperimentalResearchLease(
                lease.consumer_id, lease.generation, lease.lease_token,
                lease.lease_expires_ns, lease.work, lease.action,
                self._ordinary_inputs(lease.work.input_blob_digests),
            )
            self._resume_lease(
                consumer, current_generation, lease_token, work_id,
                allow_completed=allow_completed, resolve_inputs=False,
            )
            return full
        return lease

    def complete(
        self,
        lease: ExperimentalResearchLease,
        attempt: CheckedResearchAttempt,
    ) -> ResearchWorkCompletion:
        """Persist one exact result; identical retries remain idempotent forever."""

        if type(lease) is not ExperimentalResearchLease:
            raise ExperimentalBrokerError("completion lease has wrong type")
        if type(attempt) is not CheckedResearchAttempt:
            raise ExperimentalBrokerError("completion attempt has wrong type")
        lease.__post_init__()
        attempt.__post_init__()
        if attempt.action != lease.action:
            raise ExperimentalBrokerError(
                "completion attempt differs from the exact leased action"
            )
        completion = ResearchWorkCompletion.bind(lease.work, attempt)
        component_payloads = self._attempt_payloads(
            lease.work,
            completion,
            attempt,
            quarantine=False,
        )
        expired = False
        accepted: ResearchWorkCompletion | None = None

        # First reject a forged, superseded, or already-expired capability
        # without allowing it to populate quarantine.  Do not retain the write
        # lock during CAS I/O: immutable orphan bytes are non-authoritative, and
        # the exact lease is fenced again in the final transaction below.
        with self._transaction() as connection:
            now = self._now()
            row = self._row_for_work(connection, lease.work.work_digest)
            self._validate_row_lifecycle(row)
            if row["status"] in ("completed", "acknowledged"):
                accepted = self._require_matching_completion(
                    row,
                    lease,
                    completion,
                    component_payloads,
                )
            elif row["status"] == "leased" and int(row["lease_expires_ns"]) <= now:
                self._expire_row(connection, row, now)
                expired = True
            else:
                self._require_current_lease(row, lease)
        if expired:
            raise ExperimentalBrokerLeaseLost("lease expired before completion")
        if accepted is not None:
            return accepted

        quarantined_payloads = self._attempt_payloads(
            lease.work,
            completion,
            attempt,
            quarantine=True,
        )
        if quarantined_payloads != component_payloads:
            raise ExperimentalBrokerIntegrityError(
                "completion components changed while quarantining outputs"
            )
        (
            completion_payload,
            submission_payload,
            telemetry_payload,
            check_payload,
        ) = component_payloads

        with self._transaction() as connection:
            now = self._now()
            row = self._row_for_work(connection, lease.work.work_digest)
            self._validate_row_lifecycle(row)
            if row["status"] in ("completed", "acknowledged"):
                accepted = self._require_matching_completion(
                    row,
                    lease,
                    completion,
                    component_payloads,
                )
            elif row["status"] == "leased" and int(row["lease_expires_ns"]) <= now:
                self._expire_row(connection, row, now)
                expired = True
            else:
                self._require_current_lease(row, lease)
                changed = connection.execute(
                    "UPDATE broker_work SET status = 'completed', "
                    "completion_digest = ?, completion_payload = ?, "
                    "submission_payload = ?, telemetry_payload = ?, "
                    "check_result_payload = ?, completed_ns = ?, updated_ns = ? "
                    "WHERE sequence = ? AND status = 'leased'",
                    (
                        completion.completion_digest,
                        completion_payload,
                        submission_payload,
                        telemetry_payload,
                        check_payload,
                        now,
                        now,
                        row["sequence"],
                    ),
                ).rowcount
                if changed != 1:
                    raise ExperimentalBrokerIntegrityError(
                        "atomic broker completion changed an unexpected row count"
                    )
                accepted = completion
        if expired:
            raise ExperimentalBrokerLeaseLost("lease expired before completion")
        assert accepted is not None
        return accepted

    def acknowledge(
        self,
        work_digest: str,
        completion_digest: str,
    ) -> ExperimentalBrokerWorkState:
        """Record caller-reported acceptance as non-authoritative bookkeeping."""

        work_id = _canonical_digest(work_digest, "work_digest")
        completion_id = _canonical_digest(completion_digest, "completion_digest")
        with self._transaction() as connection:
            now = self._now()
            row = self._row_for_work(connection, work_id)
            self._validate_row_lifecycle(row)
            if row["status"] not in ("completed", "acknowledged"):
                raise ExperimentalBrokerError(
                    "only completed work can be acknowledged"
                )
            if row["completion_digest"] != completion_id:
                raise ExperimentalBrokerConflict(
                    "acknowledgment names another completion"
                )
            self._result_from_row(row)
            if row["status"] == "completed":
                connection.execute(
                    "UPDATE broker_work SET status = 'acknowledged', "
                    "acknowledged_ns = ?, updated_ns = ? WHERE sequence = ?",
                    (now, now, row["sequence"]),
                )
                row = self._row_for_work(connection, work_id)
            return self._state_from_row(row)

    def result(self, work_digest: str) -> ExperimentalBrokerResult | None:
        work_id = _canonical_digest(work_digest, "work_digest")
        with self._read_transaction() as connection:
            row = self._row_for_work(connection, work_id)
            if row["status"] not in ("completed", "acknowledged"):
                return None
            self._validate_row_lifecycle(row)
            return self._result_from_row(row)

    def completed_work_digests(
        self,
        campaign_digest: str,
        *,
        limit: int,
    ) -> tuple[str, ...]:
        """List one campaign's unacknowledged completion outbox, bounded.

        This read-only seam is coordinator-internal.  It exists so restart can
        finish the required journal-acceptance-before-broker-ack sequence before
        opening another decision; it is intentionally not part of the sanitized
        fleet projection.
        """

        campaign = _canonical_digest(campaign_digest, "campaign_digest")
        bounded_limit = _bounded_positive(limit, "completed work limit")
        if bounded_limit > MAX_CAMPAIGN_STEPS:
            raise ExperimentalBrokerError(
                "completed work limit exceeds the campaign step bound"
            )
        with self._read_transaction() as connection:
            rows = tuple(
                connection.execute(
                    "SELECT work_digest FROM broker_work "
                    "WHERE campaign_digest = ? AND status = 'completed' "
                    "ORDER BY sequence LIMIT ?",
                    (campaign, bounded_limit + 1),
                )
            )
        if len(rows) > bounded_limit:
            raise ExperimentalBrokerIntegrityError(
                "campaign completed-work outbox exceeds its bound"
            )
        result: list[str] = []
        for row in rows:
            result.append(_canonical_digest(row["work_digest"], "work_digest"))
        if len(result) != len(set(result)):
            raise ExperimentalBrokerIntegrityError(
                "campaign completed-work outbox contains a duplicate"
            )
        return tuple(result)

    def state(self, work_digest: str) -> ExperimentalBrokerWorkState:
        work_id = _canonical_digest(work_digest, "work_digest")
        with self._transaction() as connection:
            now = self._now()
            row = self._row_for_work(connection, work_id)
            self._pair_from_row(row)
            self._validate_row_lifecycle(row)
            if row["status"] == "leased" and int(row["lease_expires_ns"]) <= now:
                self._expire_row(connection, row, now)
                row = self._row_for_work(connection, work_id)
            self._pair_from_row(row)
            self._validate_row_lifecycle(row)
            return self._state_from_row(row)

    def retire_unleased_work(self, work_digest: str, *, not_before_ns: int) -> bool:
        """Fence an abandoned route before a coordinator records a new attempt.

        A valid lease or a committed completion wins. Retirement preserves the
        original delivery count and generation; it never fabricates delivery.
        Callers must hold their coordinator fence and commit the failure journal
        and retry provenance in the same outer transaction as this mutation.
        """
        work_id = _canonical_digest(work_digest, "work_digest")
        if type(not_before_ns) is not int or not 0 <= not_before_ns <= _MAX_SQLITE_INTEGER:
            raise ExperimentalBrokerError("work retirement deadline is invalid")
        with self._transaction() as connection:
            now = self._now()
            self._expire_leases(connection, now)
            row = self._row_for_work(connection, work_id)
            self._pair_from_row(row)
            self._validate_row_lifecycle(row)
            if now < not_before_ns or row["status"] not in ("pending", "dead_letter"):
                return False
            if row["status"] == "pending":
                connection.execute("UPDATE broker_work SET status = 'dead_letter', updated_ns = ?, "
                    "dead_letter_reason = 'coordinator_retired_for_profile_retry' WHERE sequence = ? AND status = 'pending'",
                    (now, row["sequence"]))
            self._validate_row_lifecycle(self._row_for_work(connection, work_id))
            return True

    def has_active_lease_for_principal(self, principal_id: str) -> bool:
        """Expire due leases, then test one exact transport-principal prefix."""

        if type(principal_id) is not str or _PRINCIPAL_ID.fullmatch(principal_id) is None:
            raise ExperimentalBrokerError("worker principal is invalid")
        prefix = f"{principal_id}:"
        with self._transaction() as connection:
            self._expire_leases(connection, self._now())
            row = connection.execute(
                "SELECT 1 FROM broker_work WHERE status = 'leased' "
                "AND substr(lease_consumer_id, 1, ?) = ? LIMIT 1",
                (len(prefix), prefix),
            ).fetchone()
            return row is not None

    @property
    def counts(self) -> ExperimentalBrokerCounts:
        with self._transaction() as connection:
            now = self._now()
            self._expire_leases(connection, now)
            values = {state: 0 for state in _STATES}
            for row in connection.execute(
                "SELECT status, COUNT(*) AS count FROM broker_work GROUP BY status"
            ):
                if row["status"] not in values:
                    raise ExperimentalBrokerIntegrityError(
                        "broker row has an unknown state"
                    )
                values[row["status"]] = int(row["count"])
            return ExperimentalBrokerCounts(**values)

    def check_integrity(self) -> None:
        """Revalidate SQLite, every canonical component, and referenced CAS bytes."""

        with self._read_transaction() as connection:
            self._require_schema(connection)
            detail = connection.execute("PRAGMA integrity_check").fetchone()[0]
            if detail != "ok":
                raise ExperimentalBrokerIntegrityError(
                    f"SQLite integrity check failed: {detail}"
                )
            self._require_unique_identities(connection)
            for row in connection.execute("SELECT * FROM broker_work ORDER BY sequence"):
                work, _ = self._pair_from_row(row)
                self._ordinary_inputs(work.input_blob_digests)
                self._validate_row_lifecycle(row)
                if row["status"] in ("completed", "acknowledged"):
                    self._result_from_row(row)

    def _ordinary_inputs(
        self, digests: tuple[str, ...]
    ) -> tuple[tuple[str, bytes], ...]:
        resolved: list[tuple[str, bytes]] = []
        for digest_value in digests:
            try:
                payload = self.store.get(digest_value)
            except (KeyError, OSError, StorageError, TypeError, ValueError) as exc:
                raise ExperimentalBrokerIntegrityError(
                    f"ordinary input {digest_value} is unavailable or invalid"
                ) from exc
            if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                raise ExperimentalBrokerIntegrityError(
                    "ordinary CAS returned bytes with another digest"
                )
            resolved.append((digest_value, payload))
        return tuple(resolved)

    def _require_matching_completion(
        self,
        row: sqlite3.Row,
        lease: ExperimentalResearchLease,
        completion: ResearchWorkCompletion,
        component_payloads: tuple[bytes, bytes | None, bytes, bytes | None],
    ) -> ResearchWorkCompletion:
        self._require_current_lease(row, lease, completed=True)
        existing = self._result_from_row(row)
        if (
            existing.completion != completion
            or self._attempt_payloads(
                lease.work,
                existing.completion,
                existing.attempt,
                quarantine=False,
            )
            != component_payloads
        ):
            raise ExperimentalBrokerConflict(
                "leased work already has a different completion"
            )
        return existing.completion

    def _attempt_payloads(
        self,
        work: ResearchWorkOrder,
        completion: ResearchWorkCompletion,
        attempt: CheckedResearchAttempt,
        *,
        quarantine: bool = True,
    ) -> tuple[bytes, bytes | None, bytes, bytes | None]:
        completion.require_for(work, attempt)
        submission_payload = None
        if attempt.submission is not None:
            submission_payload = attempt.submission.to_bytes()
            if quarantine:
                for output in attempt.submission.outputs:
                    try:
                        stored = self.store.put_quarantined(
                            output.payload, expected_id=output.payload_digest
                        )
                        reread = self.store.get_quarantined(stored)
                    except (KeyError, OSError, StorageError, TypeError, ValueError) as exc:
                        raise ExperimentalBrokerIntegrityError(
                            "worker output could not be verified in quarantine"
                        ) from exc
                    if reread != output.payload or sha256_digest(reread) != stored:
                        raise ExperimentalBrokerIntegrityError(
                            "quarantined worker output differs from its digest"
                        )
        telemetry_payload = attempt.telemetry.to_bytes()
        check_payload = (
            None
            if attempt.check_result is None
            else _strict_bytes(attempt.check_result)
        )
        return completion.to_bytes(), submission_payload, telemetry_payload, check_payload

    def _pair_from_row(
        self, row: sqlite3.Row
    ) -> tuple[ResearchWorkOrder, ProposedResearchAction]:
        try:
            work = ResearchWorkOrder.from_bytes(row["work_payload"])
            binding_data = _decode_canonical_json(
                row["binding_payload"], "broker action binding"
            )
            binding = ResearchActionBinding.from_dict(binding_data)  # type: ignore[arg-type]
            if type(binding) is not ResearchActionBinding:
                raise TypeError("binding parser returned another type")
            envelope = ResearchNodeEnvelope.from_bytes(row["envelope_payload"])
            action = ProposedResearchAction(binding, envelope)
            work.require_for_action(action)
        except ExperimentalBrokerIntegrityError:
            raise
        except Exception as exc:
            raise ExperimentalBrokerIntegrityError(
                "broker work components failed strict reconstruction"
            ) from exc
        expected = (
            work.work_digest,
            work.campaign_digest,
            work.decision_digest,
            work.worker_identity_digest,
            work.checker_identity_digest,
        )
        actual = (
            row["work_digest"],
            row["campaign_digest"],
            row["decision_digest"],
            row["worker_identity_digest"],
            row["checker_identity_digest"],
        )
        if actual != expected:
            raise ExperimentalBrokerIntegrityError(
                "broker indexed identities differ from canonical work"
            )
        return work, action

    def _result_from_row(self, row: sqlite3.Row) -> ExperimentalBrokerResult:
        work, action = self._pair_from_row(row)
        try:
            completion = ResearchWorkCompletion.from_bytes(row["completion_payload"])
            submission = (
                None
                if row["submission_payload"] is None
                else ResearchSubmission.from_bytes(
                    row["submission_payload"], envelope=action.envelope
                )
            )
            telemetry = ResearchNodeTelemetry.from_bytes(row["telemetry_payload"])
            check_result = None
            if row["check_result_payload"] is not None:
                check_data = _decode_canonical_json(
                    row["check_result_payload"], "broker check result"
                )
                parsed = ResearchCheckResult.from_dict(check_data)  # type: ignore[arg-type]
                if type(parsed) is not ResearchCheckResult:
                    raise TypeError("check parser returned another type")
                check_result = parsed
            attempt = CheckedResearchAttempt(action, submission, telemetry, check_result)
            completion.require_for(work, attempt)
            if row["completion_digest"] != completion.completion_digest:
                raise ExperimentalBrokerIntegrityError(
                    "indexed completion digest differs from canonical completion"
                )
            if submission is not None:
                for output in submission.outputs:
                    quarantined = self.store.get_quarantined(output.payload_digest)
                    if quarantined != output.payload:
                        raise ExperimentalBrokerIntegrityError(
                            "quarantined output differs from persisted submission"
                        )
        except ExperimentalBrokerIntegrityError:
            raise
        except Exception as exc:
            raise ExperimentalBrokerIntegrityError(
                "broker completion components failed strict reconstruction"
            ) from exc
        return ExperimentalBrokerResult(work, completion, attempt)

    @staticmethod
    def _row_for_work(
        connection: sqlite3.Connection, work_digest: str
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM broker_work WHERE work_digest = ?", (work_digest,)
        ).fetchone()
        if row is None:
            raise ExperimentalBrokerError("broker work is unknown")
        return row

    def _require_current_lease(
        self,
        row: sqlite3.Row,
        lease: ExperimentalResearchLease | ExperimentalResearchLeaseReference,
        *,
        completed: bool = False,
    ) -> None:
        allowed = ("completed", "acknowledged") if completed else ("leased",)
        if row["status"] not in allowed:
            raise ExperimentalBrokerLeaseLost("work is not held by this lease")
        raw_token = _decode_lease_token(lease.lease_token)
        expected_hash = self._lease_hash(
            lease.work.work_digest,
            lease.generation,
            lease.consumer_id,
            raw_token,
        )
        actual = (
            row["work_digest"],
            row["generation"],
            row["lease_consumer_id"],
            row["lease_token_hash"],
        )
        expected = (
            lease.work.work_digest,
            lease.generation,
            lease.consumer_id,
            expected_hash,
        )
        if actual != expected:
            raise ExperimentalBrokerLeaseLost(
                "lease generation, consumer, or token is stale"
            )
        work, action = self._pair_from_row(row)
        if work != lease.work or action != lease.action:
            raise ExperimentalBrokerLeaseLost(
                "lease material differs from durable broker work"
            )

    def _expire_leases(self, connection: sqlite3.Connection, now: int) -> None:
        rows = tuple(
            connection.execute(
                "SELECT * FROM broker_work WHERE status = 'leased' "
                "AND lease_expires_ns <= ? ORDER BY sequence",
                (now,),
            )
        )
        for row in rows:
            self._pair_from_row(row)
            self._validate_row_lifecycle(row)
            self._expire_row(connection, row, now)

    @staticmethod
    def _expire_row(
        connection: sqlite3.Connection, row: sqlite3.Row, now: int
    ) -> None:
        if row["status"] != "leased":
            return
        if int(row["delivery_count"]) >= int(row["max_deliveries"]):
            status = "dead_letter"
            reason = "lease_expired_after_max_deliveries"
        else:
            status = "pending"
            reason = None
        changed = connection.execute(
            "UPDATE broker_work SET status = ?, lease_consumer_id = NULL, "
            "lease_token_hash = NULL, lease_expires_ns = NULL, updated_ns = ?, "
            "dead_letter_reason = ? WHERE sequence = ? AND status = 'leased'",
            (status, now, reason, row["sequence"]),
        ).rowcount
        if changed != 1:
            raise ExperimentalBrokerIntegrityError(
                "atomic broker expiry changed an unexpected row count"
            )

    @staticmethod
    def _state_from_row(row: sqlite3.Row) -> ExperimentalBrokerWorkState:
        return ExperimentalBrokerWorkState(
            work_digest=row["work_digest"],
            campaign_digest=row["campaign_digest"],
            decision_digest=row["decision_digest"],
            status=row["status"],
            generation=int(row["generation"]),
            delivery_count=int(row["delivery_count"]),
            max_deliveries=int(row["max_deliveries"]),
            lease_consumer_id=row["lease_consumer_id"],
            lease_expires_ns=row["lease_expires_ns"],
            completion_digest=row["completion_digest"],
            dead_letter_reason=row["dead_letter_reason"],
        )

    @staticmethod
    def _validate_row_lifecycle(row: sqlite3.Row) -> None:
        status = row["status"]
        if type(status) is not str or status not in _STATES:
            raise ExperimentalBrokerIntegrityError("broker row has an unknown state")
        for name in (
            "work_digest",
            "campaign_digest",
            "decision_digest",
            "worker_identity_digest",
            "checker_identity_digest",
        ):
            try:
                validate_digest(row[name])
            except (TypeError, ValueError) as exc:
                raise ExperimentalBrokerIntegrityError(
                    f"broker indexed {name} is not a canonical digest"
                ) from exc
        for name in ("sequence", "generation", "delivery_count", "max_deliveries"):
            if type(row[name]) is not int:
                raise ExperimentalBrokerIntegrityError(
                    f"broker lifecycle {name} is not an exact integer"
                )
        if (
            row["sequence"] <= 0
            or row["generation"] < 0
            or row["delivery_count"] < 0
            or row["max_deliveries"] <= 0
            or row["generation"] != row["delivery_count"]
            or row["delivery_count"] > row["max_deliveries"]
        ):
            raise ExperimentalBrokerIntegrityError(
                "broker delivery generation/count bounds are inconsistent"
            )
        if status == "pending" and row["delivery_count"] >= row["max_deliveries"]:
            raise ExperimentalBrokerIntegrityError(
                "pending broker work exhausted its delivery budget"
            )
        retired = status == "dead_letter" and row["dead_letter_reason"] == "coordinator_retired_for_profile_retry"
        if not retired and status in ("leased", "completed", "acknowledged", "dead_letter") and (
            row["delivery_count"] == 0
        ):
            raise ExperimentalBrokerIntegrityError(
                "delivered broker work has a zero delivery generation"
            )
        if status == "dead_letter" and not retired and (
            row["delivery_count"] != row["max_deliveries"]
        ):
            raise ExperimentalBrokerIntegrityError(
                "dead-letter broker work has remaining deliveries"
            )
        for name in ("created_ns", "updated_ns"):
            if (
                type(row[name]) is not int
                or not 0 <= row[name] <= _MAX_SQLITE_INTEGER
            ):
                raise ExperimentalBrokerIntegrityError(
                    f"broker lifecycle {name} is not an exact timestamp"
                )
        for name in ("completed_ns", "acknowledged_ns"):
            if row[name] is not None and (
                type(row[name]) is not int
                or not 0 <= row[name] <= _MAX_SQLITE_INTEGER
            ):
                raise ExperimentalBrokerIntegrityError(
                    f"broker lifecycle {name} is not an exact timestamp"
                )
        for name in ("work_payload", "binding_payload", "envelope_payload"):
            if type(row[name]) is not bytes:
                raise ExperimentalBrokerIntegrityError(
                    f"broker canonical {name} is not exact bytes"
                )
        for name in (
            "completion_payload",
            "submission_payload",
            "telemetry_payload",
            "check_result_payload",
        ):
            if row[name] is not None and type(row[name]) is not bytes:
                raise ExperimentalBrokerIntegrityError(
                    f"broker result {name} is not exact bytes"
                )
        has_lease = all(
            row[name] is not None
            for name in ("lease_consumer_id", "lease_token_hash", "lease_expires_ns")
        )
        # Completed rows intentionally retain the lease hash for exact retries.
        if status in ("leased", "completed", "acknowledged") and not has_lease:
            raise ExperimentalBrokerIntegrityError(
                "leased/completed row lacks retained lease material"
            )
        if status in ("pending", "dead_letter") and any(
            row[name] is not None
            for name in ("lease_consumer_id", "lease_token_hash", "lease_expires_ns")
        ):
            raise ExperimentalBrokerIntegrityError(
                "unleased row retains live lease material"
            )
        if has_lease:
            if (
                type(row["lease_consumer_id"]) is not str
                or _CONSUMER_ID.fullmatch(row["lease_consumer_id"]) is None
            ):
                raise ExperimentalBrokerIntegrityError(
                    "broker lease consumer identity is malformed"
                )
            try:
                validate_digest(row["lease_token_hash"])
            except (TypeError, ValueError) as exc:
                raise ExperimentalBrokerIntegrityError(
                    "broker lease token hash is malformed"
                ) from exc
            if (
                type(row["lease_expires_ns"]) is not int
                or not 1 <= row["lease_expires_ns"] <= _MAX_SQLITE_INTEGER
            ):
                raise ExperimentalBrokerIntegrityError(
                    "broker lease expiry is not an exact timestamp"
                )
        completed = status in ("completed", "acknowledged")
        required_completion = (
            "completion_digest",
            "completion_payload",
            "telemetry_payload",
            "completed_ns",
        )
        if completed != all(row[name] is not None for name in required_completion):
            raise ExperimentalBrokerIntegrityError(
                "broker completion lifecycle columns are inconsistent"
            )
        if row["completion_digest"] is not None:
            try:
                validate_digest(row["completion_digest"])
            except (TypeError, ValueError) as exc:
                raise ExperimentalBrokerIntegrityError(
                    "broker completion digest is malformed"
                ) from exc
        result_columns = (
            "completion_digest",
            "completion_payload",
            "submission_payload",
            "telemetry_payload",
            "check_result_payload",
            "completed_ns",
            "acknowledged_ns",
        )
        if not completed and any(row[name] is not None for name in result_columns):
            raise ExperimentalBrokerIntegrityError(
                "incomplete broker row retains result material"
            )
        if (status == "acknowledged") != (row["acknowledged_ns"] is not None):
            raise ExperimentalBrokerIntegrityError(
                "broker acknowledgment lifecycle columns are inconsistent"
            )
        expected_dead_letter_reason = "coordinator_retired_for_profile_retry" if retired else (
            "lease_expired_after_max_deliveries"
            if status == "dead_letter"
            else None
        )
        if row["dead_letter_reason"] != expected_dead_letter_reason:
            raise ExperimentalBrokerIntegrityError(
                "broker dead-letter lifecycle columns are inconsistent"
            )


__all__ = [
    "DEFAULT_LEASE_DURATION_NS",
    "DEFAULT_MAX_DELIVERIES",
    "EXPERIMENTAL_SQLITE_BROKER_INTERFACE",
    "EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION",
    "ExperimentalBrokerAdmissionDenied",
    "ExperimentalBrokerConflict",
    "ExperimentalBrokerControlMismatch",
    "ExperimentalBrokerCounts",
    "ExperimentalBrokerError",
    "ExperimentalBrokerIntegrityError",
    "ExperimentalBrokerLeaseLost",
    "ExperimentalBrokerResult",
    "ExperimentalBrokerWorkState",
    "ExperimentalResearchLease",
    "ExperimentalResearchLeaseReference",
    "ExperimentalSQLiteResearchBroker",
]
