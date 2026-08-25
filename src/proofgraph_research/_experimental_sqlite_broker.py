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
from dataclasses import dataclass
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

from .distributed_contract import ResearchWorkCompletion, ResearchWorkOrder
from .journal import ResearchStepTerminal
from .models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchCheckResult,
)
from .verification_environment import (
    CoordinatorAcceptanceReceipt,
    DeclaredWorkerEnvironmentClaim,
    ConfiguredVerificationBoundary,
    WorkerExecutionEnvironmentIdentity,
    WorkerExecutionEnvironmentRequirement,
)


EXPERIMENTAL_SQLITE_BROKER_INTERFACE = (
    "proofgraph.research.experimental-sqlite-broker/4"
)
EXPERIMENTAL_SQLITE_BROKER_SCHEMA_VERSION = 4
DEFAULT_LEASE_DURATION_NS = 60 * 1_000_000_000
DEFAULT_MAX_DELIVERIES = 3

_MAX_SQLITE_INTEGER = (1 << 63) - 1
_CONSUMER_ID = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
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


def _canonical_digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ExperimentalBrokerError(f"{label} must be a canonical digest") from exc


def _consumer_id(value: object) -> str:
    if type(value) is not str or _CONSUMER_ID.fullmatch(value) is None:
        raise ExperimentalBrokerError("consumer_id is not a bounded broker label")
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


def _strict_bytes(
    record: ResearchActionBinding | ResearchCheckResult | ResearchStepTerminal,
) -> bytes:
    record.__post_init__()
    record.require_valid_digest()
    return canonical_json_bytes(record.to_dict())


def _random_token() -> bytes:
    return secrets.token_bytes(32)


@dataclass(frozen=True, slots=True)
class ExperimentalResearchLease:
    """Opaque lease capability plus the exact immutable worker request."""

    consumer_id: str
    generation: int
    lease_token: str
    lease_expires_ns: int
    work: ResearchWorkOrder
    action: ProposedResearchAction
    input_blobs: tuple[tuple[str, bytes], ...]
    worker_environment: WorkerExecutionEnvironmentIdentity | None = None
    worker_environment_requirement: WorkerExecutionEnvironmentRequirement | None = None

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
        environment_components = (
            self.worker_environment,
            self.worker_environment_requirement,
        )
        if all(item is None for item in environment_components):
            return
        if (
            type(self.worker_environment) is not WorkerExecutionEnvironmentIdentity
            or type(self.worker_environment_requirement)
            is not WorkerExecutionEnvironmentRequirement
        ):
            raise ExperimentalBrokerIntegrityError(
                "lease worker environment and requirement must be present together"
            )
        try:
            self.worker_environment_requirement.require_for(
                self.work,
                self.worker_environment,
            )
        except (TypeError, ValueError) as exc:
            raise ExperimentalBrokerIntegrityError(
                "lease worker environment components are not exactly cross-bound"
            ) from exc

    def resolved_inputs(self) -> dict[str, bytes]:
        return dict(self.input_blobs)


@dataclass(frozen=True, slots=True)
class ExperimentalBrokerResult:
    """Strictly reconstructed authority-inert completion material."""

    work: ResearchWorkOrder
    completion: ResearchWorkCompletion
    attempt: CheckedResearchAttempt
    worker_environment: WorkerExecutionEnvironmentIdentity | None = None
    worker_environment_requirement: WorkerExecutionEnvironmentRequirement | None = None
    worker_environment_claim: DeclaredWorkerEnvironmentClaim | None = None
    configured_verification_boundary: ConfiguredVerificationBoundary | None = None
    accepted_terminal: ResearchStepTerminal | None = None
    coordinator_acceptance_receipt: CoordinatorAcceptanceReceipt | None = None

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
        configured_components = (
            self.worker_environment,
            self.worker_environment_requirement,
            self.worker_environment_claim,
            self.configured_verification_boundary,
        )
        acceptance_components = (
            self.accepted_terminal,
            self.coordinator_acceptance_receipt,
        )
        if all(item is None for item in configured_components):
            if any(item is not None for item in acceptance_components):
                raise ExperimentalBrokerIntegrityError(
                    "legacy broker result cannot carry coordinator acceptance"
                )
            return
        if (
            type(self.worker_environment) is not WorkerExecutionEnvironmentIdentity
            or type(self.worker_environment_requirement)
            is not WorkerExecutionEnvironmentRequirement
            or type(self.worker_environment_claim)
            is not DeclaredWorkerEnvironmentClaim
            or type(self.configured_verification_boundary)
            is not ConfiguredVerificationBoundary
        ):
            raise ExperimentalBrokerIntegrityError(
                "broker result environment components must be present together"
            )
        try:
            self.worker_environment_requirement.require_for(
                self.work,
                self.worker_environment,
            )
            self.worker_environment_claim.require_for(
                self.worker_environment_requirement,
                self.worker_environment,
                lease_consumer_id=self.worker_environment_claim.lease_consumer_id,
                lease_generation=self.worker_environment_claim.lease_generation,
            )
            self.configured_verification_boundary.require_checker(
                self.work.checker_identity_digest
            )
        except (TypeError, ValueError) as exc:
            raise ExperimentalBrokerIntegrityError(
                "broker result environment/boundary is not exactly cross-bound"
            ) from exc
        if all(item is None for item in acceptance_components):
            return
        if (
            type(self.accepted_terminal) is not ResearchStepTerminal
            or type(self.coordinator_acceptance_receipt)
            is not CoordinatorAcceptanceReceipt
        ):
            raise ExperimentalBrokerIntegrityError(
                "broker result coordinator acceptance components differ"
            )
        try:
            self.coordinator_acceptance_receipt.require_for(
                self.worker_environment_requirement,
                self.worker_environment,
                self.worker_environment_claim,
                self.configured_verification_boundary,
                self.work,
                self.completion,
                self.attempt,
                self.attempt.check_result,
                self.accepted_terminal,
            )
        except (TypeError, ValueError) as exc:
            raise ExperimentalBrokerIntegrityError(
                "broker result coordinator acceptance is not exactly cross-bound"
            ) from exc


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
    worker_environment_identity_digest: str | None
    worker_environment_requirement_digest: str | None
    worker_environment_claim_digest: str | None
    configured_verification_boundary_digest: str | None
    accepted_terminal_digest: str | None
    coordinator_acceptance_receipt_digest: str | None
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
    worker_environment_identity_digest TEXT,
    worker_environment_identity_payload BLOB,
    worker_environment_requirement_digest TEXT UNIQUE,
    worker_environment_requirement_payload BLOB,
    configured_verification_boundary_digest TEXT,
    configured_verification_boundary_payload BLOB,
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
    worker_environment_claim_digest TEXT UNIQUE,
    worker_environment_claim_payload BLOB,
    accepted_terminal_digest TEXT UNIQUE,
    accepted_terminal_payload BLOB,
    coordinator_acceptance_receipt_digest TEXT UNIQUE,
    coordinator_acceptance_receipt_payload BLOB,
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL,
    completed_ns INTEGER,
    acknowledged_ns INTEGER,
    dead_letter_reason TEXT,
    UNIQUE (campaign_digest, decision_digest)
);

CREATE INDEX broker_work_route
ON broker_work(
    status,
    worker_identity_digest,
    checker_identity_digest,
    worker_environment_identity_digest,
    work_digest
);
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
        "worker_environment_identity_digest",
        "worker_environment_identity_payload",
        "worker_environment_requirement_digest",
        "worker_environment_requirement_payload",
        "configured_verification_boundary_digest",
        "configured_verification_boundary_payload",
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
        "worker_environment_claim_digest",
        "worker_environment_claim_payload",
        "accepted_terminal_digest",
        "accepted_terminal_payload",
        "coordinator_acceptance_receipt_digest",
        "coordinator_acceptance_receipt_payload",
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
                "worker_environment_identity_digest",
                "work_digest",
            ),
        ),
        (1, "u", 0, ("work_digest",)),
        (1, "u", 0, ("worker_environment_requirement_digest",)),
        (1, "u", 0, ("worker_environment_claim_digest",)),
        (1, "u", 0, ("accepted_terminal_digest",)),
        (1, "u", 0, ("coordinator_acceptance_receipt_digest",)),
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
        self._connection = sqlite3.connect(
            path,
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
            if not names:
                # ``Connection.executescript`` issues an implicit commit.  Run
                # each fixed statement separately so first-open schema creation
                # remains inside this immediate transaction.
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
        actual_objects = {
            row["name"]: (row["type"], _normalized_schema_sql(row["sql"]))
            for row in connection.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%'"
            )
            if type(row["sql"]) is str
        }
        if actual_objects != _EXPECTED_SCHEMA_OBJECTS:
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
        worker_environment: WorkerExecutionEnvironmentIdentity | None = None,
        configured_verification_boundary: ConfiguredVerificationBoundary | None = None,
        max_deliveries: int | None = None,
    ) -> ResearchWorkOrder:
        """Durably publish exact canonical components after CAS validation.

        Configured distributed work binds a stable worker environment for
        routing and a separate declarative verification-boundary aggregate.
        Omitting both retains the local legacy broker rehearsal path.  Supplying
        only one side is rejected because it would collapse the trust roles.
        """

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
        environment_requirement: WorkerExecutionEnvironmentRequirement | None = None
        if (worker_environment is None) != (configured_verification_boundary is None):
            raise ExperimentalBrokerError(
                "published distributed work requires both a worker environment "
                "identity and a configured verification boundary"
            )
        if worker_environment is not None:
            if type(worker_environment) is not WorkerExecutionEnvironmentIdentity:
                raise ExperimentalBrokerError(
                    "published worker environment has wrong type"
                )
            if type(configured_verification_boundary) is not ConfiguredVerificationBoundary:
                raise ExperimentalBrokerError(
                    "published verification boundary has wrong type"
                )
            try:
                environment_requirement = WorkerExecutionEnvironmentRequirement.bind(
                    work,
                    worker_environment,
                )
                configured_verification_boundary.require_checker(work.checker_identity_digest)
            except (TypeError, ValueError) as exc:
                raise ExperimentalBrokerError(
                    "published environment/boundary records do not bind this work"
                ) from exc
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
                (
                    None
                    if worker_environment is None
                    else worker_environment.worker_environment_identity_digest
                ),
                (
                    None if worker_environment is None else worker_environment.to_bytes()
                ),
                (
                    None
                    if environment_requirement is None
                    else environment_requirement.worker_environment_requirement_digest
                ),
                (
                    None
                    if environment_requirement is None
                    else environment_requirement.to_bytes()
                ),
                (
                    None
                    if configured_verification_boundary is None
                    else configured_verification_boundary.configured_verification_boundary_digest
                ),
                (
                    None
                    if configured_verification_boundary is None
                    else configured_verification_boundary.to_bytes()
                ),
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
                    "checker_identity_digest, worker_environment_identity_digest, "
                    "worker_environment_identity_payload, "
                    "worker_environment_requirement_digest, "
                    "worker_environment_requirement_payload, "
                    "configured_verification_boundary_digest, "
                    "configured_verification_boundary_payload, status, max_deliveries, "
                    "created_ns, updated_ns) VALUES ("
                    "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                (
                    existing_worker_environment,
                    existing_environment_requirement,
                    existing_verification_boundary,
                ) = (
                    self._environment_definition_from_row(existing, existing_work)
                )
                self._validate_row_lifecycle(existing)
                if (
                    existing_work != work
                    or existing_action != persisted_action
                    or existing_worker_environment != worker_environment
                    or existing_environment_requirement != environment_requirement
                    or existing_verification_boundary
                    != configured_verification_boundary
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
        *,
        worker_environment_identity_digest: str | None = None,
    ) -> ExperimentalResearchLease | None:
        """Lease work matching components and a stable worker environment.

        Legacy calls without an environment digest cannot claim configured
        distributed work, and configured workers cannot claim legacy work.
        """

        consumer = _consumer_id(consumer_id)
        worker = _canonical_digest(worker_identity_digest, "worker identity")
        checker = _canonical_digest(checker_identity_digest, "checker identity")
        worker_environment_id = (
            None
            if worker_environment_identity_digest is None
            else _canonical_digest(
                worker_environment_identity_digest,
                "worker environment identity",
            )
        )
        token, raw_token = self._next_token()
        with self._transaction() as connection:
            now = self._now()
            self._expire_leases(connection, now)
            if worker_environment_id is None:
                row = connection.execute(
                    "SELECT * FROM broker_work WHERE status = 'pending' "
                    "AND worker_identity_digest = ? "
                    "AND checker_identity_digest = ? "
                    "AND worker_environment_identity_digest IS NULL "
                    "ORDER BY work_digest LIMIT 1",
                    (worker, checker),
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM broker_work WHERE status = 'pending' "
                    "AND worker_identity_digest = ? "
                    "AND checker_identity_digest = ? "
                    "AND worker_environment_identity_digest = ? "
                    "ORDER BY work_digest LIMIT 1",
                    (worker, checker, worker_environment_id),
                ).fetchone()
            if row is None:
                return None
            work, action = self._pair_from_row(row)
            worker_environment, environment_requirement, _ = (
                self._environment_definition_from_row(row, work)
            )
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
                worker_environment,
                environment_requirement,
            )

    def heartbeat(
        self, lease: ExperimentalResearchLease
    ) -> ExperimentalResearchLease:
        """Extend one still-current lease without changing its generation."""

        if type(lease) is not ExperimentalResearchLease:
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
        return ExperimentalResearchLease(
            lease.consumer_id,
            lease.generation,
            lease.lease_token,
            expires,
            lease.work,
            lease.action,
            lease.input_blobs,
            lease.worker_environment,
            lease.worker_environment_requirement,
        )

    def complete(
        self,
        lease: ExperimentalResearchLease,
        attempt: CheckedResearchAttempt,
        *,
        worker_environment_claim: DeclaredWorkerEnvironmentClaim | None = None,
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
        if attempt.submission is None or attempt.check_result is None:
            raise ExperimentalBrokerError(
                "distributed completion requires a submitted, checked result; "
                "execution/checker failures remain transport failures"
            )
        completion = ResearchWorkCompletion.bind(lease.work, attempt)
        if lease.worker_environment is None:
            if worker_environment_claim is not None:
                raise ExperimentalBrokerError(
                    "legacy work cannot accept a worker environment claim"
                )
        else:
            if (
                type(worker_environment_claim) is not DeclaredWorkerEnvironmentClaim
                or type(lease.worker_environment_requirement)
                is not WorkerExecutionEnvironmentRequirement
            ):
                raise ExperimentalBrokerError(
                    "configured completion requires its exact worker environment claim"
                )
            try:
                worker_environment_claim.require_for(
                    lease.worker_environment_requirement,
                    lease.worker_environment,
                    lease_consumer_id=lease.consumer_id,
                    lease_generation=lease.generation,
                )
            except (TypeError, ValueError) as exc:
                raise ExperimentalBrokerError(
                    "completion worker environment claim is not exactly bound"
                ) from exc
            if attempt.telemetry.measurement_state != "unmeasured_external_import":
                raise ExperimentalBrokerError(
                    "configured completion telemetry must be an unmeasured external "
                    "import; worker-authored counters cannot charge campaign budgets"
                )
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
                    worker_environment_claim,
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
                    worker_environment_claim,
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
                    "check_result_payload = ?, worker_environment_claim_digest = ?, "
                    "worker_environment_claim_payload = ?, completed_ns = ?, "
                    "updated_ns = ? "
                    "WHERE sequence = ? AND status = 'leased'",
                    (
                        completion.completion_digest,
                        completion_payload,
                        submission_payload,
                        telemetry_payload,
                        check_payload,
                        (
                            None
                            if worker_environment_claim is None
                            else worker_environment_claim.worker_environment_claim_digest
                        ),
                        (
                            None if worker_environment_claim is None
                            else worker_environment_claim.to_bytes()
                        ),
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
        *,
        configured_verification_boundary: ConfiguredVerificationBoundary | None = None,
        terminal: ResearchStepTerminal | None = None,
        acceptance_receipt: CoordinatorAcceptanceReceipt | None = None,
    ) -> ExperimentalBrokerWorkState:
        """Atomically persist post-replay acceptance and acknowledge transport.

        Configured distributed work requires the exact configured verification
        boundary, committed journal terminal, and coordinator-created receipt.
        Legacy local rehearsal work accepts no such provenance.  Validation
        here is structural and non-authoritative: the broker does not own or
        query the journal, so storing a terminal payload and cross-bound
        receipt is not proof that the terminal exists in an authoritative
        journal.  The coordinator is the trusted caller that establishes that
        fact before invoking this method.
        """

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
            result = self._result_from_row(row)
            configured = result.worker_environment is not None
            acceptance_components = (
                configured_verification_boundary,
                terminal,
                acceptance_receipt,
            )
            if not configured:
                if any(item is not None for item in acceptance_components):
                    raise ExperimentalBrokerError(
                        "legacy acknowledgment cannot carry coordinator acceptance "
                        "provenance"
                    )
            else:
                if (
                    type(configured_verification_boundary) is not ConfiguredVerificationBoundary
                    or type(terminal) is not ResearchStepTerminal
                    or type(acceptance_receipt) is not CoordinatorAcceptanceReceipt
                    or result.configured_verification_boundary != configured_verification_boundary
                    or type(result.worker_environment_requirement)
                    is not WorkerExecutionEnvironmentRequirement
                    or type(result.worker_environment_claim)
                    is not DeclaredWorkerEnvironmentClaim
                ):
                    raise ExperimentalBrokerError(
                        "configured acknowledgment requires exact coordinator "
                        "acceptance provenance"
                    )
                try:
                    acceptance_receipt.require_for(
                        result.worker_environment_requirement,
                        result.worker_environment,
                        result.worker_environment_claim,
                        configured_verification_boundary,
                        result.work,
                        result.completion,
                        result.attempt,
                        result.attempt.check_result,
                        terminal,
                    )
                except (TypeError, ValueError) as exc:
                    raise ExperimentalBrokerError(
                        "acknowledgment receipt is not exactly cross-bound"
                    ) from exc
            if row["status"] == "completed":
                changed = connection.execute(
                    "UPDATE broker_work SET status = 'acknowledged', "
                    "accepted_terminal_digest = ?, accepted_terminal_payload = ?, "
                    "coordinator_acceptance_receipt_digest = ?, "
                    "coordinator_acceptance_receipt_payload = ?, "
                    "acknowledged_ns = ?, updated_ns = ? "
                    "WHERE sequence = ? AND status = 'completed'",
                    (
                        None if terminal is None else terminal.terminal_digest,
                        None if terminal is None else _strict_bytes(terminal),
                        None
                        if acceptance_receipt is None
                        else acceptance_receipt.acceptance_receipt_digest,
                        None
                        if acceptance_receipt is None
                        else acceptance_receipt.to_bytes(),
                        now,
                        now,
                        row["sequence"],
                    ),
                ).rowcount
                if changed != 1:
                    raise ExperimentalBrokerIntegrityError(
                        "atomic broker acknowledgment changed an unexpected row count"
                    )
                row = self._row_for_work(connection, work_id)
                self._validate_row_lifecycle(row)
                self._result_from_row(row)
            elif configured:
                if (
                    result.accepted_terminal != terminal
                    or result.coordinator_acceptance_receipt != acceptance_receipt
                ):
                    raise ExperimentalBrokerConflict(
                        "work already has different coordinator acceptance"
                    )
            return self._state_from_row(row)

    def result(self, work_digest: str) -> ExperimentalBrokerResult | None:
        work_id = _canonical_digest(work_digest, "work_digest")
        with self._read_transaction() as connection:
            row = self._row_for_work(connection, work_id)
            if row["status"] not in ("completed", "acknowledged"):
                return None
            self._validate_row_lifecycle(row)
            return self._result_from_row(row)

    def resolved_inputs(self, work: ResearchWorkOrder) -> dict[str, bytes]:
        """Return exact ordinary inputs for coordinator-owned checker replay."""

        if type(work) is not ResearchWorkOrder:
            raise ExperimentalBrokerError("resolved-input work has wrong type")
        work.require_valid_digest()
        with self._read_transaction() as connection:
            row = self._row_for_work(connection, work.work_digest)
            durable_work, _ = self._pair_from_row(row)
            self._validate_row_lifecycle(row)
            if durable_work != work:
                raise ExperimentalBrokerIntegrityError(
                    "resolved-input work differs from durable broker work"
                )
            return dict(self._ordinary_inputs(work.input_blob_digests))

    def state(self, work_digest: str) -> ExperimentalBrokerWorkState:
        work_id = _canonical_digest(work_digest, "work_digest")
        with self._transaction() as connection:
            now = self._now()
            row = self._row_for_work(connection, work_id)
            work, _ = self._pair_from_row(row)
            self._environment_definition_from_row(row, work)
            self._validate_row_lifecycle(row)
            if row["status"] == "leased" and int(row["lease_expires_ns"]) <= now:
                self._expire_row(connection, row, now)
                row = self._row_for_work(connection, work_id)
            work, _ = self._pair_from_row(row)
            self._environment_definition_from_row(row, work)
            self._validate_row_lifecycle(row)
            return self._state_from_row(row)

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
        """Revalidate SQLite, canonical components, work inputs, and submissions.

        Accepted-terminal ordinary/derived references belong to the journal and
        are not all broker-owned CAS inputs; authoritative journal replay must
        validate those separately.
        """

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
                self._environment_definition_from_row(row, work)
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
        worker_environment_claim: DeclaredWorkerEnvironmentClaim | None,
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
            or existing.worker_environment_claim != worker_environment_claim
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

    def _environment_definition_from_row(
        self,
        row: sqlite3.Row,
        work: ResearchWorkOrder,
    ) -> tuple[
        WorkerExecutionEnvironmentIdentity | None,
        WorkerExecutionEnvironmentRequirement | None,
        ConfiguredVerificationBoundary | None,
    ]:
        worker_payload = row["worker_environment_identity_payload"]
        requirement_payload = row["worker_environment_requirement_payload"]
        boundary_payload = row["configured_verification_boundary_payload"]
        payloads = (worker_payload, requirement_payload, boundary_payload)
        indexed = (
            row["worker_environment_identity_digest"],
            row["worker_environment_requirement_digest"],
            row["configured_verification_boundary_digest"],
        )
        if all(item is None for item in payloads):
            if any(item is not None for item in indexed):
                raise ExperimentalBrokerIntegrityError(
                    "broker environment indexes exist without canonical payloads"
                )
            return None, None, None
        if any(type(item) is not bytes for item in payloads):
            raise ExperimentalBrokerIntegrityError(
                "broker environment definition payloads must be exact bytes"
            )
        try:
            worker_environment = WorkerExecutionEnvironmentIdentity.from_bytes(
                worker_payload
            )
            requirement = WorkerExecutionEnvironmentRequirement.from_bytes(
                requirement_payload
            )
            configured_verification_boundary = ConfiguredVerificationBoundary.from_bytes(
                boundary_payload
            )
            requirement.require_for(work, worker_environment)
            configured_verification_boundary.require_checker(work.checker_identity_digest)
        except Exception as exc:
            raise ExperimentalBrokerIntegrityError(
                "broker environment definition failed strict reconstruction"
            ) from exc
        if (
            row["worker_environment_identity_digest"]
            != worker_environment.worker_environment_identity_digest
            or row["worker_environment_requirement_digest"]
            != requirement.worker_environment_requirement_digest
            or row["configured_verification_boundary_digest"]
            != configured_verification_boundary.configured_verification_boundary_digest
        ):
            raise ExperimentalBrokerIntegrityError(
                "broker indexed environments differ from canonical records"
            )
        return worker_environment, requirement, configured_verification_boundary

    def _result_from_row(self, row: sqlite3.Row) -> ExperimentalBrokerResult:
        work, action = self._pair_from_row(row)
        worker_environment, requirement, configured_boundary = (
            self._environment_definition_from_row(row, work)
        )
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
            claim = None
            if worker_environment is not None:
                if type(requirement) is not WorkerExecutionEnvironmentRequirement:
                    raise ExperimentalBrokerIntegrityError(
                        "broker result lacks its worker environment requirement"
                    )
                claim = DeclaredWorkerEnvironmentClaim.from_bytes(
                    row["worker_environment_claim_payload"]
                )
                claim.require_for(
                    requirement,
                    worker_environment,
                    lease_consumer_id=claim.lease_consumer_id,
                    lease_generation=claim.lease_generation,
                )
                if (
                    row["worker_environment_claim_digest"]
                    != claim.worker_environment_claim_digest
                    or row["lease_consumer_id"] != claim.lease_consumer_id
                    or row["generation"] != claim.lease_generation
                ):
                    raise ExperimentalBrokerIntegrityError(
                        "indexed worker environment claim differs from its lease"
                    )
            terminal = None
            acceptance_receipt = None
            if row["accepted_terminal_payload"] is not None:
                terminal_data = _decode_canonical_json(
                    row["accepted_terminal_payload"],
                    "broker accepted terminal",
                )
                parsed_terminal = ResearchStepTerminal.from_dict(terminal_data)  # type: ignore[arg-type]
                if type(parsed_terminal) is not ResearchStepTerminal:
                    raise TypeError("terminal parser returned another type")
                terminal = parsed_terminal
                acceptance_receipt = CoordinatorAcceptanceReceipt.from_bytes(
                    row["coordinator_acceptance_receipt_payload"]
                )
                if (
                    worker_environment is None
                    or type(requirement) is not WorkerExecutionEnvironmentRequirement
                    or type(claim) is not DeclaredWorkerEnvironmentClaim
                    or type(configured_boundary) is not ConfiguredVerificationBoundary
                ):
                    raise ExperimentalBrokerIntegrityError(
                        "coordinator acceptance lacks its configured verification "
                        "boundary"
                    )
                acceptance_receipt.require_for(
                    requirement,
                    worker_environment,
                    claim,
                    configured_boundary,
                    work,
                    completion,
                    attempt,
                    attempt.check_result,
                    terminal,
                )
                if (
                    row["accepted_terminal_digest"] != terminal.terminal_digest
                    or row["coordinator_acceptance_receipt_digest"]
                    != acceptance_receipt.acceptance_receipt_digest
                ):
                    raise ExperimentalBrokerIntegrityError(
                        "indexed coordinator acceptance differs from canonical records"
                    )
        except ExperimentalBrokerIntegrityError:
            raise
        except Exception as exc:
            raise ExperimentalBrokerIntegrityError(
                "broker completion components failed strict reconstruction"
            ) from exc
        return ExperimentalBrokerResult(
            work,
            completion,
            attempt,
            worker_environment,
            requirement,
            claim,
            configured_boundary,
            terminal,
            acceptance_receipt,
        )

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
        lease: ExperimentalResearchLease,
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
        worker_environment, requirement, _ = self._environment_definition_from_row(
            row, work
        )
        if (
            work != lease.work
            or action != lease.action
            or worker_environment != lease.worker_environment
            or requirement != lease.worker_environment_requirement
        ):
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
            work, _ = self._pair_from_row(row)
            self._environment_definition_from_row(row, work)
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
            worker_environment_identity_digest=(
                row["worker_environment_identity_digest"]
            ),
            worker_environment_requirement_digest=(
                row["worker_environment_requirement_digest"]
            ),
            worker_environment_claim_digest=row["worker_environment_claim_digest"],
            configured_verification_boundary_digest=(
                row["configured_verification_boundary_digest"]
            ),
            accepted_terminal_digest=row["accepted_terminal_digest"],
            coordinator_acceptance_receipt_digest=(
                row["coordinator_acceptance_receipt_digest"]
            ),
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
        if status in ("leased", "completed", "acknowledged", "dead_letter") and (
            row["delivery_count"] == 0
        ):
            raise ExperimentalBrokerIntegrityError(
                "delivered broker work has a zero delivery generation"
            )
        if status == "dead_letter" and (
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
        chronology = [row["created_ns"]]
        if row["completed_ns"] is not None:
            chronology.append(row["completed_ns"])
        if row["acknowledged_ns"] is not None:
            chronology.append(row["acknowledged_ns"])
        chronology.append(row["updated_ns"])
        if chronology != sorted(chronology):
            raise ExperimentalBrokerIntegrityError(
                "broker lifecycle timestamps are not chronological"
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
            "worker_environment_identity_payload",
            "worker_environment_requirement_payload",
            "configured_verification_boundary_payload",
            "worker_environment_claim_payload",
            "accepted_terminal_payload",
            "coordinator_acceptance_receipt_payload",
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
            "submission_payload",
            "telemetry_payload",
            "check_result_payload",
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
        for name in (
            "worker_environment_identity_digest",
            "worker_environment_requirement_digest",
            "configured_verification_boundary_digest",
            "worker_environment_claim_digest",
            "accepted_terminal_digest",
            "coordinator_acceptance_receipt_digest",
        ):
            if row[name] is not None:
                try:
                    validate_digest(row[name])
                except (TypeError, ValueError) as exc:
                    raise ExperimentalBrokerIntegrityError(
                        f"broker {name} is malformed"
                    ) from exc
        environment_definition = (
            "worker_environment_identity_digest",
            "worker_environment_identity_payload",
            "worker_environment_requirement_digest",
            "worker_environment_requirement_payload",
            "configured_verification_boundary_digest",
            "configured_verification_boundary_payload",
        )
        configured = all(row[name] is not None for name in environment_definition)
        if configured != any(
            row[name] is not None for name in environment_definition
        ):
            raise ExperimentalBrokerIntegrityError(
                "broker environment definition columns are inconsistent"
            )
        worker_claim = (
            "worker_environment_claim_digest",
            "worker_environment_claim_payload",
        )
        has_worker_claim = all(row[name] is not None for name in worker_claim)
        if has_worker_claim != any(row[name] is not None for name in worker_claim):
            raise ExperimentalBrokerIntegrityError(
                "broker worker environment claim columns are inconsistent"
            )
        if has_worker_claim != (configured and completed):
            raise ExperimentalBrokerIntegrityError(
                "broker worker claim differs from work/completion lifecycle"
            )
        acceptance = (
            "accepted_terminal_digest",
            "accepted_terminal_payload",
            "coordinator_acceptance_receipt_digest",
            "coordinator_acceptance_receipt_payload",
        )
        has_acceptance = all(row[name] is not None for name in acceptance)
        if has_acceptance != any(row[name] is not None for name in acceptance):
            raise ExperimentalBrokerIntegrityError(
                "broker coordinator acceptance columns are inconsistent"
            )
        if has_acceptance != (configured and status == "acknowledged"):
            raise ExperimentalBrokerIntegrityError(
                "broker coordinator acceptance differs from acknowledgment stage"
            )
        result_columns = (
            "completion_digest",
            "completion_payload",
            "submission_payload",
            "telemetry_payload",
            "check_result_payload",
            "worker_environment_claim_digest",
            "worker_environment_claim_payload",
            "accepted_terminal_digest",
            "accepted_terminal_payload",
            "coordinator_acceptance_receipt_digest",
            "coordinator_acceptance_receipt_payload",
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
        expected_dead_letter_reason = (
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
    "ExperimentalBrokerConflict",
    "ExperimentalBrokerCounts",
    "ExperimentalBrokerError",
    "ExperimentalBrokerIntegrityError",
    "ExperimentalBrokerLeaseLost",
    "ExperimentalBrokerResult",
    "ExperimentalBrokerWorkState",
    "ExperimentalResearchLease",
    "ExperimentalSQLiteResearchBroker",
]
