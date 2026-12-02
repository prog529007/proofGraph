"""Append-only SQLite ledger for canonical records and attempt event streams.

The ledger knows nothing about graphs or proof semantics.  It stores immutable
canonical byte records, indexes which records are attempts, and associates a
strictly ordered stream of typed event records with each attempt.  Domain state
is reconstructed by folding those events with a caller-supplied reducer.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Callable, ClassVar, Iterator, Mapping, TypeVar

from .canonical import (
    CanonicalizationError,
    DigestValidationError,
    SCHEMA_VERSION,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
    validate_digest,
)
from .errors import ConflictError, IntegrityError, ProofGraphError
from .models import AttemptEvent as AttemptEventModel
from .models import AttemptRecord as AttemptRecordModel


LEDGER_SCHEMA_VERSION = 1
ATTEMPT_RECORD_TYPE = "AttemptRecord"
ATTEMPT_EVENT_RECORD_TYPE = "AttemptEvent"
_ATTEMPT_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_IDENTITY_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_KNOWN_IDENTITY_FIELDS = frozenset(
    {"digest", "artifact_digest", "claim_digest", "edge_digest"}
)


class LedgerError(ProofGraphError):
    """Base class for ledger failures."""


class UnsupportedLedgerVersion(LedgerError):
    """Raised when a database uses a schema this implementation cannot read."""


class LedgerClosedError(LedgerError):
    """Raised when an operation is attempted after closing the ledger."""


class LedgerIntegrityError(LedgerError, IntegrityError):
    """Raised when durable data violates content or ordering invariants."""


class RecordConflictError(LedgerError, ConflictError):
    """Raised when an existing content ID is reintroduced non-identically."""


class AttemptNotFound(LedgerError, KeyError):
    """Raised when an attempt ID is not indexed by the ledger."""


class EventOrderError(LedgerError, ValueError):
    """Raised when an event would create a gap or reorder an attempt stream."""


class EventConflictError(LedgerError, ConflictError):
    """Raised when an occupied attempt sequence is reintroduced differently."""


class IdentityFieldRequired(LedgerError, ValueError):
    """Raised when an embedded record identity was not explicitly declared."""


def _exact_bytes(data: bytes | bytearray | memoryview) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("canonical record data must be bytes-like")


def _label(name: str, value: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not value or value.strip() != value or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty, trimmed string without NUL")
    return value


def _sequence(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("event sequence must be a non-negative integer")
    return value


def _attempt_id(value: str) -> str:
    if not isinstance(value, str) or _ATTEMPT_ID_RE.fullmatch(value) is None:
        raise ValueError(
            "attempt ID must match [A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
        )
    return value


def _identity_field(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _IDENTITY_FIELD_RE.fullmatch(value) is None:
        raise ValueError(
            "identity field must match [A-Za-z_][A-Za-z0-9_]{0,63}"
        )
    return value


def _canonical_object(canonical_bytes: bytes) -> dict[str, Any]:
    """Decode one current-version canonical JSON record exactly."""

    try:
        decoded = json.loads(canonical_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise LedgerIntegrityError("record bytes are not valid UTF-8 JSON") from exc
    if not isinstance(decoded, dict):
        raise LedgerIntegrityError("canonical ledger records must be JSON objects")
    try:
        encoded = canonical_json_bytes(decoded)
    except CanonicalizationError as exc:
        raise LedgerIntegrityError("record is outside the canonical JSON profile") from exc
    if encoded != canonical_bytes:
        raise LedgerIntegrityError("record bytes are not in canonical JSON form")
    schema_version = decoded.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise LedgerIntegrityError(
            f"canonical ledger records require integer schema_version "
            f"{SCHEMA_VERSION}"
        )
    return decoded


def _derive_record_identity(
    canonical_bytes: bytes,
    identity_field: str | None,
) -> tuple[str, str, dict[str, Any]]:
    """Return ``(record_id, envelope_digest, decoded_record)``.

    A declared schema/domain identity is computed with its field omitted, as in
    :func:`proofgraph.canonical.record_digest`.  Digestless envelopes use their
    exact-byte hash, but only when no known identity field is present.
    """

    decoded = _canonical_object(canonical_bytes)
    envelope_digest = sha256_digest(canonical_bytes)
    validated_field = _identity_field(identity_field)
    if validated_field is None:
        embedded = sorted(_KNOWN_IDENTITY_FIELDS.intersection(decoded))
        if embedded:
            raise IdentityFieldRequired(
                "record contains identity field(s) "
                f"{', '.join(embedded)}; declare identity_field explicitly"
            )
        return envelope_digest, envelope_digest, decoded

    if validated_field not in decoded:
        raise LedgerIntegrityError(
            f"record has no declared identity field {validated_field!r}"
        )
    try:
        declared = validate_digest(decoded[validated_field])
        actual = record_digest(decoded, validated_field)
    except (DigestValidationError, TypeError, ValueError) as exc:
        raise LedgerIntegrityError(
            f"invalid record identity field {validated_field!r}"
        ) from exc
    if declared != actual:
        raise LedgerIntegrityError(
            f"declared record identity {declared} does not match {actual}"
        )
    return declared, envelope_digest, decoded


def _parse_attempt_record(decoded: Mapping[str, Any]) -> AttemptRecordModel:
    try:
        parsed = AttemptRecordModel.from_dict(decoded)
        assert isinstance(parsed, AttemptRecordModel)
        _attempt_id(parsed.attempt_id)
    except (TypeError, ValueError) as exc:
        raise LedgerIntegrityError("invalid canonical AttemptRecord") from exc
    return parsed


def _parse_attempt_event(decoded: Mapping[str, Any]) -> AttemptEventModel:
    try:
        parsed = AttemptEventModel.from_dict(decoded)
        assert isinstance(parsed, AttemptEventModel)
        _attempt_id(parsed.attempt_id)
    except (TypeError, ValueError) as exc:
        raise LedgerIntegrityError("invalid canonical AttemptEvent") from exc
    return parsed


@dataclass(frozen=True, slots=True)
class CanonicalRecord:
    """An immutable record addressed by its schema or envelope SHA-256 ID."""

    content_id: str
    kind: str
    canonical_bytes: bytes
    identity_field: str | None
    envelope_digest: str

    @property
    def record_id(self) -> str:
        return self.content_id

    @property
    def content_digest(self) -> str:
        """SHA-256 of the complete canonical envelope bytes."""

        return self.envelope_digest


@dataclass(frozen=True, slots=True)
class AttemptRecord:
    """A canonical record explicitly indexed as an attempt."""

    attempt_id: str
    record: CanonicalRecord


@dataclass(frozen=True, slots=True)
class AttemptEvent:
    """One immutable member of an attempt's ordered event stream."""

    attempt_id: str
    sequence: int
    event_type: str
    record: CanonicalRecord

    @property
    def event_id(self) -> str:
        return self.record.content_id

    @property
    def canonical_bytes(self) -> bytes:
        return self.record.canonical_bytes


State = TypeVar("State")


class SQLiteLedger:
    """A transactional append-only ledger backed by a filesystem SQLite DB."""

    schema_version: ClassVar[int] = LEDGER_SCHEMA_VERSION
    _DERIVED_INDEXES: ClassVar[dict[str, str]] = {
        "idx_canonical_records_kind": (
            "CREATE INDEX idx_canonical_records_kind "
            "ON canonical_records(record_kind, record_id)"
        ),
        "idx_canonical_records_envelope": (
            "CREATE INDEX idx_canonical_records_envelope "
            "ON canonical_records(envelope_digest, record_id)"
        ),
        "idx_attempt_events_event_id": (
            "CREATE INDEX idx_attempt_events_event_id "
            "ON attempt_events(event_id, attempt_id, sequence)"
        ),
        "idx_attempt_events_type": (
            "CREATE INDEX idx_attempt_events_type "
            "ON attempt_events(event_type, attempt_id, sequence)"
        ),
    }

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        timeout: float = 30.0,
    ) -> None:
        if str(path) == ":memory:":
            raise ValueError("a filesystem database is required for WAL durability")
        database_path = Path(path)
        database_path.parent.mkdir(parents=True, exist_ok=True)
        self.path = database_path.resolve(strict=False)
        self._lock = threading.RLock()
        self._closed = False
        self._projection_write_depth = 0
        self._connection = sqlite3.connect(
            self.path,
            timeout=timeout,
            isolation_level=None,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.create_function(
            "proofgraph_projection_write_allowed",
            0,
            lambda: int(self._projection_write_depth > 0),
        )
        try:
            self._configure_connection(timeout)
            self._initialize_schema()
        except BaseException:
            self._connection.close()
            self._closed = True
            raise

    def __enter__(self) -> "SQLiteLedger":
        self._ensure_open()
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()

    @property
    def journal_mode(self) -> str:
        with self._lock:
            self._ensure_open()
            row = self._connection.execute("PRAGMA journal_mode").fetchone()
            assert row is not None
            return str(row[0]).lower()

    @property
    def foreign_keys_enabled(self) -> bool:
        with self._lock:
            self._ensure_open()
            row = self._connection.execute("PRAGMA foreign_keys").fetchone()
            assert row is not None
            return bool(row[0])

    @property
    def derived_index_names(self) -> tuple[str, ...]:
        return tuple(self._DERIVED_INDEXES)

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._connection.close()
            self._closed = True

    def append_record(
        self,
        kind: str,
        canonical_bytes: bytes | bytearray | memoryview,
        *,
        identity_field: str | None = None,
        expected_id: str | None = None,
    ) -> CanonicalRecord:
        """Append a canonical record, or return an identical existing one.

        ``identity_field`` is mandatory whenever the record contains a known
        embedded identity field.  Digestless canonical envelopes are keyed by
        their complete exact-byte SHA-256 digest.  Every envelope must carry
        the current integer ``schema_version``; the ledger never inserts one
        implicitly because doing so would change canonical bytes and identity.
        """

        validated_kind = _label("record kind", kind)
        if validated_kind in {ATTEMPT_RECORD_TYPE, ATTEMPT_EVENT_RECORD_TYPE}:
            raise ValueError(
                f"{validated_kind} records must use the typed append API"
            )
        validated_identity_field = _identity_field(identity_field)
        exact = _exact_bytes(canonical_bytes)
        content_id, envelope_digest, _ = _derive_record_identity(
            exact, validated_identity_field
        )
        self._check_expected_id(content_id, expected_id)
        with self._write_transaction():
            return self._append_record_locked(
                content_id,
                validated_kind,
                exact,
                validated_identity_field,
                envelope_digest,
            )

    def append_attempt(
        self,
        attempt_id: str,
        canonical_bytes: bytes | bytearray | memoryview,
        *,
        kind: str = ATTEMPT_RECORD_TYPE,
        expected_id: str | None = None,
    ) -> AttemptRecord:
        """Append and explicitly index a canonical attempt record."""

        validated_attempt = _attempt_id(attempt_id)
        validated_kind = _label("record kind", kind)
        if validated_kind != ATTEMPT_RECORD_TYPE:
            raise ValueError(f"attempt record kind must be {ATTEMPT_RECORD_TYPE!r}")
        exact = _exact_bytes(canonical_bytes)
        record_id, envelope_digest, decoded = _derive_record_identity(exact, None)
        parsed_attempt = _parse_attempt_record(decoded)
        if parsed_attempt.attempt_id != validated_attempt:
            raise LedgerIntegrityError(
                "attempt index ID does not match canonical AttemptRecord.attempt_id"
            )
        self._check_expected_id(record_id, expected_id)
        with self._write_transaction():
            record = self._append_record_locked(
                record_id,
                validated_kind,
                exact,
                None,
                envelope_digest,
            )
            existing = self._connection.execute(
                "SELECT attempt_id, record_id FROM attempts WHERE attempt_id = ?",
                (validated_attempt,),
            ).fetchone()
            if existing is None:
                with self._projection_writes_locked():
                    self._connection.execute(
                        "INSERT INTO attempts(attempt_id, record_id) VALUES (?, ?)",
                        (validated_attempt, record_id),
                    )
            elif str(existing["record_id"]) != record_id:
                raise RecordConflictError(
                    f"attempt ID {validated_attempt!r} already indexes a different record"
                )
            return AttemptRecord(attempt_id=validated_attempt, record=record)

    def append_event(
        self,
        attempt_id: str,
        sequence: int,
        event_type: str,
        canonical_bytes: bytes | bytearray | memoryview,
        *,
        record_kind: str = ATTEMPT_EVENT_RECORD_TYPE,
        identity_field: str = "digest",
        expected_id: str | None = None,
    ) -> AttemptEvent:
        """Append exactly the next event for an attempt.

        Sequences start at zero.  Retrying an already occupied sequence is
        idempotent only when the event type, record kind, ID, and exact bytes all
        match.  All other retries fail without changing the database.
        """

        validated_attempt = _attempt_id(attempt_id)
        validated_sequence = _sequence(sequence)
        validated_event_type = _label("event type", event_type)
        validated_record_kind = _label("record kind", record_kind)
        if validated_record_kind != ATTEMPT_EVENT_RECORD_TYPE:
            raise ValueError(
                f"event record kind must be {ATTEMPT_EVENT_RECORD_TYPE!r}"
            )
        validated_identity_field = _identity_field(identity_field)
        assert validated_identity_field is not None
        exact = _exact_bytes(canonical_bytes)
        event_id, envelope_digest, decoded = _derive_record_identity(
            exact, validated_identity_field
        )
        parsed_event = _parse_attempt_event(decoded)
        if parsed_event.attempt_id != validated_attempt:
            raise LedgerIntegrityError(
                "event index attempt ID does not match canonical event record"
            )
        if (
            type(parsed_event.sequence_number) is not int
            or parsed_event.sequence_number != validated_sequence
        ):
            raise LedgerIntegrityError(
                "event index sequence does not match canonical event record"
            )
        if parsed_event.event_type != validated_event_type:
            raise LedgerIntegrityError(
                "event index type does not match canonical event record"
            )
        self._check_expected_id(event_id, expected_id)

        with self._write_transaction():
            self._require_attempt_locked(validated_attempt)

            occupied = self._connection.execute(
                """
                SELECT e.attempt_id, e.sequence, e.event_type, e.event_id,
                       r.record_kind, r.identity_field, r.envelope_digest,
                       r.canonical_bytes
                  FROM attempt_events AS e
                  JOIN canonical_records AS r ON r.record_id = e.event_id
                 WHERE e.attempt_id = ? AND e.sequence = ?
                """,
                (validated_attempt, validated_sequence),
            ).fetchone()
            if occupied is not None:
                existing = self._event_from_row(occupied)
                if (
                    existing.event_id == event_id
                    and existing.event_type == validated_event_type
                    and existing.record.kind == validated_record_kind
                    and existing.record.identity_field == validated_identity_field
                    and existing.record.envelope_digest == envelope_digest
                    and existing.canonical_bytes == exact
                ):
                    return existing
                raise EventConflictError(
                    f"attempt {validated_attempt} sequence {validated_sequence} "
                    "is already occupied by a different event"
                )

            expected_sequence = self._next_sequence_locked(validated_attempt)
            if validated_sequence != expected_sequence:
                raise EventOrderError(
                    f"attempt {validated_attempt} expects sequence "
                    f"{expected_sequence}, not {validated_sequence}"
                )

            record = self._append_record_locked(
                event_id,
                validated_record_kind,
                exact,
                validated_identity_field,
                envelope_digest,
            )
            with self._projection_writes_locked():
                self._connection.execute(
                    """
                    INSERT INTO attempt_events(
                        attempt_id, sequence, event_id, event_type
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        validated_attempt,
                        validated_sequence,
                        event_id,
                        validated_event_type,
                    ),
                )
            return AttemptEvent(
                attempt_id=validated_attempt,
                sequence=validated_sequence,
                event_type=validated_event_type,
                record=record,
            )

    def get_record(self, content_id: str) -> CanonicalRecord:
        validated_id = validate_digest(content_id)
        with self._lock:
            self._ensure_open()
            row = self._connection.execute(
                """
                SELECT record_id, record_kind, identity_field, envelope_digest,
                       canonical_bytes
                  FROM canonical_records
                 WHERE record_id = ?
                """,
                (validated_id,),
            ).fetchone()
            if row is None:
                raise KeyError(validated_id)
            return self._record_from_row(row)

    def get_attempt(self, attempt_id: str) -> AttemptRecord:
        validated_id = _attempt_id(attempt_id)
        with self._lock:
            self._ensure_open()
            row = self._connection.execute(
                """
                SELECT r.record_id, r.record_kind, r.identity_field,
                       r.envelope_digest, r.canonical_bytes
                  FROM attempts AS a
                  JOIN canonical_records AS r ON r.record_id = a.record_id
                 WHERE a.attempt_id = ?
                """,
                (validated_id,),
            ).fetchone()
            if row is None:
                raise AttemptNotFound(validated_id)
            return self._attempt_from_row(row, validated_id)

    def records(self, *, kind: str | None = None) -> tuple[CanonicalRecord, ...]:
        if kind is None:
            return self._read_records(())
        return self._read_records((_label("record kind", kind),))

    def records_by_kind(self, *kinds: str) -> dict[str, tuple[CanonicalRecord, ...]]:
        """Return the requested kinds from one consistent SQLite read."""

        grouped: dict[str, list[CanonicalRecord]] = {
            _label("record kind", kind): [] for kind in kinds
        }
        if grouped:
            for record in self._read_records(tuple(grouped)):
                grouped[record.kind].append(record)
        return {kind: tuple(records) for kind, records in grouped.items()}

    def _read_records(self, kinds: tuple[str, ...]) -> tuple[CanonicalRecord, ...]:
        query = """
            SELECT record_id, record_kind, identity_field, envelope_digest,
                   canonical_bytes
              FROM canonical_records
        """
        if kinds:
            placeholders = ", ".join("?" for _ in kinds)
            query += f" WHERE record_kind IN ({placeholders})"
        query += " ORDER BY record_id"
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(query, kinds).fetchall()
            return tuple(self._record_from_row(row) for row in rows)

    def attempts(self) -> tuple[AttemptRecord, ...]:
        with self._lock:
            self._ensure_open()
            rows = self._connection.execute(
                """
                SELECT a.attempt_id, r.record_id, r.record_kind,
                       r.identity_field, r.envelope_digest, r.canonical_bytes
                  FROM attempts AS a
                  JOIN canonical_records AS r ON r.record_id = a.record_id
                 ORDER BY a.attempt_id
                """
            ).fetchall()
            return tuple(
                self._attempt_from_row(row, str(row["attempt_id"]))
                for row in rows
            )

    def events(self, attempt_id: str) -> tuple[AttemptEvent, ...]:
        validated_id = _attempt_id(attempt_id)
        with self._lock:
            self._ensure_open()
            self._require_attempt_locked(validated_id)
            rows = self._connection.execute(
                """
                SELECT e.attempt_id, e.sequence, e.event_type, e.event_id,
                       r.record_kind, r.identity_field, r.envelope_digest,
                       r.canonical_bytes
                  FROM attempt_events AS e
                  JOIN canonical_records AS r ON r.record_id = e.event_id
                 WHERE e.attempt_id = ?
                 ORDER BY e.sequence
                """,
                (validated_id,),
            ).fetchall()
            events = tuple(self._event_from_row(row) for row in rows)
            self._validate_contiguous(events, validated_id)
            return events

    def derive_attempt_state(
        self,
        attempt_id: str,
        initial_state: State,
        reducer: Callable[[State, AttemptEvent], State],
    ) -> State:
        """Derive state by folding a snapshot of the ordered event stream."""

        state = initial_state
        for event in self.events(attempt_id):
            state = reducer(state, event)
        return state

    def rebuild_derived_indexes(self) -> None:
        """Reconstruct typed projections and secondary indexes transactionally.

        ``canonical_records`` is the sole authoritative record set.  Attempt
        and event tables are typed projections derived by strict model parsing;
        ordinary SQL update/delete operations remain blocked by triggers.
        """

        with self._write_transaction():
            # Rebuilding a projection is also a trust-boundary read of the
            # immutable source set.  Validate every record, including kinds
            # which do not contribute an attempt/event row, before changing
            # any disposable projection.  This keeps legacy or out-of-band
            # versionless rows fail-closed rather than silently carrying them
            # through an otherwise successful rebuild.
            source_rows = self._connection.execute(
                """
                SELECT record_id, record_kind, identity_field, envelope_digest,
                       canonical_bytes
                  FROM canonical_records
                 ORDER BY record_id
                """
            ).fetchall()
            for row in source_rows:
                self._record_from_row(row)
            attempts, events = self._authoritative_projection_locked()

            # These two triggers are removed only while holding SQLite's
            # immediate write transaction.  DDL is transactional in SQLite, so
            # any failed validation or insertion restores both prior rows and
            # triggers on rollback.
            self._connection.execute("DROP TRIGGER IF EXISTS attempt_events_no_delete")
            self._connection.execute("DROP TRIGGER IF EXISTS attempts_no_delete")
            with self._projection_writes_locked():
                self._connection.execute("DELETE FROM attempt_events")
                self._connection.execute("DELETE FROM attempts")

                self._connection.executemany(
                    "INSERT INTO attempts(attempt_id, record_id) VALUES (?, ?)",
                    attempts,
                )
                self._connection.executemany(
                    """
                    INSERT INTO attempt_events(
                        attempt_id, sequence, event_id, event_type
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    events,
                )
            self._connection.execute(
                """
                CREATE TRIGGER attempts_no_delete
                BEFORE DELETE ON attempts
                BEGIN
                    SELECT RAISE(ABORT, 'attempts are append-only');
                END
                """
            )
            self._connection.execute(
                """
                CREATE TRIGGER attempt_events_no_delete
                BEFORE DELETE ON attempt_events
                BEGIN
                    SELECT RAISE(ABORT, 'attempt events are append-only');
                END
                """
            )

            for name in self._DERIVED_INDEXES:
                self._connection.execute(f'DROP INDEX IF EXISTS "{name}"')
            for statement in self._DERIVED_INDEXES.values():
                self._connection.execute(statement)

    # A concise alias for administrative callers.
    rebuild_indexes = rebuild_derived_indexes

    def validate_integrity(self) -> None:
        """Check SQLite, foreign-key, content-hash, and event-order integrity."""

        with self._lock:
            self._ensure_open()
            result = self._connection.execute("PRAGMA integrity_check").fetchone()
            if result is None or str(result[0]).lower() != "ok":
                detail = "missing integrity result" if result is None else str(result[0])
                raise LedgerIntegrityError(f"SQLite integrity check failed: {detail}")
            foreign_key_errors = self._connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()
            if foreign_key_errors:
                raise LedgerIntegrityError("foreign-key integrity check failed")

            record_rows = self._connection.execute(
                """
                SELECT record_id, record_kind, identity_field, envelope_digest,
                       canonical_bytes
                  FROM canonical_records
                 ORDER BY record_id
                """
            ).fetchall()
            for row in record_rows:
                self._record_from_row(row)

            expected_attempts, expected_events = self._authoritative_projection_locked()
            actual_attempts = [
                (str(row["attempt_id"]), str(row["record_id"]))
                for row in self._connection.execute(
                    """
                    SELECT attempt_id, record_id
                      FROM attempts
                     ORDER BY attempt_id, record_id
                    """
                ).fetchall()
            ]
            actual_events = [
                (
                    str(row["attempt_id"]),
                    int(row["sequence"]),
                    str(row["event_id"]),
                    str(row["event_type"]),
                )
                for row in self._connection.execute(
                    """
                    SELECT attempt_id, sequence, event_id, event_type
                      FROM attempt_events
                     ORDER BY attempt_id, sequence, event_id
                    """
                ).fetchall()
            ]
            if actual_attempts != expected_attempts:
                raise LedgerIntegrityError(
                    "attempt projection differs from authoritative records"
                )
            if actual_events != expected_events:
                raise LedgerIntegrityError(
                    "attempt-event projection differs from authoritative records"
                )

            attempt_rows = self._connection.execute(
                """
                SELECT a.attempt_id, r.record_id, r.record_kind,
                       r.identity_field, r.envelope_digest, r.canonical_bytes
                  FROM attempts AS a
                  JOIN canonical_records AS r ON r.record_id = a.record_id
                 ORDER BY a.attempt_id
                """
            ).fetchall()
            for row in attempt_rows:
                attempt_id = str(row["attempt_id"])
                self._attempt_from_row(row, attempt_id)
                event_rows = self._connection.execute(
                    """
                    SELECT e.attempt_id, e.sequence, e.event_type, e.event_id,
                           r.record_kind, r.identity_field, r.envelope_digest,
                           r.canonical_bytes
                      FROM attempt_events AS e
                      JOIN canonical_records AS r ON r.record_id = e.event_id
                     WHERE e.attempt_id = ?
                     ORDER BY e.sequence
                    """,
                    (attempt_id,),
                ).fetchall()
                for expected, event_row in enumerate(event_rows):
                    event = self._event_from_row(event_row)
                    if event.sequence != expected:
                        raise LedgerIntegrityError(
                            f"attempt {attempt_id} has event-order gap at {expected}"
                        )

    def _configure_connection(self, timeout: float) -> None:
        timeout_ms = max(0, int(timeout * 1000))
        self._connection.execute(f"PRAGMA busy_timeout = {timeout_ms}")
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA recursive_triggers = ON")
        self._connection.execute("PRAGMA synchronous = FULL")
        row = self._connection.execute("PRAGMA journal_mode = WAL").fetchone()
        mode = "" if row is None else str(row[0]).lower()
        if mode != "wal":
            raise LedgerError(f"SQLite refused WAL mode (reported {mode!r})")
        if not self.foreign_keys_enabled:
            raise LedgerError("SQLite foreign-key enforcement could not be enabled")

    def _initialize_schema(self) -> None:
        row = self._connection.execute("PRAGMA user_version").fetchone()
        current_version = 0 if row is None else int(row[0])
        if current_version not in (0, self.schema_version):
            raise UnsupportedLedgerVersion(
                f"database schema {current_version}, supported {self.schema_version}"
            )

        statements = (
            """
            CREATE TABLE IF NOT EXISTS canonical_records (
                record_id TEXT PRIMARY KEY
                    CHECK (
                        length(record_id) = 71
                        AND substr(record_id, 1, 7) = 'sha256:'
                        AND substr(record_id, 8) NOT GLOB '*[^0-9a-f]*'
                    ),
                record_kind TEXT NOT NULL
                    CHECK (
                        length(record_kind) > 0
                        AND trim(record_kind) = record_kind
                        AND instr(record_kind, char(0)) = 0
                    ),
                identity_field TEXT
                    CHECK (
                        identity_field IS NULL
                        OR (
                            length(identity_field) BETWEEN 1 AND 64
                            AND substr(identity_field, 1, 1) GLOB '[A-Za-z_]'
                            AND identity_field NOT GLOB '*[^A-Za-z0-9_]*'
                        )
                    ),
                envelope_digest TEXT NOT NULL
                    CHECK (
                        length(envelope_digest) = 71
                        AND substr(envelope_digest, 1, 7) = 'sha256:'
                        AND substr(envelope_digest, 8) NOT GLOB '*[^0-9a-f]*'
                    ),
                canonical_bytes BLOB NOT NULL
                    CHECK (typeof(canonical_bytes) = 'blob')
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS attempts (
                attempt_id TEXT PRIMARY KEY
                    CHECK (
                        length(attempt_id) BETWEEN 1 AND 128
                        AND substr(attempt_id, 1, 1) GLOB '[A-Za-z0-9]'
                        AND attempt_id NOT GLOB '*[^A-Za-z0-9._:-]*'
                    ),
                record_id TEXT NOT NULL
                    REFERENCES canonical_records(record_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS attempt_events (
                attempt_id TEXT NOT NULL
                    REFERENCES attempts(attempt_id),
                sequence INTEGER NOT NULL
                    CHECK (typeof(sequence) = 'integer' AND sequence >= 0),
                event_id TEXT NOT NULL
                    REFERENCES canonical_records(record_id),
                event_type TEXT NOT NULL
                    CHECK (
                        length(event_type) > 0
                        AND trim(event_type) = event_type
                        AND instr(event_type, char(0)) = 0
                    ),
                PRIMARY KEY (attempt_id, sequence)
            )
            """,
            """
            CREATE TRIGGER IF NOT EXISTS canonical_records_no_update
            BEFORE UPDATE ON canonical_records
            BEGIN
                SELECT RAISE(ABORT, 'canonical_records are immutable');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS canonical_records_no_replace
            BEFORE INSERT ON canonical_records
            WHEN EXISTS (
                SELECT 1 FROM canonical_records WHERE record_id = NEW.record_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'canonical record ID already exists');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS canonical_records_no_delete
            BEFORE DELETE ON canonical_records
            BEGIN
                SELECT RAISE(ABORT, 'canonical_records are append-only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempts_no_update
            BEFORE UPDATE ON attempts
            BEGIN
                SELECT RAISE(ABORT, 'attempts are immutable');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempts_no_external_insert
            BEFORE INSERT ON attempts
            WHEN proofgraph_projection_write_allowed() != 1
            BEGIN
                SELECT RAISE(ABORT, 'attempt projection writes are guarded');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempts_no_replace
            BEFORE INSERT ON attempts
            WHEN EXISTS (
                SELECT 1 FROM attempts WHERE attempt_id = NEW.attempt_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'attempt ID already exists');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempts_no_delete
            BEFORE DELETE ON attempts
            BEGIN
                SELECT RAISE(ABORT, 'attempts are append-only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempt_events_no_update
            BEFORE UPDATE ON attempt_events
            BEGIN
                SELECT RAISE(ABORT, 'attempt events are immutable');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempt_events_no_external_insert
            BEFORE INSERT ON attempt_events
            WHEN proofgraph_projection_write_allowed() != 1
            BEGIN
                SELECT RAISE(ABORT, 'attempt event projection writes are guarded');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempt_events_no_replace
            BEFORE INSERT ON attempt_events
            WHEN EXISTS (
                SELECT 1
                  FROM attempt_events
                 WHERE attempt_id = NEW.attempt_id
                   AND sequence = NEW.sequence
            )
            BEGIN
                SELECT RAISE(ABORT, 'attempt event position already exists');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempt_events_no_delete
            BEFORE DELETE ON attempt_events
            BEGIN
                SELECT RAISE(ABORT, 'attempt events are append-only');
            END
            """,
            """
            CREATE TRIGGER IF NOT EXISTS attempt_events_strict_order
            BEFORE INSERT ON attempt_events
            WHEN NEW.sequence != COALESCE(
                (
                    SELECT MAX(sequence) + 1
                      FROM attempt_events
                     WHERE attempt_id = NEW.attempt_id
                ),
                0
            )
            BEGIN
                SELECT RAISE(ABORT, 'attempt event sequence is not next');
            END
            """,
        )

        with self._write_transaction():
            for statement in statements:
                self._connection.execute(statement)
            for statement in self._DERIVED_INDEXES.values():
                idempotent_statement = statement.replace(
                    "CREATE INDEX", "CREATE INDEX IF NOT EXISTS", 1
                )
                self._connection.execute(idempotent_statement)
            if current_version == 0:
                self._connection.execute(
                    f"PRAGMA user_version = {self.schema_version}"
                )

    @contextmanager
    def _projection_writes_locked(self) -> Iterator[None]:
        """Enable typed-projection DML on this connection for one guarded scope."""

        self._projection_write_depth += 1
        try:
            yield
        finally:
            self._projection_write_depth -= 1

    @contextmanager
    def _write_transaction(self) -> Iterator[None]:
        with self._lock:
            self._ensure_open()
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise
            else:
                try:
                    self._connection.execute("COMMIT")
                except BaseException:
                    if self._connection.in_transaction:
                        self._connection.execute("ROLLBACK")
                    raise

    def _append_record_locked(
        self,
        content_id: str,
        kind: str,
        canonical_bytes: bytes,
        identity_field: str | None,
        envelope_digest: str,
    ) -> CanonicalRecord:
        row = self._connection.execute(
            """
            SELECT record_id, record_kind, identity_field, envelope_digest,
                   canonical_bytes
              FROM canonical_records
             WHERE record_id = ?
            """,
            (content_id,),
        ).fetchone()
        if row is not None:
            existing = self._record_from_row(row)
            if (
                existing.kind == kind
                and existing.identity_field == identity_field
                and existing.envelope_digest == envelope_digest
                and existing.canonical_bytes == canonical_bytes
            ):
                return existing
            raise RecordConflictError(
                f"record {content_id} already exists with non-identical metadata or bytes"
            )

        self._connection.execute(
            """
            INSERT INTO canonical_records(
                record_id, record_kind, identity_field, envelope_digest,
                canonical_bytes
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                content_id,
                kind,
                identity_field,
                envelope_digest,
                sqlite3.Binary(canonical_bytes),
            ),
        )
        return CanonicalRecord(
            content_id=content_id,
            kind=kind,
            canonical_bytes=canonical_bytes,
            identity_field=identity_field,
            envelope_digest=envelope_digest,
        )

    def _authoritative_projection_locked(
        self,
    ) -> tuple[list[tuple[str, str]], list[tuple[str, int, str, str]]]:
        rows = self._connection.execute(
            """
            SELECT record_id, record_kind, identity_field, envelope_digest,
                   canonical_bytes
              FROM canonical_records
             WHERE record_kind IN (?, ?)
             ORDER BY record_kind, record_id
            """,
            (ATTEMPT_RECORD_TYPE, ATTEMPT_EVENT_RECORD_TYPE),
        ).fetchall()

        attempt_records: dict[str, str] = {}
        event_records: dict[tuple[str, int], tuple[str, str]] = {}
        for row in rows:
            record = self._record_from_row(row)
            decoded = _canonical_object(record.canonical_bytes)
            if record.kind == ATTEMPT_RECORD_TYPE:
                if record.identity_field is not None:
                    raise LedgerIntegrityError(
                        "AttemptRecord projection source has an identity field"
                    )
                parsed_attempt = _parse_attempt_record(decoded)
                prior = attempt_records.get(parsed_attempt.attempt_id)
                if prior is not None and prior != record.content_id:
                    raise LedgerIntegrityError(
                        f"ambiguous AttemptRecord role for {parsed_attempt.attempt_id!r}"
                    )
                attempt_records[parsed_attempt.attempt_id] = record.content_id
                continue

            if record.identity_field != "digest":
                raise LedgerIntegrityError(
                    "AttemptEvent projection source must declare identity field 'digest'"
                )
            parsed_event = _parse_attempt_event(decoded)
            if parsed_event.digest != record.content_id:
                raise LedgerIntegrityError(
                    "AttemptEvent schema identity differs from canonical record identity"
                )
            position = (parsed_event.attempt_id, parsed_event.sequence_number)
            prior_event = event_records.get(position)
            current_event = (record.content_id, parsed_event.event_type)
            if prior_event is not None and prior_event != current_event:
                raise LedgerIntegrityError(
                    "ambiguous AttemptEvent role at "
                    f"{parsed_event.attempt_id!r} sequence {parsed_event.sequence_number}"
                )
            event_records[position] = current_event

        for attempt_id, _sequence_number in event_records:
            if attempt_id not in attempt_records:
                raise LedgerIntegrityError(
                    f"AttemptEvent references missing AttemptRecord {attempt_id!r}"
                )

        grouped_sequences: dict[str, list[int]] = {}
        for attempt_id, sequence_number in event_records:
            grouped_sequences.setdefault(attempt_id, []).append(sequence_number)
        for attempt_id, sequence_numbers in grouped_sequences.items():
            for expected, actual in enumerate(sorted(sequence_numbers)):
                if actual != expected:
                    raise LedgerIntegrityError(
                        f"AttemptEvent records for {attempt_id!r} have a gap at {expected}"
                    )

        attempts = sorted(attempt_records.items())
        events = [
            (attempt_id, sequence_number, event_id, event_type)
            for (attempt_id, sequence_number), (event_id, event_type) in sorted(
                event_records.items()
            )
        ]
        return attempts, events

    @staticmethod
    def _check_expected_id(actual_id: str, expected_id: str | None) -> None:
        if expected_id is not None:
            try:
                validated_expected = validate_digest(expected_id)
            except (DigestValidationError, TypeError) as exc:
                raise LedgerIntegrityError("expected record ID is malformed") from exc
            if validated_expected != actual_id:
                raise LedgerIntegrityError(
                    f"expected record ID {validated_expected}, derived {actual_id}"
                )

    def _require_attempt_locked(self, attempt_id: str) -> None:
        row = self._connection.execute(
            "SELECT 1 FROM attempts WHERE attempt_id = ?", (attempt_id,)
        ).fetchone()
        if row is None:
            raise AttemptNotFound(attempt_id)

    def _next_sequence_locked(self, attempt_id: str) -> int:
        row = self._connection.execute(
            """
            SELECT COUNT(*) AS event_count, MAX(sequence) AS maximum
              FROM attempt_events
             WHERE attempt_id = ?
            """,
            (attempt_id,),
        ).fetchone()
        assert row is not None
        count = int(row["event_count"])
        maximum = row["maximum"]
        if count == 0:
            return 0
        expected_maximum = count - 1
        if maximum is None or int(maximum) != expected_maximum:
            raise LedgerIntegrityError(
                f"attempt {attempt_id} contains a non-contiguous event stream"
            )
        return count

    @staticmethod
    def _record_from_row(row: sqlite3.Row) -> CanonicalRecord:
        record_id = str(row["record_id"] if "record_id" in row.keys() else row["event_id"])
        try:
            validate_digest(record_id)
        except (DigestValidationError, TypeError) as exc:
            raise LedgerIntegrityError(f"invalid stored record ID: {record_id!r}") from exc
        canonical_bytes = bytes(row["canonical_bytes"])
        identity_field_raw = row["identity_field"]
        identity_field = (
            None if identity_field_raw is None else str(identity_field_raw)
        )
        try:
            actual_id, actual_envelope, _ = _derive_record_identity(
                canonical_bytes, identity_field
            )
        except (LedgerError, ValueError) as exc:
            if isinstance(exc, LedgerIntegrityError):
                raise
            raise LedgerIntegrityError("invalid stored identity metadata") from exc
        if actual_id != record_id:
            raise LedgerIntegrityError(
                f"stored record identity {record_id} derives as {actual_id}"
            )
        envelope_digest = str(row["envelope_digest"])
        if envelope_digest != actual_envelope:
            raise LedgerIntegrityError(
                f"stored envelope digest {envelope_digest} derives as {actual_envelope}"
            )
        return CanonicalRecord(
            content_id=record_id,
            kind=str(row["record_kind"]),
            canonical_bytes=canonical_bytes,
            identity_field=identity_field,
            envelope_digest=envelope_digest,
        )

    @classmethod
    def _event_from_row(cls, row: sqlite3.Row) -> AttemptEvent:
        record = cls._record_from_row(row)
        attempt_id = str(row["attempt_id"])
        sequence = int(row["sequence"])
        event_type = str(row["event_type"])
        decoded = _canonical_object(record.canonical_bytes)
        if record.kind != ATTEMPT_EVENT_RECORD_TYPE:
            raise LedgerIntegrityError("event projection points to a non-event record")
        if record.identity_field is None:
            raise LedgerIntegrityError("indexed event record has no schema identity")
        parsed = _parse_attempt_event(decoded)
        if parsed.attempt_id != attempt_id:
            raise LedgerIntegrityError("event attempt index disagrees with its record")
        if parsed.sequence_number != sequence:
            raise LedgerIntegrityError("event sequence index disagrees with its record")
        if parsed.event_type != event_type:
            raise LedgerIntegrityError("event type index disagrees with its record")
        return AttemptEvent(
            attempt_id=attempt_id,
            sequence=sequence,
            event_type=event_type,
            record=record,
        )

    @staticmethod
    def _attempt_from_row(row: sqlite3.Row, attempt_id: str) -> AttemptRecord:
        record = SQLiteLedger._record_from_row(row)
        decoded = _canonical_object(record.canonical_bytes)
        if record.kind != ATTEMPT_RECORD_TYPE:
            raise LedgerIntegrityError("attempt projection points to a non-attempt record")
        if record.identity_field is not None:
            raise LedgerIntegrityError("AttemptRecord must use its opaque attempt ID")
        parsed = _parse_attempt_record(decoded)
        if parsed.attempt_id != attempt_id:
            raise LedgerIntegrityError("attempt index disagrees with its record")
        return AttemptRecord(attempt_id=attempt_id, record=record)

    @staticmethod
    def _validate_contiguous(
        events: tuple[AttemptEvent, ...], attempt_id: str
    ) -> None:
        for expected, event in enumerate(events):
            if event.sequence != expected:
                raise LedgerIntegrityError(
                    f"attempt {attempt_id} has event-order gap at {expected}"
                )

    def _ensure_open(self) -> None:
        if self._closed:
            raise LedgerClosedError("ledger is closed")


# A shorter spelling for consumers that select the SQLite implementation.
Ledger = SQLiteLedger


__all__ = [
    "AttemptEvent",
    "AttemptNotFound",
    "AttemptRecord",
    "CanonicalRecord",
    "EventConflictError",
    "EventOrderError",
    "LEDGER_SCHEMA_VERSION",
    "Ledger",
    "LedgerClosedError",
    "LedgerError",
    "LedgerIntegrityError",
    "RecordConflictError",
    "SQLiteLedger",
    "UnsupportedLedgerVersion",
]
