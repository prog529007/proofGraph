"""Deterministic, non-authoritative campaign observation projections.

The immutable ledger remains the source of truth.  This module provides a
closed read contract for status pages and future user interfaces without
granting proof, trust, audit, or reproduction authority.  It deliberately
imports only ProofGraph's neutral core; domain packages remain isolated.

Version 1 supports exactly one campaign per workspace.  Unknown record kinds
are retained as opaque record nodes and change-feed entries.  Relationships
are emitted only by schema-owned extractors for known core records -- digest-
shaped fields in unknown payloads are never guessed to be links.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from types import MappingProxyType
from typing import Any

from .bundle import ReproductionBundleManifest
from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    validate_digest,
)
from .campaign import (
    AttemptOutputBinding,
    CampaignCandidateAction,
    CampaignRunPolicy,
    CampaignSchedulingDecision,
    NodeCommandSpec,
    NodeCommandSpecV2,
)
from .closure import ClosureRepository
from .errors import IntegrityError, ProofGraphError
from .graph import DependencyClosure
from .ledger import (
    ATTEMPT_EVENT_RECORD_TYPE,
    ATTEMPT_RECORD_TYPE,
    CanonicalRecord,
    SQLiteLedger,
)
from .interfaces import Storage
from .manifest import SemanticLockApproval
from .models import (
    AcceptancePolicy,
    Artifact,
    AttemptEvent,
    AttemptRecord,
    AttemptTelemetry,
    AuditRecord,
    AuditStatus,
    CampaignActivationRecord,
    CampaignSpec,
    CampaignTraceIndex,
    Claim,
    ClaimStatus,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    NodeSpec,
    PolicyComparisonRecord,
    ProblemManifest,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    StalenessRecord,
    StrictModel,
    TrustClassification,
    ValidationRecord,
    ValidatorCommandSpec,
    ValidatorExecutionRecord,
    ValidatorRegistry,
    ValidatorWorkflowSpec,
)
from .report import CampaignDossier


CAMPAIGN_CHANGE_TYPE = "CampaignChange@1"
CAMPAIGN_SNAPSHOT_TYPE = "CampaignObservationSnapshot@1"
ATTEMPT_STATUS_VIEW_TYPE = "AttemptStatusView@1"
CLAIM_STATUS_VIEW_TYPE = "ClaimStatusView@1"
OBSERVATION_AUTHORITY = "observational_non_authoritative"
ONE_CAMPAIGN_SCOPE = "one_workspace_one_campaign"
RECORD_APPENDED = "record_appended"
ATTEMPT_SCHEDULED = "attempt_scheduled"
ATTEMPT_EVENT_APPENDED = "attempt_event_appended"
OBSERVATION_INDEX_SCHEMA_VERSION = 1
_ATTEMPT_STATUSES = frozenset(
    {
        "executor_crashed",
        "failed",
        "invalid_output",
        "running",
        "sandbox_failure",
        "scheduled",
        "signaled",
        "succeeded",
        "timed_out",
    }
)
_TERMINAL_ATTEMPT_EVENT_TYPES = frozenset(
    {
        "cache_hit",
        "executor_crashed",
        "failed",
        "invalid_output",
        "sandbox_failure",
        "signaled",
        "succeeded",
        "timed_out",
    }
)


class ObservationError(ProofGraphError):
    """Base class for campaign read-model failures."""


class ObservationIntegrityError(ObservationError, IntegrityError):
    """Known records cannot form a strict, internally consistent read model."""


@dataclass(frozen=True, slots=True)
class ObservationAppendEntry:
    """Observation-owned append metadata; never part of canonical authority."""

    cursor: int
    change_type: str
    record: CanonicalRecord
    attempt_id: str | None = None
    attempt_sequence: int | None = None
    event_type: str | None = None


class ObservationIndex:
    """Concurrent-safe durable cursor sidecar for an immutable v1 ledger.

    Existing ledger rows are discovered in SQLite insertion order.  The
    assigned cursor is persisted only in this observation-owned database and
    therefore cannot affect record identities, ledger schema, or proof status.
    """

    schema_version = OBSERVATION_INDEX_SCHEMA_VERSION

    def __init__(
        self,
        ledger: SQLiteLedger,
        path: str | Path | None = None,
    ) -> None:
        if not isinstance(ledger, SQLiteLedger):
            raise TypeError("ledger must be a SQLiteLedger")
        self.ledger = ledger
        default_path = ledger.path.parent / "runs" / "observation.sqlite3"
        configured = default_path if path is None else Path(path)
        configured.parent.mkdir(parents=True, exist_ok=True)
        if configured.exists() and configured.is_symlink():
            raise ObservationIntegrityError("observation index must not be a symlink")
        self.path = configured.resolve(strict=False)
        if self.path == ledger.path:
            raise ObservationIntegrityError(
                "observation index must be separate from the canonical ledger"
            )
        self._initialize()

    @property
    def latest_cursor(self) -> int:
        self.sync()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COALESCE(MAX(cursor), 0) FROM observation_append_log"
            ).fetchone()
            assert row is not None
            return int(row[0])

    def cursor_for(self, record_id: str) -> int:
        requested = validate_digest(record_id)
        self.sync()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT cursor FROM observation_append_log WHERE record_id = ?",
                (requested,),
            ).fetchone()
            if row is None:
                raise KeyError(requested)
            return int(row[0])

    def entries(
        self,
        *,
        after_cursor: int = 0,
        limit: int | None = None,
    ) -> tuple[ObservationAppendEntry, ...]:
        if isinstance(after_cursor, bool) or not isinstance(after_cursor, int):
            raise TypeError("after_cursor must be an integer")
        if after_cursor < 0:
            raise ValueError("after_cursor must be non-negative")
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0
        ):
            raise ValueError("limit must be a positive integer when supplied")
        self.sync()
        with self._connect() as connection:
            connection.execute("BEGIN")
            try:
                tail_row = connection.execute(
                    "SELECT COALESCE(MAX(cursor), 0) FROM observation_append_log"
                ).fetchone()
                assert tail_row is not None
                tail = int(tail_row[0])
                if after_cursor > tail:
                    raise ValueError(
                        f"after_cursor {after_cursor} is beyond observation tail {tail}"
                    )
                sql = """
                    SELECT cursor, change_type, record_id, record_kind,
                           envelope_digest, identity_field, attempt_id,
                           attempt_sequence, event_type
                      FROM observation_append_log
                     WHERE cursor > ?
                     ORDER BY cursor
                """
                parameters: tuple[object, ...]
                if limit is None:
                    parameters = (after_cursor,)
                else:
                    sql += " LIMIT ?"
                    parameters = (after_cursor, limit)
                rows = connection.execute(sql, parameters).fetchall()
                connection.execute("COMMIT")
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
        result: list[ObservationAppendEntry] = []
        for expected, row in enumerate(rows, start=after_cursor + 1):
            cursor = int(row["cursor"])
            if cursor != expected:
                raise ObservationIntegrityError(
                    f"observation cursor gap at {expected}"
                )
            record = self.ledger.get_record(str(row["record_id"]))
            self._require_matching_row(row, record)
            result.append(
                ObservationAppendEntry(
                    cursor=cursor,
                    change_type=str(row["change_type"]),
                    record=record,
                    attempt_id=(
                        None if row["attempt_id"] is None else str(row["attempt_id"])
                    ),
                    attempt_sequence=(
                        None
                        if row["attempt_sequence"] is None
                        else int(row["attempt_sequence"])
                    ),
                    event_type=(
                        None if row["event_type"] is None else str(row["event_type"])
                    ),
                )
            )
        return tuple(result)

    def sync(self) -> None:
        """Discover committed canonical rows and assign each one cursor once."""

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                # Serialize discovery as well as assignment.  A second observer
                # cannot extend the sidecar between our ledger snapshot and
                # validation of the already-indexed prefix.
                ordered_records = self._source_records_in_order()
                by_id = {record.content_id: record for record in ordered_records}
                existing = connection.execute(
                    """
                    SELECT cursor, change_type, record_id, record_kind,
                           envelope_digest, identity_field, attempt_id,
                           attempt_sequence, event_type
                      FROM observation_append_log
                     ORDER BY cursor
                    """
                ).fetchall()
                existing_ids = tuple(str(row["record_id"]) for row in existing)
                source_prefix = tuple(
                    record.content_id
                    for record in ordered_records[: len(existing_ids)]
                )
                if existing_ids != source_prefix:
                    raise ObservationIntegrityError(
                        "observation index is not an exact append-order prefix "
                        "of its ledger"
                    )
                for expected, row in enumerate(existing, start=1):
                    if int(row["cursor"]) != expected:
                        raise ObservationIntegrityError(
                            f"observation cursor gap at {expected}"
                        )
                    record = by_id.get(str(row["record_id"]))
                    if record is None:
                        raise ObservationIntegrityError(
                            "observation index references a record absent from its ledger"
                        )
                    self._require_matching_row(row, record)
                indexed = {str(row["record_id"]) for row in existing}
                for record in ordered_records:
                    if record.content_id in indexed:
                        continue
                    metadata = self._metadata(record)
                    connection.execute(
                        """
                        INSERT INTO observation_append_log(
                            change_type, record_id, record_kind,
                            envelope_digest, identity_field, attempt_id,
                            attempt_sequence, event_type
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        metadata,
                    )
                connection.execute("COMMIT")
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(
            self.path,
            timeout=30.0,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute("PRAGMA synchronous = FULL")
        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as connection:
            mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()
            if mode is None or str(mode[0]).lower() != "wal":
                raise ObservationIntegrityError(
                    "SQLite refused WAL mode for the observation index"
                )
            version_row = connection.execute("PRAGMA user_version").fetchone()
            current = 0 if version_row is None else int(version_row[0])
            if current not in (0, self.schema_version):
                raise ObservationIntegrityError(
                    f"unsupported observation index schema {current}"
                )
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS observation_append_log (
                        cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                        change_type TEXT NOT NULL,
                        record_id TEXT NOT NULL UNIQUE,
                        record_kind TEXT NOT NULL,
                        envelope_digest TEXT NOT NULL,
                        identity_field TEXT,
                        attempt_id TEXT,
                        attempt_sequence INTEGER,
                        event_type TEXT
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS observation_append_log_no_update
                    BEFORE UPDATE ON observation_append_log
                    BEGIN
                        SELECT RAISE(ABORT, 'observation cursors are immutable');
                    END
                    """
                )
                connection.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS observation_append_log_no_delete
                    BEFORE DELETE ON observation_append_log
                    BEGIN
                        SELECT RAISE(ABORT, 'observation cursors are append-only');
                    END
                    """
                )
                if current == 0:
                    connection.execute(
                        f"PRAGMA user_version = {self.schema_version}"
                    )
                connection.execute("COMMIT")
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise

    def _source_records_in_order(self) -> tuple[CanonicalRecord, ...]:
        source = sqlite3.connect(
            f"file:{self.ledger.path}?mode=ro",
            uri=True,
            timeout=30.0,
            isolation_level=None,
        )
        try:
            source.execute("PRAGMA query_only = ON")
            rows = source.execute(
                "SELECT record_id FROM canonical_records ORDER BY rowid"
            ).fetchall()
        finally:
            source.close()
        return tuple(self.ledger.get_record(str(row[0])) for row in rows)

    @staticmethod
    def _metadata(record: CanonicalRecord) -> tuple[object, ...]:
        change_type = RECORD_APPENDED
        attempt_id: str | None = None
        attempt_sequence: int | None = None
        event_type: str | None = None
        value = _canonical_object(record.canonical_bytes)
        if record.kind == ATTEMPT_RECORD_TYPE:
            attempt = AttemptRecord.from_dict(value)
            assert isinstance(attempt, AttemptRecord)
            change_type = ATTEMPT_SCHEDULED
            attempt_id = attempt.attempt_id
        elif record.kind == ATTEMPT_EVENT_RECORD_TYPE:
            event = AttemptEvent.from_dict(value)
            assert isinstance(event, AttemptEvent)
            change_type = ATTEMPT_EVENT_APPENDED
            attempt_id = event.attempt_id
            attempt_sequence = event.sequence_number
            event_type = event.event_type
        return (
            change_type,
            record.content_id,
            record.kind,
            record.envelope_digest,
            record.identity_field,
            attempt_id,
            attempt_sequence,
            event_type,
        )

    @staticmethod
    def _require_matching_row(row: sqlite3.Row, record: CanonicalRecord) -> None:
        expected = ObservationIndex._metadata(record)
        actual = (
            str(row["change_type"]),
            str(row["record_id"]),
            str(row["record_kind"]),
            str(row["envelope_digest"]),
            None if row["identity_field"] is None else str(row["identity_field"]),
            None if row["attempt_id"] is None else str(row["attempt_id"]),
            None
            if row["attempt_sequence"] is None
            else int(row["attempt_sequence"]),
            None if row["event_type"] is None else str(row["event_type"]),
        )
        if actual != expected:
            raise ObservationIntegrityError(
                f"observation metadata drifted for record {record.content_id}"
            )


def _nonempty(name: str, value: object) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise SchemaValidationError(f"{name} must be a non-empty trimmed string")
    return value


def _reason_codes(name: str, values: tuple[str, ...]) -> None:
    if not values:
        raise SchemaValidationError(f"{name} must not be empty")
    if values != tuple(sorted(set(values))):
        raise SchemaValidationError(f"{name} must be sorted and duplicate-free")
    for value in values:
        _nonempty(name, value)


def _canonical_object(payload: bytes) -> dict[str, Any]:
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ObservationIntegrityError("record is not a UTF-8 JSON object") from exc
    if not isinstance(decoded, dict) or canonical_json_bytes(decoded) != payload:
        raise ObservationIntegrityError("record is not a canonical JSON object")
    return decoded


@dataclass(frozen=True, slots=True, kw_only=True)
class ObservationRecordRef(StrictModel):
    """Identity and envelope metadata for one immutable ledger record."""

    schema_version: int = SCHEMA_VERSION
    record_id: str
    kind: str
    envelope_digest: str
    identity_field: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_digest(self.record_id)
        validate_digest(self.envelope_digest)
        _nonempty("ObservationRecordRef.kind", self.kind)
        if self.identity_field is not None:
            _nonempty("ObservationRecordRef.identity_field", self.identity_field)


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignChange(StrictModel):
    """One replayable, cursor-ordered campaign change notification."""

    schema_version: int = SCHEMA_VERSION
    type: str = CAMPAIGN_CHANGE_TYPE
    authority: str = OBSERVATION_AUTHORITY
    campaign_spec_digest: str
    cursor: int
    change_type: str
    record: ObservationRecordRef
    attempt_id: str | None = None
    attempt_sequence: int | None = None
    event_type: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != CAMPAIGN_CHANGE_TYPE:
            raise SchemaValidationError(
                f"CampaignChange.type must equal {CAMPAIGN_CHANGE_TYPE!r}"
            )
        if self.authority != OBSERVATION_AUTHORITY:
            raise SchemaValidationError(
                "CampaignChange.authority must mark the view non-authoritative"
            )
        validate_digest(self.campaign_spec_digest)
        if self.cursor <= 0:
            raise SchemaValidationError("CampaignChange.cursor must be positive")
        if self.change_type not in {
            RECORD_APPENDED,
            ATTEMPT_SCHEDULED,
            ATTEMPT_EVENT_APPENDED,
        }:
            raise SchemaValidationError("CampaignChange.change_type is unsupported")
        if self.change_type == RECORD_APPENDED:
            if any(
                value is not None
                for value in (self.attempt_id, self.attempt_sequence, self.event_type)
            ):
                raise SchemaValidationError(
                    "a record_appended change cannot carry attempt metadata"
                )
        elif self.change_type == ATTEMPT_SCHEDULED:
            _nonempty("CampaignChange.attempt_id", self.attempt_id)
            if self.record.kind != ATTEMPT_RECORD_TYPE:
                raise SchemaValidationError(
                    "an attempt_scheduled change must reference AttemptRecord"
                )
            if self.attempt_sequence is not None or self.event_type is not None:
                raise SchemaValidationError(
                    "an attempt_scheduled change cannot carry event metadata"
                )
        else:
            _nonempty("CampaignChange.attempt_id", self.attempt_id)
            _nonempty("CampaignChange.event_type", self.event_type)
            if self.record.kind != ATTEMPT_EVENT_RECORD_TYPE:
                raise SchemaValidationError(
                    "an attempt_event_appended change must reference AttemptEvent"
                )
            if self.attempt_sequence is None or self.attempt_sequence < 0:
                raise SchemaValidationError(
                    "an attempt event change requires a non-negative sequence"
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class ObservationRelationship(StrictModel):
    """One schema-declared link between two present ledger records."""

    schema_version: int = SCHEMA_VERSION
    relation: str
    role: str
    ordinal: int
    source_record_id: str
    target_record_id: str
    hyperedge_digest: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonempty("ObservationRelationship.relation", self.relation)
        _nonempty("ObservationRelationship.role", self.role)
        if self.ordinal < 0:
            raise SchemaValidationError(
                "ObservationRelationship.ordinal must be non-negative"
            )
        validate_digest(self.source_record_id)
        validate_digest(self.target_record_id)
        if self.hyperedge_digest is not None:
            validate_digest(self.hyperedge_digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class ObservationBlocker(StrictModel):
    """Stable reason that a declared relationship could not be materialized."""

    schema_version: int = SCHEMA_VERSION
    code: str
    source_record_id: str
    relation: str
    target_kind: str
    target_id: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonempty("ObservationBlocker.code", self.code)
        _nonempty("ObservationBlocker.relation", self.relation)
        _nonempty("ObservationBlocker.target_kind", self.target_kind)
        validate_digest(self.source_record_id)
        # Attempt IDs are the only schema links which do not use digests.
        if self.target_kind != "AttemptRecordByAttemptId":
            validate_digest(self.target_id)
        else:
            _nonempty("ObservationBlocker.target_id", self.target_id)


@dataclass(frozen=True, slots=True, kw_only=True)
class EvidenceHyperedgeView(StrictModel):
    """A grouped evidence edge; child/evidence arrays are never flattened."""

    schema_version: int = SCHEMA_VERSION
    edge_digest: str
    kind: str
    parent_claim_digest: str
    child_claim_digests: tuple[str, ...]
    evidence_artifact_digests: tuple[str, ...]
    assembly_artifact_digest: str | None = None
    coverage_obligation_digest: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _nonempty("EvidenceHyperedgeView.kind", self.kind)
        for digest in (
            self.edge_digest,
            self.parent_claim_digest,
            *self.child_claim_digests,
            *self.evidence_artifact_digests,
        ):
            validate_digest(digest)
        if self.assembly_artifact_digest is not None:
            validate_digest(self.assembly_artifact_digest)
        if self.coverage_obligation_digest is not None:
            validate_digest(self.coverage_obligation_digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class ArtifactObservation(StrictModel):
    schema_version: int = SCHEMA_VERSION
    artifact_digest: str
    payload_digest: str
    kind: str
    problem_version: str
    domain_pack_and_version: str
    producer_attempt: str
    parent_artifact_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_digest(self.artifact_digest)
        validate_digest(self.payload_digest)
        _nonempty("ArtifactObservation.kind", self.kind)
        _nonempty("ArtifactObservation.problem_version", self.problem_version)
        _nonempty(
            "ArtifactObservation.domain_pack_and_version",
            self.domain_pack_and_version,
        )
        _nonempty("ArtifactObservation.producer_attempt", self.producer_attempt)
        for digest in self.parent_artifact_digests:
            validate_digest(digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class AttemptStatusView(StrictModel):
    """Versioned operational status derived only by folding attempt events."""

    schema_version: int = SCHEMA_VERSION
    type: str = ATTEMPT_STATUS_VIEW_TYPE
    attempt_id: str
    attempt_record_digest: str
    campaign_spec_digest: str
    status: str
    reason_codes: tuple[str, ...]
    parent_attempt_ids: tuple[str, ...]
    node_spec_digest: str
    input_artifact_digests: tuple[str, ...]
    imported_artifact_digests: tuple[str, ...]
    event_count: int
    last_sequence: int | None = None
    terminal_event_digest: str | None = None
    recovery_count: int = 0
    cache_hit: bool = False
    resource_usage: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != ATTEMPT_STATUS_VIEW_TYPE:
            raise SchemaValidationError(
                f"AttemptStatusView.type must equal {ATTEMPT_STATUS_VIEW_TYPE!r}"
            )
        _nonempty("AttemptStatusView.attempt_id", self.attempt_id)
        _nonempty("AttemptStatusView.status", self.status)
        if self.status not in _ATTEMPT_STATUSES:
            raise SchemaValidationError("AttemptStatusView.status is unsupported")
        validate_digest(self.attempt_record_digest)
        validate_digest(self.campaign_spec_digest)
        validate_digest(self.node_spec_digest)
        _reason_codes("AttemptStatusView.reason_codes", self.reason_codes)
        for digest in (*self.input_artifact_digests, *self.imported_artifact_digests):
            validate_digest(digest)
        if min(self.event_count, self.recovery_count) < 0:
            raise SchemaValidationError("attempt counts must be non-negative")
        if self.last_sequence is None:
            if self.event_count != 0:
                raise SchemaValidationError(
                    "an attempt without last_sequence must have zero events"
                )
        elif self.last_sequence != self.event_count - 1:
            raise SchemaValidationError(
                "AttemptStatusView.last_sequence must match event_count"
            )
        if self.terminal_event_digest is not None:
            validate_digest(self.terminal_event_digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class ClaimStatusView(StrictModel):
    """Orthogonal, explicitly non-authoritative status dimensions for a claim."""

    schema_version: int = SCHEMA_VERSION
    type: str = CLAIM_STATUS_VIEW_TYPE
    claim_digest: str
    problem_version: str
    kind: str
    statement_artifact_digest: str
    logical_scope: ScopeRef
    truth_status: ClaimStatus
    truth_reason_codes: tuple[str, ...]
    closure_record_digests: tuple[str, ...]
    trust_state: str
    trust_classifications: tuple[TrustClassification, ...]
    trust_reason_codes: tuple[str, ...]
    audit_status: AuditStatus
    audit_reason_codes: tuple[str, ...]
    reproduction_levels: tuple[ReproductionLevel, ...]
    reproduction_reason_codes: tuple[str, ...]
    stale: bool
    staleness_reason_codes: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != CLAIM_STATUS_VIEW_TYPE:
            raise SchemaValidationError(
                f"ClaimStatusView.type must equal {CLAIM_STATUS_VIEW_TYPE!r}"
            )
        validate_digest(self.claim_digest)
        validate_digest(self.statement_artifact_digest)
        _nonempty("ClaimStatusView.problem_version", self.problem_version)
        _nonempty("ClaimStatusView.kind", self.kind)
        if self.closure_record_digests != tuple(
            sorted(set(self.closure_record_digests))
        ):
            raise SchemaValidationError(
                "ClaimStatusView closure records must be sorted and unique"
            )
        for digest in self.closure_record_digests:
            validate_digest(digest)
        if self.trust_state not in {
            "unverified",
            "validation_recorded",
            "validation_failure_recorded",
        }:
            raise SchemaValidationError("ClaimStatusView.trust_state is unsupported")
        if self.trust_classifications != tuple(
            sorted(set(self.trust_classifications), key=lambda value: value.value)
        ):
            raise SchemaValidationError(
                "ClaimStatusView trust classifications must be sorted and unique"
            )
        if self.reproduction_levels != tuple(
            sorted(set(self.reproduction_levels), key=lambda value: value.value)
        ):
            raise SchemaValidationError(
                "ClaimStatusView reproduction levels must be sorted and unique"
            )
        for name in (
            "truth_reason_codes",
            "trust_reason_codes",
            "audit_reason_codes",
            "reproduction_reason_codes",
            "staleness_reason_codes",
        ):
            _reason_codes(f"ClaimStatusView.{name}", getattr(self, name))


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignObservationSnapshot(StrictModel):
    """Deterministic point-in-time projection for one campaign workspace."""

    schema_version: int = SCHEMA_VERSION
    type: str = CAMPAIGN_SNAPSHOT_TYPE
    authority: str = OBSERVATION_AUTHORITY
    workspace_scope: str = ONE_CAMPAIGN_SCOPE
    campaign_spec_digest: str
    campaign_id: str
    problem_version: str
    root_claim_digest: str
    cursor: int
    records: tuple[ObservationRecordRef, ...]
    relationships: tuple[ObservationRelationship, ...]
    claims: tuple[ClaimStatusView, ...]
    evidence_hyperedges: tuple[EvidenceHyperedgeView, ...]
    artifacts: tuple[ArtifactObservation, ...]
    attempts: tuple[AttemptStatusView, ...]
    frontier: tuple[str, ...]
    blockers: tuple[ObservationBlocker, ...]
    budget: Mapping[str, Any]
    resource_usage: Mapping[str, Any]
    opaque_record_kinds: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != CAMPAIGN_SNAPSHOT_TYPE:
            raise SchemaValidationError(
                f"snapshot type must equal {CAMPAIGN_SNAPSHOT_TYPE!r}"
            )
        if self.authority != OBSERVATION_AUTHORITY:
            raise SchemaValidationError("snapshot must be explicitly non-authoritative")
        if self.workspace_scope != ONE_CAMPAIGN_SCOPE:
            raise SchemaValidationError(
                "CampaignObservationSnapshot supports one campaign per workspace"
            )
        validate_digest(self.campaign_spec_digest)
        validate_digest(self.root_claim_digest)
        _nonempty("CampaignObservationSnapshot.campaign_id", self.campaign_id)
        _nonempty(
            "CampaignObservationSnapshot.problem_version", self.problem_version
        )
        if self.cursor <= 0:
            raise SchemaValidationError("snapshot cursor must be positive")
        record_ids = tuple(record.record_id for record in self.records)
        if record_ids != tuple(sorted(set(record_ids))):
            raise SchemaValidationError("snapshot records must be ID-sorted and unique")
        record_id_set = set(record_ids)
        for relationship in self.relationships:
            if (
                relationship.source_record_id not in record_id_set
                or relationship.target_record_id not in record_id_set
            ):
                raise SchemaValidationError(
                    "CampaignObservationSnapshot contains a dangling relationship"
                )
        claim_ids = tuple(claim.claim_digest for claim in self.claims)
        if claim_ids != tuple(sorted(set(claim_ids))):
            raise SchemaValidationError("snapshot claims must be sorted and unique")
        if self.root_claim_digest not in set(claim_ids):
            raise SchemaValidationError("snapshot root claim is not present")
        artifact_ids = tuple(artifact.artifact_digest for artifact in self.artifacts)
        if artifact_ids != tuple(sorted(set(artifact_ids))):
            raise SchemaValidationError("snapshot artifacts must be sorted and unique")
        attempt_ids = tuple(attempt.attempt_id for attempt in self.attempts)
        if attempt_ids != tuple(sorted(set(attempt_ids))):
            raise SchemaValidationError("snapshot attempts must be sorted and unique")
        if self.frontier != tuple(sorted(set(self.frontier))):
            raise SchemaValidationError("snapshot frontier must be sorted and unique")
        unresolved = {
            claim.claim_digest
            for claim in self.claims
            if claim.truth_status is ClaimStatus.UNRESOLVED
        }
        if not set(self.frontier).issubset(unresolved):
            raise SchemaValidationError("snapshot frontier contains a closed claim")
        if self.opaque_record_kinds != tuple(sorted(set(self.opaque_record_kinds))):
            raise SchemaValidationError(
                "opaque record kinds must be sorted and duplicate-free"
            )


@dataclass(frozen=True, slots=True)
class _SchemaLink:
    relation: str
    role: str
    ordinal: int
    target_kind: str
    target_id: str
    required: bool = True
    hyperedge_digest: str | None = None


RelationshipExtractor = Callable[[StrictModel], tuple[_SchemaLink, ...]]


def _links(*links: _SchemaLink) -> tuple[_SchemaLink, ...]:
    return links


def _campaign_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, CampaignSpec)
    root = model.root_claim.get("claim_digest")
    if not isinstance(root, str):
        raise ObservationIntegrityError(
            "CampaignSpec.root_claim must contain a claim_digest string"
        )
    return _links(
        _SchemaLink("campaign_root", "root_claim", 0, "Claim", root),
        _SchemaLink(
            "governed_by", "acceptance_policy", 0, "AcceptancePolicy",
            model.acceptance_policy_digest,
        ),
    )


def _activation_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, CampaignActivationRecord)
    return tuple(
        _SchemaLink(relation, role, 0, kind, target)
        for relation, role, kind, target in (
            ("activates", "campaign", "CampaignSpec", model.campaign_spec_digest),
            ("activates", "problem", "ProblemManifest", model.problem_manifest_digest),
            ("approved_by", "semantic_approval", "SemanticLockApproval", model.semantic_approval_digest),
            ("governed_by", "acceptance_policy", "AcceptancePolicy", model.acceptance_policy_digest),
            ("uses", "validator_registry", "ValidatorRegistry", model.validator_registry_digest),
            ("justified_by", "policy_comparison", "PolicyComparisonRecord", model.policy_comparison_digest),
        )
    )


def _attempt_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, AttemptRecord)
    result = [
        _SchemaLink("belongs_to", "campaign", 0, "CampaignSpec", model.campaign_spec_digest),
        _SchemaLink("authorized_by", "activation", 0, "CampaignActivationRecord", model.campaign_activation_digest),
        _SchemaLink("executes", "node_spec", 0, "NodeSpec", model.node_spec_digest),
        _SchemaLink("configured_by", "configuration", 0, "RuntimeConfiguration", model.configuration_digest),
        _SchemaLink("runs_in", "environment", 0, "RuntimeEnvironment", model.environment_digest),
    ]
    result.extend(
        _SchemaLink("follows", "parent_attempt", index, "AttemptRecordByAttemptId", target)
        for index, target in enumerate(model.parent_attempt_ids)
    )
    result.extend(
        _SchemaLink("consumes", "input_artifact", index, "Artifact", target)
        for index, target in enumerate(model.input_artifact_digests)
    )
    return tuple(result)


def _event_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, AttemptEvent)
    result = [
        _SchemaLink("event_of", "attempt", 0, "AttemptRecordByAttemptId", model.attempt_id)
    ]
    result.extend(
        _SchemaLink("imports", "artifact", index, "Artifact", target)
        for index, target in enumerate(model.imported_artifact_digests or ())
    )
    return tuple(result)


def _telemetry_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, AttemptTelemetry)
    return _links(
        _SchemaLink("belongs_to", "campaign", 0, "CampaignSpec", model.campaign_spec_digest),
        _SchemaLink("describes", "attempt", 0, "AttemptRecordByAttemptId", model.attempt_id),
        _SchemaLink("targets", "claim", 0, "Claim", model.claim_digest),
        _SchemaLink("executes", "node_spec", 0, "NodeSpec", model.node_spec_digest),
    )


def _claim_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, Claim)
    return _links(
        _SchemaLink("states", "statement", 0, "Artifact", model.statement_artifact_digest)
    )


def _edge_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, EvidenceEdge)
    result = [
        _SchemaLink(
            "evidence_hyperedge", "parent_claim", 0, "Claim",
            model.parent_claim_digest, hyperedge_digest=model.edge_digest,
        )
    ]
    result.extend(
        _SchemaLink(
            "evidence_hyperedge", "child_claim", index, "Claim", target,
            hyperedge_digest=model.edge_digest,
        )
        for index, target in enumerate(model.child_claim_digests)
    )
    result.extend(
        _SchemaLink(
            "evidence_hyperedge", "evidence_artifact", index, "Artifact", target,
            hyperedge_digest=model.edge_digest,
        )
        for index, target in enumerate(model.evidence_artifact_digests)
    )
    if model.assembly_artifact_digest is not None:
        result.append(
            _SchemaLink(
                "evidence_hyperedge", "assembly_artifact", 0, "Artifact",
                model.assembly_artifact_digest, hyperedge_digest=model.edge_digest,
            )
        )
    if model.coverage_obligation_digest is not None:
        result.append(
            _SchemaLink(
                "evidence_hyperedge", "coverage_obligation", 0, "Artifact",
                model.coverage_obligation_digest, hyperedge_digest=model.edge_digest,
            )
        )
    return tuple(result)


def _artifact_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, Artifact)
    result = [
        _SchemaLink(
            "produced_by", "attempt", 0, "AttemptRecordByAttemptId",
            model.producer_attempt, required=False,
        )
    ]
    result.extend(
        _SchemaLink("derived_from", "parent_artifact", index, "Artifact", target)
        for index, target in enumerate(model.parent_artifact_digests)
    )
    return tuple(result)


def _dependency_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, DependencyClosure)
    result: list[_SchemaLink] = []
    result.extend(
        _SchemaLink("contains", "claim", index, "Claim", target)
        for index, target in enumerate(model.claim_digests)
    )
    result.extend(
        _SchemaLink("contains", "edge", index, "EvidenceEdge", target)
        for index, target in enumerate(model.edge_digests)
    )
    result.extend(
        _SchemaLink("contains", "artifact", index, "Artifact", target)
        for index, target in enumerate(model.artifact_digests)
    )
    result.extend(
        _SchemaLink("contains", "child_closure", index, "DependencyClosure", target)
        for index, target in enumerate(model.child_closure_digests)
    )
    return tuple(result)


def _closure_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, ClosureRecord)
    result = [
        _SchemaLink("closes", "claim", 0, "Claim", model.claim_digest),
        _SchemaLink("uses", "supporting_edge", 0, "EvidenceEdge", model.supporting_edge_digest),
        _SchemaLink("uses", "dependency_closure", 0, "DependencyClosure", model.dependency_closure_digest),
        _SchemaLink("governed_by", "acceptance_policy", 0, "AcceptancePolicy", model.acceptance_policy_digest),
    ]
    for relation, role, kind, values in (
        ("supported_by", "validation", "ValidationRecord", model.validation_record_digests),
        ("supported_by", "coverage_validation", "ValidationRecord", model.coverage_validation_record_digests),
        ("supported_by", "audit", "AuditRecord", model.audit_record_digests),
        ("supported_by", "reproduction", "ReproductionRecord", model.reproduction_record_digests),
    ):
        result.extend(
            _SchemaLink(relation, role, index, kind, target)
            for index, target in enumerate(values)
        )
    return tuple(result)


def _route_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, ClosureRouteSubject)
    return tuple(
        _SchemaLink("binds", role, 0, kind, target)
        for role, kind, target in (
            ("problem", "ProblemManifest", model.problem_manifest_digest),
            ("claim", "Claim", model.claim_digest),
            ("edge", "EvidenceEdge", model.supporting_edge_digest),
            ("dependency_closure", "DependencyClosure", model.dependency_closure_digest),
            ("acceptance_policy", "AcceptancePolicy", model.acceptance_policy_digest),
        )
    )


def _validation_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, ValidationRecord)
    return _links(
        _SchemaLink("validates", "artifact", 0, "Artifact", model.artifact_digest),
        _SchemaLink("governed_by", "acceptance_policy", 0, "AcceptancePolicy", model.acceptance_policy_digest),
    )


def _audit_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, AuditRecord)
    return _links(
        _SchemaLink("audits", "subject", 0, "AnyRecord", model.subject_digest, required=False),
        _SchemaLink("governed_by", "acceptance_policy", 0, "AcceptancePolicy", model.acceptance_policy_digest),
    )


def _reproduction_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, ReproductionRecord)
    return _links(
        _SchemaLink("reproduces", "subject", 0, "AnyRecord", model.subject_digest, required=False),
        _SchemaLink("governed_by", "acceptance_policy", 0, "AcceptancePolicy", model.acceptance_policy_digest),
    )


def _staleness_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, StalenessRecord)
    result = [
        _SchemaLink("marks_stale", "subject", 0, "AnyRecord", model.subject_digest, required=False),
        _SchemaLink("caused_by", "cause", 0, "AnyRecord", model.cause_digest, required=False),
    ]
    if model.replacement_digest is not None:
        result.append(
            _SchemaLink("replaced_by", "replacement", 0, "AnyRecord", model.replacement_digest, required=False)
        )
    return tuple(result)


def _trace_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, CampaignTraceIndex)
    result = [
        _SchemaLink("indexes", "campaign", 0, "CampaignSpec", model.campaign_spec_digest),
        _SchemaLink("approved_by", "semantic_approval", 0, "SemanticLockApproval", model.semantic_approval_digest),
    ]
    result.extend(
        _SchemaLink("contains", ref.label, index, ref.kind, ref.record_id)
        for index, ref in enumerate(model.record_refs)
    )
    return tuple(result)


def _dossier_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, CampaignDossier)
    result = [
        _SchemaLink("summarizes", "campaign", 0, "CampaignSpec", model.campaign_spec_digest),
        _SchemaLink("assesses", "root_claim", 0, "Claim", model.root.claim_digest),
    ]
    result.extend(
        _SchemaLink("assesses", "descendant_claim", index, "Claim", assessment.claim_digest)
        for index, assessment in enumerate(model.accepted_descendants)
    )
    assessments = (model.root, *model.accepted_descendants)
    result.extend(
        _SchemaLink("selects", "eligible_closure", index, "ClosureRecord", assessment.eligible_closure_digest)
        for index, assessment in enumerate(assessments)
        if assessment.eligible_closure_digest is not None
    )
    return tuple(result)


def _node_command_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, NodeCommandSpec)
    return _links(
        _SchemaLink("executes", "node_spec", 0, "NodeSpec", model.node_spec_digest)
    )


def _node_command_v2_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    if type(model) is not NodeCommandSpecV2:
        raise ObservationIntegrityError(
            "NodeCommandSpecV2 relationship extraction requires the exact schema type"
        )
    return (
        _SchemaLink("executes", "node_spec", 0, "NodeSpec", model.node_spec_digest),
        *(
            _SchemaLink(
                "consumes",
                item.role,
                index,
                "Artifact",
                item.artifact_digest,
            )
            for index, item in enumerate(model.declared_problem_inputs)
        ),
    )


_PRODUCER_NODE_COMMAND_KIND = "ProducerNodeCommand"


def _candidate_action_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, CampaignCandidateAction)
    return _links(
        _SchemaLink("belongs_to", "campaign_plan", 0, "CampaignPlan", model.campaign_plan_digest),
        _SchemaLink("belongs_to", "campaign", 0, "CampaignSpec", model.campaign_spec_digest),
        _SchemaLink("targets", "root_claim", 0, "Claim", model.root_claim_digest),
        _SchemaLink(
            "executes",
            "command_spec",
            0,
            _PRODUCER_NODE_COMMAND_KIND,
            model.command_spec_digest,
        ),
        _SchemaLink("executes", "node_spec", 0, "NodeSpec", model.node_spec_digest),
    )


def _scheduling_decision_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, CampaignSchedulingDecision)
    result = [
        _SchemaLink("belongs_to", "campaign_plan", 0, "CampaignPlan", model.campaign_plan_digest),
        _SchemaLink("belongs_to", "campaign", 0, "CampaignSpec", model.campaign_spec_digest),
        _SchemaLink("governed_by", "run_policy", 0, "CampaignRunPolicy", model.run_policy_digest),
        _SchemaLink("schedules", "attempt", 0, "AttemptRecordByAttemptId", model.attempt_id),
    ]
    result.extend(
        _SchemaLink("considered", "candidate_action", index, "CampaignCandidateAction", target)
        for index, target in enumerate(model.candidate_action_digests)
    )
    result.append(
        _SchemaLink("selected", "candidate_action", 0, "CampaignCandidateAction", model.selected_action_digest)
    )
    return tuple(result)


def _output_binding_links(model: StrictModel) -> tuple[_SchemaLink, ...]:
    assert isinstance(model, AttemptOutputBinding)
    result = [
        _SchemaLink("belongs_to", "campaign_plan", 0, "CampaignPlan", model.campaign_plan_digest),
        _SchemaLink("belongs_to", "campaign", 0, "CampaignSpec", model.campaign_spec_digest),
        _SchemaLink("output_of", "attempt", 0, "AttemptRecordByAttemptId", model.attempt_id),
        _SchemaLink("realizes", "candidate_action", 0, "CampaignCandidateAction", model.action_digest),
    ]
    for relation, role, kind, target in (
        ("binds", "artifact", "Artifact", model.artifact_digest),
        ("binds", "edge", "EvidenceEdge", model.edge_digest),
        ("binds", "dependency_closure", "DependencyClosure", model.dependency_closure_digest),
        ("binds", "closure_record", "ClosureRecord", model.closure_record_digest),
    ):
        if target is not None:
            result.append(_SchemaLink(relation, role, 0, kind, target))
    return tuple(result)


CORE_RELATIONSHIP_EXTRACTORS: Mapping[str, RelationshipExtractor] = MappingProxyType(
    {
        "Artifact": _artifact_links,
        "AttemptOutputBinding": _output_binding_links,
        "AttemptEvent": _event_links,
        "AttemptRecord": _attempt_links,
        "AttemptTelemetry": _telemetry_links,
        "AuditRecord": _audit_links,
        "CampaignActivationRecord": _activation_links,
        "CampaignCandidateAction": _candidate_action_links,
        "CampaignDossier": _dossier_links,
        "CampaignSpec": _campaign_links,
        "CampaignSchedulingDecision": _scheduling_decision_links,
        "CampaignTraceIndex": _trace_links,
        "Claim": _claim_links,
        "ClosureRecord": _closure_links,
        "ClosureRouteSubject": _route_links,
        "DependencyClosure": _dependency_links,
        "EvidenceEdge": _edge_links,
        "NodeCommandSpec": _node_command_links,
        "NodeCommandSpecV2": _node_command_v2_links,
        "ReproductionRecord": _reproduction_links,
        "StalenessRecord": _staleness_links,
        "ValidationRecord": _validation_links,
    }
)


_KNOWN_RECORD_TYPES: Mapping[str, type[StrictModel]] = MappingProxyType(
    {
        "AcceptancePolicy": AcceptancePolicy,
        "Artifact": Artifact,
        "AttemptOutputBinding": AttemptOutputBinding,
        ATTEMPT_EVENT_RECORD_TYPE: AttemptEvent,
        ATTEMPT_RECORD_TYPE: AttemptRecord,
        "AuditRecord": AuditRecord,
        "CampaignActivationRecord": CampaignActivationRecord,
        "CampaignCandidateAction": CampaignCandidateAction,
        "CampaignDossier": CampaignDossier,
        "CampaignSpec": CampaignSpec,
        "CampaignRunPolicy": CampaignRunPolicy,
        "CampaignSchedulingDecision": CampaignSchedulingDecision,
        "CampaignTraceIndex": CampaignTraceIndex,
        "Claim": Claim,
        "ClosureRecord": ClosureRecord,
        "ClosureRouteSubject": ClosureRouteSubject,
        "DependencyClosure": DependencyClosure,
        "EvidenceEdge": EvidenceEdge,
        "NodeCommandSpec": NodeCommandSpec,
        "NodeCommandSpecV2": NodeCommandSpecV2,
        "NodeSpec": NodeSpec,
        "PolicyComparisonRecord": PolicyComparisonRecord,
        "ProblemManifest": ProblemManifest,
        "ReproductionBundleManifest": ReproductionBundleManifest,
        "ReproductionExecutionRecord": ReproductionExecutionRecord,
        "ReproductionRecord": ReproductionRecord,
        "SemanticLockApproval": SemanticLockApproval,
        "StalenessRecord": StalenessRecord,
        "ValidationRecord": ValidationRecord,
        "ValidatorCommandSpec": ValidatorCommandSpec,
        "ValidatorExecutionRecord": ValidatorExecutionRecord,
        "ValidatorRegistry": ValidatorRegistry,
        "ValidatorWorkflowSpec": ValidatorWorkflowSpec,
    }
)


def _record_ref(record: CanonicalRecord) -> ObservationRecordRef:
    return ObservationRecordRef(
        record_id=record.content_id,
        kind=record.kind,
        envelope_digest=record.envelope_digest,
        identity_field=record.identity_field,
    )


def _parse_known(record: CanonicalRecord) -> StrictModel | None:
    if record.kind == "AttemptTelemetry":
        envelope = _canonical_object(record.canonical_bytes)
        if set(envelope) != {"schema_version", "record_type", "telemetry"}:
            raise ObservationIntegrityError("invalid AttemptTelemetry envelope")
        if (
            type(envelope["schema_version"]) is not int
            or envelope["schema_version"] != SCHEMA_VERSION
            or envelope["record_type"] != "AttemptTelemetry"
        ):
            raise ObservationIntegrityError(
                "invalid AttemptTelemetry envelope type/version"
            )
        try:
            parsed_telemetry = AttemptTelemetry.from_dict(envelope["telemetry"])
        except Exception as exc:
            raise ObservationIntegrityError("invalid AttemptTelemetry payload") from exc
        assert isinstance(parsed_telemetry, AttemptTelemetry)
        return parsed_telemetry
    record_type = _KNOWN_RECORD_TYPES.get(record.kind)
    if record_type is None:
        return None
    try:
        parsed = record_type.from_dict(_canonical_object(record.canonical_bytes))
    except Exception as exc:
        if isinstance(exc, ObservationIntegrityError):
            raise
        raise ObservationIntegrityError(
            f"invalid known {record.kind} record {record.content_id}"
        ) from exc
    assert isinstance(parsed, StrictModel)
    return parsed


def _producer_node_command_target_kind(
    action: StrictModel,
    parsed: Mapping[str, StrictModel],
) -> str:
    """Resolve the action's closed V1/V2 command union to one exact kind.

    Candidate actions predate ``NodeCommandSpecV2`` and therefore bind only a
    command digest.  A present referenced NodeSpec unambiguously distinguishes
    the versions: V1 forbids inputs while V2 requires them.  Falling back to a
    present command supports partially materialized observations.  The final
    V1 fallback retains the legacy blocker for two simultaneously missing
    references.
    """

    if type(action) is not CampaignCandidateAction:
        raise ObservationIntegrityError(
            "producer command links require an exact CampaignCandidateAction"
        )
    node_spec = parsed.get(action.node_spec_digest)
    if type(node_spec) is NodeSpec:
        return "NodeCommandSpecV2" if node_spec.input_types else "NodeCommandSpec"
    command = parsed.get(action.command_spec_digest)
    if type(command) is NodeCommandSpecV2:
        return "NodeCommandSpecV2"
    return "NodeCommandSpec"


def _relationship_binding_matches(
    source: StrictModel,
    link: _SchemaLink,
    target: StrictModel | None,
) -> bool:
    """Check V2 cross-record bindings which record kind alone cannot prove."""

    if (
        type(source) is CampaignCandidateAction
        and link.target_kind == _PRODUCER_NODE_COMMAND_KIND
        and type(target) is NodeCommandSpecV2
    ):
        return (
            source.command_spec_digest == target.digest
            and source.node_spec_digest == target.node_spec_digest
            and source.strategy_id == target.strategy_id
        )
    if (
        type(source) is NodeCommandSpecV2
        and link.relation == "consumes"
        and link.target_kind == "Artifact"
        and type(target) is Artifact
    ):
        try:
            declared = source.declared_problem_inputs[link.ordinal]
        except IndexError:
            return False
        return (
            link.role == declared.role
            and link.target_id == declared.artifact_digest
            and target.artifact_digest == declared.artifact_digest
            and target.kind == declared.artifact_kind
        )
    return True


def persist_campaign_dossier(
    ledger: SQLiteLedger,
    storage: Storage,
    dossier: CampaignDossier,
) -> str:
    """Persist an exact typed dossier without widening the runtime registry.

    The canonical envelope is mirrored in the ordinary content-addressed
    store, while the ledger record uses the dossier's schema identity.  This
    is persistence only: neither this helper nor a persisted dossier confers
    proof or claim-status authority.
    """

    if not isinstance(ledger, SQLiteLedger):
        raise TypeError("ledger must be a SQLiteLedger")
    if not isinstance(storage, Storage):
        raise TypeError("storage must implement the Storage interface")
    if type(dossier) is not CampaignDossier:
        raise TypeError("dossier must be an exact CampaignDossier")
    dossier.require_valid_digest()
    payload = canonical_json_bytes(dossier.to_dict())
    try:
        reparsed = CampaignDossier.from_dict(_canonical_object(payload))
    except Exception as exc:
        raise ObservationIntegrityError(
            "CampaignDossier failed strict canonical round-trip"
        ) from exc
    if type(reparsed) is not CampaignDossier or reparsed != dossier:
        raise ObservationIntegrityError(
            "CampaignDossier failed strict canonical round-trip"
        )
    envelope_digest = storage.put_bytes(payload)
    persisted = ledger.append_record(
        "CampaignDossier",
        payload,
        identity_field="digest",
        expected_id=dossier.digest,
    )
    if persisted.envelope_digest != envelope_digest:
        raise ObservationIntegrityError(
            "CampaignDossier envelope identity differs from CAS"
        )
    return persisted.content_id


class CampaignObserver:
    """Read one campaign from an immutable workspace ledger.

    The observer does not load plugins, run validators, or infer acceptance.
    Version 1 rejects ledgers containing more than one CampaignSpec or attempts
    bound to another campaign.
    """

    interface_version = "core.campaign-observer/1"

    def __init__(
        self,
        ledger: SQLiteLedger,
        *,
        campaign_spec_digest: str | None = None,
        closure_repository: ClosureRepository | None = None,
        observation_index_path: str | Path | None = None,
    ) -> None:
        if not isinstance(ledger, SQLiteLedger):
            raise TypeError("ledger must be a SQLiteLedger")
        self._ledger = ledger
        self._requested_campaign = (
            None
            if campaign_spec_digest is None
            else validate_digest(campaign_spec_digest)
        )
        if closure_repository is not None and type(closure_repository) is not ClosureRepository:
            raise TypeError("closure_repository must be an exact ClosureRepository")
        self._closure_repository = closure_repository
        self._index = ObservationIndex(ledger, observation_index_path)
        # Resolve eagerly so an observer cannot silently retarget after a
        # second campaign is appended to the same workspace.
        self._campaign = self._resolve_campaign()
        if self._closure_repository is not None:
            self._validate_closure_repository()

    @property
    def campaign_spec_digest(self) -> str:
        return self._campaign.digest

    @property
    def latest_cursor(self) -> int:
        """Return the current observation-side feed tail after synchronization."""

        entries = self._captured_entries()
        return 0 if not entries else entries[-1].cursor

    @property
    def observation_index_path(self) -> Path:
        return self._index.path

    def cursor_for(self, record_id: str) -> int:
        """Return the stable observation cursor assigned to one ledger record."""

        requested = validate_digest(record_id)
        for entry in self._captured_entries():
            if entry.record.content_id == requested:
                return entry.cursor
        raise KeyError(requested)

    def changes(
        self,
        *,
        after_cursor: int = 0,
        limit: int | None = None,
    ) -> tuple[CampaignChange, ...]:
        changes, _ = self.change_page(after_cursor=after_cursor, limit=limit)
        return changes

    def change_page(
        self,
        *,
        after_cursor: int = 0,
        limit: int | None = None,
    ) -> tuple[tuple[CampaignChange, ...], int]:
        """Return one page and the tail of the exact captured feed prefix."""

        if isinstance(after_cursor, bool) or not isinstance(after_cursor, int):
            raise TypeError("after_cursor must be an integer")
        if after_cursor < 0:
            raise ValueError("after_cursor must be non-negative")
        if limit is not None and (
            isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0
        ):
            raise ValueError("limit must be a positive integer when supplied")
        entries = self._captured_entries()
        tail = 0 if not entries else entries[-1].cursor
        if after_cursor > tail:
            raise ValueError(
                f"after_cursor {after_cursor} is beyond observation tail {tail}"
            )
        selected = entries[after_cursor:]
        if limit is not None:
            selected = selected[:limit]
        return tuple(self._change(entry) for entry in selected), tail

    def dossiers(self) -> tuple[CampaignDossier, ...]:
        """Return strict typed dossiers for this campaign, sorted by digest."""

        entries = self._captured_entries()
        dossiers: list[CampaignDossier] = []
        for record in (entry.record for entry in entries):
            if record.kind != "CampaignDossier":
                continue
            parsed = _parse_known(record)
            assert isinstance(parsed, CampaignDossier)
            if parsed.campaign_spec_digest != self._campaign.digest:
                raise ObservationIntegrityError(
                    "workspace contains a dossier for another campaign"
                )
            dossiers.append(parsed)
        return tuple(sorted(dossiers, key=lambda dossier: dossier.digest))

    def dossier(self, digest: str) -> CampaignDossier:
        requested = validate_digest(digest)
        for dossier in self.dossiers():
            if dossier.digest == requested:
                return dossier
        raise KeyError(requested)

    def snapshot(self) -> CampaignObservationSnapshot:
        entries = self._index.entries()
        records = tuple(sorted((entry.record for entry in entries), key=lambda record: record.content_id))
        parsed: dict[str, StrictModel] = {}
        opaque_kinds: set[str] = set()
        for record in records:
            value = _parse_known(record)
            if value is None:
                opaque_kinds.add(record.kind)
            else:
                parsed[record.content_id] = value
        self._assert_one_campaign_records(records, parsed=parsed)

        attempts_by_id = {
            value.attempt_id: record_id
            for record_id, value in parsed.items()
            if isinstance(value, AttemptRecord)
        }
        relationships, blockers = self._materialize_relationships(
            records=records,
            parsed=parsed,
            attempts_by_id=attempts_by_id,
        )

        claims = tuple(
            sorted(
                self._claim_statuses(parsed),
                key=lambda view: view.claim_digest,
            )
        )
        artifacts = tuple(
            ArtifactObservation(
                artifact_digest=value.artifact_digest,
                payload_digest=value.payload_digest,
                kind=value.kind,
                problem_version=value.problem_version,
                domain_pack_and_version=value.domain_pack_and_version,
                producer_attempt=value.producer_attempt,
                parent_artifact_digests=value.parent_artifact_digests,
            )
            for _, value in sorted(parsed.items())
            if isinstance(value, Artifact)
        )
        events_by_attempt: dict[str, list[tuple[str, AttemptEvent]]] = {}
        for record_id, value in parsed.items():
            if isinstance(value, AttemptEvent):
                events_by_attempt.setdefault(value.attempt_id, []).append(
                    (record_id, value)
                )
        attempts = tuple(
            self._attempt_status(
                record_id,
                value,
                tuple(
                    sorted(
                        events_by_attempt.get(value.attempt_id, ()),
                        key=lambda indexed_event: indexed_event[1].sequence_number,
                    )
                ),
            )
            for record_id, value in sorted(
                (
                    (record_id, value)
                    for record_id, value in parsed.items()
                    if isinstance(value, AttemptRecord)
                ),
                key=lambda indexed_attempt: indexed_attempt[1].attempt_id,
            )
        )
        hyperedges: list[EvidenceHyperedgeView] = []
        blocked_hyperedges = {
            blocker.source_record_id
            for blocker in blockers
            if blocker.relation == "evidence_hyperedge"
        }
        for record_id, value in sorted(parsed.items()):
            if isinstance(value, EvidenceEdge) and record_id not in blocked_hyperedges:
                hyperedges.append(
                    EvidenceHyperedgeView(
                        edge_digest=value.edge_digest,
                        kind=value.kind,
                        parent_claim_digest=value.parent_claim_digest,
                        child_claim_digests=value.child_claim_digests,
                        evidence_artifact_digests=value.evidence_artifact_digests,
                        assembly_artifact_digest=value.assembly_artifact_digest,
                        coverage_obligation_digest=value.coverage_obligation_digest,
                    )
                )
        root = self._root_claim_digest(self._campaign)
        if root not in {claim.claim_digest for claim in claims}:
            raise ObservationIntegrityError(
                "campaign root claim is not present in the workspace"
            )
        frontier = tuple(
            claim.claim_digest
            for claim in claims
            if claim.truth_status is ClaimStatus.UNRESOLVED
        )
        return CampaignObservationSnapshot(
            campaign_spec_digest=self._campaign.digest,
            campaign_id=self._campaign.campaign_id,
            problem_version=self._campaign.problem_version,
            root_claim_digest=root,
            cursor=entries[-1].cursor,
            records=tuple(_record_ref(record) for record in records),
            relationships=relationships,
            claims=claims,
            evidence_hyperedges=tuple(hyperedges),
            artifacts=artifacts,
            attempts=attempts,
            frontier=frontier,
            blockers=blockers,
            budget=self._campaign.budget,
            resource_usage=self._resource_usage(records, attempts),
            opaque_record_kinds=tuple(sorted(opaque_kinds)),
        )

    def _resolve_campaign(self) -> CampaignSpec:
        campaign_records = self._ledger.records(kind="CampaignSpec")
        campaigns: list[CampaignSpec] = []
        for record in campaign_records:
            parsed = _parse_known(record)
            assert isinstance(parsed, CampaignSpec)
            campaigns.append(parsed)
        if len(campaigns) != 1:
            raise ObservationIntegrityError(
                "CampaignObserver@1 requires exactly one CampaignSpec per workspace"
            )
        campaign = campaigns[0]
        if (
            self._requested_campaign is not None
            and campaign.digest != self._requested_campaign
        ):
            raise ObservationIntegrityError(
                "requested campaign does not match the workspace CampaignSpec"
            )
        return campaign

    def _validate_closure_repository(self) -> None:
        repository = self._closure_repository
        assert repository is not None
        if repository.policy.digest != self._campaign.acceptance_policy_digest:
            raise ObservationIntegrityError(
                "closure repository policy differs from the observed campaign"
            )
        if repository.problem_manifest.version != self._campaign.problem_version:
            raise ObservationIntegrityError(
                "closure repository problem version differs from the campaign"
            )
        root_digest = self._root_claim_digest(self._campaign)
        try:
            root = repository.claim(root_digest)
        except Exception as exc:
            raise ObservationIntegrityError(
                "closure repository does not contain the campaign root claim"
            ) from exc
        if root.problem_version != self._campaign.problem_version:
            raise ObservationIntegrityError(
                "closure repository root claim belongs to another problem version"
            )
        policy_records = self._ledger.records(kind="AcceptancePolicy")
        matching_policy = False
        for record in policy_records:
            parsed = _parse_known(record)
            assert isinstance(parsed, AcceptancePolicy)
            if parsed.digest == repository.policy.digest:
                if parsed != repository.policy:
                    raise ObservationIntegrityError(
                        "closure repository policy differs from its ledger record"
                    )
                matching_policy = True
        if not matching_policy:
            raise ObservationIntegrityError(
                "closure repository policy is absent from the observed ledger"
            )

        required_records: list[tuple[str, StrictModel, str]] = [
            (
                repository.problem_manifest_digest,
                repository.problem_manifest,
                "ProblemManifest",
            ),
            (repository.policy.digest, repository.policy, "AcceptancePolicy"),
            (repository.registry.digest, repository.registry, "ValidatorRegistry"),
        ]
        for kind, identity_field, values in (
            ("Claim", "claim_digest", repository.claims),
            ("EvidenceEdge", "edge_digest", repository.edges),
            ("Artifact", "artifact_digest", repository.artifacts),
            ("DependencyClosure", "digest", repository.dependency_closures),
            ("ValidationRecord", "digest", repository.validations),
            ("AuditRecord", "digest", repository.audits),
            ("ReproductionRecord", "digest", repository.reproductions),
            ("ClosureRecord", "digest", repository.closures),
            ("ClosureRouteSubject", "digest", repository.route_subjects),
        ):
            required_records.extend(
                (getattr(value, identity_field), value, kind) for value in values
            )
        for identity, expected, kind in required_records:
            try:
                record = self._ledger.get_record(identity)
            except Exception as exc:
                raise ObservationIntegrityError(
                    f"closure repository {kind} is absent from the observed ledger"
                ) from exc
            if record.kind != kind:
                raise ObservationIntegrityError(
                    f"closure repository {kind} has another ledger kind"
                )
            parsed = _parse_known(record)
            if parsed != expected:
                raise ObservationIntegrityError(
                    f"closure repository {kind} differs from its ledger record"
                )

        activations = []
        for record in self._ledger.records(kind="CampaignActivationRecord"):
            parsed = _parse_known(record)
            assert isinstance(parsed, CampaignActivationRecord)
            if parsed.campaign_spec_digest == self._campaign.digest:
                activations.append(parsed)
        if not activations:
            raise ObservationIntegrityError(
                "closure-backed observation requires a campaign activation"
            )
        if any(
            activation.problem_manifest_digest != repository.problem_manifest_digest
            or activation.acceptance_policy_digest != repository.policy.digest
            or activation.validator_registry_digest != repository.registry.digest
            for activation in activations
        ):
            raise ObservationIntegrityError(
                "campaign activation differs from the closure repository"
            )

    def _captured_entries(self) -> tuple[ObservationAppendEntry, ...]:
        """Capture and validate one immutable observation prefix."""

        entries = self._index.entries()
        records = tuple(entry.record for entry in entries)
        self._assert_one_campaign_records(records)
        return entries

    def _assert_one_campaign_records(
        self,
        records: tuple[CanonicalRecord, ...],
        *,
        parsed: Mapping[str, StrictModel] | None = None,
    ) -> None:
        if parsed is None:
            parsed = {
                record.content_id: model
                for record in records
                if (model := _parse_known(record)) is not None
            }
        campaigns = tuple(
            model for model in parsed.values() if isinstance(model, CampaignSpec)
        )
        if len(campaigns) != 1:
            raise ObservationIntegrityError(
                "CampaignObserver@1 requires exactly one CampaignSpec per workspace"
            )
        current = campaigns[0]
        if current.digest != self._campaign.digest:
            raise ObservationIntegrityError(
                "workspace campaign changed after observer creation"
            )
        records_by_id = {record.content_id: record for record in records}
        for record_id, model in parsed.items():
            if model is None:
                continue
            record = records_by_id[record_id]
            bound_campaign: str | None = None
            if isinstance(
                model,
                (
                    AttemptOutputBinding,
                    AttemptRecord,
                    AttemptTelemetry,
                    CampaignActivationRecord,
                    CampaignCandidateAction,
                    CampaignDossier,
                    CampaignSchedulingDecision,
                    CampaignTraceIndex,
                ),
            ):
                bound_campaign = model.campaign_spec_digest
            if bound_campaign is not None and bound_campaign != self._campaign.digest:
                raise ObservationIntegrityError(
                    f"workspace {record.kind} belongs to another campaign"
                )
            if isinstance(model, AttemptRecord) and model.campaign_id != self._campaign.campaign_id:
                raise ObservationIntegrityError(
                    "workspace contains an attempt with another campaign_id"
                )

    def _change(self, entry: ObservationAppendEntry) -> CampaignChange:
        return CampaignChange(
            campaign_spec_digest=self._campaign.digest,
            cursor=entry.cursor,
            change_type=entry.change_type,
            record=_record_ref(entry.record),
            attempt_id=entry.attempt_id,
            attempt_sequence=entry.attempt_sequence,
            event_type=entry.event_type,
        )

    @staticmethod
    def _root_claim_digest(campaign: CampaignSpec) -> str:
        value = campaign.root_claim.get("claim_digest")
        try:
            return validate_digest(value)  # type: ignore[arg-type]
        except Exception as exc:
            raise ObservationIntegrityError(
                "CampaignSpec root claim digest is invalid"
            ) from exc

    def _materialize_relationships(
        self,
        *,
        records: tuple[CanonicalRecord, ...],
        parsed: Mapping[str, StrictModel],
        attempts_by_id: Mapping[str, str],
    ) -> tuple[tuple[ObservationRelationship, ...], tuple[ObservationBlocker, ...]]:
        records_by_id = {record.content_id: record for record in records}
        relationships: list[ObservationRelationship] = []
        blockers: list[ObservationBlocker] = []
        for source_id, model in sorted(parsed.items()):
            extractor = CORE_RELATIONSHIP_EXTRACTORS.get(
                records_by_id[source_id].kind
            )
            if extractor is None:
                continue
            for link in extractor(model):
                if link.target_kind == "AttemptRecordByAttemptId":
                    target_id = attempts_by_id.get(link.target_id)
                else:
                    target_id = link.target_id if link.target_id in records_by_id else None
                target = None if target_id is None else records_by_id[target_id]
                target_kind = (
                    _producer_node_command_target_kind(model, parsed)
                    if link.target_kind == _PRODUCER_NODE_COMMAND_KIND
                    else link.target_kind
                )
                kind_matches = (
                    target is not None
                    and (
                        target_kind in {"AnyRecord", "AttemptRecordByAttemptId"}
                        or target.kind == target_kind
                    )
                )
                if target is None or not kind_matches:
                    if link.required:
                        blockers.append(
                            ObservationBlocker(
                                code=(
                                    "relationship.target_missing"
                                    if target is None
                                    else "relationship.target_kind_mismatch"
                                ),
                                source_record_id=source_id,
                                relation=link.relation,
                                target_kind=target_kind,
                                target_id=link.target_id,
                            )
                        )
                    continue
                if not _relationship_binding_matches(
                    model,
                    link,
                    parsed.get(target.content_id),
                ):
                    if link.required:
                        blockers.append(
                            ObservationBlocker(
                                code="relationship.target_binding_mismatch",
                                source_record_id=source_id,
                                relation=link.relation,
                                target_kind=target_kind,
                                target_id=link.target_id,
                            )
                        )
                    continue
                relationships.append(
                    ObservationRelationship(
                        relation=link.relation,
                        role=link.role,
                        ordinal=link.ordinal,
                        source_record_id=source_id,
                        target_record_id=target.content_id,
                        hyperedge_digest=link.hyperedge_digest,
                    )
                )
        relationship_key = lambda value: (
            value.source_record_id,
            value.relation,
            value.role,
            value.ordinal,
            value.target_record_id,
            value.hyperedge_digest or "",
        )
        blocker_key = lambda value: (
            value.source_record_id,
            value.relation,
            value.target_kind,
            value.target_id,
            value.code,
        )
        return (
            tuple(sorted(relationships, key=relationship_key)),
            tuple(sorted(blockers, key=blocker_key)),
        )

    def _attempt_status(
        self,
        attempt_record_id: str,
        attempt: AttemptRecord,
        events: tuple[tuple[str, AttemptEvent], ...],
    ) -> AttemptStatusView:
        status = "scheduled"
        imported: list[str] = []
        terminal: str | None = None
        recovery_count = 0
        cache_hit = False
        resource_usage: Mapping[str, Any] | None = None
        terminal_seen = False
        for expected_sequence, (_, event) in enumerate(events):
            if event.attempt_id != attempt.attempt_id:
                raise ObservationIntegrityError(
                    "captured attempt event belongs to another attempt"
                )
            if event.sequence_number != expected_sequence:
                raise ObservationIntegrityError(
                    f"captured attempt {attempt.attempt_id!r} has an event gap"
                )
            if event.event_type in {"started", "recovery_started"}:
                if terminal_seen:
                    raise ObservationIntegrityError(
                        f"captured attempt {attempt.attempt_id!r} starts after "
                        "a terminal event"
                    )
                status = "running"
                if event.event_type == "recovery_started":
                    recovery_count += 1
            elif event.event_type in _TERMINAL_ATTEMPT_EVENT_TYPES:
                if terminal_seen:
                    raise ObservationIntegrityError(
                        f"captured attempt {attempt.attempt_id!r} contains "
                        "more than one terminal event"
                    )
                terminal_seen = True
                status = "succeeded" if event.event_type == "cache_hit" else event.event_type
                terminal = event.digest
                cache_hit = event.event_type == "cache_hit"
                resource_usage = event.resource_usage
            elif event.event_type == "candidate_imported":
                for artifact_digest in event.imported_artifact_digests or ():
                    if artifact_digest not in imported:
                        imported.append(artifact_digest)
        if not events:
            reasons = ("attempt.scheduled_no_events",)
        elif terminal is not None:
            reasons = (f"attempt.terminal_{status}",)
        else:
            reasons = ("attempt.running_no_terminal_event",)
        return AttemptStatusView(
            attempt_id=attempt.attempt_id,
            attempt_record_digest=attempt_record_id,
            campaign_spec_digest=attempt.campaign_spec_digest,
            status=status,
            reason_codes=reasons,
            parent_attempt_ids=attempt.parent_attempt_ids,
            node_spec_digest=attempt.node_spec_digest,
            input_artifact_digests=attempt.input_artifact_digests,
            imported_artifact_digests=tuple(imported),
            event_count=len(events),
            last_sequence=None if not events else events[-1][1].sequence_number,
            terminal_event_digest=terminal,
            recovery_count=recovery_count,
            cache_hit=cache_hit,
            resource_usage=resource_usage,
        )

    def _claim_statuses(
        self, parsed: Mapping[str, StrictModel]
    ) -> tuple[ClaimStatusView, ...]:
        claims = [value for value in parsed.values() if isinstance(value, Claim)]
        closures = [
            value for value in parsed.values() if isinstance(value, ClosureRecord)
        ]
        validations = {
            value.digest: value
            for value in parsed.values()
            if isinstance(value, ValidationRecord)
        }
        audits = {
            value.digest: value
            for value in parsed.values()
            if isinstance(value, AuditRecord)
        }
        reproductions = {
            value.digest: value
            for value in parsed.values()
            if isinstance(value, ReproductionRecord)
        }
        staleness = [
            value for value in parsed.values() if isinstance(value, StalenessRecord)
        ]
        views: list[ClaimStatusView] = []
        for claim in claims:
            matching = sorted(
                (
                    closure
                    for closure in closures
                    if closure.claim_digest == claim.claim_digest
                    and closure.logical_scope == claim.logical_scope
                    and closure.acceptance_policy_digest
                    == self._campaign.acceptance_policy_digest
                ),
                key=lambda closure: closure.digest,
            )
            if self._closure_repository is None:
                # A persisted ClosureRecord (or a dossier that names it) is a
                # candidate route, not acceptance authority.  Only the exact
                # ClosureRepository can evaluate full policy eligibility.
                truth = ClaimStatus.UNRESOLVED
                truth_reasons = ("claim.eligibility_not_evaluated",)
            else:
                repository = self._closure_repository
                try:
                    stored_claim = repository.claim(claim.claim_digest)
                except Exception as exc:
                    raise ObservationIntegrityError(
                        "observed claim is absent from the closure repository"
                    ) from exc
                if stored_claim != claim:
                    raise ObservationIntegrityError(
                        "observed claim differs from its closure repository object"
                    )
                try:
                    truth = repository.claim_status(
                        claim,
                        claim.logical_scope,
                        repository.policy,
                    )
                except Exception as exc:
                    raise ObservationIntegrityError(
                        "closure repository could not derive claim status"
                    ) from exc
                truth_reasons = (
                    "claim.no_eligible_closure",
                ) if truth is ClaimStatus.UNRESOLVED else (
                    f"claim.eligible_closure_{truth.value}",
                )

            validation_records = [
                validations[digest]
                for closure in matching
                for digest in (
                    *closure.validation_record_digests,
                    *closure.coverage_validation_record_digests,
                )
                if digest in validations
            ]
            if not validation_records:
                trust_state = "unverified"
                trust_reasons = ("claim.no_validation_recorded",)
            elif any(record.result is False for record in validation_records):
                trust_state = "validation_failure_recorded"
                trust_reasons = ("claim.validation_failure_recorded",)
            else:
                trust_state = "validation_recorded"
                trust_reasons = ("claim.validation_recorded",)
            trust_classifications = tuple(
                sorted(
                    {
                        record.supported_trust_classification
                        for record in validation_records
                    },
                    key=lambda value: value.value,
                )
            )

            audit_records = [
                audits[digest]
                for closure in matching
                for digest in closure.audit_record_digests
                if digest in audits
            ]
            if not audit_records:
                audit_status = AuditStatus.UNAUDITED
                audit_reasons = ("claim.no_audit_recorded",)
            elif any(record.result is AuditStatus.AUDIT_FAILED for record in audit_records):
                audit_status = AuditStatus.AUDIT_FAILED
                audit_reasons = ("claim.audit_failure_recorded",)
            else:
                audit_status = AuditStatus.AUDITED
                audit_reasons = ("claim.audit_recorded",)

            reproduction_records = [
                reproductions[digest]
                for closure in matching
                for digest in closure.reproduction_record_digests
                if digest in reproductions
            ]
            levels = tuple(
                sorted(
                    {record.level for record in reproduction_records},
                    key=lambda value: value.value,
                )
            )
            reproduction_reasons = (
                ("claim.reproduction_recorded",)
                if levels
                else ("claim.no_reproduction_recorded",)
            )
            closure_ids = tuple(closure.digest for closure in matching)
            stale = any(
                record.subject_digest
                in {claim.claim_digest, *closure_ids}
                for record in staleness
            )
            staleness_reasons = (
                ("claim.staleness_recorded",)
                if stale
                else ("claim.current_no_staleness_record",)
            )
            views.append(
                ClaimStatusView(
                    claim_digest=claim.claim_digest,
                    problem_version=claim.problem_version,
                    kind=claim.kind,
                    statement_artifact_digest=claim.statement_artifact_digest,
                    logical_scope=claim.logical_scope,
                    truth_status=truth,
                    truth_reason_codes=truth_reasons,
                    closure_record_digests=closure_ids,
                    trust_state=trust_state,
                    trust_classifications=trust_classifications,
                    trust_reason_codes=trust_reasons,
                    audit_status=audit_status,
                    audit_reason_codes=audit_reasons,
                    reproduction_levels=levels,
                    reproduction_reason_codes=reproduction_reasons,
                    stale=stale,
                    staleness_reason_codes=staleness_reasons,
                )
            )
        return tuple(views)

    def _resource_usage(
        self,
        records: tuple[CanonicalRecord, ...],
        attempts: tuple[AttemptStatusView, ...],
    ) -> Mapping[str, Any]:
        token_cost = 0
        compute_cost = 0.0
        wall_time = 0.0
        peak_memory = 0
        telemetry_count = 0
        for record in records:
            if record.kind != "AttemptTelemetry":
                continue
            envelope = _canonical_object(record.canonical_bytes)
            if set(envelope) != {"schema_version", "record_type", "telemetry"}:
                raise ObservationIntegrityError("invalid AttemptTelemetry envelope")
            if (
                envelope["schema_version"] != SCHEMA_VERSION
                or envelope["record_type"] != "AttemptTelemetry"
            ):
                raise ObservationIntegrityError("invalid AttemptTelemetry type/version")
            telemetry = AttemptTelemetry.from_dict(envelope["telemetry"])
            assert isinstance(telemetry, AttemptTelemetry)
            if telemetry.campaign_spec_digest != self._campaign.digest:
                raise ObservationIntegrityError(
                    "workspace contains telemetry for another campaign"
                )
            telemetry_count += 1
            token_cost += telemetry.token_cost
            compute_cost += telemetry.compute_cost
            wall_time += telemetry.wall_time
            peak_memory = max(peak_memory, telemetry.peak_memory)
        terminal_attempts = sum(
            attempt.terminal_event_digest is not None
            for attempt in attempts
        )
        return {
            "attempt_count": len(attempts),
            "terminal_attempt_count": terminal_attempts,
            "telemetry_count": telemetry_count,
            "token_cost": token_cost,
            "compute_cost": compute_cost,
            "wall_time_seconds": wall_time,
            "peak_memory_bytes": peak_memory,
        }


__all__ = [
    "ATTEMPT_EVENT_APPENDED",
    "ATTEMPT_SCHEDULED",
    "ATTEMPT_STATUS_VIEW_TYPE",
    "ArtifactObservation",
    "CAMPAIGN_CHANGE_TYPE",
    "CAMPAIGN_SNAPSHOT_TYPE",
    "CLAIM_STATUS_VIEW_TYPE",
    "CORE_RELATIONSHIP_EXTRACTORS",
    "CampaignChange",
    "CampaignObservationSnapshot",
    "CampaignObserver",
    "ClaimStatusView",
    "EvidenceHyperedgeView",
    "OBSERVATION_AUTHORITY",
    "OBSERVATION_INDEX_SCHEMA_VERSION",
    "ONE_CAMPAIGN_SCOPE",
    "ObservationAppendEntry",
    "ObservationBlocker",
    "ObservationError",
    "ObservationIndex",
    "ObservationIntegrityError",
    "ObservationRecordRef",
    "ObservationRelationship",
    "RECORD_APPENDED",
    "AttemptStatusView",
    "persist_campaign_dossier",
]
