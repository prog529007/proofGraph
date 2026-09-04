"""Fail-closed coordinator recovery orchestration and operational audit.

The mathematical journals remain the sole research authority.  This module
records only the operational fact that one fenced coordinator checked and
reconciled its durable dependencies before opening claim admission.  It does
not elect a coordinator and it does not make a local :class:`CoordinatorFence`
safe across hosts; a network fence backend must provide the same guarded
surface and enforce its term inside each shared-store mutation.

Recovery callbacks are deliberately caller supplied.  A concrete adaptive
composition can order broker/control/ledger/CAS integrity checks followed by
completion import, open-decision publication, and adaptive successor repair
without this module gaining a journal or domain adapter.
"""

from __future__ import annotations

from contextlib import AbstractContextManager
from dataclasses import dataclass
import inspect
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Callable, ClassVar, Protocol, runtime_checkable

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY

from .distributed_runtime import CoordinatorEpoch
from .distributed_wire import _decode_canonical_object


COORDINATOR_RECOVERY_PROFILE = "proofgraph.research.coordinator-recovery/1"
COORDINATOR_RECOVERY_TYPE = "CoordinatorRecoveryRecord@1"
COORDINATOR_RECOVERY_PLAN_PROFILE = (
    "proofgraph.research.coordinator-recovery-plan/1"
)
COORDINATOR_RECOVERY_SNAPSHOT_PROFILE = (
    "proofgraph.research.coordinator-recovery-snapshot/1"
)
COORDINATOR_RECOVERY_SNAPSHOT_TYPE = "CoordinatorRecoverySnapshot@1"
COORDINATOR_RECOVERY_AUTHORITY = "operational_non_mathematical"
COORDINATOR_RECOVERY_REGISTRY_SCHEMA_VERSION = 3
COORDINATOR_RECOVERY_REGISTRY_INTERFACE = (
    "proofgraph.research.coordinator-recovery-registry.sqlite/3"
)

MAX_RECOVERY_RECORD_BYTES = 256 * 1024
MAX_RECOVERY_RECORDS = 16_384
MAX_RECOVERY_STEPS = 128
MAX_RECOVERY_SNAPSHOT_RECORDS = 256
MAX_RECOVERY_SNAPSHOT_BYTES = 8 * 1024 * 1024
_MAX_SQLITE_INTEGER = (1 << 63) - 1

_IDENTIFIER = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}\Z")
_STEP = re.compile(r"\A[a-z][a-z0-9_.-]{0,95}\Z")
_REASON = re.compile(r"\A[a-z][a-z0-9_.:-]{0,127}\Z")

_RECOVERY_REGISTRY_SCHEMA = """
CREATE TABLE coordinator_recovery_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    interface_version TEXT NOT NULL,
    coordinator_id TEXT NOT NULL,
    fence_domain_identity_digest TEXT NOT NULL,
    configuration_digest TEXT NOT NULL,
    record_count INTEGER NOT NULL CHECK (
        record_count >= 0 AND record_count <= 16384
    ),
    head_record_digest TEXT,
    CHECK (
        (record_count = 0 AND head_record_digest IS NULL)
        OR (record_count > 0 AND head_record_digest IS NOT NULL)
    )
);

CREATE TABLE coordinator_recovery_records (
    sequence INTEGER PRIMARY KEY CHECK (sequence >= 0),
    record_digest TEXT NOT NULL UNIQUE,
    record_payload BLOB NOT NULL
);
"""


def _normalized_sql(value: str) -> str:
    return " ".join(value.split())


_RECOVERY_SCHEMA_OBJECTS: dict[str, tuple[str, str]] = {}
for _statement in _RECOVERY_REGISTRY_SCHEMA.split(";"):
    _statement = _statement.strip()
    if not _statement:
        continue
    _match = re.match(
        r"\ACREATE\s+(TABLE|INDEX)\s+([a-z_][a-z0-9_]*)\b",
        _statement,
        flags=re.IGNORECASE,
    )
    if _match is None:  # pragma: no cover - fixed module-owned schema.
        raise RuntimeError("recovery registry schema statement is unrecognized")
    _kind, _name = _match.groups()
    _RECOVERY_SCHEMA_OBJECTS[_name] = (
        _kind.lower(),
        _normalized_sql(_statement),
    )
_RECOVERY_SCHEMA_OBJECT_NAMES = frozenset(_RECOVERY_SCHEMA_OBJECTS)


class CoordinatorRecoveryError(RuntimeError):
    """Recovery state cannot be trusted or completed."""


class CoordinatorRecoveryConflict(CoordinatorRecoveryError):
    """A retained recovery registry conflicts with this deployment."""


class CoordinatorRecoveryFailed(CoordinatorRecoveryError):
    """A named integrity or reconciliation step failed closed."""


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} is invalid")
    return value


def _reason(value: object, label: str) -> str:
    if type(value) is not str or _REASON.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} is invalid")
    return value


def _timestamp(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_SQLITE_INTEGER:
        raise SchemaValidationError(f"{label} is invalid")
    return value


def _steps(value: tuple[str, ...], label: str) -> tuple[str, ...]:
    if (
        type(value) is not tuple
        or len(value) > MAX_RECOVERY_STEPS
        or len(value) != len(set(value))
        or any(type(item) is not str or _STEP.fullmatch(item) is None for item in value)
    ):
        raise SchemaValidationError(f"{label} is invalid")
    return value


def _authority(
    *,
    authority: str,
    authority_effect: str,
    closure_created: bool,
    authoritative_status_created: bool,
    operational_only: bool,
) -> None:
    if (
        authority != COORDINATOR_RECOVERY_AUTHORITY
        or authority_effect != NO_AUTHORITY
        or closure_created is not False
        or authoritative_status_created is not False
        or operational_only is not True
    ):
        raise SchemaValidationError("coordinator recovery authority changed")


def coordinator_recovery_plan_digest(
    *,
    integrity_steps: tuple[str, ...],
    reconciliation_steps: tuple[str, ...],
) -> str:
    """Bind the exact ordered callback names for one recovery attempt."""

    checks = _steps(integrity_steps, "coordinator recovery integrity plan")
    reconciliations = _steps(
        reconciliation_steps,
        "coordinator recovery reconciliation plan",
    )
    if set(checks) & set(reconciliations):
        raise SchemaValidationError("coordinator recovery plan step names overlap")
    return sha256_digest(
        canonical_json_bytes(
            {
                "integrity_steps": checks,
                "profile": COORDINATOR_RECOVERY_PLAN_PROFILE,
                "reconciliation_steps": reconciliations,
                "schema_version": SCHEMA_VERSION,
            }
        )
    )


@runtime_checkable
class CoordinatorRecoveryFence(Protocol):
    """Small fence surface required by recovery orchestration.

    A future shared-database implementation must make ``guard`` protect the
    same term that its durable mutations compare transactionally.  Structural
    conformance alone is not a security claim.
    """

    @property
    def epoch(self) -> CoordinatorEpoch: ...

    @property
    def domain_identity_digest(self) -> str: ...

    def require_current(self) -> CoordinatorEpoch: ...

    def guard(self) -> AbstractContextManager[CoordinatorEpoch]: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class CoordinatorRecoveryRecord(StrictModel):
    """One immutable phase transition in a coordinator recovery attempt."""

    IDENTITY_FIELD: ClassVar[str] = "record_digest"

    schema_version: int = SCHEMA_VERSION
    type: str = COORDINATOR_RECOVERY_TYPE
    record_digest: str = ""
    profile: str = COORDINATOR_RECOVERY_PROFILE
    authority: str = COORDINATOR_RECOVERY_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    fence_domain_identity_digest: str
    coordinator_epoch: int
    coordinator_instance_id: str
    configuration_digest: str
    recovery_id: str
    recovery_plan_digest: str
    planned_integrity_checks: tuple[str, ...]
    planned_reconciliations: tuple[str, ...]
    sequence: int
    previous_record_digest: str | None = None
    phase: str
    trigger_reason: str
    started_at_unix_ms: int
    completed_at_unix_ms: int | None = None
    integrity_checks: tuple[str, ...]
    reconciliations: tuple[str, ...]
    failed_step: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != COORDINATOR_RECOVERY_TYPE or self.profile != COORDINATOR_RECOVERY_PROFILE:
            raise SchemaValidationError("coordinator recovery type/profile changed")
        if self.record_digest != "":
            validate_digest(self.record_digest)
        _authority(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator recovery coordinator ID")
        validate_digest(self.fence_domain_identity_digest)
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator recovery epoch must be positive")
        validate_digest(self.coordinator_instance_id)
        validate_digest(self.configuration_digest)
        validate_digest(self.recovery_id)
        validate_digest(self.recovery_plan_digest)
        if type(self.sequence) is not int or not 0 <= self.sequence <= _MAX_SQLITE_INTEGER:
            raise SchemaValidationError("coordinator recovery sequence is invalid")
        if self.previous_record_digest is not None:
            validate_digest(self.previous_record_digest)
        if self.phase not in {"started", "ready", "failed"}:
            raise SchemaValidationError("coordinator recovery phase is unsupported")
        _reason(self.trigger_reason, "coordinator recovery trigger")
        _timestamp(self.started_at_unix_ms, "coordinator recovery start time")
        if self.completed_at_unix_ms is not None:
            _timestamp(self.completed_at_unix_ms, "coordinator recovery completion time")
            if self.completed_at_unix_ms < self.started_at_unix_ms:
                raise SchemaValidationError("coordinator recovery completed before it started")
        checks = _steps(self.integrity_checks, "coordinator recovery integrity checks")
        reconciliations = _steps(
            self.reconciliations,
            "coordinator recovery reconciliations",
        )
        planned_checks = _steps(
            self.planned_integrity_checks,
            "coordinator recovery planned integrity checks",
        )
        planned_reconciliations = _steps(
            self.planned_reconciliations,
            "coordinator recovery planned reconciliations",
        )
        if set(checks) & set(reconciliations):
            raise SchemaValidationError("coordinator recovery step names overlap")
        if set(planned_checks) & set(planned_reconciliations):
            raise SchemaValidationError(
                "coordinator recovery planned step names overlap"
            )
        if self.failed_step is not None and (
            type(self.failed_step) is not str or _STEP.fullmatch(self.failed_step) is None
        ):
            raise SchemaValidationError("coordinator recovery failed step is invalid")
        if self.phase == "started":
            if (
                self.completed_at_unix_ms is not None
                or checks
                or reconciliations
                or self.failed_step is not None
            ):
                raise SchemaValidationError("started recovery record contains outcomes")
            if self.recovery_plan_digest != coordinator_recovery_plan_digest(
                integrity_steps=planned_checks,
                reconciliation_steps=planned_reconciliations,
            ):
                raise SchemaValidationError(
                    "started recovery record differs from its callback plan"
                )
        elif self.phase == "ready":
            if planned_checks or planned_reconciliations:
                raise SchemaValidationError(
                    "terminal recovery record duplicates its callback plan"
                )
            if self.completed_at_unix_ms is None or self.failed_step is not None:
                raise SchemaValidationError("ready recovery record is incomplete")
        else:
            if planned_checks or planned_reconciliations:
                raise SchemaValidationError(
                    "terminal recovery record duplicates its callback plan"
                )
            if self.completed_at_unix_ms is None or self.failed_step is None:
                raise SchemaValidationError("failed recovery record is incomplete")
            if self.failed_step in checks or self.failed_step in reconciliations:
                raise SchemaValidationError("failed step cannot also be recorded successful")

    def to_bytes(self) -> bytes:
        self.require_valid_digest()
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_RECOVERY_RECORD_BYTES:
            raise CoordinatorRecoveryError("coordinator recovery record exceeds its bound")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CoordinatorRecoveryRecord":
        value = _decode_canonical_object(
            payload,
            label="coordinator recovery record",
            maximum=MAX_RECOVERY_RECORD_BYTES,
        )
        record = cls.from_dict(value)
        if type(record) is not cls:
            raise CoordinatorRecoveryError("coordinator recovery record type changed")
        record.require_valid_digest()
        if record.to_bytes() != payload:
            raise CoordinatorRecoveryError(
                "coordinator recovery record canonical bytes changed"
            )
        return record


def _require_recovery_transition(
    previous: CoordinatorRecoveryRecord | None,
    record: CoordinatorRecoveryRecord,
    *,
    conflict: bool,
) -> None:
    """Validate the one phase/term transition used by append and replay."""

    error: type[CoordinatorRecoveryError] = (
        CoordinatorRecoveryConflict if conflict else CoordinatorRecoveryError
    )
    if previous is None:
        if record.phase != "started":
            raise error("recovery chain must begin with a start record")
        return
    if record.coordinator_epoch < previous.coordinator_epoch:
        raise error("recovery epoch regressed")
    if (
        record.coordinator_epoch == previous.coordinator_epoch
        and record.coordinator_instance_id != previous.coordinator_instance_id
    ):
        raise error("one recovery epoch names multiple coordinator instances")
    if record.phase in {"ready", "failed"} and (
        previous.phase != "started"
        or record.recovery_id != previous.recovery_id
        or record.recovery_plan_digest != previous.recovery_plan_digest
        or record.coordinator_epoch != previous.coordinator_epoch
        or record.coordinator_instance_id != previous.coordinator_instance_id
        or record.started_at_unix_ms != previous.started_at_unix_ms
        or record.trigger_reason != previous.trigger_reason
    ):
        raise error("recovery terminal does not close its exact start record")
    if record.phase == "ready" and (
        record.integrity_checks != previous.planned_integrity_checks
        or record.reconciliations != previous.planned_reconciliations
    ):
        raise error("ready recovery does not complete its exact callback plan")
    if record.phase == "failed":
        if record.failed_step in previous.planned_integrity_checks:
            failed_index = previous.planned_integrity_checks.index(
                record.failed_step
            )
            expected_checks = previous.planned_integrity_checks[:failed_index]
            expected_reconciliations: tuple[str, ...] = ()
        elif record.failed_step in previous.planned_reconciliations:
            failed_index = previous.planned_reconciliations.index(
                record.failed_step
            )
            expected_checks = previous.planned_integrity_checks
            expected_reconciliations = previous.planned_reconciliations[
                :failed_index
            ]
        else:
            raise error("failed recovery step is absent from its callback plan")
        if (
            record.integrity_checks != expected_checks
            or record.reconciliations != expected_reconciliations
        ):
            raise error("failed recovery does not retain the exact successful prefix")
    if (
        record.phase == "started"
        and record.coordinator_epoch == previous.coordinator_epoch
        and previous.phase != "failed"
    ):
        raise error("same-term recovery may restart only after failure")
    if (
        record.phase == "started"
        and record.coordinator_epoch == previous.coordinator_epoch
        and record.recovery_plan_digest != previous.recovery_plan_digest
    ):
        raise error("same-term recovery plan changed")
    if (
        record.coordinator_epoch > previous.coordinator_epoch
        and record.phase != "started"
    ):
        raise error("a new recovery epoch must begin with a start record")


@dataclass(frozen=True, slots=True, kw_only=True)
class CoordinatorRecoverySnapshot(StrictModel):
    """Bounded public recovery projection suitable for an operator view."""

    schema_version: int = SCHEMA_VERSION
    type: str = COORDINATOR_RECOVERY_SNAPSHOT_TYPE
    profile: str = COORDINATOR_RECOVERY_SNAPSHOT_PROFILE
    authority: str = COORDINATOR_RECOVERY_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    operational_only: bool = True
    coordinator_id: str
    fence_domain_identity_digest: str
    coordinator_epoch: int
    coordinator_instance_id: str
    configuration_digest: str
    observed_at_unix_ms: int
    state: str
    claim_admission_open: bool
    record_count: int
    record_limit: int
    records_truncated: bool
    recent_records: tuple[CoordinatorRecoveryRecord, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if (
            self.type != COORDINATOR_RECOVERY_SNAPSHOT_TYPE
            or self.profile != COORDINATOR_RECOVERY_SNAPSHOT_PROFILE
        ):
            raise SchemaValidationError("coordinator recovery snapshot type/profile changed")
        _authority(
            authority=self.authority,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
            operational_only=self.operational_only,
        )
        _identifier(self.coordinator_id, "coordinator recovery snapshot coordinator ID")
        validate_digest(self.fence_domain_identity_digest)
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise SchemaValidationError("coordinator recovery snapshot epoch is invalid")
        validate_digest(self.coordinator_instance_id)
        validate_digest(self.configuration_digest)
        _timestamp(self.observed_at_unix_ms, "coordinator recovery observation time")
        if self.state not in {"recovering", "ready", "failed", "unavailable"}:
            raise SchemaValidationError("coordinator recovery snapshot state is unsupported")
        if type(self.claim_admission_open) is not bool:
            raise SchemaValidationError("claim admission marker must be boolean")
        if self.claim_admission_open != (self.state == "ready"):
            raise SchemaValidationError("claim admission differs from recovery readiness")
        if (
            type(self.record_count) is not int
            or not 0 <= self.record_count <= MAX_RECOVERY_RECORDS
            or type(self.record_limit) is not int
            or not 0 <= self.record_limit <= MAX_RECOVERY_SNAPSHOT_RECORDS
            or len(self.recent_records) > self.record_limit
            or self.records_truncated != (self.record_count > len(self.recent_records))
        ):
            raise SchemaValidationError("coordinator recovery snapshot bounds are invalid")
        if (
            type(self.recent_records) is not tuple
            or any(type(item) is not CoordinatorRecoveryRecord for item in self.recent_records)
        ):
            raise SchemaValidationError("recovery snapshot records are malformed")
        if self.record_count == 0 and self.state != "unavailable":
            raise SchemaValidationError(
                "recovery snapshot without records cannot report a live state"
            )
        sequences = tuple(item.sequence for item in self.recent_records)
        expected_sequences = tuple(
            range(self.record_count - 1, self.record_count - len(sequences) - 1, -1)
        )
        if sequences != expected_sequences:
            raise SchemaValidationError(
                "recovery snapshot records are not the contiguous newest tail"
            )
        if any(
            item.coordinator_id != self.coordinator_id
            or item.fence_domain_identity_digest
            != self.fence_domain_identity_digest
            or item.configuration_digest != self.configuration_digest
            for item in self.recent_records
        ):
            raise SchemaValidationError("recovery snapshot records are cross-wired")
        for item in self.recent_records:
            item.require_valid_digest()
        chronological = tuple(reversed(self.recent_records))
        if chronological:
            if chronological[0].sequence == 0:
                _require_recovery_transition(
                    None,
                    chronological[0],
                    conflict=False,
                )
            elif chronological[0].previous_record_digest is None:
                raise SchemaValidationError(
                    "truncated recovery snapshot tail lost its prior link"
                )
            for previous, record in zip(chronological, chronological[1:]):
                if record.previous_record_digest != previous.record_digest:
                    raise SchemaValidationError(
                        "recovery snapshot record links are not contiguous"
                    )
                _require_recovery_transition(previous, record, conflict=False)
            newest = self.recent_records[0]
            if self.state in {"recovering", "ready", "failed"}:
                expected_phase = {
                    "recovering": "started",
                    "ready": "ready",
                    "failed": "failed",
                }[self.state]
                if (
                    newest.phase != expected_phase
                    or newest.coordinator_epoch != self.coordinator_epoch
                    or newest.coordinator_instance_id != self.coordinator_instance_id
                ):
                    raise SchemaValidationError(
                        "recovery snapshot state differs from its newest record"
                    )

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_RECOVERY_SNAPSHOT_BYTES:
            raise CoordinatorRecoveryError("coordinator recovery snapshot exceeds its bound")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CoordinatorRecoverySnapshot":
        value = _decode_canonical_object(
            payload,
            label="coordinator recovery snapshot",
            maximum=MAX_RECOVERY_SNAPSHOT_BYTES,
        )
        snapshot = cls.from_dict(value)
        if type(snapshot) is not cls or snapshot.to_bytes() != payload:
            raise CoordinatorRecoveryError(
                "coordinator recovery snapshot canonical bytes changed"
            )
        return snapshot


class SQLiteCoordinatorRecoveryRegistry:
    """Append-only recovery audit for one exact coordinator configuration."""

    interface_version = COORDINATOR_RECOVERY_REGISTRY_INTERFACE

    def __init__(
        self,
        database_path: str | Path,
        *,
        coordinator_id: str,
        configuration_digest: str,
        fence_domain_identity_digest: str,
        busy_timeout_ms: int = 30_000,
    ) -> None:
        self.coordinator_id = _identifier(coordinator_id, "recovery registry coordinator ID")
        self.configuration_digest = validate_digest(configuration_digest)
        self.fence_domain_identity_digest = validate_digest(
            fence_domain_identity_digest
        )
        if type(busy_timeout_ms) is not int or not 0 <= busy_timeout_ms <= 300_000:
            raise CoordinatorRecoveryError("recovery registry busy timeout is invalid")
        path = Path(database_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.database_path = path.resolve()
        self._lock = threading.RLock()
        self._closed = False
        try:
            self._connection = sqlite3.connect(
                self.database_path,
                timeout=busy_timeout_ms / 1000,
                isolation_level=None,
                check_same_thread=False,
            )
            self._connection.row_factory = sqlite3.Row
            self._connection.execute(f"PRAGMA busy_timeout = {busy_timeout_ms}")
            self._connection.execute("PRAGMA synchronous = FULL")
            self._connection.execute("PRAGMA journal_mode = WAL")
            self._initialize()
        except BaseException:
            connection = getattr(self, "_connection", None)
            if connection is not None:
                connection.close()
            self._closed = True
            raise

    def _initialize(self) -> None:
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            failed = True
            try:
                present = {
                    row[0]
                    for row in self._connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table' "
                        "AND name NOT LIKE 'sqlite_%'"
                    )
                }
                created_schema = False
                if "coordinator_recovery_metadata" not in present:
                    if present & _RECOVERY_SCHEMA_OBJECT_NAMES:
                        raise CoordinatorRecoveryError(
                            "recovery registry schema is partial"
                        )
                    for statement in _RECOVERY_REGISTRY_SCHEMA.split(";"):
                        if statement.strip():
                            self._connection.execute(statement)
                    created_schema = True
                self._require_schema(self._connection)
                row = self._connection.execute(
                    "SELECT schema_version, interface_version, coordinator_id, "
                    "fence_domain_identity_digest, configuration_digest "
                    "FROM coordinator_recovery_metadata "
                    "WHERE singleton = 1"
                ).fetchone()
                expected = (
                    COORDINATOR_RECOVERY_REGISTRY_SCHEMA_VERSION,
                    self.interface_version,
                    self.coordinator_id,
                    self.fence_domain_identity_digest,
                    self.configuration_digest,
                    0,
                    None,
                )
                if row is None:
                    if not created_schema:
                        raise CoordinatorRecoveryError(
                            "recovery registry metadata is missing"
                        )
                    self._connection.execute(
                        "INSERT INTO coordinator_recovery_metadata "
                        "(singleton, schema_version, interface_version, coordinator_id, "
                        "fence_domain_identity_digest, configuration_digest, "
                        "record_count, head_record_digest) "
                        "VALUES (1, ?, ?, ?, ?, ?, ?, ?)",
                        expected,
                    )
                elif tuple(row) != expected[:5]:
                    raise CoordinatorRecoveryConflict(
                        "recovery registry configuration differs"
                    )
                failed = False
            finally:
                if failed:
                    self._connection.rollback()
                else:
                    self._connection.commit()
        self.check_integrity()

    @staticmethod
    def _require_schema(connection: sqlite3.Connection) -> None:
        actual = {
            row["name"]: (row["type"], _normalized_sql(row["sql"]))
            for row in connection.execute(
                "SELECT type, name, sql FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%'"
            )
            if type(row["sql"]) is str
        }
        if actual != _RECOVERY_SCHEMA_OBJECTS:
            raise CoordinatorRecoveryError("recovery registry schema differs")

    def _require_metadata(
        self,
        connection: sqlite3.Connection,
    ) -> tuple[int, str | None]:
        rows = connection.execute(
            "SELECT schema_version, interface_version, coordinator_id, "
            "fence_domain_identity_digest, configuration_digest, record_count, "
            "head_record_digest "
            "FROM coordinator_recovery_metadata WHERE singleton = 1"
        ).fetchall()
        expected = (
            COORDINATOR_RECOVERY_REGISTRY_SCHEMA_VERSION,
            self.interface_version,
            self.coordinator_id,
            self.fence_domain_identity_digest,
            self.configuration_digest,
        )
        if len(rows) != 1 or tuple(rows[0])[:5] != expected:
            raise CoordinatorRecoveryConflict(
                "recovery registry configuration differs"
            )
        count = rows[0]["record_count"]
        head = rows[0]["head_record_digest"]
        if type(count) is not int or not 0 <= count <= MAX_RECOVERY_RECORDS:
            raise CoordinatorRecoveryError("recovery registry record anchor is invalid")
        if (count == 0) != (head is None):
            raise CoordinatorRecoveryError("recovery registry head anchor is invalid")
        if head is not None:
            try:
                validate_digest(head)
            except (TypeError, ValueError) as exc:
                raise CoordinatorRecoveryError(
                    "recovery registry head anchor is invalid"
                ) from exc
        return count, head

    def _decode_rows(
        self,
        rows: list[sqlite3.Row],
        *,
        anchored_count: int,
        anchored_head: str | None,
    ) -> tuple[CoordinatorRecoveryRecord, ...]:
        if len(rows) != anchored_count:
            raise CoordinatorRecoveryError(
                "recovery registry record count differs from its anchor"
            )
        result: list[CoordinatorRecoveryRecord] = []
        previous: str | None = None
        previous_record: CoordinatorRecoveryRecord | None = None
        for expected_sequence, row in enumerate(rows):
            payload = row["record_payload"]
            if type(payload) is not bytes:
                raise CoordinatorRecoveryError("recovery record payload is not bytes")
            try:
                record = CoordinatorRecoveryRecord.from_bytes(payload)
            except Exception as exc:
                raise CoordinatorRecoveryError("recovery record is invalid") from exc
            if (
                row["sequence"] != expected_sequence
                or row["record_digest"] != record.record_digest
                or record.sequence != expected_sequence
                or record.previous_record_digest != previous
                or record.coordinator_id != self.coordinator_id
                or record.fence_domain_identity_digest
                != self.fence_domain_identity_digest
                or record.configuration_digest != self.configuration_digest
            ):
                raise CoordinatorRecoveryError("recovery record chain is invalid")
            _require_recovery_transition(
                previous_record,
                record,
                conflict=False,
            )
            result.append(record)
            previous = record.record_digest
            previous_record = record
        if previous != anchored_head:
            raise CoordinatorRecoveryError(
                "recovery registry head differs from its anchor"
            )
        return tuple(result)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._connection.close()
                self._closed = True

    def __enter__(self) -> "SQLiteCoordinatorRecoveryRegistry":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:  # type: ignore[no-untyped-def]
        self.close()

    def _require_open(self) -> None:
        if self._closed:
            raise CoordinatorRecoveryError("recovery registry is closed")

    def records(self) -> tuple[CoordinatorRecoveryRecord, ...]:
        with self._lock:
            self._require_open()
            self._connection.execute("BEGIN")
            failed = True
            try:
                self._require_schema(self._connection)
                anchored_count, anchored_head = self._require_metadata(
                    self._connection
                )
                rows = self._connection.execute(
                    "SELECT sequence, record_digest, record_payload "
                    "FROM coordinator_recovery_records ORDER BY sequence LIMIT ?",
                    (MAX_RECOVERY_RECORDS + 1,),
                ).fetchall()
                result = self._decode_rows(
                    rows,
                    anchored_count=anchored_count,
                    anchored_head=anchored_head,
                )
                failed = False
                return result
            finally:
                if failed:
                    self._connection.rollback()
                else:
                    self._connection.commit()

    def check_integrity(self) -> None:
        self.records()

    def append(self, record: CoordinatorRecoveryRecord) -> CoordinatorRecoveryRecord:
        if type(record) is not CoordinatorRecoveryRecord:
            raise TypeError("recovery registry requires an exact recovery record")
        payload = record.to_bytes()
        with self._lock:
            self._require_open()
            self._connection.execute("BEGIN IMMEDIATE")
            failed = True
            try:
                self._require_schema(self._connection)
                anchored_count, anchored_head = self._require_metadata(
                    self._connection
                )
                rows = self._connection.execute(
                    "SELECT sequence, record_digest, record_payload "
                    "FROM coordinator_recovery_records ORDER BY sequence LIMIT ?",
                    (MAX_RECOVERY_RECORDS + 1,),
                ).fetchall()
                retained = self._decode_rows(
                    rows,
                    anchored_count=anchored_count,
                    anchored_head=anchored_head,
                )
                existing = next(
                    (
                        item
                        for item in retained
                        if item.record_digest == record.record_digest
                    ),
                    None,
                )
                if existing is not None:
                    if existing.to_bytes() != payload:
                        raise CoordinatorRecoveryConflict(
                            "recovery digest names different bytes"
                        )
                    failed = False
                    return record
                if anchored_count >= MAX_RECOVERY_RECORDS:
                    raise CoordinatorRecoveryError("recovery registry record bound reached")
                prior_record = None if not retained else retained[-1]
                if (
                    record.sequence != anchored_count
                    or record.previous_record_digest != anchored_head
                    or record.coordinator_id != self.coordinator_id
                    or record.fence_domain_identity_digest
                    != self.fence_domain_identity_digest
                    or record.configuration_digest != self.configuration_digest
                ):
                    raise CoordinatorRecoveryConflict(
                        "recovery append does not extend the exact chain"
                    )
                _require_recovery_transition(
                    prior_record,
                    record,
                    conflict=True,
                )
                self._connection.execute(
                    "INSERT INTO coordinator_recovery_records "
                    "(sequence, record_digest, record_payload) VALUES (?, ?, ?)",
                    (record.sequence, record.record_digest, payload),
                )
                updated = self._connection.execute(
                    "UPDATE coordinator_recovery_metadata SET record_count = ?, "
                    "head_record_digest = ? WHERE singleton = 1 AND record_count = ? "
                    "AND head_record_digest IS ?",
                    (
                        anchored_count + 1,
                        record.record_digest,
                        anchored_count,
                        anchored_head,
                    ),
                )
                if updated.rowcount != 1:
                    raise CoordinatorRecoveryConflict(
                        "recovery registry anchor changed during append"
                    )
                failed = False
                return record
            finally:
                if failed:
                    self._connection.rollback()
                else:
                    self._connection.commit()


class CoordinatorRecoveryGate:
    """Thread-safe claim-admission predicate, closed unless recovery is ready."""

    def __init__(self, fence: CoordinatorRecoveryFence) -> None:
        if not isinstance(fence, CoordinatorRecoveryFence):
            raise TypeError("recovery gate requires a fence backend")
        self._fence = fence
        self._fence_domain_identity_digest = validate_digest(
            fence.domain_identity_digest
        )
        self._lock = threading.RLock()
        self._epoch: int | None = None
        self._instance_id: str | None = None
        self._generation = 0

    def close(self) -> None:
        with self._lock:
            self._epoch = None
            self._instance_id = None
            self._generation += 1

    def open(self, *, coordinator_epoch: int, coordinator_instance_id: str) -> None:
        if type(coordinator_epoch) is not int or coordinator_epoch <= 0:
            raise CoordinatorRecoveryError("recovery gate epoch is invalid")
        instance = validate_digest(coordinator_instance_id)
        if (
            validate_digest(self._fence.domain_identity_digest)
            != self._fence_domain_identity_digest
        ):
            raise CoordinatorRecoveryError("recovery fence domain identity changed")
        current = self._fence.require_current()
        if current.epoch != coordinator_epoch:
            raise CoordinatorRecoveryError("recovery gate belongs to another epoch")
        with self._lock:
            self._epoch = coordinator_epoch
            self._instance_id = instance
            self._generation += 1

    @property
    def instance_id(self) -> str | None:
        with self._lock:
            return self._instance_id

    def __call__(self) -> bool:
        with self._lock:
            epoch = self._epoch
            instance_id = self._instance_id
            generation = self._generation
        if epoch is None:
            return False
        try:
            domain_matches = (
                validate_digest(self._fence.domain_identity_digest)
                == self._fence_domain_identity_digest
            )
            current = self._fence.require_current()
        except Exception:
            with self._lock:
                if self._generation == generation:
                    self._epoch = None
                    self._instance_id = None
                    self._generation += 1
            return False
        with self._lock:
            if (
                self._generation != generation
                or self._epoch != epoch
                or self._instance_id != instance_id
            ):
                return False
            if not domain_matches or current.epoch != epoch:
                self._epoch = None
                self._instance_id = None
                self._generation += 1
                return False
            return True


RecoveryCallback = tuple[str, Callable[[], object]]


def _reject_lazy_callback_result(result: object, *, step: str) -> object:
    """Reject callbacks whose work is deferred until iteration or awaiting."""

    if not (
        inspect.isawaitable(result)
        or inspect.isgenerator(result)
        or inspect.isasyncgen(result)
    ):
        return result
    try:
        if inspect.isasyncgen(result):
            asynchronous_close = result.aclose()
            close = getattr(asynchronous_close, "close", None)
            if callable(close):
                close()
        else:
            close = getattr(result, "close", None)
            if callable(close):
                close()
    except Exception:
        # The invalid lazy result must never turn cleanup behavior into a
        # successful recovery. The manager records the named step as failed.
        pass
    raise CoordinatorRecoveryFailed(
        f"recovery step {step!r} returned deferred work"
    )


class CoordinatorRecoveryManager:
    """Run ordered recovery callbacks before opening the admission gate."""

    def __init__(
        self,
        *,
        coordinator_id: str,
        configuration_digest: str,
        fence: CoordinatorRecoveryFence,
        registry: SQLiteCoordinatorRecoveryRegistry,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        self.coordinator_id = _identifier(coordinator_id, "recovery manager coordinator ID")
        self.configuration_digest = validate_digest(configuration_digest)
        if not isinstance(fence, CoordinatorRecoveryFence):
            raise TypeError("recovery manager requires a fence backend")
        self.fence_domain_identity_digest = validate_digest(
            fence.domain_identity_digest
        )
        if type(registry) is not SQLiteCoordinatorRecoveryRegistry:
            raise TypeError("recovery manager requires an exact recovery registry")
        if (
            registry.coordinator_id != self.coordinator_id
            or registry.configuration_digest != self.configuration_digest
            or registry.fence_domain_identity_digest
            != self.fence_domain_identity_digest
        ):
            raise CoordinatorRecoveryConflict("recovery manager registry is cross-wired")
        if not callable(clock_ns):
            raise TypeError("recovery manager clock must be callable")
        self.fence = fence
        self.registry = registry
        self.gate = CoordinatorRecoveryGate(fence)
        self._clock_ns = clock_ns
        self._lock = threading.RLock()

    def _now_ms(self) -> int:
        value = self._clock_ns()
        if type(value) is not int or not 0 <= value // 1_000_000 <= _MAX_SQLITE_INTEGER:
            raise CoordinatorRecoveryError("recovery clock returned an invalid value")
        return value // 1_000_000

    def _instance_id(self, epoch: CoordinatorEpoch) -> str:
        supplied = getattr(self.fence, "instance_id", None)
        if supplied is not None:
            return validate_digest(supplied)
        return sha256_digest(
            canonical_json_bytes(
                {
                    "acquired_ns": epoch.acquired_ns,
                    "coordinator_epoch": epoch.epoch,
                    "coordinator_id": self.coordinator_id,
                    "fence_domain_identity_digest": self.fence_domain_identity_digest,
                    "owner_pid": epoch.owner_pid,
                    "profile": "proofgraph.research.local-coordinator-instance/1",
                    "schema_version": SCHEMA_VERSION,
                }
            )
        )

    @staticmethod
    def _callbacks(
        value: tuple[RecoveryCallback, ...],
        label: str,
    ) -> tuple[RecoveryCallback, ...]:
        if type(value) is not tuple or len(value) > MAX_RECOVERY_STEPS:
            raise CoordinatorRecoveryError(f"{label} callbacks exceed their bound")
        names: list[str] = []
        normalized: list[RecoveryCallback] = []
        for item in value:
            if type(item) is not tuple or len(item) != 2:
                raise CoordinatorRecoveryError(f"{label} callback has the wrong shape")
            name, callback = item
            if type(name) is not str or _STEP.fullmatch(name) is None or not callable(callback):
                raise CoordinatorRecoveryError(f"{label} callback is invalid")
            names.append(name)
            normalized.append((name, callback))
        if len(names) != len(set(names)):
            raise CoordinatorRecoveryError(f"{label} callback names are duplicated")
        return tuple(normalized)

    def _record(
        self,
        *,
        records: tuple[CoordinatorRecoveryRecord, ...],
        epoch: CoordinatorEpoch,
        instance_id: str,
        recovery_id: str,
        recovery_plan_digest: str,
        planned_integrity_checks: tuple[str, ...] = (),
        planned_reconciliations: tuple[str, ...] = (),
        phase: str,
        trigger_reason: str,
        started_at_unix_ms: int,
        completed_at_unix_ms: int | None = None,
        integrity_checks: tuple[str, ...] = (),
        reconciliations: tuple[str, ...] = (),
        failed_step: str | None = None,
    ) -> CoordinatorRecoveryRecord:
        record = CoordinatorRecoveryRecord(
            coordinator_id=self.coordinator_id,
            fence_domain_identity_digest=self.fence_domain_identity_digest,
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=instance_id,
            configuration_digest=self.configuration_digest,
            recovery_id=recovery_id,
            recovery_plan_digest=recovery_plan_digest,
            planned_integrity_checks=planned_integrity_checks,
            planned_reconciliations=planned_reconciliations,
            sequence=len(records),
            previous_record_digest=(
                None if not records else records[-1].record_digest
            ),
            phase=phase,
            trigger_reason=trigger_reason,
            started_at_unix_ms=started_at_unix_ms,
            completed_at_unix_ms=completed_at_unix_ms,
            integrity_checks=integrity_checks,
            reconciliations=reconciliations,
            failed_step=failed_step,
        ).with_digest()
        return self.registry.append(record)

    def _open_ready_snapshot(
        self,
        *,
        epoch: CoordinatorEpoch,
        instance_id: str,
    ) -> CoordinatorRecoverySnapshot:
        """Open admission only if the complete public projection succeeds."""

        self.gate.open(
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=instance_id,
        )
        try:
            return self.snapshot()
        except BaseException:
            self.gate.close()
            raise

    def recover(
        self,
        *,
        trigger_reason: str,
        integrity_checks: tuple[RecoveryCallback, ...],
        reconciliations: tuple[RecoveryCallback, ...],
    ) -> CoordinatorRecoverySnapshot:
        """Recover once for the current term, reopening claims only on success.

        Callbacks must be idempotent: a crash after a callback and before the
        final ``ready`` record intentionally reruns the complete ordered list.
        Returning exact ``False`` is treated as a failed check; other return
        values are ignored so existing ``None``-returning integrity methods fit.
        """

        # An attempted recovery invalidates prior admission before even its
        # caller-supplied plan is parsed. Malformed callback input must not
        # leave a gate opened by an earlier invocation in this process.
        with self._lock:
            self.gate.close()
        reason = _reason(trigger_reason, "coordinator recovery trigger")
        checks = self._callbacks(integrity_checks, "integrity")
        repairs = self._callbacks(reconciliations, "reconciliation")
        if set(name for name, _callback in checks) & set(
            name for name, _callback in repairs
        ):
            raise CoordinatorRecoveryError("recovery callback names overlap")
        planned_checks = tuple(name for name, _callback in checks)
        planned_repairs = tuple(name for name, _callback in repairs)
        recovery_plan_digest = coordinator_recovery_plan_digest(
            integrity_steps=planned_checks,
            reconciliation_steps=planned_repairs,
        )
        with self._lock:
            # Re-close after parsing so a concurrent exact recovery cannot
            # reopen admission between the initial fail-safe close and this
            # invocation's serialized plan comparison.
            self.gate.close()
            with self.fence.guard() as epoch:
                instance_id = self._instance_id(epoch)
                records = self.registry.records()
                latest = None if not records else records[-1]
                if latest is not None and (
                    epoch.epoch < latest.coordinator_epoch
                    or (
                        epoch.epoch == latest.coordinator_epoch
                        and instance_id != latest.coordinator_instance_id
                    )
                ):
                    raise CoordinatorRecoveryConflict(
                        "current fence does not advance the durable recovery term"
                    )
                if (
                    latest is not None
                    and latest.phase == "ready"
                    and latest.coordinator_epoch == epoch.epoch
                    and latest.coordinator_instance_id == instance_id
                ):
                    retained_start = records[-2]
                    if (
                        latest.recovery_plan_digest != recovery_plan_digest
                        or retained_start.planned_integrity_checks
                        != planned_checks
                        or retained_start.planned_reconciliations
                        != planned_repairs
                    ):
                        raise CoordinatorRecoveryConflict(
                            "ready recovery plan differs from requested callbacks"
                        )
                    return self._open_ready_snapshot(
                        epoch=epoch,
                        instance_id=instance_id,
                    )

                if (
                    latest is not None
                    and latest.phase == "started"
                    and latest.coordinator_epoch == epoch.epoch
                    and latest.coordinator_instance_id == instance_id
                ):
                    if (
                        latest.recovery_plan_digest != recovery_plan_digest
                        or latest.planned_integrity_checks != planned_checks
                        or latest.planned_reconciliations != planned_repairs
                    ):
                        raise CoordinatorRecoveryConflict(
                            "retained recovery plan differs from requested callbacks"
                        )
                    recovery_id = latest.recovery_id
                    started = latest.started_at_unix_ms
                    attempt_reason = latest.trigger_reason
                else:
                    if (
                        latest is not None
                        and latest.phase == "failed"
                        and latest.coordinator_epoch == epoch.epoch
                        and latest.coordinator_instance_id == instance_id
                        and (
                            latest.recovery_plan_digest != recovery_plan_digest
                            or records[-2].planned_integrity_checks
                            != planned_checks
                            or records[-2].planned_reconciliations
                            != planned_repairs
                        )
                    ):
                        raise CoordinatorRecoveryConflict(
                            "same-term recovery retry changed its callback plan"
                        )
                    started = self._now_ms()
                    attempt_reason = reason
                    recovery_id = sha256_digest(
                        canonical_json_bytes(
                            {
                                "attempt": len(records),
                                "configuration_digest": self.configuration_digest,
                                "coordinator_epoch": epoch.epoch,
                                "coordinator_id": self.coordinator_id,
                                "coordinator_instance_id": instance_id,
                                "fence_domain_identity_digest": (
                                    self.fence_domain_identity_digest
                                ),
                                "profile": "proofgraph.research.coordinator-recovery-id/1",
                                "recovery_plan_digest": recovery_plan_digest,
                                "schema_version": SCHEMA_VERSION,
                                "started_at_unix_ms": started,
                                "trigger_reason": attempt_reason,
                            }
                        )
                    )
                    self._record(
                        records=records,
                        epoch=epoch,
                        instance_id=instance_id,
                        recovery_id=recovery_id,
                        recovery_plan_digest=recovery_plan_digest,
                        planned_integrity_checks=planned_checks,
                        planned_reconciliations=planned_repairs,
                        phase="started",
                        trigger_reason=attempt_reason,
                        started_at_unix_ms=started,
                    )
                    records = self.registry.records()

                completed_checks: list[str] = []
                completed_repairs: list[str] = []
                failed_step: str | None = None
                try:
                    for name, callback in checks:
                        failed_step = name
                        if _reject_lazy_callback_result(
                            callback(),
                            step=name,
                        ) is False:
                            raise CoordinatorRecoveryFailed(
                                f"recovery integrity step {name!r} returned false"
                            )
                        completed_checks.append(name)
                    for name, callback in repairs:
                        failed_step = name
                        if _reject_lazy_callback_result(
                            callback(),
                            step=name,
                        ) is False:
                            raise CoordinatorRecoveryFailed(
                                f"recovery reconciliation step {name!r} returned false"
                            )
                        completed_repairs.append(name)
                except BaseException as exc:
                    try:
                        completed = self._now_ms()
                        self._record(
                            records=self.registry.records(),
                            epoch=epoch,
                            instance_id=instance_id,
                            recovery_id=recovery_id,
                            recovery_plan_digest=recovery_plan_digest,
                            phase="failed",
                            trigger_reason=attempt_reason,
                            started_at_unix_ms=started,
                            completed_at_unix_ms=completed,
                            integrity_checks=tuple(completed_checks),
                            reconciliations=tuple(completed_repairs),
                            failed_step=failed_step,
                        )
                    finally:
                        self.gate.close()
                    if isinstance(exc, CoordinatorRecoveryFailed):
                        raise
                    raise CoordinatorRecoveryFailed(
                        f"coordinator recovery failed at {failed_step!r}"
                    ) from exc

                self._record(
                    records=self.registry.records(),
                    epoch=epoch,
                    instance_id=instance_id,
                    recovery_id=recovery_id,
                    recovery_plan_digest=recovery_plan_digest,
                    phase="ready",
                    trigger_reason=attempt_reason,
                    started_at_unix_ms=started,
                    completed_at_unix_ms=self._now_ms(),
                    integrity_checks=tuple(completed_checks),
                    reconciliations=tuple(completed_repairs),
                )
                return self._open_ready_snapshot(
                    epoch=epoch,
                    instance_id=instance_id,
                )

    def snapshot(
        self,
        *,
        record_limit: int = 32,
    ) -> CoordinatorRecoverySnapshot:
        if (
            type(record_limit) is not int
            or not 0 <= record_limit <= MAX_RECOVERY_SNAPSHOT_RECORDS
        ):
            raise CoordinatorRecoveryError("recovery snapshot limit is invalid")
        try:
            epoch = self.fence.require_current()
            instance_id = self._instance_id(epoch)
            records = self.registry.records()
            latest = None if not records else records[-1]
            admission = self.gate()
            if admission and (
                latest is None
                or latest.phase != "ready"
                or latest.coordinator_epoch != epoch.epoch
                or latest.coordinator_instance_id != instance_id
            ):
                self.gate.close()
                admission = False
            latest_is_current = latest is not None and (
                latest.coordinator_epoch == epoch.epoch
                and latest.coordinator_instance_id == instance_id
            )
            state = (
                "unavailable"
                if not latest_is_current
                else "recovering"
                if latest.phase == "started"
                else "ready"
                if latest.phase == "ready" and admission
                else "failed"
                if latest.phase == "failed"
                else "unavailable"
            )
            page = tuple(reversed(records[-record_limit:])) if record_limit else ()
            return CoordinatorRecoverySnapshot(
                coordinator_id=self.coordinator_id,
                fence_domain_identity_digest=self.fence_domain_identity_digest,
                coordinator_epoch=epoch.epoch,
                coordinator_instance_id=instance_id,
                configuration_digest=self.configuration_digest,
                observed_at_unix_ms=self._now_ms(),
                state=state,
                claim_admission_open=admission,
                record_count=len(records),
                record_limit=record_limit,
                records_truncated=len(records) > len(page),
                recent_records=page,
            )
        except BaseException:
            self.gate.close()
            raise


__all__ = [
    "COORDINATOR_RECOVERY_AUTHORITY",
    "COORDINATOR_RECOVERY_PLAN_PROFILE",
    "COORDINATOR_RECOVERY_PROFILE",
    "COORDINATOR_RECOVERY_REGISTRY_INTERFACE",
    "COORDINATOR_RECOVERY_SNAPSHOT_PROFILE",
    "COORDINATOR_RECOVERY_SNAPSHOT_TYPE",
    "COORDINATOR_RECOVERY_TYPE",
    "CoordinatorRecoveryConflict",
    "CoordinatorRecoveryError",
    "CoordinatorRecoveryFailed",
    "CoordinatorRecoveryFence",
    "CoordinatorRecoveryGate",
    "CoordinatorRecoveryManager",
    "CoordinatorRecoveryRecord",
    "CoordinatorRecoverySnapshot",
    "MAX_RECOVERY_SNAPSHOT_BYTES",
    "SQLiteCoordinatorRecoveryRegistry",
    "coordinator_recovery_plan_digest",
]
