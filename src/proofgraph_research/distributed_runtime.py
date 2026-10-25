"""Coordinator lifetime fencing for the first distributed research POC.

The research journal remains the mathematical authority and still has one
writer.  This module adds only operational exclusion: one process owns a lock
for the coordinator data directory, advances a durable epoch, and must present
the matching in-memory capability before any wrapped coordinator mutation.

The epoch and capability are deliberately absent from canonical work identity.
They fence stale processes; they do not make transport state authoritative and
they do not implement automatic coordinator failover.
"""

from __future__ import annotations

from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Callable, Iterator, Protocol, runtime_checkable

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import ResearchNodeTelemetry

from ._experimental_distributed_runtime import (
    ExperimentalCoordinatorImport,
    ExperimentalDistributedResearchCoordinator,
)
from .campaign import ResearchCampaignResult
from .distributed_contract import ResearchWorkOrder, work_order_for_open_decision
from .journal import ResearchCampaignSpec, ResearchInitialGraph
from .models import CheckedResearchAttempt
from .protocols import ResearchDomainAdapter


COORDINATOR_FENCE_SCHEMA_VERSION = 1
COORDINATOR_LOCK_FILENAME = "coordinator.lock"
COORDINATOR_STATE_FILENAME = "coordinator-fence.sqlite3"
_MAX_SQLITE_INTEGER = (1 << 63) - 1


class DistributedRuntimeError(RuntimeError):
    """The process-split runtime cannot safely perform an operation."""


class CoordinatorAlreadyRunning(DistributedRuntimeError):
    """Another process owns the coordinator data-directory lock."""


class CoordinatorFenceLost(DistributedRuntimeError):
    """The current process no longer owns the durable coordinator epoch."""


@dataclass(frozen=True, slots=True)
class CoordinatorEpoch:
    """Public, capability-free coordinator lifetime metadata."""

    epoch: int
    acquired_ns: int
    owner_pid: int

    def __post_init__(self) -> None:
        if type(self.epoch) is not int or not 1 <= self.epoch <= _MAX_SQLITE_INTEGER:
            raise DistributedRuntimeError("coordinator epoch is outside its bound")
        if (
            type(self.acquired_ns) is not int
            or not 0 <= self.acquired_ns <= _MAX_SQLITE_INTEGER
        ):
            raise DistributedRuntimeError(
                "coordinator acquisition timestamp is outside its bound"
            )
        if type(self.owner_pid) is not int or self.owner_pid <= 0:
            raise DistributedRuntimeError("coordinator owner PID is invalid")


@runtime_checkable
class CoordinatorTermFence(Protocol):
    """Owner-supplied term boundary, enforced at every durable mutation.

    Structural conformance is not proof of cross-host safety. The PostgreSQL
    implementation binds the guard to the transaction committing shared state;
    the existing local implementation continues to use POSIX/SQLite only.
    """

    @property
    def epoch(self) -> CoordinatorEpoch: ...

    @property
    def domain_identity_digest(self) -> str: ...

    def require_current(self) -> CoordinatorEpoch: ...

    def guard(self) -> AbstractContextManager[CoordinatorEpoch]: ...

    def lease_guard(self) -> AbstractContextManager[CoordinatorEpoch]: ...


class CoordinatorFence:
    """Exclusive process-lifetime lock plus monotonically advancing epoch.

    The lock is Linux/POSIX infrastructure for the current managed-VM POC.  A
    forked child cannot reuse the handle because every guarded operation also
    checks the acquiring PID.  ``guard`` holds an in-process lock, so another
    thread cannot close the fence between validation and the wrapped mutation.
    """

    def __init__(
        self,
        *,
        data_directory: Path,
        lock_fd: int,
        epoch: CoordinatorEpoch,
        token_digest: str,
    ) -> None:
        self.data_directory = data_directory
        self._lock_fd = lock_fd
        self._epoch = epoch
        self._token_digest = token_digest
        self._owner_pid = os.getpid()
        self._lock = threading.RLock()
        # Existing lease traffic must not wait behind a potentially expensive
        # coordinator reconciliation.  The broker has its own transactional
        # lock, while this second guard keeps close/failover serialized with
        # input, heartbeat, completion, and activity requests.
        self._lease_lock = threading.RLock()
        self._closed = False

    @classmethod
    def acquire(
        cls,
        data_directory: str | Path,
        *,
        clock_ns: Callable[[], int] = time.time_ns,
        token_source: Callable[[], bytes] = lambda: secrets.token_bytes(32),
    ) -> "CoordinatorFence":
        if not callable(clock_ns) or not callable(token_source):
            raise TypeError("coordinator clock and token source must be callable")
        directory = Path(data_directory)
        directory.mkdir(parents=True, exist_ok=True)
        if not directory.is_dir():
            raise DistributedRuntimeError(
                "coordinator data directory is not a directory"
            )

        flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            lock_fd = os.open(directory / COORDINATOR_LOCK_FILENAME, flags, 0o600)
        except OSError as exc:
            raise DistributedRuntimeError(
                "coordinator lock file could not be opened"
            ) from exc
        try:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CoordinatorAlreadyRunning(
                    "another coordinator owns this data directory"
                ) from exc

            now = clock_ns()
            if type(now) is not int or not 0 <= now <= _MAX_SQLITE_INTEGER:
                raise DistributedRuntimeError(
                    "coordinator clock returned an invalid timestamp"
                )
            token = token_source()
            if type(token) is not bytes or not 16 <= len(token) <= 64:
                raise DistributedRuntimeError(
                    "coordinator token source must return 16 to 64 exact bytes"
                )
            token_digest = sha256_digest(token)
            epoch_value = cls._advance_epoch(
                directory / COORDINATOR_STATE_FILENAME,
                acquired_ns=now,
                owner_pid=os.getpid(),
                token_digest=token_digest,
            )
            return cls(
                data_directory=directory,
                lock_fd=lock_fd,
                epoch=CoordinatorEpoch(epoch_value, now, os.getpid()),
                token_digest=token_digest,
            )
        except BaseException:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
            raise

    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        connection = sqlite3.connect(path, isolation_level=None, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 30000")
        connection.execute("PRAGMA synchronous = FULL")
        connection.execute("PRAGMA journal_mode = WAL")
        return connection

    @classmethod
    def _advance_epoch(
        cls,
        path: Path,
        *,
        acquired_ns: int,
        owner_pid: int,
        token_digest: str,
    ) -> int:
        connection = cls._connect(path)
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "CREATE TABLE IF NOT EXISTS coordinator_fence ("
                "singleton INTEGER PRIMARY KEY CHECK (singleton = 1), "
                "schema_version INTEGER NOT NULL, "
                "epoch INTEGER NOT NULL CHECK (epoch >= 1), "
                "acquired_ns INTEGER NOT NULL CHECK (acquired_ns >= 0), "
                "owner_pid INTEGER NOT NULL CHECK (owner_pid > 0), "
                "token_digest TEXT NOT NULL)"
            )
            row = connection.execute(
                "SELECT schema_version, epoch FROM coordinator_fence "
                "WHERE singleton = 1"
            ).fetchone()
            if row is None:
                epoch = 1
                connection.execute(
                    "INSERT INTO coordinator_fence "
                    "(singleton, schema_version, epoch, acquired_ns, owner_pid, "
                    "token_digest) VALUES (1, ?, ?, ?, ?, ?)",
                    (
                        COORDINATOR_FENCE_SCHEMA_VERSION,
                        epoch,
                        acquired_ns,
                        owner_pid,
                        token_digest,
                    ),
                )
            else:
                if (
                    type(row["schema_version"]) is not int
                    or row["schema_version"] != COORDINATOR_FENCE_SCHEMA_VERSION
                    or type(row["epoch"]) is not int
                    or not 1 <= row["epoch"] < _MAX_SQLITE_INTEGER
                ):
                    raise DistributedRuntimeError(
                        "coordinator fence schema or epoch is invalid"
                    )
                epoch = row["epoch"] + 1
                connection.execute(
                    "UPDATE coordinator_fence SET epoch = ?, acquired_ns = ?, "
                    "owner_pid = ?, token_digest = ? WHERE singleton = 1",
                    (epoch, acquired_ns, owner_pid, token_digest),
                )
            connection.commit()
            return epoch
        except BaseException:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    @property
    def epoch(self) -> CoordinatorEpoch:
        return self._epoch

    @property
    def domain_identity_digest(self) -> str:
        """Public identity of this local durable fence namespace.

        The resolved path itself is never serialized into protocol records.
        Its digest distinguishes two independently advancing POSIX/SQLite
        fence domains that happen to issue the same integer epoch.
        """

        return sha256_digest(
            canonical_json_bytes(
                {
                    "interface_version": "proofgraph.research.local-fence-domain/1",
                    "resolved_data_directory": str(self.data_directory.resolve()),
                    "schema_version": 1,
                }
            )
        )

    def require_current(self) -> CoordinatorEpoch:
        with self._lock:
            return self._require_current_locked()

    def _require_current_locked(self) -> CoordinatorEpoch:
        if self._closed or self._lock_fd < 0:
            raise CoordinatorFenceLost("coordinator fence is closed")
        if os.getpid() != self._owner_pid:
            raise CoordinatorFenceLost(
                "coordinator fence cannot be reused by a forked process"
            )
        try:
            os.fstat(self._lock_fd)
            fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise CoordinatorFenceLost("coordinator process lock was lost") from exc
        connection = self._connect(
            self.data_directory / COORDINATOR_STATE_FILENAME
        )
        try:
            row = connection.execute(
                "SELECT schema_version, epoch, acquired_ns, owner_pid, token_digest "
                "FROM coordinator_fence WHERE singleton = 1"
            ).fetchone()
        except sqlite3.DatabaseError as exc:
            raise CoordinatorFenceLost(
                "coordinator epoch state is unavailable"
            ) from exc
        finally:
            connection.close()
        if (
            row is None
            or type(row["schema_version"]) is not int
            or row["schema_version"] != COORDINATOR_FENCE_SCHEMA_VERSION
            or row["epoch"] != self._epoch.epoch
            or row["acquired_ns"] != self._epoch.acquired_ns
            or row["owner_pid"] != self._epoch.owner_pid
            or row["token_digest"] != self._token_digest
        ):
            raise CoordinatorFenceLost(
                "coordinator epoch has been superseded or corrupted"
            )
        return self._epoch

    @contextmanager
    def guard(self) -> Iterator[CoordinatorEpoch]:
        """Fence one complete coordinator-side mutation."""

        with self._lock:
            yield self._require_current_locked()

    @contextmanager
    def lease_guard(self) -> Iterator[CoordinatorEpoch]:
        """Fence traffic for an already-issued lease without scheduler delay.

        Adaptive reconciliation may replay a growing mathematical DAG while it
        holds ``guard``.  A heartbeat queued behind that work can otherwise
        expire a healthy lease.  Existing-lease operations are independently
        serialized with ``close`` and rely on the broker's transaction lock
        for their own state changes, so they need not contend with the broader
        coordinator mutation lock.
        """

        with self._lease_lock:
            yield self._require_current_locked()

    def close(self) -> None:
        with self._lock:
            with self._lease_lock:
                if self._closed:
                    return
                self._closed = True
                fd = self._lock_fd
                self._lock_fd = -1
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    def __enter__(self) -> "CoordinatorFence":
        self.require_current()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:  # type: ignore[no-untyped-def]
        self.close()


class FencedDistributedResearchCoordinator:
    """Fence publication/reconciliation and journal completion acceptance."""

    interface_version = "proofgraph.research.fenced-coordinator/1"

    def __init__(
        self,
        coordinator: ExperimentalDistributedResearchCoordinator,
        fence: CoordinatorFence,
    ) -> None:
        if type(coordinator) is not ExperimentalDistributedResearchCoordinator:
            raise TypeError(
                "fenced coordinator requires the exact experimental coordinator"
            )
        if not isinstance(fence, CoordinatorTermFence):
            raise TypeError("fenced coordinator requires a coordinator term fence")
        fence.require_current()
        self.coordinator = coordinator
        self.fence = fence

    @property
    def epoch(self) -> CoordinatorEpoch:
        return self.fence.require_current()

    def reconcile_open_work(
        self,
        campaign_digest: str,
        adapter: ResearchDomainAdapter,
        *,
        max_deliveries: int | None = None,
    ) -> ResearchWorkOrder:
        """Idempotently publish the journal's durable open decision."""

        with self.fence.guard():
            return self.coordinator.publish_open_work(
                campaign_digest,
                adapter,
                max_deliveries=max_deliveries,
            )

    def advance_and_reconcile(
        self,
        spec: ResearchCampaignSpec,
        initial_graph: ResearchInitialGraph,
        adapter: ResearchDomainAdapter,
        *,
        max_deliveries: int | None = None,
        admission_open: Callable[[], bool] | None = None,
    ) -> ResearchWorkOrder | ResearchCampaignResult | None:
        """Open the next durable decision and idempotently publish its work.

        This is the coordinator scheduling seam for the process-split POC.  A
        decision is committed to the journal before broker publication, so a
        process interruption leaves a durable outbox that the next call
        reconstructs and republishes exactly.  A terminal campaign result is
        returned directly and never creates transport work.
        """

        if admission_open is not None and not callable(admission_open):
            raise TypeError("distributed admission predicate is not callable")
        with self.fence.guard():
            if admission_open is not None:
                before_advance = admission_open()
                if type(before_advance) is not bool:
                    raise DistributedRuntimeError(
                        "distributed admission predicate returned non-bool"
                    )
                if not before_advance:
                    return None
            opened = self.coordinator.runner.advance_to_open_decision(
                spec,
                initial_graph,
                adapter,
                admission_open=admission_open,
            )
            if opened is None:
                return None
            if type(opened) is ResearchCampaignResult:
                return opened
            if admission_open is not None:
                before_publish = admission_open()
                if type(before_publish) is not bool:
                    raise DistributedRuntimeError(
                        "distributed admission predicate returned non-bool"
                    )
                if not before_publish:
                    # The open journal decision is its own durable outbox. A
                    # future admissible run may publish it, but this expired
                    # run must not create new transport work.
                    return None
            return self.coordinator.publish_open_work(
                spec.campaign_digest,
                adapter,
                max_deliveries=max_deliveries,
            )

    def import_completed_work(
        self,
        campaign_digest: str,
        adapter: ResearchDomainAdapter,
        work_digest: str,
    ) -> ExperimentalCoordinatorImport:
        """Fence reconstruction, journal acceptance, and broker acknowledgement."""

        with self.fence.guard():
            return self.coordinator.import_completed_work(
                campaign_digest,
                adapter,
                work_digest,
            )

    def record_exhausted_work(
        self,
        work: ResearchWorkOrder,
        adapter: ResearchDomainAdapter,
    ) -> bool:
        """Record an exhausted delivery as this child's failed attempt only.

        The dead letter remains in the broker as operational evidence. No
        worker result, measurement, or mathematical progress is invented, and
        this path never reopens an expired capability or schedules a retry.
        The normal campaign failure budget decides whether the child closes.
        """
        with self.fence.guard():
            broker = self.coordinator.broker
            state = broker.state(work.work_digest)
            if (state.status != "dead_letter"
                    or state.dead_letter_reason != "lease_expired_after_max_deliveries"):
                return False
            expected, action = work_order_for_open_decision(
                self.coordinator.runner.journal, work.campaign_digest, adapter=adapter,
            )
            if expected != work:
                raise DistributedRuntimeError("exhausted work differs from the open decision")
            telemetry = ResearchNodeTelemetry(
                node_envelope_digest=action.envelope.payload_digest,
                worker_identity_digest=action.binding.worker_identity_digest,
                outcome="failed", submission_digest=None,
                diagnostic=(f"broker_delivery_exhausted:{work.work_digest}:"
                            f"{state.delivery_count}; no worker completion or execution measurements received"),
                measurement_state="unmeasured_external_import",
                wall_time_ms=None, peak_memory_bytes=None,
                tool_calls=None, network_requests=None,
            )
            self.coordinator.runner.accept_checked_attempt(
                work.campaign_digest, adapter,
                CheckedResearchAttempt(action, None, telemetry, None),
            )
            return True


__all__ = [
    "COORDINATOR_FENCE_SCHEMA_VERSION",
    "COORDINATOR_LOCK_FILENAME",
    "COORDINATOR_STATE_FILENAME",
    "CoordinatorAlreadyRunning",
    "CoordinatorEpoch",
    "CoordinatorFence",
    "CoordinatorFenceLost",
    "DistributedRuntimeError",
    "FencedDistributedResearchCoordinator",
]
