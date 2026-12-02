"""Bounded shared research state, immutable objects, and terms in PostgreSQL.

PostgreSQL is the sole durable owner. SQLite images are disposable transaction
workspaces, never shared files or independently acknowledged writes. A single
row lock serializes a deployment; the database clock fences every commit.
This deliberately coarse backend is for small research prototypes, not HA of
the database itself or high-throughput campaigns.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import threading
from typing import Iterator, NamedTuple

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import BlobIntegrityError, BlobNotFound
from .distributed_runtime import CoordinatorAlreadyRunning, CoordinatorEpoch, CoordinatorFenceLost


NETWORK_STORE_PROFILE = "proofgraph.research.postgres-state-images/1"
MAX_STATE_BYTES = 64 * 1024 * 1024
MAX_METADATA_BYTES = 2 * 1024 * 1024
MAX_OBJECT_BYTES = 16 * 1024 * 1024
MAX_INTEGRITY_OBJECTS = 100_000
IMAGE_NAMES = ("activity", "broker", "enrollment", "ledger", "recovery")
_NAME = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")
_NOW = "floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS proofgraph_network_runtime_v1 (
    namespace text PRIMARY KEY,
    configuration_digest text NOT NULL,
    epoch bigint NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    holder text,
    acquired_ms bigint NOT NULL DEFAULT 0,
    lease_expires_ms bigint NOT NULL DEFAULT 0,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    metadata bytea NOT NULL,
    metadata_digest text NOT NULL,
    CHECK (octet_length(metadata) <= 2097152)
);
CREATE TABLE IF NOT EXISTS proofgraph_network_images_v1 (
    namespace text NOT NULL REFERENCES proofgraph_network_runtime_v1(namespace),
    name text NOT NULL CHECK (name IN ('activity', 'broker', 'enrollment', 'ledger', 'recovery')),
    digest text NOT NULL,
    payload bytea NOT NULL CHECK (octet_length(payload) <= 67108864),
    PRIMARY KEY (namespace, name)
);
CREATE TABLE IF NOT EXISTS proofgraph_network_objects_v1 (
    namespace text NOT NULL REFERENCES proofgraph_network_runtime_v1(namespace),
    quarantined boolean NOT NULL,
    digest text NOT NULL,
    payload bytea NOT NULL CHECK (octet_length(payload) <= 16777216),
    PRIMARY KEY (namespace, quarantined, digest)
);
"""


class NetworkStoreError(RuntimeError):
    """Shared state is unavailable, mismatched, or outside its bound."""


class _RuntimeRow(NamedTuple):
    configuration_digest: str
    epoch: int
    holder: str | None
    acquired_ms: int
    lease_expires_ms: int
    revision: int
    metadata_size: int
    metadata_digest: str


def _psycopg():
    try:
        import psycopg
    except ImportError as exc:
        raise NetworkStoreError("install the network-runtime optional dependencies") from exc
    return psycopg


def _checked_bytes(payload: object, digest: str, maximum: int) -> bytes:
    if type(payload) is not bytes or len(payload) > maximum:
        raise NetworkStoreError("shared payload exceeds its byte bound")
    if sha256_digest(payload) != validate_digest(digest):
        raise NetworkStoreError("shared payload digest differs")
    return payload


class PostgresRuntimeStore:
    """Owner-held connection configuration; never included in public records."""

    def __init__(self, conninfo: str, namespace: str, configuration_digest: str,
                 *, allow_insecure_loopback: bool = False) -> None:
        if type(namespace) is not str or _NAME.fullmatch(namespace) is None:
            raise NetworkStoreError("invalid shared-state namespace")
        psycopg = _psycopg()
        options = psycopg.conninfo.conninfo_to_dict(conninfo)
        if options.get("service") or not all(options.get(key) for key in ("host", "dbname", "user")):
            raise NetworkStoreError("database host, database, and user must be explicit")
        insecure = options.get("sslmode", "verify-full") != "verify-full"
        if insecure and not (allow_insecure_loopback is True and options["host"] in ("127.0.0.1", "::1")):
            raise NetworkStoreError("network PostgreSQL requires sslmode=verify-full")
        if insecure:
            if options.get("hostaddr", options["host"]) != options["host"]:
                raise NetworkStoreError("loopback database cannot override its network address")
            options["hostaddr"] = options["host"]  # Also override inherited PGHOSTADDR.
        options.setdefault("sslmode", "verify-full")
        options["connect_timeout"] = "5"
        self._conninfo = psycopg.conninfo.make_conninfo(**options)
        self.namespace = namespace
        self.configuration_digest = validate_digest(configuration_digest)
        self._local = threading.local()
        self._verified_images: dict[str, str] = {}

    @property
    def identity_digest(self) -> str:
        return sha256_digest(canonical_json_bytes({
            "profile": NETWORK_STORE_PROFILE, "namespace": self.namespace,
            "configuration_digest": self.configuration_digest,
        }))

    @contextmanager
    def _connection(self):
        psycopg = _psycopg()
        try:
            with psycopg.connect(self._conninfo, autocommit=True, prepare_threshold=None) as connection:
                with connection.transaction():
                    connection.execute("SET LOCAL lock_timeout = '5s'")
                    connection.execute("SET LOCAL statement_timeout = '10s'")
                    connection.execute("SET LOCAL idle_in_transaction_session_timeout = '15s'")
                    connection.execute("SET LOCAL synchronous_commit = on")
                    yield connection
        except psycopg.Error:
            # Do not reflect credentials, DSNs, SQL, or backend coordinates.
            raise NetworkStoreError("shared PostgreSQL transaction unavailable") from None

    def initialize(self) -> None:
        """Explicit owner operation, never an implicit read or worker action."""
        payload = canonical_json_bytes({"profile": NETWORK_STORE_PROFILE})
        with self._connection() as connection:
            connection.execute(_SCHEMA, prepare=False)
            connection.execute(
                "INSERT INTO proofgraph_network_runtime_v1 "
                "(namespace, configuration_digest, metadata, metadata_digest) "
                "VALUES (%s, %s, %s, %s) ON CONFLICT (namespace) DO NOTHING",
                (self.namespace, self.configuration_digest, payload, sha256_digest(payload)))
            self._row(connection, lock=True)

    def _row(self, connection, *, lock: bool) -> _RuntimeRow:
        result = connection.execute(
            "SELECT configuration_digest, epoch, holder, acquired_ms, lease_expires_ms, "
            "revision, octet_length(metadata), metadata_digest "
            "FROM proofgraph_network_runtime_v1 WHERE namespace = %s"
            + (" FOR UPDATE" if lock else ""), (self.namespace,)).fetchone()
        if result is None or result[0] != self.configuration_digest:
            raise NetworkStoreError("shared deployment is absent or configuration differs")
        row = _RuntimeRow(*result)
        if not 0 <= row.metadata_size <= MAX_METADATA_BYTES:
            raise NetworkStoreError("shared metadata exceeds its cap")
        return row

    @staticmethod
    def _now(connection) -> int:
        return connection.execute("SELECT " + _NOW).fetchone()[0]

    def acquire(self, *, lease_ms: int = 30_000) -> PostgresCoordinatorLease:
        if type(lease_ms) is not int or not 1000 <= lease_ms <= 120_000:
            raise NetworkStoreError("coordinator lease must be 1000..120000 ms")
        holder = secrets.token_hex(32)
        with self._connection() as connection:
            row = self._row(connection, lock=True)
            now = self._now(connection)
            if row.holder is not None and row.lease_expires_ms > now:
                raise CoordinatorAlreadyRunning("shared coordinator term is held")
            epoch = row.epoch + 1
            if epoch >= (1 << 63):
                raise NetworkStoreError("coordinator term exhausted")
            connection.execute(
                "UPDATE proofgraph_network_runtime_v1 SET epoch=%s, holder=%s, "
                "acquired_ms=%s, lease_expires_ms=%s WHERE namespace=%s",
                (epoch, holder, now, now + lease_ms, self.namespace))
        return PostgresCoordinatorLease(self, holder, CoordinatorEpoch(epoch, now * 1_000_000, os.getpid()), lease_ms)

    @contextmanager
    def transaction(self, lease: PostgresCoordinatorLease) -> Iterator[NetworkStateTransaction]:
        if lease.store is not self:
            raise CoordinatorFenceLost("shared fence belongs to another store")
        existing = getattr(self._local, "transaction", None)
        if existing is not None:
            if existing.lease is not lease:
                raise CoordinatorFenceLost("nested transaction changed coordinator term")
            existing.require_current()
            yield existing
            existing.require_current()
            return
        with self._connection() as connection:
            row = self._row(connection, lock=True)
            lease._require(row, self._now(connection))
            with tempfile.TemporaryDirectory(prefix="proofgraph-network-state-") as directory:
                state = NetworkStateTransaction(self, lease, connection, Path(directory), row)
                self._local.transaction = state
                try:
                    yield state
                    state.commit()
                finally:
                    self._local.transaction = None


class PostgresCoordinatorLease:
    """Database-clock lease. Losing connectivity never grants local authority."""

    def __init__(self, store, holder: str, epoch: CoordinatorEpoch, lease_ms: int) -> None:
        self.store = store
        self._holder = holder
        self._epoch = epoch
        self._lease_ms = lease_ms
        self._closed = False

    @property
    def epoch(self) -> CoordinatorEpoch:
        return self._epoch

    @property
    def domain_identity_digest(self) -> str:
        return self.store.identity_digest

    @property
    def instance_id(self) -> str:
        return sha256_digest((self.domain_identity_digest + self._holder).encode("ascii"))

    def _require(self, row: _RuntimeRow, now: int) -> None:
        if (self._closed or os.getpid() != self.epoch.owner_pid
                or row.epoch != self.epoch.epoch or row.holder != self._holder
                or row.acquired_ms * 1_000_000 != self.epoch.acquired_ns
                or row.lease_expires_ms <= now):
            raise CoordinatorFenceLost("shared coordinator term expired or was superseded")

    def require_current(self) -> CoordinatorEpoch:
        current = getattr(self.store._local, "transaction", None)
        if current is not None:
            if current.lease is not self:
                raise CoordinatorFenceLost("shared transaction has another owner")
            current.require_current()
        else:
            with self.store._connection() as connection:
                self._require(self.store._row(connection, lock=False), self.store._now(connection))
        return self.epoch

    @contextmanager
    def guard(self) -> Iterator[CoordinatorEpoch]:
        with self.store.transaction(self):
            yield self.epoch

    lease_guard = guard

    def renew(self) -> None:
        with self.store._connection() as connection:
            row = self.store._row(connection, lock=True)
            now = self.store._now(connection)
            self._require(row, now)
            connection.execute("UPDATE proofgraph_network_runtime_v1 SET lease_expires_ms=%s WHERE namespace=%s",
                               (now + self._lease_ms, self.store.namespace))

    def close(self) -> None:
        if self._closed:
            return
        if os.getpid() != self.epoch.owner_pid:
            raise CoordinatorFenceLost("forked process cannot release shared term")
        self._closed = True
        with self.store._connection() as connection:
            connection.execute(
                "UPDATE proofgraph_network_runtime_v1 SET holder=NULL, lease_expires_ms=0 "
                "WHERE namespace=%s AND epoch=%s AND holder=%s",
                (self.store.namespace, self.epoch.epoch, self._holder))


class NetworkStateTransaction:
    """A private workspace that can become durable only at a fenced commit."""

    def __init__(self, store, lease, connection, root: Path, row: _RuntimeRow) -> None:
        self.store = store
        self.lease = lease
        self.connection = connection
        self.root = root
        self._row = row
        (payload,) = connection.execute(
            "SELECT metadata FROM proofgraph_network_runtime_v1 WHERE namespace=%s",
            (store.namespace,),
        ).fetchone()
        self._original_metadata = _checked_bytes(payload, row.metadata_digest, MAX_METADATA_BYTES)
        self.metadata = json.loads(self._original_metadata)
        if type(self.metadata) is not dict or canonical_json_bytes(self.metadata) != payload:
            raise NetworkStoreError("shared metadata is not a canonical object")
        # Check the aggregate before PostgreSQL sends any image bytes.
        images = connection.execute(
            """
            SELECT name, digest,
                   CASE WHEN sum(octet_length(payload)) OVER () <= %s THEN payload END
              FROM proofgraph_network_images_v1
             WHERE namespace = %s
            """,
            (MAX_STATE_BYTES, store.namespace),
        ).fetchall()
        if len(images) > len(IMAGE_NAMES) or any(payload is None for _, _, payload in images):
            raise NetworkStoreError("shared image inventory exceeds its cap")
        self._original_images = {}
        for name, digest, payload in images:
            if name not in IMAGE_NAMES or not payload:
                raise NetworkStoreError("shared database image is invalid")
            self.path(name).write_bytes(_checked_bytes(payload, digest, MAX_STATE_BYTES))
            self._original_images[name] = digest
        self._objects_changed = False
        self.objects = PostgresContentAddressedStore(self)

    def path(self, name: str) -> Path:
        if name not in IMAGE_NAMES:
            raise NetworkStoreError("unrecognized shared database image")
        return self.root / (name + ".sqlite3")

    def require_current(self) -> None:
        if getattr(self.store._local, "transaction", None) is not self:
            raise CoordinatorFenceLost("shared transaction is no longer active")
        self.lease._require(self._row, self.store._now(self.connection))

    def commit(self) -> None:
        payload = canonical_json_bytes(self.metadata)
        if len(payload) > MAX_METADATA_BYTES:
            raise NetworkStoreError("shared metadata exceeds its cap")
        self.require_current()
        changed = self._objects_changed or payload != self._original_metadata
        total = 0
        for name in IMAGE_NAMES:
            path = self.path(name)
            original_digest = self._original_images.get(name)
            if path.is_symlink():
                raise NetworkStoreError("shared database image is unsafe")
            if not path.exists():
                if original_digest is not None:
                    raise NetworkStoreError("shared database image disappeared")
                continue
            size = path.stat().st_size
            if not path.is_file() or size > MAX_STATE_BYTES:
                raise NetworkStoreError("shared database image is unsafe or too large")
            if original_digest is not None and self._unchanged_image(name, path, original_digest):
                total += size
                continue
            image = _snapshot_image(path)
            total += len(image)
            if total > MAX_STATE_BYTES:
                raise NetworkStoreError("shared database images exceed their aggregate cap")
            digest = sha256_digest(image)
            self.store._verified_images[name] = digest
            if original_digest != digest:
                changed = True
                self.connection.execute(
                    "INSERT INTO proofgraph_network_images_v1(namespace,name,digest,payload) VALUES (%s,%s,%s,%s) "
                    "ON CONFLICT(namespace,name) DO UPDATE SET digest=excluded.digest,payload=excluded.payload",
                    (self.store.namespace, name, digest, image))
        if total > MAX_STATE_BYTES:
            raise NetworkStoreError("shared database images exceed their aggregate cap")
        if not changed:
            self.require_current()
            return
        updated = self.connection.execute(
            "UPDATE proofgraph_network_runtime_v1 SET metadata=%s, metadata_digest=%s, revision=revision+1 "
            "WHERE namespace=%s AND epoch=%s AND holder=%s AND lease_expires_ms > " + _NOW,
            (payload, sha256_digest(payload), self.store.namespace, self.lease.epoch.epoch, self.lease._holder))
        if updated.rowcount != 1:
            raise CoordinatorFenceLost("shared term expired before commit")

    def _unchanged_image(self, name: str, path: Path, digest: str) -> bool:
        # A matching main database alone is insufficient with a pending WAL or
        # rollback journal. In that case snapshot the committed SQLite view.
        if self.store._verified_images.get(name) != digest or any(
            path.with_name(path.name + suffix).exists() for suffix in ("-wal", "-journal")
        ):
            return False
        with path.open("rb") as stream:
            return "sha256:" + file_digest(stream, "sha256").hexdigest() == digest


def _snapshot_image(path: Path) -> bytes:
    """Capture the committed SQLite view, including any uncheckpointed WAL."""

    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source:
        with closing(sqlite3.connect(":memory:")) as snapshot:
            source.backup(snapshot)
            if snapshot.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise NetworkStoreError("shared SQLite image integrity failed")
            if snapshot.execute("PRAGMA foreign_key_check").fetchall():
                raise NetworkStoreError("shared SQLite image foreign keys failed")
            return snapshot.serialize()


class PostgresContentAddressedStore:
    """Separate immutable ordinary/quarantine namespaces in the same transaction."""

    protocol_version = 1
    interface_version = "1"

    def __init__(self, transaction: NetworkStateTransaction) -> None:
        self.transaction = transaction

    @property
    def backend_identity_digest(self) -> str:
        return sha256_digest((self.transaction.store.identity_digest + ":objects/1").encode("ascii"))

    def _get(self, digest: str, quarantined: bool) -> bytes:
        validate_digest(digest)
        tx = self.transaction
        tx.require_current()
        row = tx.connection.execute(
            "SELECT octet_length(payload), CASE WHEN octet_length(payload) <= %s THEN payload END "
            "FROM proofgraph_network_objects_v1 "
            "WHERE namespace=%s AND quarantined=%s AND digest=%s",
            (MAX_OBJECT_BYTES, tx.store.namespace, quarantined, digest)).fetchone()
        if row is None:
            raise BlobNotFound(digest)
        size, value = row
        if not 0 <= size <= MAX_OBJECT_BYTES:
            raise BlobIntegrityError("shared object exceeds its cap")
        if type(value) is not bytes or sha256_digest(value) != digest:
            raise BlobIntegrityError("shared object digest differs")
        return value

    def _put(self, payload, expected_id, quarantined):
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise BlobIntegrityError("shared object must be bytes-like")
        size = payload.nbytes if isinstance(payload, memoryview) else len(payload)
        if size > MAX_OBJECT_BYTES:
            raise BlobIntegrityError("shared object exceeds its byte bound")
        payload = bytes(payload)
        digest = sha256_digest(payload)
        if expected_id is not None and validate_digest(expected_id) != digest:
            raise BlobIntegrityError("shared object differs from expected identity")
        tx = self.transaction
        tx.require_current()
        inserted = tx.connection.execute(
            "INSERT INTO proofgraph_network_objects_v1(namespace,quarantined,digest,payload) VALUES (%s,%s,%s,%s) "
            "ON CONFLICT(namespace,quarantined,digest) DO NOTHING",
            (tx.store.namespace, quarantined, digest, payload))
        if inserted.rowcount == 1:
            tx._objects_changed = True
        elif self._get(digest, quarantined) != payload:
            raise BlobIntegrityError("immutable shared object changed")
        return digest

    def put(self, data, *, expected_id=None):
        return self._put(data, expected_id, False)

    def put_quarantined(self, data, *, expected_id=None):
        return self._put(data, expected_id, True)

    def get(self, content_id):
        return self._get(content_id, False)

    def get_quarantined(self, content_id):
        return self._get(content_id, True)

    def contains(self, content_id):
        try:
            self.get(content_id)
        except BlobNotFound:
            return False
        return True

    def contains_quarantined(self, content_id):
        try:
            self.get_quarantined(content_id)
        except BlobNotFound:
            return False
        return True

    put_bytes = put
    get_bytes = get

    def quarantine_bytes(self, payload, *, reason):
        if type(reason) is not str or not reason:
            raise ValueError("quarantine reason is required")
        return self.put_quarantined(payload)

    def check_integrity(self) -> int:
        tx = self.transaction
        rows = tx.connection.execute(
            "SELECT digest, quarantined FROM proofgraph_network_objects_v1 WHERE namespace=%s LIMIT %s",
            (tx.store.namespace, MAX_INTEGRITY_OBJECTS + 1)).fetchall()
        if len(rows) > MAX_INTEGRITY_OBJECTS:
            raise NetworkStoreError("shared object integrity scan exceeds its cap")
        for digest, quarantined in rows:
            self._get(digest, quarantined)
        return len(rows)
