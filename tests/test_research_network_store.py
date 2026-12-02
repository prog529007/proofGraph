from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from array import array
from contextlib import ExitStack, closing
import importlib.util
import os
from pathlib import Path
import sqlite3
import time
import unittest
import uuid
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import BlobIntegrityError
from proofgraph_research.distributed_runtime import CoordinatorAlreadyRunning, CoordinatorFenceLost
from proofgraph_research.network_store import NetworkStoreError, PostgresRuntimeStore


DEPENDENCIES = importlib.util.find_spec('psycopg') is not None
DSN_FILE = os.environ.get('PROOFGRAPH_NETWORK_TEST_DSN_FILE')


@unittest.skipUnless(DEPENDENCIES, 'network-runtime optional dependencies are absent')
class NetworkStoreConfigurationTests(unittest.TestCase):
    def test_remote_database_requires_verified_tls(self):
        with self.assertRaisesRegex(NetworkStoreError, 'verify-full'):
            PostgresRuntimeStore('host=example.test dbname=proofgraph user=owner sslmode=disable',
                                 'test', sha256_digest(b'config'), allow_insecure_loopback=True)

    def test_database_coordinates_must_be_explicit(self):
        with self.assertRaisesRegex(NetworkStoreError, 'explicit'):
            PostgresRuntimeStore('dbname=proofgraph', 'test', sha256_digest(b'config'))

    def test_loopback_exception_cannot_override_its_network_address(self):
        with self.assertRaisesRegex(NetworkStoreError, 'network address'):
            PostgresRuntimeStore('host=127.0.0.1 hostaddr=192.0.2.1 dbname=test user=test sslmode=disable',
                'test', sha256_digest(b'config'), allow_insecure_loopback=True)


@unittest.skipUnless(DEPENDENCIES and DSN_FILE, 'real PostgreSQL test DSN file is not configured')
class PostgresNetworkStoreTests(unittest.TestCase):
    def setUp(self):
        self.dsn = Path(DSN_FILE).read_text().strip()
        self.namespace = 'test-' + uuid.uuid4().hex
        self.config_digest = sha256_digest(b'network-store-tests-v1')
        self.store = self.open_store()
        self.store.initialize()
        self.leases = []

    def open_store(self):
        return PostgresRuntimeStore(self.dsn, self.namespace, self.config_digest,
                                    allow_insecure_loopback=True)

    def acquire(self, store=None, **kwargs):
        lease = (self.store if store is None else store).acquire(**kwargs)
        self.leases.append(lease)
        return lease

    def tearDown(self):
        for lease in reversed(self.leases):
            lease.close()
        with self.store._connection() as connection:
            for table in ('proofgraph_network_objects_v1', 'proofgraph_network_images_v1',
                          'proofgraph_network_runtime_v1'):
                connection.execute('DELETE FROM ' + table + ' WHERE namespace=%s', (self.namespace,))

    def test_sqlite_ledger_images_reopen_from_an_independent_connection(self):
        lease = self.acquire()
        payload = canonical_json_bytes({'schema_version': 1, 'value': 'durable'})
        with self.store.transaction(lease) as state:
            with SQLiteLedger(state.path('ledger')) as ledger:
                original = ledger.append_record('NetworkTest', payload)
            state.metadata['initialized'] = True
        lease.close()
        other = self.open_store()
        successor = self.acquire(other)
        self.assertEqual(successor.epoch.epoch, lease.epoch.epoch + 1)
        with other.transaction(successor) as state:
            self.assertTrue(state.metadata['initialized'])
            with SQLiteLedger(state.path('ledger')) as ledger:
                self.assertEqual(ledger.get_record(original.content_id), original)
                ledger.validate_integrity()

    def test_ordinary_and_quarantine_remain_separate_and_content_checked(self):
        lease = self.acquire()
        with self.store.transaction(lease) as state:
            digest = state.objects.put_quarantined(b'candidate')
            self.assertFalse(state.objects.contains(digest))
            self.assertEqual(state.objects.get_quarantined(digest), b'candidate')
            self.assertEqual(state.objects.put(b'candidate'), digest)
            with self.assertRaises(BlobIntegrityError):
                state.objects.put(b'changed', expected_id=digest)
        with self.store.transaction(lease) as state:
            self.assertEqual(state.objects.check_integrity(), 2)

    def test_read_only_transaction_reuses_the_validated_image(self):
        lease = self.acquire()
        with self.store.transaction(lease) as state:
            with closing(sqlite3.connect(state.path("ledger"))) as db:
                db.execute("CREATE TABLE proof(value TEXT)")
        with patch("proofgraph_research.network_store._snapshot_image") as snapshot:
            with self.store.transaction(lease) as state:
                self.assertEqual(state._row.revision, 1)
                with closing(sqlite3.connect(state.path("ledger"))) as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM proof").fetchone(), (0,))
            snapshot.assert_not_called()
        with self.store.transaction(lease) as state:
            self.assertEqual(state._row.revision, 1)

    def test_committed_wal_changes_are_copied_even_with_an_unchanged_main_image(self):
        lease = self.acquire()
        with self.store.transaction(lease) as state:
            with closing(sqlite3.connect(state.path("ledger"))) as db:
                db.execute("PRAGMA journal_mode = WAL")
                db.execute("CREATE TABLE proof(value TEXT)")
        with ExitStack() as connections:
            with self.store.transaction(lease) as state:
                path = state.path("ledger")
                original = path.read_bytes()
                db = connections.enter_context(closing(sqlite3.connect(path)))
                db.execute("PRAGMA wal_autocheckpoint = 0")
                db.execute("INSERT INTO proof VALUES ('retained')")
                db.commit()
                self.assertEqual(path.read_bytes(), original)
        with self.store.transaction(lease) as state:
            with closing(sqlite3.connect(state.path("ledger"))) as db:
                self.assertEqual(db.execute("SELECT value FROM proof").fetchall(), [("retained",)])

    def test_exception_rolls_back_images_metadata_and_objects_together(self):
        lease = self.acquire()
        with self.assertRaisesRegex(RuntimeError, 'injected'):
            with self.store.transaction(lease) as state:
                state.metadata['should_not_commit'] = True
                state.objects.put(b'uncommitted')
                with SQLiteLedger(state.path('ledger')) as ledger:
                    ledger.append_record('NetworkTest', canonical_json_bytes({'schema_version': 1}))
                raise RuntimeError('injected')
        with self.store.transaction(lease) as state:
            self.assertNotIn('should_not_commit', state.metadata)
            self.assertFalse(state.path('ledger').exists())
            self.assertFalse(state.objects.contains(sha256_digest(b'uncommitted')))

    def test_memoryview_object_bound_counts_bytes_not_elements(self):
        lease = self.acquire()
        payload = memoryview(array('I', [1, 2]))
        self.assertGreater(payload.nbytes, len(payload))
        with self.store.transaction(lease) as state:
            with patch('proofgraph_research.network_store.MAX_OBJECT_BYTES', len(payload)):
                with self.assertRaisesRegex(BlobIntegrityError, 'byte bound'):
                    state.objects.put(payload)
            digest = state.objects.put(payload)
            self.assertEqual(state.objects.get(digest), bytes(payload))

    def test_exactly_one_coordinator_wins_concurrent_acquisition(self):
        def attempt():
            try:
                return self.open_store().acquire()
            except CoordinatorAlreadyRunning:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: attempt(), range(2)))
        winners = [lease for lease in results if lease is not None]
        self.leases.extend(winners)
        self.assertEqual(len(winners), 1)

    def test_expired_coordinator_cannot_renew_commit_or_release_successor(self):
        old = self.acquire(lease_ms=1000)
        time.sleep(1.05)
        current = self.acquire(self.open_store())
        with self.assertRaises(CoordinatorFenceLost):
            old.renew()
        with self.assertRaises(CoordinatorFenceLost):
            with self.store.transaction(old):
                self.fail('stale coordinator was admitted')
        old.close()
        current.require_current()

    def test_expiry_during_transaction_rolls_back_before_successor_is_admitted(self):
        old = self.acquire(lease_ms=1000)
        with self.assertRaises(CoordinatorFenceLost):
            with self.store.transaction(old) as state:
                state.objects.put(b'must-rollback')
                time.sleep(1.05)
        current = self.acquire(self.open_store())
        with current.store.transaction(current) as state:
            self.assertFalse(state.objects.contains(sha256_digest(b'must-rollback')))

    def test_transaction_objects_cannot_escape_their_fence(self):
        lease = self.acquire()
        with self.store.transaction(lease) as state:
            objects = state.objects
        with self.assertRaises(CoordinatorFenceLost):
            objects.put(b'escaped')

    def test_configuration_drift_and_corruption_fail_closed(self):
        lease = self.acquire()
        other = PostgresRuntimeStore(self.dsn, self.namespace, sha256_digest(b'other'),
                                     allow_insecure_loopback=True)
        with self.assertRaises(NetworkStoreError):
            other.initialize()
        with self.store.transaction(lease) as state:
            digest = state.objects.put(b'original')
        with self.store._connection() as connection:
            connection.execute('UPDATE proofgraph_network_objects_v1 SET payload=%s WHERE namespace=%s',
                               (b'corrupted', self.namespace))
        with self.assertRaises(BlobIntegrityError):
            with self.store.transaction(lease) as state:
                state.objects.get(digest)


if __name__ == '__main__':
    unittest.main()
