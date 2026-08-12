from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import (  # noqa: E402
    DigestValidationError,
    canonical_json_bytes,
    record_digest,
)
from proofgraph.ledger import (  # noqa: E402
    AttemptNotFound,
    EventConflictError,
    EventOrderError,
    IdentityFieldRequired,
    LedgerIntegrityError,
    LedgerClosedError,
    RecordConflictError,
    SQLiteLedger,
)
from proofgraph.interfaces import Storage  # noqa: E402
from proofgraph.storage import (  # noqa: E402
    BlobIntegrityError,
    BlobNotFound,
    ContentAddressedStore,
    FilesystemContentAddressedStore,
    InvalidContentId,
    StorageError,
    content_id_for_bytes,
)


PLACEHOLDER_DIGEST = content_id_for_bytes(b"placeholder")


def attempt_bytes(attempt_id: str, **overrides: object) -> bytes:
    record: dict[str, object] = {
        "schema_version": 1,
        "attempt_id": attempt_id,
        "campaign_id": "campaign-1",
        "campaign_spec_digest": PLACEHOLDER_DIGEST,
        "campaign_activation_digest": PLACEHOLDER_DIGEST,
        "parent_attempt_ids": [],
        "node_spec_digest": PLACEHOLDER_DIGEST,
        "configuration_digest": PLACEHOLDER_DIGEST,
        "input_artifact_digests": [],
        "environment_digest": PLACEHOLDER_DIGEST,
        "scheduled_at": "2026-08-11T00:00:00Z",
    }
    record.update(overrides)
    return canonical_json_bytes(record)


def identified_bytes(
    identity_field: str = "digest", **fields: object
) -> tuple[str, bytes]:
    record = {"schema_version": 1, identity_field: "", **fields}
    identity = record_digest(record, identity_field)
    record[identity_field] = identity
    return identity, canonical_json_bytes(record)


def event_bytes(
    attempt_id: str,
    sequence: int,
    event_type: str,
    **extra: object,
) -> tuple[str, bytes]:
    fields: dict[str, object] = {
        "schema_version": 1,
        "attempt_id": attempt_id,
        "sequence_number": sequence,
        "event_type": event_type,
        "timestamp": "2026-08-11T00:00:00Z",
    }
    fields.update(extra)
    return identified_bytes(**fields)


class FilesystemStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.store = FilesystemContentAddressedStore(self.root / "store")

    def blob_path(self, content_id: str, *, quarantined: bool = False) -> Path:
        digest = content_id.removeprefix("sha256:")
        namespace = (
            self.store.layout.quarantine
            if quarantined
            else self.store.layout.objects
        )
        return namespace / digest[:2] / digest[2:]

    def test_exact_byte_hash_and_idempotent_put(self) -> None:
        payload = b'{"order":"preserved", "spacing":true}\n'
        expected = "sha256:" + hashlib.sha256(payload).hexdigest()

        self.assertIsInstance(self.store, ContentAddressedStore)
        self.assertIsInstance(self.store, Storage)
        self.assertEqual(content_id_for_bytes(payload), expected)
        self.assertEqual(self.store.put(payload), expected)
        self.assertEqual(self.store.put(bytearray(payload)), expected)
        self.assertEqual(self.store.get(expected), payload)
        self.assertEqual(self.store.get_bytes(expected), payload)
        self.assertTrue(self.store.contains(expected))
        self.assertEqual(list(self.store.layout.objects.rglob(".pending-*")), [])

    def test_expected_digest_is_checked(self) -> None:
        wrong = content_id_for_bytes(b"different")
        with self.assertRaises(BlobIntegrityError):
            self.store.put(b"payload", expected_id=wrong)
        self.assertFalse(self.store.contains(wrong))

    def test_ids_are_strict_and_cannot_be_paths(self) -> None:
        valid = content_id_for_bytes(b"payload")
        invalid_ids = (
            valid.removeprefix("sha256:"),
            valid.upper(),
            valid.replace("sha256:", "sha512:"),
            "../../outside",
            "sha256:" + ("a" * 63) + "/",
            "sha256:" + ("g" * 64),
        )
        for invalid in invalid_ids:
            with self.subTest(content_id=invalid):
                with self.assertRaises(InvalidContentId):
                    self.store.get(invalid)
                with self.assertRaises(InvalidContentId):
                    self.store.contains(invalid)

    def test_namespace_containment_rejects_symlink_escape(self) -> None:
        content_id = content_id_for_bytes(b"not-present")
        digest = content_id.removeprefix("sha256:")
        outside = self.root / "outside"
        outside.mkdir()
        shard = self.store.layout.objects / digest[:2]
        try:
            shard.symlink_to(outside, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")

        with self.assertRaises(StorageError):
            self.store.get(content_id)
        self.assertEqual(list(outside.iterdir()), [])

    def test_reads_detect_tampering_and_put_never_repairs_by_overwrite(self) -> None:
        payload = b"trusted bytes"
        content_id = self.store.put(payload)
        stored_path = self.blob_path(content_id)
        stored_path.write_bytes(b"tampered bytes")

        with self.assertRaises(BlobIntegrityError):
            self.store.get(content_id)
        with self.assertRaises(BlobIntegrityError):
            self.store.put(payload)
        self.assertEqual(stored_path.read_bytes(), b"tampered bytes")

    def test_quarantine_is_a_separate_revalidated_namespace(self) -> None:
        payload = b"untrusted candidate"
        content_id = self.store.quarantine_bytes(payload, reason="validator rejected it")

        self.assertTrue(self.store.contains_quarantined(content_id))
        self.assertFalse(self.store.contains(content_id))
        self.assertEqual(self.store.get_quarantined(content_id), payload)
        with self.assertRaises(BlobNotFound):
            self.store.get(content_id)

        ordinary_id = self.store.put(payload)
        self.assertEqual(ordinary_id, content_id)
        self.assertNotEqual(
            self.blob_path(content_id),
            self.blob_path(content_id, quarantined=True),
        )


class SQLiteLedgerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.database = Path(self.temporary_directory.name) / "ledger.sqlite3"
        self.ledger = SQLiteLedger(self.database)
        self.addCleanup(self.ledger.close)

    def test_wal_foreign_keys_and_generic_record_idempotence(self) -> None:
        self.assertEqual(self.ledger.journal_mode, "wal")
        self.assertTrue(self.ledger.foreign_keys_enabled)

        payload = b'{"kind":"generic","schema_version":1}'
        first = self.ledger.append_record("artifact", payload)
        second = self.ledger.append_record("artifact", payload)
        self.assertEqual(first, second)
        self.assertEqual(first.content_id, content_id_for_bytes(payload))
        self.assertEqual(self.ledger.get_record(first.content_id), first)
        self.assertEqual(len(self.ledger.records()), 1)

        with self.assertRaises(DigestValidationError):
            self.ledger.get_record("../../not-a-digest")
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.append_record("artifact", b'{"not": "canonical"}')

        with self.assertRaises(RecordConflictError):
            self.ledger.append_record("different-kind", payload)
        self.assertEqual(len(self.ledger.records()), 1)

    def test_embedded_schema_identity_is_explicit_and_not_envelope_hash(self) -> None:
        identity, payload = identified_bytes(
            "artifact_digest", kind="graph/Artifact@1", payload_digest="placeholder"
        )
        with self.assertRaises(IdentityFieldRequired):
            self.ledger.append_record("Artifact", payload)

        record = self.ledger.append_record(
            "Artifact", payload, identity_field="artifact_digest"
        )
        self.assertEqual(record.content_id, identity)
        self.assertEqual(record.identity_field, "artifact_digest")
        self.assertEqual(record.envelope_digest, content_id_for_bytes(payload))
        self.assertNotEqual(record.content_id, record.envelope_digest)

        decoded = {
            "schema_version": 1,
            "artifact_digest": content_id_for_bytes(b"wrong"),
            "kind": "graph/Artifact@1",
        }
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.append_record(
                "Artifact",
                canonical_json_bytes(decoded),
                identity_field="artifact_digest",
            )

    def test_attempt_events_are_transactional_strict_and_idempotent(self) -> None:
        attempt_payload = attempt_bytes("attempt-1")
        attempt = self.ledger.append_attempt("attempt-1", attempt_payload)
        _, late_payload = event_bytes("attempt-1", 1, "started")
        with self.assertRaises(EventOrderError):
            self.ledger.append_event(
                attempt.attempt_id, 1, "started", late_payload
            )
        # The rejected event record was in the same transaction and left no
        # generic-record orphan.
        self.assertEqual(len(self.ledger.records()), 1)

        _, first_payload = event_bytes("attempt-1", 0, "started")
        first = self.ledger.append_event(attempt.attempt_id, 0, "started", first_payload)
        retry = self.ledger.append_event(
            attempt.attempt_id, 0, "started", first_payload
        )
        self.assertEqual(first, retry)
        self.assertEqual(len(self.ledger.events(attempt.attempt_id)), 1)

        with self.assertRaises(EventConflictError):
            self.ledger.append_event(
                attempt.attempt_id, 0, "started", event_bytes(
                    "attempt-1",
                    0,
                    "started",
                    timestamp="2026-08-11T00:00:01Z",
                )[1]
            )
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.append_event(
                attempt.attempt_id, 0, "different", first_payload
            )

        _, second_payload = event_bytes("attempt-1", 1, "progress")
        second = self.ledger.append_event(
            attempt.attempt_id, 1, "progress", second_payload
        )
        self.assertEqual(second.sequence, 1)
        _, skipped_payload = event_bytes("attempt-1", 3, "skipped")
        with self.assertRaises(EventOrderError):
            self.ledger.append_event(
                attempt.attempt_id, 3, "skipped", skipped_payload
            )

        state = self.ledger.derive_attempt_state(
            attempt.attempt_id,
            [],
            lambda accumulated, event: accumulated + [event.event_type],
        )
        self.assertEqual(state, ["started", "progress"])

    def test_attempt_identity_is_explicit_opaque_and_immutable(self) -> None:
        payload = attempt_bytes("campaign:attempt.7")
        first = self.ledger.append_attempt("campaign:attempt.7", payload)
        retry = self.ledger.append_attempt("campaign:attempt.7", payload)

        self.assertEqual(first, retry)
        self.assertEqual(first.attempt_id, "campaign:attempt.7")
        self.assertEqual(first.record.content_id, content_id_for_bytes(payload))
        self.assertNotEqual(first.attempt_id, first.record.content_id)

        with self.assertRaises(RecordConflictError):
            self.ledger.append_attempt(
                "campaign:attempt.7",
                attempt_bytes(
                    "campaign:attempt.7",
                    scheduled_at="2026-08-11T00:00:01Z",
                ),
            )
        self.assertEqual(len(self.ledger.records()), 1)

        for invalid in ("", "-leading", "has space", "x" * 129, "../escape"):
            with self.subTest(attempt_id=invalid):
                with self.assertRaises(ValueError):
                    self.ledger.append_attempt(invalid, b"attempt")

    def test_event_records_preserve_their_schema_identity(self) -> None:
        attempt_id = "attempt-event-identities"
        attempt = self.ledger.append_attempt(attempt_id, attempt_bytes(attempt_id))
        first_id, first_payload = event_bytes(attempt_id, 0, "tick")
        second_id, second_payload = event_bytes(attempt_id, 1, "tick")
        first = self.ledger.append_event(attempt.attempt_id, 0, "tick", first_payload)
        second = self.ledger.append_event(attempt.attempt_id, 1, "tick", second_payload)

        self.assertEqual(first.event_id, first_id)
        self.assertEqual(second.event_id, second_id)
        self.assertNotEqual(first.event_id, second.event_id)
        self.assertEqual(len(self.ledger.records()), 3)
        self.assertEqual(
            [event.sequence for event in self.ledger.events(attempt.attempt_id)],
            [0, 1],
        )

    def test_missing_attempt_does_not_append_an_event_record(self) -> None:
        missing = "missing-attempt"
        _, payload = event_bytes(missing, 0, "started")
        with self.assertRaises(AttemptNotFound):
            self.ledger.append_event(missing, 0, "started", payload)
        self.assertEqual(self.ledger.records(), ())

    def test_database_triggers_block_update_delete_and_out_of_order_insert(self) -> None:
        attempt_id = "attempt-triggers"
        attempt = self.ledger.append_attempt(attempt_id, attempt_bytes(attempt_id))
        _, event_payload = event_bytes(attempt_id, 0, "started")
        event = self.ledger.append_event(
            attempt.attempt_id, 0, "started", event_payload
        )

        connection = sqlite3.connect(self.database, isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA recursive_triggers = ON")

        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE canonical_records SET record_kind = ? WHERE record_id = ?",
                ("changed", attempt.record.content_id),
            )
        # REPLACE must remain blocked even if a raw connection disables the
        # recursive delete triggers SQLite normally uses for REPLACE.
        connection.execute("PRAGMA recursive_triggers = OFF")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT OR REPLACE INTO canonical_records(
                    record_id, record_kind, identity_field, envelope_digest,
                    canonical_bytes
                )
                SELECT record_id, 'changed', identity_field, envelope_digest,
                       canonical_bytes
                  FROM canonical_records
                 WHERE record_id = ?
                """,
                (attempt.record.content_id,),
            )
        connection.execute("PRAGMA recursive_triggers = ON")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                "DELETE FROM attempt_events WHERE attempt_id = ? AND sequence = 0",
                (attempt.attempt_id,),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                "DELETE FROM attempts WHERE attempt_id = ?", (attempt.attempt_id,)
            )

        gap_id, gap_payload = event_bytes(attempt_id, 2, "gap")
        gap_record = self.ledger.append_record(
            "GapCandidate", gap_payload, identity_field="digest"
        )
        self.assertEqual(gap_record.content_id, gap_id)
        with self.assertRaises(sqlite3.DatabaseError):
            connection.execute(
                """
                INSERT INTO attempt_events(attempt_id, sequence, event_id, event_type)
                VALUES (?, 1, ?, 'gap')
                """,
                (attempt.attempt_id, gap_id),
            )

        # Simulate the ledger's guarded connection to isolate the independent
        # strict-order trigger check.
        connection.create_function(
            "proofgraph_projection_write_allowed", 0, lambda: 1
        )
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute(
                """
                INSERT INTO attempt_events(attempt_id, sequence, event_id, event_type)
                VALUES (?, 2, ?, 'gap')
                """,
                (attempt.attempt_id, gap_id),
            )

        self.assertEqual(self.ledger.events(attempt.attempt_id), (event,))
        self.ledger.validate_integrity()

    def test_derived_indexes_rebuild_and_database_reopen(self) -> None:
        attempt_id = "attempt-rebuild"
        attempt = self.ledger.append_attempt(attempt_id, attempt_bytes(attempt_id))
        self.ledger.append_event(
            attempt.attempt_id, 0, "started", event_bytes(attempt_id, 0, "started")[1]
        )
        self.ledger.append_event(
            attempt.attempt_id, 1, "finished", event_bytes(attempt_id, 1, "finished")[1]
        )
        before = self.ledger.events(attempt.attempt_id)

        # Simulate loss of disposable projections while retaining the immutable
        # canonical record source of truth.
        damaged = sqlite3.connect(self.database, isolation_level=None)
        try:
            damaged.execute("DROP TRIGGER attempt_events_no_delete")
            damaged.execute("DROP TRIGGER attempts_no_delete")
            damaged.execute("DELETE FROM attempt_events")
            damaged.execute("DELETE FROM attempts")
        finally:
            damaged.close()
        self.assertEqual(self.ledger.attempts(), ())

        self.ledger.rebuild_derived_indexes()
        self.ledger.rebuild_indexes()
        self.ledger.validate_integrity()

        connection = sqlite3.connect(self.database)
        try:
            names = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'index'"
                )
            }
        finally:
            connection.close()
        self.assertTrue(set(self.ledger.derived_index_names).issubset(names))
        self.assertEqual(self.ledger.events(attempt.attempt_id), before)

        self.ledger.close()
        with self.assertRaises(LedgerClosedError):
            self.ledger.records()
        with SQLiteLedger(self.database) as reopened:
            self.assertEqual(reopened.events(attempt.attempt_id), before)
            reopened.validate_integrity()

    def test_rebuild_rejects_malformed_typed_projection_source(self) -> None:
        attempt_id = "attempt-malformed-rebuild"
        attempt = self.ledger.append_attempt(attempt_id, attempt_bytes(attempt_id))
        malformed = canonical_json_bytes(
            {"schema_version": 1, "attempt_id": "malformed-source"}
        )
        malformed_id = content_id_for_bytes(malformed)

        connection = sqlite3.connect(self.database, isolation_level=None)
        try:
            connection.execute(
                """
                INSERT INTO canonical_records(
                    record_id, record_kind, identity_field, envelope_digest,
                    canonical_bytes
                )
                VALUES (?, 'AttemptRecord', NULL, ?, ?)
                """,
                (malformed_id, malformed_id, sqlite3.Binary(malformed)),
            )
        finally:
            connection.close()

        before = self.ledger.attempts()
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.rebuild_derived_indexes()
        self.assertEqual(self.ledger.attempts(), before)
        self.assertEqual(self.ledger.get_attempt(attempt_id), attempt)

    def test_rebuild_rejects_ambiguous_attempt_roles_transactionally(self) -> None:
        attempt_id = "attempt-ambiguous-rebuild"
        self.ledger.append_attempt(attempt_id, attempt_bytes(attempt_id))
        duplicate = attempt_bytes(
            attempt_id, scheduled_at="2026-08-11T00:00:02Z"
        )
        duplicate_id = content_id_for_bytes(duplicate)

        connection = sqlite3.connect(self.database, isolation_level=None)
        try:
            connection.execute(
                """
                INSERT INTO canonical_records(
                    record_id, record_kind, identity_field, envelope_digest,
                    canonical_bytes
                )
                VALUES (?, 'AttemptRecord', NULL, ?, ?)
                """,
                (duplicate_id, duplicate_id, sqlite3.Binary(duplicate)),
            )
        finally:
            connection.close()

        before = self.ledger.attempts()
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.rebuild_derived_indexes()
        self.assertEqual(self.ledger.attempts(), before)


if __name__ == "__main__":
    unittest.main()
