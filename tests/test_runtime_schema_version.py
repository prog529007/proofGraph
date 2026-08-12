from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph.canonical import (  # noqa: E402
    SCHEMA_VERSION,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
from proofgraph.ledger import (  # noqa: E402
    IdentityFieldRequired,
    LedgerIntegrityError,
    SQLiteLedger,
)
from proofgraph.models import Claim, ScopeRef  # noqa: E402
from proofgraph.runtime import (  # noqa: E402
    CACHE_RECORD_TYPE,
    CONFIGURATION_RECORD_TYPE,
    ENVIRONMENT_RECORD_TYPE,
    CacheIntegrityError,
    RuntimeReferenceError,
    RuntimeWorkspace,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class LedgerRecordSchemaVersionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.database = Path(self.temporary_directory.name) / "ledger.sqlite3"
        self.ledger = SQLiteLedger(self.database)
        self.addCleanup(self.ledger.close)

    def test_every_append_requires_exact_integer_schema_version_one(self) -> None:
        invalid_records = (
            {"value": "missing"},
            {"schema_version": False, "value": "bool-false"},
            {"schema_version": True, "value": "bool-true"},
            {"schema_version": 0, "value": "zero"},
            {"schema_version": 2, "value": "future"},
            {"schema_version": "1", "value": "string"},
            {"schema_version": 1.0, "value": "float"},
            {"schema_version": None, "value": "null"},
        )
        for value in invalid_records:
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    LedgerIntegrityError, "integer schema_version 1"
                ):
                    self.ledger.append_record(
                        "GenericRecord", canonical_json_bytes(value)
                    )
        self.assertEqual(self.ledger.records(), ())

        payload = canonical_json_bytes(
            {"schema_version": SCHEMA_VERSION, "value": "accepted"}
        )
        first = self.ledger.append_record("GenericRecord", payload)
        second = self.ledger.append_record("GenericRecord", payload)
        self.assertEqual(first, second)
        self.assertEqual(first.content_id, sha256_digest(payload))

    def test_schema_version_participates_in_embedded_record_identity(self) -> None:
        draft = {
            "schema_version": SCHEMA_VERSION,
            "digest": "",
            "value": "identity-bound",
        }
        identity = record_digest(draft)
        draft["digest"] = identity
        payload = canonical_json_bytes(draft)

        with self.assertRaises(IdentityFieldRequired):
            self.ledger.append_record("IdentifiedRecord", payload)
        persisted = self.ledger.append_record(
            "IdentifiedRecord", payload, identity_field="digest"
        )
        self.assertEqual(persisted.content_id, identity)

        # Omitting the version changes both the envelope and record identity;
        # the ledger never invents a version to make it acceptable.
        legacy = {"digest": "", "value": "identity-bound"}
        legacy_identity = record_digest(legacy)
        legacy["digest"] = legacy_identity
        legacy_payload = canonical_json_bytes(legacy)
        self.assertNotEqual(legacy_identity, identity)
        self.assertNotEqual(sha256_digest(legacy_payload), persisted.envelope_digest)
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.append_record(
                "IdentifiedRecord", legacy_payload, identity_field="digest"
            )

    def test_legacy_direct_row_fails_reads_integrity_and_rebuild_without_migration(
        self,
    ) -> None:
        attempt_payload = canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "attempt_id": "versioned-attempt",
                "campaign_id": "campaign",
                "campaign_spec_digest": digest("campaign"),
                "campaign_activation_digest": digest("activation"),
                "parent_attempt_ids": [],
                "node_spec_digest": digest("node"),
                "configuration_digest": digest("configuration"),
                "input_artifact_digests": [],
                "environment_digest": digest("environment"),
                "scheduled_at": "2026-08-11T00:00:00Z",
            }
        )
        self.ledger.append_attempt("versioned-attempt", attempt_payload)
        projection_before = self.ledger.attempts()
        legacy_payload = canonical_json_bytes({"value": "legacy-versionless"})
        legacy_id = sha256_digest(legacy_payload)
        connection = sqlite3.connect(self.database, isolation_level=None)
        try:
            connection.execute(
                """
                INSERT INTO canonical_records(
                    record_id, record_kind, identity_field, envelope_digest,
                    canonical_bytes
                )
                VALUES (?, 'LegacyRecord', NULL, ?, ?)
                """,
                (legacy_id, legacy_id, sqlite3.Binary(legacy_payload)),
            )
        finally:
            connection.close()

        with self.assertRaises(LedgerIntegrityError):
            self.ledger.get_record(legacy_id)
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.validate_integrity()
        with self.assertRaises(LedgerIntegrityError):
            self.ledger.rebuild_derived_indexes()
        self.assertEqual(self.ledger.attempts(), projection_before)

        # A failed rebuild is transactional and never rewrites immutable bytes
        # into a superficially upgraded identity.
        connection = sqlite3.connect(self.database)
        try:
            stored = connection.execute(
                "SELECT canonical_bytes FROM canonical_records WHERE record_id = ?",
                (legacy_id,),
            ).fetchone()
        finally:
            connection.close()
        self.assertIsNotNone(stored)
        self.assertEqual(bytes(stored[0]), legacy_payload)


class RuntimeEnvelopeSchemaVersionTests(unittest.TestCase):
    def test_configuration_and_environment_use_strict_versioned_envelopes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "workspace"
            with RuntimeWorkspace(root) as workspace:
                configuration = {
                    "command": ["proofgraph-validator", "--strict"],
                    "options": {"seed": 7},
                }
                environment = {"LANG": "C.UTF-8", "MODE": "offline"}
                configuration_id = workspace.persist_configuration(configuration)
                environment_id = workspace.persist_environment(environment)

                # Exact duplicates stay idempotent under the new envelope IDs.
                self.assertEqual(
                    workspace.persist_configuration(configuration), configuration_id
                )
                self.assertEqual(
                    workspace.persist_environment(environment), environment_id
                )

                configuration_record = workspace.ledger.get_record(configuration_id)
                environment_record = workspace.ledger.get_record(environment_id)
                self.assertNotEqual(
                    configuration_id,
                    sha256_digest(canonical_json_bytes(configuration)),
                )
                self.assertNotEqual(
                    environment_id,
                    sha256_digest(canonical_json_bytes(environment)),
                )
                self.assertEqual(
                    json.loads(configuration_record.canonical_bytes),
                    {
                        "schema_version": SCHEMA_VERSION,
                        "record_type": CONFIGURATION_RECORD_TYPE,
                        "configuration": configuration,
                    },
                )
                self.assertEqual(
                    json.loads(environment_record.canonical_bytes),
                    {
                        "schema_version": SCHEMA_VERSION,
                        "record_type": ENVIRONMENT_RECORD_TYPE,
                        "environment": environment,
                    },
                )
                self.assertEqual(
                    workspace._load_mapping_record(
                        configuration_id, CONFIGURATION_RECORD_TYPE
                    )["command"],
                    ("proofgraph-validator", "--strict"),
                )
                self.assertEqual(
                    dict(
                        workspace._load_mapping_record(
                            environment_id, ENVIRONMENT_RECORD_TYPE
                        )
                    ),
                    environment,
                )
                workspace.validate_integrity()

            with RuntimeWorkspace(root) as reopened:
                reopened.validate_integrity()
                self.assertEqual(
                    reopened._load_mapping_record(
                        configuration_id, CONFIGURATION_RECORD_TYPE
                    )["options"]["seed"],
                    7,
                )

    def test_integrity_strictly_parses_unreferenced_runtime_mapping_records(self) -> None:
        malformed = (
            (
                CONFIGURATION_RECORD_TYPE,
                {
                    "schema_version": SCHEMA_VERSION,
                    "record_type": ENVIRONMENT_RECORD_TYPE,
                    "configuration": {"command": ["validator"]},
                },
            ),
            (
                CONFIGURATION_RECORD_TYPE,
                {
                    "schema_version": SCHEMA_VERSION,
                    "record_type": CONFIGURATION_RECORD_TYPE,
                    "configuration": {"not_command": []},
                },
            ),
            (
                ENVIRONMENT_RECORD_TYPE,
                {
                    "schema_version": SCHEMA_VERSION,
                    "record_type": ENVIRONMENT_RECORD_TYPE,
                    "environment": {"MODE": 7},
                },
            ),
        )
        for record_type, envelope in malformed:
            with self.subTest(record_type=record_type, envelope=envelope):
                with tempfile.TemporaryDirectory() as temporary:
                    with RuntimeWorkspace(Path(temporary)) as workspace:
                        payload = canonical_json_bytes(envelope)
                        envelope_digest = workspace.storage.put_bytes(payload)
                        workspace.ledger.append_record(
                            record_type, payload, expected_id=envelope_digest
                        )
                        with self.assertRaises(RuntimeReferenceError):
                            workspace.validate_integrity()

    def test_cache_and_typed_records_retain_strict_schema_versions(self) -> None:
        cache_payload = {
            "schema_version": True,
            "cache_key": digest("cache-key"),
            "node_spec_digest": digest("node"),
            "configuration_digest": digest("configuration"),
            "environment_digest": digest("environment"),
            "input_artifact_digests": [],
            "source_attempt_id": "attempt-1",
            "source_terminal_event_digest": digest("terminal"),
            "output_blob_digests": [],
            "stdout_digest": digest("stdout"),
            "stderr_digest": digest("stderr"),
        }
        with tempfile.TemporaryDirectory() as temporary:
            with RuntimeWorkspace(Path(temporary)) as workspace:
                with self.assertRaises(CacheIntegrityError):
                    workspace._parse_cache_record(canonical_json_bytes(cache_payload))
                with self.assertRaises(LedgerIntegrityError):
                    workspace.ledger.append_record(
                        CACHE_RECORD_TYPE, canonical_json_bytes(cache_payload)
                    )

                claim = Claim(
                    problem_version="schema-boundary@1",
                    kind="Goal",
                    statement_artifact_digest=digest("statement"),
                    logical_scope=ScopeRef(
                        domain_pack_and_version="graphs@1",
                        normalized_scope_digest=digest("scope"),
                        scope_payload={"n": 7},
                    ),
                ).with_digest()
                self.assertEqual(workspace.persist_typed_record(claim), claim.claim_digest)
                record = workspace.ledger.get_record(claim.claim_digest)
                decoded = json.loads(record.canonical_bytes)
                self.assertIs(type(decoded["schema_version"]), int)
                self.assertEqual(decoded["schema_version"], SCHEMA_VERSION)
                self.assertEqual(
                    workspace.load_typed_record(
                        claim.claim_digest, expected_type=Claim
                    ),
                    claim,
                )


if __name__ == "__main__":
    unittest.main()
