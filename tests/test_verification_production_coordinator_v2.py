from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import proofgraph.verification_production_coordinator_v2 as coordinator
from proofgraph.verification_execution_journal_v2 import (
    create_execution_evidence_journal_v2,
    parse_execution_evidence_journal_checkpoint_v2,
    recover_execution_evidence_journal_v2,
    verify_execution_evidence_journal_v2,
)
from proofgraph.verification_production_coordinator_v2 import (
    VerificationProductionCoordinatorV2Error,
    persist_and_journal_execution_evidence_v2,
)
from tests import test_verification_execution_v2 as execution_tests


class VerificationProductionCoordinatorV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.case = execution_tests.VerificationExecutionV2Tests(
            "test_validator_factory_issues_canonical_record_and_deep_snapshot"
        )
        self.case.setUp()
        self.validation = self.case.validation_issuance()
        self.temporary = tempfile.TemporaryDirectory(
            prefix="pg-production-coordinator-test-"
        )
        self.root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(self.root, 0o700)
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        self.parent_descriptor = os.open(self.root, flags)
        self.journal_path = self.root / "execution-evidence.journal"
        self.key = b"proofgraph-production-coordinator-test-key" * 2
        self.initial_checkpoint = create_execution_evidence_journal_v2(
            self.journal_path,
            authentication_key=self.key,
        )

    def tearDown(self) -> None:
        try:
            os.close(self.parent_descriptor)
        finally:
            try:
                self.temporary.cleanup()
            finally:
                self.case.tearDown()

    def publish(self, name: str, *, checkpoint=None):
        return persist_and_journal_execution_evidence_v2(
            archive_parent=self.root,
            archive_parent_descriptor=self.parent_descriptor,
            archive_name=name,
            journal_path=self.journal_path,
            journal_authentication_key=self.key,
            expected_journal_checkpoint=(
                self.initial_checkpoint if checkpoint is None else checkpoint
            ),
            validation_issuances=(self.validation,),
        )

    def test_persists_before_authenticated_journal_commit(self) -> None:
        published = self.publish("validation.archive")
        self.assertEqual(
            published.archive_path.read_bytes(),
            published.archive.archive_bytes,
        )
        metadata = published.archive_path.stat(follow_symlinks=False)
        self.assertTrue(stat.S_ISREG(metadata.st_mode))
        self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o400)
        self.assertEqual(metadata.st_nlink, 1)
        self.assertEqual(metadata.st_uid, os.geteuid())

        checkpoint = parse_execution_evidence_journal_checkpoint_v2(
            published.journal_checkpoint_bytes,
            authentication_key=self.key,
        )
        self.assertEqual(checkpoint, published.journal_checkpoint)
        trusted = verify_execution_evidence_journal_v2(
            self.journal_path,
            authentication_key=self.key,
            trusted_checkpoint=checkpoint,
        )
        self.assertIn(published.archive.archive_digest, trusted.archive_digests)
        binding = trusted.binding_for_archive_digest(
            published.archive.archive_digest
        )
        self.assertIsNotNone(binding)
        assert binding is not None
        self.assertEqual(
            binding.manifest_digest,
            published.archive.manifest.manifest_digest,
        )

    def test_existing_archive_target_does_not_advance_journal(self) -> None:
        target = self.root / "occupied.archive"
        target.write_bytes(b"existing")
        target.chmod(0o400)
        with self.assertRaises(VerificationProductionCoordinatorV2Error) as caught:
            self.publish(target.name)
        self.assertFalse(caught.exception.archive_target_created)
        self.assertFalse(caught.exception.archive_commit_may_be_visible)
        self.assertFalse(caught.exception.journal_commit_may_be_visible)
        self.assertEqual(target.read_bytes(), b"existing")
        trusted = verify_execution_evidence_journal_v2(
            self.journal_path,
            authentication_key=self.key,
            trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(trusted.archive_digests, ())

    def test_failed_journal_append_preserves_inert_archive_for_recovery(self) -> None:
        first = self.publish("first.archive")
        with self.assertRaises(VerificationProductionCoordinatorV2Error) as caught:
            self.publish("second.archive", checkpoint=self.initial_checkpoint)
        self.assertTrue(caught.exception.archive_target_created)
        self.assertTrue(caught.exception.archive_commit_may_be_visible)
        self.assertTrue(caught.exception.journal_commit_may_be_visible)
        residual = self.root / "second.archive"
        self.assertTrue(residual.is_file())
        self.assertEqual(stat.S_IMODE(residual.stat().st_mode), 0o400)

        trusted = verify_execution_evidence_journal_v2(
            self.journal_path,
            authentication_key=self.key,
            trusted_checkpoint=first.journal_checkpoint,
        )
        self.assertEqual(trusted.archive_digests, (first.archive.archive_digest,))

    def test_postpublication_live_check_reports_only_archive_commit(self) -> None:
        original = coordinator.require_live_exported_execution_evidence_archive_v2
        calls = 0

        def fail_second_check(archive):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise RuntimeError("injected postpublication live-check failure")
            return original(archive)

        with mock.patch.object(
            coordinator,
            "require_live_exported_execution_evidence_archive_v2",
            side_effect=fail_second_check,
        ):
            with self.assertRaises(
                VerificationProductionCoordinatorV2Error
            ) as caught:
                self.publish("live-check-failure.archive")

        self.assertTrue(caught.exception.archive_target_created)
        self.assertTrue(caught.exception.archive_commit_may_be_visible)
        self.assertFalse(caught.exception.journal_commit_may_be_visible)
        self.assertIsInstance(caught.exception.__cause__, RuntimeError)
        self.assertTrue((self.root / "live-check-failure.archive").is_file())
        trusted = verify_execution_evidence_journal_v2(
            self.journal_path,
            authentication_key=self.key,
            trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(trusted.archive_digests, ())

    def test_postappend_parent_failure_reports_ambiguous_journal(self) -> None:
        original = coordinator._recheck_published_archive_identity

        def destabilize_parent(**kwargs) -> None:
            original(**kwargs)
            os.chmod(self.root, 0o755)

        try:
            with mock.patch.object(
                coordinator,
                "_recheck_published_archive_identity",
                side_effect=destabilize_parent,
            ):
                with self.assertRaises(
                    VerificationProductionCoordinatorV2Error
                ) as caught:
                    self.publish("parent-failure.archive")
        finally:
            os.chmod(self.root, 0o700)

        self.assertTrue(caught.exception.archive_target_created)
        self.assertTrue(caught.exception.archive_commit_may_be_visible)
        self.assertTrue(caught.exception.journal_commit_may_be_visible)
        self.assertIsInstance(
            caught.exception.__cause__,
            VerificationProductionCoordinatorV2Error,
        )
        recovered_checkpoint, trusted = recover_execution_evidence_journal_v2(
            self.journal_path,
            authentication_key=self.key,
            last_trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(recovered_checkpoint.sequence, 1)
        self.assertEqual(len(trusted.archive_digests), 1)

    def test_checkpoint_serialization_failure_reports_ambiguous_journal(self) -> None:
        with mock.patch.object(
            coordinator,
            "serialize_execution_evidence_journal_checkpoint_v2",
            side_effect=RuntimeError("injected checkpoint serialization failure"),
        ):
            with self.assertRaises(
                VerificationProductionCoordinatorV2Error
            ) as caught:
                self.publish("checkpoint-failure.archive")

        self.assertTrue(caught.exception.archive_target_created)
        self.assertTrue(caught.exception.archive_commit_may_be_visible)
        self.assertTrue(caught.exception.journal_commit_may_be_visible)
        self.assertIsInstance(caught.exception.__cause__, RuntimeError)
        recovered_checkpoint, trusted = recover_execution_evidence_journal_v2(
            self.journal_path,
            authentication_key=self.key,
            last_trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(recovered_checkpoint.sequence, 1)
        self.assertEqual(len(trusted.archive_digests), 1)


if __name__ == "__main__":
    unittest.main()
