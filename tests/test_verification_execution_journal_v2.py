from __future__ import annotations

from dataclasses import fields
import fcntl
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.verification_execution_archive_v2 import (
    ExecutionEvidenceArchiveManifestV2,
    ExecutionEvidenceArchiveV2,
    build_execution_evidence_archive_v2,
    parse_execution_evidence_archive_v2,
    reopen_execution_evidence_archive_v2,
)
from proofgraph.verification_authority import VerifierAuthorityResolverV2
import proofgraph.verification_execution_archive_v2 as archive_module
import proofgraph.verification_execution_journal_v2 as journal_module
from tests import test_verification_execution_v2 as execution_tests
from proofgraph.verification_execution_journal_v2 import (
    EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
    EXECUTION_EVIDENCE_JOURNAL_V2_MAGIC,
    ExecutionEvidenceJournalCheckpointV2,
    TrustedExecutionEvidenceJournalStateV2,
    VerificationExecutionJournalV2Error,
    append_execution_evidence_archive_to_journal_v2,
    create_execution_evidence_journal_v2,
    parse_execution_evidence_journal_checkpoint_v2,
    recover_execution_evidence_journal_v2,
    require_trusted_execution_evidence_journal_state_v2,
    serialize_execution_evidence_journal_checkpoint_v2,
    verify_execution_evidence_journal_v2,
)
from tests.verification_authority_state_v2_fixtures import (
    make_authority_state_store_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _fabricated_exact_archive(label: str) -> ExecutionEvidenceArchiveV2:
    """Construct only the fields consumed after a mocked live-export check."""

    manifest = object.__new__(ExecutionEvidenceArchiveManifestV2)
    object.__setattr__(manifest, "manifest_digest", _digest(f"manifest:{label}"))
    object.__setattr__(
        manifest,
        "reviewer_implementation_digest",
        _digest(f"reviewer:{label}"),
    )
    archive = object.__new__(ExecutionEvidenceArchiveV2)
    object.__setattr__(archive, "archive_digest", _digest(f"archive:{label}"))
    object.__setattr__(archive, "manifest", manifest)
    return archive


class VerificationExecutionJournalV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        os.chmod(self.root, 0o700)
        self.path = self.root / "execution-evidence.journal"
        self.key = b"proofgraph-test-journal-key-material" * 2
        self.initial_checkpoint = create_execution_evidence_journal_v2(
            self.path,
            authentication_key=self.key,
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _append(
        self,
        checkpoint: ExecutionEvidenceJournalCheckpointV2,
        archive: ExecutionEvidenceArchiveV2,
    ) -> ExecutionEvidenceJournalCheckpointV2:
        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            return_value=archive,
            create=True,
        ):
            return append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=checkpoint,
            )

    def _round_trip_checkpoint(
        self, checkpoint: ExecutionEvidenceJournalCheckpointV2
    ) -> ExecutionEvidenceJournalCheckpointV2:
        payload = serialize_execution_evidence_journal_checkpoint_v2(
            checkpoint,
            authentication_key=self.key,
        )
        return parse_execution_evidence_journal_checkpoint_v2(
            payload,
            authentication_key=self.key,
        )

    def _verify(
        self, checkpoint: ExecutionEvidenceJournalCheckpointV2
    ) -> TrustedExecutionEvidenceJournalStateV2:
        return verify_execution_evidence_journal_v2(
            self.path,
            authentication_key=self.key,
            trusted_checkpoint=self._round_trip_checkpoint(checkpoint),
        )

    def test_create_is_private_canonical_authenticated_and_authority_inert(self) -> None:
        metadata = self.path.stat(follow_symlinks=False)
        self.assertEqual(metadata.st_uid, os.geteuid())
        self.assertEqual(metadata.st_nlink, 1)
        self.assertEqual(metadata.st_mode & 0o777, 0o600)
        payload = self.path.read_bytes()
        self.assertTrue(payload.startswith(EXECUTION_EVIDENCE_JOURNAL_V2_MAGIC))
        lines = payload.splitlines()
        self.assertEqual(len(lines), 2)
        header = json.loads(lines[1])
        self.assertEqual(canonical_json_bytes(header), lines[1])
        self.assertEqual(
            header["authority_effect"],
            EXECUTION_EVIDENCE_JOURNAL_V2_AUTHORITY_EFFECT,
        )
        self.assertEqual(header["single_writer_role"], "coordinator")
        self.assertNotIn(self.key, payload)
        self.assertEqual(self.initial_checkpoint.sequence, 0)
        self.assertTrue(self.initial_checkpoint.external_retention_required)

    def test_checkpoint_round_trip_is_exact_and_key_authenticated(self) -> None:
        payload = serialize_execution_evidence_journal_checkpoint_v2(
            self.initial_checkpoint,
            authentication_key=self.key,
        )
        self.assertEqual(canonical_json_bytes(json.loads(payload)), payload)
        parsed = parse_execution_evidence_journal_checkpoint_v2(
            payload,
            authentication_key=self.key,
        )
        self.assertEqual(parsed, self.initial_checkpoint)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "authentication"
        ):
            parse_execution_evidence_journal_checkpoint_v2(
                payload,
                authentication_key=b"another-authentication-key-value!",
            )

    def test_authentication_key_requires_at_least_256_bits_and_is_bounded(self) -> None:
        for candidate in (
            b"x" * 31,
            b"x" * (
                journal_module.MAX_EXECUTION_EVIDENCE_JOURNAL_V2_KEY_BYTES + 1
            ),
        ):
            with self.subTest(length=len(candidate)), self.assertRaisesRegex(
                VerificationExecutionJournalV2Error, "between 32 and 4096"
            ):
                create_execution_evidence_journal_v2(
                    self.root / f"bad-key-{len(candidate)}.journal",
                    authentication_key=candidate,
                )

    def test_valid_append_reopen_and_exact_membership_binding(self) -> None:
        archive = _fabricated_exact_archive("one")
        checkpoint = self._append(self.initial_checkpoint, archive)
        state = self._verify(checkpoint)
        self.assertIs(
            require_trusted_execution_evidence_journal_state_v2(state), state
        )
        self.assertEqual(state.archive_digests, (archive.archive_digest,))
        self.assertTrue(state.contains_archive_digest(archive.archive_digest))
        binding = state.require_archive_binding(
            archive_digest=archive.archive_digest,
            manifest_digest=archive.manifest.manifest_digest,
            reviewer_implementation_digest=(
                archive.manifest.reviewer_implementation_digest
            ),
        )
        self.assertEqual(binding.sequence, 1)
        self.assertEqual(binding.archive_digest, archive.archive_digest)
        self.assertIs(state.binding_for_archive_digest(archive.archive_digest), binding)
        self.assertIsNone(state.binding_for_archive_digest(_digest("absent")))
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "another manifest or reviewer"
        ):
            state.require_archive_binding(
                archive_digest=archive.archive_digest,
                manifest_digest=_digest("wrong manifest"),
                reviewer_implementation_digest=(
                    archive.manifest.reviewer_implementation_digest
                ),
            )

    def test_real_live_archive_export_seal_integrates_without_a_bypass(self) -> None:
        case = execution_tests.VerificationExecutionV2Tests(
            "test_validator_factory_issues_canonical_record_and_deep_snapshot"
        )
        case.setUp()
        try:
            validation = case.validation_issuance()
            archive = build_execution_evidence_archive_v2(
                validation_issuances=(validation,)
            )
            parsed = parse_execution_evidence_archive_v2(archive.archive_bytes)
            with self.assertRaisesRegex(
                VerificationExecutionJournalV2Error, "live-exported"
            ):
                append_execution_evidence_archive_to_journal_v2(
                    self.path,
                    parsed,
                    authentication_key=self.key,
                    expected_checkpoint=self.initial_checkpoint,
                )
            checkpoint = append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=self.initial_checkpoint,
            )
            state = self._verify(checkpoint)
            binding = state.require_archive_binding(
                archive_digest=archive.archive_digest,
                manifest_digest=archive.manifest.manifest_digest,
                reviewer_implementation_digest=(
                    archive.manifest.reviewer_implementation_digest
                ),
            )
            self.assertEqual(binding.archive_digest, archive.archive_digest)
            actives = validation.active_verifiers
            resolver = VerifierAuthorityResolverV2(
                profiles={
                    item.profile.profile_digest: item.profile for item in actives
                }.values(),
                deployment_reviews={
                    item.deployment_review.deployment_review_digest: (
                        item.deployment_review
                    )
                    for item in actives
                }.values(),
                qualifications={
                    item.qualification.qualification_digest: item.qualification
                    for item in actives
                }.values(),
                approvals={
                    item.approval.approval_digest: item.approval for item in actives
                }.values(),
                activations={
                    item.activation.activation_digest: item.activation
                    for item in actives
                }.values(),
                authority_state_store=make_authority_state_store_v2(
                    approvals=tuple(
                        sorted(
                            {
                                item.approval.approval_digest
                                for item in actives
                            }
                        )
                    ),
                    enabled=tuple(
                        sorted(
                            {
                                item.activation.activation_digest
                                for item in actives
                            }
                        )
                    ),
                    label="execution-journal-live-archive",
                ),
            )
            durable = reopen_execution_evidence_archive_v2(
                archive.archive_bytes,
                trusted_journal_state=state,
                authority_resolver=resolver,
            )
            self.assertEqual(
                durable.validation_snapshot.executions_for(
                    validation.validation_record.digest
                ),
                validation.execution_records,
            )
        finally:
            case.tearDown()

    def test_each_entry_commits_all_three_archive_review_identities(self) -> None:
        archive = _fabricated_exact_archive("commitment")
        checkpoint = self._append(self.initial_checkpoint, archive)
        lines = self.path.read_bytes().splitlines()
        self.assertEqual(len(lines), 3)
        entry = json.loads(lines[2])
        self.assertEqual(entry["archive_digest"], archive.archive_digest)
        self.assertEqual(
            entry["manifest_digest"], archive.manifest.manifest_digest
        )
        self.assertEqual(
            entry["reviewer_implementation_digest"],
            archive.manifest.reviewer_implementation_digest,
        )
        self.assertEqual(canonical_json_bytes(entry), lines[2])
        self.assertEqual(checkpoint.chain_digest, entry["entry_digest"])

    def test_append_requires_key_expected_checkpoint_and_live_export_seal(self) -> None:
        archive = _fabricated_exact_archive("requirements")
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "authentication key"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=None,  # type: ignore[arg-type]
                expected_checkpoint=self.initial_checkpoint,
            )
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "trusted checkpoint"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=None,  # type: ignore[arg-type]
            )
        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            side_effect=ValueError("not live"),
            create=True,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "live-exported"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=self.initial_checkpoint,
            )

    def test_live_export_checker_must_return_identical_exact_archive(self) -> None:
        archive = _fabricated_exact_archive("selected")
        replacement = _fabricated_exact_archive("replacement")
        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            return_value=replacement,
            create=True,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "another object"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=self.initial_checkpoint,
            )

    def test_stale_checkpoint_prevents_lost_update(self) -> None:
        first = _fabricated_exact_archive("first")
        second = _fabricated_exact_archive("second")
        checkpoint = self._append(self.initial_checkpoint, first)
        before = self.path.read_bytes()
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "externally trusted checkpoint|journal size",
        ):
            self._append(self.initial_checkpoint, second)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self._verify(checkpoint).archive_digests, (first.archive_digest,))

    def test_forward_recovery_advances_old_checkpoint_over_authenticated_tail(self) -> None:
        first = _fabricated_exact_archive("recover-one")
        second = _fabricated_exact_archive("recover-two")
        first_checkpoint = self._append(self.initial_checkpoint, first)
        newest_checkpoint = self._append(first_checkpoint, second)

        recovered, state = recover_execution_evidence_journal_v2(
            self.path,
            authentication_key=self.key,
            last_trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(recovered, newest_checkpoint)
        self.assertEqual(recovered.sequence, 2)
        self.assertEqual(
            state.archive_digests,
            (first.archive_digest, second.archive_digest),
        )
        self.assertIs(
            require_trusted_execution_evidence_journal_state_v2(state), state
        )
        self.assertEqual(self._verify(recovered).archive_digests, state.archive_digests)

    def test_forward_recovery_without_a_tail_reissues_same_checkpoint(self) -> None:
        recovered, state = recover_execution_evidence_journal_v2(
            self.path,
            authentication_key=self.key,
            last_trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(recovered, self.initial_checkpoint)
        self.assertEqual(state.sequence, 0)
        self.assertEqual(state.archive_digests, ())

    def test_recovery_handles_crash_before_append_file_fsync(self) -> None:
        archive = _fabricated_exact_archive("crash-before-file-fsync")
        real_fsync = os.fsync
        calls = 0

        def crash_first_sync(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("simulated process loss before file fsync")
            real_fsync(descriptor)

        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            return_value=archive,
            create=True,
        ), mock.patch.object(
            journal_module.os,
            "fsync",
            side_effect=crash_first_sync,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "synchronized"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=self.initial_checkpoint,
            )
        recovered, state = recover_execution_evidence_journal_v2(
            self.path,
            authentication_key=self.key,
            last_trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(recovered.sequence, 1)
        self.assertEqual(state.archive_digests, (archive.archive_digest,))

    def test_recovery_handles_crash_after_file_fsync_before_checkpoint_handoff(self) -> None:
        archive = _fabricated_exact_archive("crash-after-file-fsync")
        real_fsync = os.fsync
        calls = 0

        def crash_parent_sync(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("simulated process loss before checkpoint handoff")
            real_fsync(descriptor)

        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            return_value=archive,
            create=True,
        ), mock.patch.object(
            journal_module.os,
            "fsync",
            side_effect=crash_parent_sync,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "parent update"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=self.initial_checkpoint,
            )
        recovered, state = recover_execution_evidence_journal_v2(
            self.path,
            authentication_key=self.key,
            last_trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(recovered.sequence, 1)
        self.assertEqual(state.archive_digests, (archive.archive_digest,))

    def test_recovery_handles_crash_during_final_append_reread(self) -> None:
        archive = _fabricated_exact_archive("crash-final-reread")
        original_verify = journal_module._verify_open_journal
        calls = 0

        def crash_second_verify(*args, **kwargs):  # type: ignore[no-untyped-def]
            nonlocal calls
            calls += 1
            if calls == 2:
                raise VerificationExecutionJournalV2Error(
                    "simulated process loss during checkpoint handoff"
                )
            return original_verify(*args, **kwargs)

        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            return_value=archive,
            create=True,
        ), mock.patch.object(
            journal_module,
            "_verify_open_journal",
            side_effect=crash_second_verify,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "simulated process loss"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=self.initial_checkpoint,
            )
        recovered, state = recover_execution_evidence_journal_v2(
            self.path,
            authentication_key=self.key,
            last_trusted_checkpoint=self.initial_checkpoint,
        )
        self.assertEqual(recovered.sequence, 1)
        self.assertEqual(state.archive_digests, (archive.archive_digest,))

    def test_recovery_rejects_partial_and_unauthenticated_tails(self) -> None:
        archive = _fabricated_exact_archive("partial-tail")

        def partial_write(descriptor: int, payload: bytes) -> None:
            written = os.write(descriptor, payload[: len(payload) // 2])
            self.assertGreater(written, 0)
            raise VerificationExecutionJournalV2Error(
                "simulated partial append"
            )

        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            return_value=archive,
            create=True,
        ), mock.patch.object(
            journal_module,
            "_write_all",
            side_effect=partial_write,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "partial append"
        ):
            append_execution_evidence_archive_to_journal_v2(
                self.path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=self.initial_checkpoint,
            )
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "truncated noncanonical record|strict bounded UTF-8 JSON",
        ):
            recover_execution_evidence_journal_v2(
                self.path,
                authentication_key=self.key,
                last_trusted_checkpoint=self.initial_checkpoint,
            )

        # Restore the exact trusted prefix, then add a complete but unauthenticated
        # canonical object.  Recovery must not mistake line completeness for trust.
        self.path.write_bytes(
            self.path.read_bytes()[: self.initial_checkpoint.journal_size_bytes]
            + canonical_json_bytes({"forged": True})
            + b"\n"
        )
        os.chmod(self.path, 0o600)
        with self.assertRaises(
            VerificationExecutionJournalV2Error
        ):
            recover_execution_evidence_journal_v2(
                self.path,
                authentication_key=self.key,
                last_trusted_checkpoint=self.initial_checkpoint,
            )

    def test_recovery_requires_checkpoint_to_end_at_an_exact_record_boundary(self) -> None:
        self._append(
            self.initial_checkpoint,
            _fabricated_exact_archive("misaligned-checkpoint"),
        )
        forged_boundary = journal_module._checkpoint_from_values(
            key=self.key,
            journal_id=self.initial_checkpoint.journal_id,
            header_digest=self.initial_checkpoint.header_digest,
            sequence=0,
            chain_digest=self.initial_checkpoint.chain_digest,
            journal_size_bytes=self.initial_checkpoint.journal_size_bytes + 1,
        )
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "exact journal record boundary"
        ):
            recover_execution_evidence_journal_v2(
                self.path,
                authentication_key=self.key,
                last_trusted_checkpoint=forged_boundary,
            )

    def test_duplicate_archive_is_rejected_without_changing_log(self) -> None:
        archive = _fabricated_exact_archive("duplicate")
        checkpoint = self._append(self.initial_checkpoint, archive)
        before = self.path.read_bytes()
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "already committed"
        ):
            self._append(checkpoint, archive)
        self.assertEqual(self.path.read_bytes(), before)

    def test_entry_tamper_is_detected(self) -> None:
        checkpoint = self._append(
            self.initial_checkpoint, _fabricated_exact_archive("tamper")
        )
        payload = bytearray(self.path.read_bytes())
        marker = b'"archive_digest":"sha256:'
        index = payload.index(marker) + len(marker)
        payload[index] = ord("0") if payload[index] != ord("0") else ord("1")
        self.path.write_bytes(payload)
        os.chmod(self.path, 0o600)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "entry digest|authentication",
        ):
            self._verify(checkpoint)

    def test_header_tamper_is_detected_even_when_file_size_is_unchanged(self) -> None:
        payload = bytearray(self.path.read_bytes())
        marker = b'"journal_id":"'
        index = payload.index(marker) + len(marker)
        payload[index] = ord("0") if payload[index] != ord("0") else ord("1")
        self.path.write_bytes(payload)
        os.chmod(self.path, 0o600)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "header digest|authentication|externally trusted checkpoint",
        ):
            self._verify(self.initial_checkpoint)

    def test_truncation_is_detected_against_checkpoint(self) -> None:
        checkpoint = self._append(
            self.initial_checkpoint, _fabricated_exact_archive("truncate")
        )
        self.path.write_bytes(self.path.read_bytes()[:-17])
        os.chmod(self.path, 0o600)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "journal size"
        ):
            self._verify(checkpoint)

    def test_reordered_entries_are_detected(self) -> None:
        first_checkpoint = self._append(
            self.initial_checkpoint, _fabricated_exact_archive("order-one")
        )
        checkpoint = self._append(
            first_checkpoint, _fabricated_exact_archive("order-two")
        )
        lines = self.path.read_bytes().splitlines(keepends=True)
        self.assertEqual(len(lines), 4)
        self.path.write_bytes(b"".join((lines[0], lines[1], lines[3], lines[2])))
        os.chmod(self.path, 0o600)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "order or chain"
        ):
            self._verify(checkpoint)

    def test_newer_external_checkpoint_detects_rolled_back_log(self) -> None:
        first_checkpoint = self._append(
            self.initial_checkpoint, _fabricated_exact_archive("rollback-one")
        )
        first_prefix = self.path.read_bytes()
        newest_checkpoint = self._append(
            first_checkpoint, _fabricated_exact_archive("rollback-two")
        )
        self.path.write_bytes(first_prefix)
        os.chmod(self.path, 0o600)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "journal size"
        ):
            self._verify(newest_checkpoint)
        # An old checkpoint authenticates an old prefix.  This is why the API
        # explicitly requires independent retention of the *latest* checkpoint.
        old_state = self._verify(first_checkpoint)
        self.assertEqual(old_state.sequence, 1)

    def test_checkpoint_field_mutation_fails_authentication(self) -> None:
        checkpoint = self._round_trip_checkpoint(self.initial_checkpoint)
        object.__setattr__(checkpoint, "sequence", 1)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "checkpoint digest|authentication",
        ):
            verify_execution_evidence_journal_v2(
                self.path,
                authentication_key=self.key,
                trusted_checkpoint=checkpoint,
            )

    def test_checkpoint_structural_forgery_is_rejected(self) -> None:
        forged = object.__new__(ExecutionEvidenceJournalCheckpointV2)
        for field in fields(ExecutionEvidenceJournalCheckpointV2):
            object.__setattr__(
                forged,
                field.name,
                getattr(self.initial_checkpoint, field.name),
            )
        object.__setattr__(forged, "authentication_tag", "hmac-sha256:" + "0" * 64)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "authentication"
        ):
            verify_execution_evidence_journal_v2(
                self.path,
                authentication_key=self.key,
                trusted_checkpoint=forged,
            )
        with self.assertRaises(TypeError):
            ExecutionEvidenceJournalCheckpointV2(  # type: ignore[call-arg]
                journal_id=self.initial_checkpoint.journal_id,
                header_digest=self.initial_checkpoint.header_digest,
                sequence=0,
                chain_digest=self.initial_checkpoint.chain_digest,
                journal_size_bytes=self.initial_checkpoint.journal_size_bytes,
                checkpoint_digest=self.initial_checkpoint.checkpoint_digest,
                authentication_tag=self.initial_checkpoint.authentication_tag,
            )

    def test_checkpoint_parser_rejects_duplicate_noncanonical_and_numeric_json(self) -> None:
        payload = serialize_execution_evidence_journal_checkpoint_v2(
            self.initial_checkpoint,
            authentication_key=self.key,
        )
        duplicate = payload[:-1] + b',"sequence":0}'
        whitespace = b" " + payload
        value = json.loads(payload)
        value["sequence"] = 0.0
        floating = canonical_json_bytes(value)
        for candidate in (duplicate, whitespace, floating):
            with self.subTest(candidate=candidate[:32]), self.assertRaises(
                VerificationExecutionJournalV2Error
            ):
                parse_execution_evidence_journal_checkpoint_v2(
                    candidate,
                    authentication_key=self.key,
                )

    def test_checkpoint_parser_rejects_depth_and_byte_boundaries(self) -> None:
        deep = b'{"x":' + b"[" * 20 + b"0" + b"]" * 20 + b"}"
        excessive = b"{" + b"x" * (
            journal_module.MAX_EXECUTION_EVIDENCE_JOURNAL_V2_CHECKPOINT_BYTES + 1
        )
        for candidate in (deep, excessive):
            with self.subTest(length=len(candidate)), self.assertRaises(
                VerificationExecutionJournalV2Error
            ):
                parse_execution_evidence_journal_checkpoint_v2(
                    candidate,
                    authentication_key=self.key,
                )

    def test_oversized_stream_record_fails_before_json_materialization(self) -> None:
        lines = self.path.read_bytes().splitlines(keepends=True)
        oversized_header = (
            b'{"padding":"'
            + b"x" * (journal_module.MAX_EXECUTION_EVIDENCE_JOURNAL_V2_RECORD_BYTES + 1)
            + b'"}\n'
        )
        corrupted = lines[0] + oversized_header
        self.path.write_bytes(corrupted)
        os.chmod(self.path, 0o600)
        checkpoint = journal_module._checkpoint_from_values(
            key=self.key,
            journal_id=self.initial_checkpoint.journal_id,
            header_digest=self.initial_checkpoint.header_digest,
            sequence=0,
            chain_digest=self.initial_checkpoint.header_digest,
            journal_size_bytes=len(corrupted),
        )
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "record exceeds"
        ):
            verify_execution_evidence_journal_v2(
                self.path,
                authentication_key=self.key,
                trusted_checkpoint=checkpoint,
            )

    def test_entry_count_and_aggregate_byte_caps_fail_before_append(self) -> None:
        first = _fabricated_exact_archive("bounded-first")
        checkpoint = self._append(self.initial_checkpoint, first)
        before = self.path.read_bytes()
        with mock.patch.object(
            journal_module,
            "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_ENTRIES",
            1,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "entry-count"
        ):
            self._append(checkpoint, _fabricated_exact_archive("bounded-second"))
        self.assertEqual(self.path.read_bytes(), before)

        with mock.patch.object(
            journal_module,
            "MAX_EXECUTION_EVIDENCE_JOURNAL_V2_BYTES",
            len(before) + 32,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "byte boundary"
        ):
            self._append(checkpoint, _fabricated_exact_archive("bounded-third"))
        self.assertEqual(self.path.read_bytes(), before)

    def test_file_and_parent_modes_are_exact(self) -> None:
        os.chmod(self.path, 0o640)
        try:
            with self.assertRaisesRegex(
                VerificationExecutionJournalV2Error, "0600"
            ):
                self._verify(self.initial_checkpoint)
        finally:
            os.chmod(self.path, 0o600)

        os.chmod(self.root, 0o750)
        try:
            with self.assertRaisesRegex(
                VerificationExecutionJournalV2Error, "0700"
            ):
                self._verify(self.initial_checkpoint)
        finally:
            os.chmod(self.root, 0o700)

    def test_symlink_leaf_parent_and_hardlink_are_rejected(self) -> None:
        leaf_link = self.root / "journal-link"
        leaf_link.symlink_to(self.path)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "symbolic link|regular inode"
        ):
            verify_execution_evidence_journal_v2(
                leaf_link,
                authentication_key=self.key,
                trusted_checkpoint=self.initial_checkpoint,
            )

        alias = self.root / "parent-link"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "symbolic link"
        ):
            verify_execution_evidence_journal_v2(
                alias / self.path.name,
                authentication_key=self.key,
                trusted_checkpoint=self.initial_checkpoint,
            )

        hardlink = self.root / "journal-hardlink"
        os.link(self.path, hardlink)
        try:
            with self.assertRaisesRegex(
                VerificationExecutionJournalV2Error, "regular inode"
            ):
                self._verify(self.initial_checkpoint)
        finally:
            hardlink.unlink()

    def test_copy_to_another_private_path_is_rejected_by_path_binding(self) -> None:
        second_root = self.root / "second"
        second_root.mkdir(mode=0o700)
        copied = second_root / self.path.name
        shutil.copyfile(self.path, copied)
        os.chmod(copied, 0o600)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "another absolute path"
        ):
            verify_execution_evidence_journal_v2(
                copied,
                authentication_key=self.key,
                trusted_checkpoint=self.initial_checkpoint,
            )

    def test_relative_string_and_existing_target_creation_are_rejected(self) -> None:
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "pathlib.Path"
        ):
            verify_execution_evidence_journal_v2(
                str(self.path),  # type: ignore[arg-type]
                authentication_key=self.key,
                trusted_checkpoint=self.initial_checkpoint,
            )
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "already exists"
        ):
            create_execution_evidence_journal_v2(
                self.path,
                authentication_key=self.key,
            )
        double_slash = Path(
            "//" + (self.root / "double.journal").as_posix().lstrip("/")
        )
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "normalized",
        ):
            create_execution_evidence_journal_v2(
                double_slash,
                authentication_key=self.key,
            )

    def test_failed_creation_preserves_reserved_target_without_unlink(self) -> None:
        failed = self.root / "failed-create.journal"
        with mock.patch.object(
            journal_module,
            "durable_sync_v2",
            side_effect=OSError("injected journal sync failure"),
        ), mock.patch.object(
            journal_module.os,
            "unlink",
            side_effect=AssertionError("journal creation must never unlink"),
        ) as unlink, self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "failed before durable completion.*reserved target was preserved",
        ):
            create_execution_evidence_journal_v2(
                failed,
                authentication_key=self.key,
            )
        unlink.assert_not_called()
        self.assertTrue(failed.is_file())
        self.assertEqual(failed.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "already exists",
        ):
            create_execution_evidence_journal_v2(
                failed,
                authentication_key=self.key,
            )

    def test_parent_sync_failure_is_ambiguous_and_preserved(self) -> None:
        failed = self.root / "ambiguous-create.journal"
        real_sync = journal_module.durable_sync_v2
        calls = 0

        def fail_parent_sync(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("injected parent durability failure")
            real_sync(descriptor)

        with mock.patch.object(
            journal_module,
            "durable_sync_v2",
            side_effect=fail_parent_sync,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "outcome is ambiguous.*reserved target was preserved",
        ):
            create_execution_evidence_journal_v2(
                failed,
                authentication_key=self.key,
            )
        self.assertEqual(calls, 2)
        self.assertTrue(
            failed.read_bytes().startswith(EXECUTION_EVIDENCE_JOURNAL_V2_MAGIC)
        )
        self.assertEqual(failed.stat().st_mode & 0o777, 0o600)

    def test_creation_rejects_unprovable_parent_and_file_acl_custody(self) -> None:
        parent_rejected = self.root / "parent-acl.journal"
        with mock.patch.object(
            journal_module,
            "require_no_extended_darwin_acl_v2",
            side_effect=OSError("injected parent ACL rejection"),
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "parent cannot be opened safely",
        ):
            create_execution_evidence_journal_v2(
                parent_rejected,
                authentication_key=self.key,
            )
        self.assertFalse(parent_rejected.exists())

        file_rejected = self.root / "file-acl.journal"

        def reject_file_acl(_descriptor: int, *, label: str) -> None:
            if label == "execution-evidence journal":
                raise OSError("injected file ACL rejection")

        with mock.patch.object(
            journal_module,
            "require_no_extended_darwin_acl_v2",
            side_effect=reject_file_acl,
        ), self.assertRaisesRegex(
            VerificationExecutionJournalV2Error,
            "failed before durable completion.*reserved target was preserved",
        ):
            create_execution_evidence_journal_v2(
                file_rejected,
                authentication_key=self.key,
            )
        self.assertTrue(file_rejected.is_file())
        self.assertEqual(file_rejected.stat().st_mode & 0o777, 0o600)

    def test_active_file_lock_is_respected(self) -> None:
        descriptor = os.open(self.path, os.O_RDONLY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(
                VerificationExecutionJournalV2Error, "already locked"
            ):
                self._verify(self.initial_checkpoint)
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)

    def test_state_structural_forgery_and_mutation_are_rejected(self) -> None:
        archive = _fabricated_exact_archive("state-seal")
        checkpoint = self._append(self.initial_checkpoint, archive)
        state = self._verify(checkpoint)
        forged = object.__new__(TrustedExecutionEvidenceJournalStateV2)
        for field in fields(TrustedExecutionEvidenceJournalStateV2):
            object.__setattr__(forged, field.name, getattr(state, field.name))
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "not issued"
        ):
            require_trusted_execution_evidence_journal_state_v2(forged)

        object.__setattr__(state, "chain_digest", _digest("mutated state"))
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "mutated"
        ):
            require_trusted_execution_evidence_journal_state_v2(state)

    def test_state_seal_detects_nested_binding_mutation(self) -> None:
        archive = _fabricated_exact_archive("nested-seal")
        checkpoint = self._append(self.initial_checkpoint, archive)
        state = self._verify(checkpoint)
        binding = state.binding_for_archive_digest(archive.archive_digest)
        self.assertIsNotNone(binding)
        assert binding is not None
        object.__setattr__(binding, "manifest_digest", _digest("nested mutation"))
        with self.assertRaisesRegex(
            VerificationExecutionJournalV2Error, "mutated"
        ):
            require_trusted_execution_evidence_journal_state_v2(state)

    def test_key_is_not_retained_by_checkpoint_or_trusted_state(self) -> None:
        archive = _fabricated_exact_archive("key-custody")
        checkpoint = self._append(self.initial_checkpoint, archive)
        state = self._verify(checkpoint)
        key_text = self.key.decode("ascii")
        self.assertNotIn(key_text, repr(checkpoint))
        self.assertNotIn(key_text, repr(state))
        self.assertFalse(any(field.name == "authentication_key" for field in fields(state)))

    def test_create_and_append_sync_file_and_parent(self) -> None:
        second_path = self.root / "second.journal"
        real_fsync = os.fsync
        with mock.patch.object(
            journal_module.os,
            "fsync",
            side_effect=real_fsync,
        ) as synchronized:
            checkpoint = create_execution_evidence_journal_v2(
                second_path,
                authentication_key=self.key,
            )
        self.assertGreaterEqual(synchronized.call_count, 2)
        archive = _fabricated_exact_archive("sync")
        with mock.patch.object(
            archive_module,
            "require_live_exported_execution_evidence_archive_v2",
            return_value=archive,
            create=True,
        ), mock.patch.object(
            journal_module.os,
            "fsync",
            side_effect=real_fsync,
        ) as synchronized:
            append_execution_evidence_archive_to_journal_v2(
                second_path,
                archive,
                authentication_key=self.key,
                expected_checkpoint=checkpoint,
            )
        self.assertGreaterEqual(synchronized.call_count, 2)


if __name__ == "__main__":
    unittest.main()
