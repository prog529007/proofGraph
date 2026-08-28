from __future__ import annotations

from dataclasses import replace
import itertools
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from proofgraph import _verification_mode_gated_publication_v2 as publication
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.verification_authority import (
    VerifierActivationV2,
    VerifierApprovalV2,
    VerifierAssuranceTier,
    VerifierAuthorityError,
    VerifierOperatingSystem,
    VerifierRevocationV2,
)
import proofgraph.verification_authority_ingestion_v2 as ingestion
from proofgraph.verification_authority_ingestion_v2 import (
    MAX_VERIFIER_AUTHORITY_DEPLOYMENT_REVIEWS_V2,
    MAX_VERIFIER_AUTHORITY_RECORD_SET_V2_RECORDS,
    MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES,
    VerificationAuthorityIngestionV2Error,
    assemble_verifier_authority_resolver_v2,
    parse_verifier_authority_record_v2,
    read_verifier_authority_record_v2,
    verifier_authority_record_v2_bytes,
    write_verifier_authority_record_v2,
)
from tests.verification_authority_state_v2_fixtures import (
    make_authority_state_store_v2,
)
from tests.verification_deployment_review_v2_fixtures import (
    make_fixture_native_candidate_v2,
    make_qualification_for_review_v2,
    make_reviewed_native_deployment_v2,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class VerifierAuthorityIngestionV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.candidate = make_fixture_native_candidate_v2()
        self.profile = self.candidate.profile
        self.review = make_reviewed_native_deployment_v2(
            candidate=self.candidate,
            capability_report_digest=_digest("ingestion-capability-report"),
            qualification_suite_digest=_digest("ingestion-qualification-suite"),
            evidence_digests=tuple(
                sorted(
                    (
                        _digest("ingestion-evidence-a"),
                        _digest("ingestion-evidence-b"),
                    )
                )
            ),
            label="authority-ingestion",
            reviewed_at="2026-08-27T09:00:00Z",
        )
        self.qualification = make_qualification_for_review_v2(
            self.review,
            qualified_by="qualification-service",
            qualified_at="2026-08-27T10:00:00Z",
        )
        self.approval = VerifierApprovalV2(
            profile_digest=self.profile.profile_digest,
            qualification_digest=self.qualification.qualification_digest,
            assurance_tier=self.profile.assurance_tier,
            operating_system=self.profile.operating_system,
            architecture=self.profile.architecture,
            isolation_backend=self.profile.isolation_backend,
            certification_scope_digest=_digest("ingestion-scope"),
            approved_by="proofgraph-owner",
            approved_at="2026-08-27T11:00:00Z",
            valid_from="2026-08-27T11:00:00Z",
            valid_until="2026-09-27T11:00:00Z",
        ).with_digest()
        self.activation = VerifierActivationV2(
            profile_digest=self.profile.profile_digest,
            qualification_digest=self.qualification.qualification_digest,
            approval_digest=self.approval.approval_digest,
            assurance_tier=self.profile.assurance_tier,
            operating_system=self.profile.operating_system,
            architecture=self.profile.architecture,
            isolation_backend=self.profile.isolation_backend,
            certification_scope_digest=self.approval.certification_scope_digest,
            deployment_configuration_digest=(
                self.qualification.deployment_configuration_digest
            ),
            environment_manifest_digest=(
                self.qualification.environment_manifest_digest
            ),
            run_configuration_digest=_digest("ingestion-run-configuration"),
            activated_by="deployment-operator",
            activated_at="2026-08-27T12:00:00Z",
        ).with_digest()
        self.revocation = VerifierRevocationV2(
            approval_digest=self.approval.approval_digest,
            activation_digest=self.activation.activation_digest,
            reason="Test revocation retained as an authority-inert record.",
            revoked_by="security-owner",
            revoked_at="2026-08-27T13:00:00Z",
            effective_at="2026-08-27T13:00:00Z",
        ).with_digest()
        self.records = (
            self.profile,
            self.qualification,
            self.approval,
            self.activation,
            self.revocation,
        )

    def _resolve(self, resolver):
        return resolver.resolve_for_issuance(
            self.activation.activation_digest,
            minimum_assurance_tier=VerifierAssuranceTier.BASELINE,
            certification_scope_digest=self.approval.certification_scope_digest,
            operating_system=VerifierOperatingSystem.LINUX,
            architecture=self.profile.architecture,
            isolation_backend=self.profile.isolation_backend,
            deployment_configuration_digest=(
                self.qualification.deployment_configuration_digest
            ),
            environment_manifest_digest=(
                self.qualification.environment_manifest_digest
            ),
            run_configuration_digest=self.activation.run_configuration_digest,
        )

    def _assembly(
        self,
        records,
        *,
        trust_approval: bool,
        enable_activation: bool,
        trust_revocation: bool,
    ):
        store = make_authority_state_store_v2(
            approvals=(self.approval.approval_digest,) if trust_approval else (),
            enabled=(self.activation.activation_digest,)
            if enable_activation
            else (),
            ever_enabled=(self.activation.activation_digest,),
            revocations=(self.revocation.revocation_digest,)
            if trust_revocation
            else (),
            label=f"authority-ingestion:{self.id()}",
        )
        return assemble_verifier_authority_resolver_v2(
            records=records,
            deployment_reviews=(self.review,),
            authority_state_store=store,
        )

    def test_all_closed_record_types_round_trip_through_bytes_and_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for index, record in enumerate(self.records):
                payload = verifier_authority_record_v2_bytes(record)
                self.assertEqual(
                    parse_verifier_authority_record_v2(
                        payload, expected_type=type(record)
                    ),
                    record,
                )
                path = root / f"record-{index}.json"
                self.assertEqual(
                    write_verifier_authority_record_v2(path, record), path
                )
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
                self.assertEqual(
                    read_verifier_authority_record_v2(
                        path, expected_type=type(record)
                    ),
                    record,
                )
                with self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error, "already exists"
                ):
                    write_verifier_authority_record_v2(path, record)

        with self.assertRaisesRegex(
            VerificationAuthorityIngestionV2Error, "expected exact type"
        ):
            parse_verifier_authority_record_v2(
                verifier_authority_record_v2_bytes(self.profile),
                expected_type=VerifierApprovalV2,
            )

    def test_writer_uses_mode_0600_final_name_until_writer_closes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            target = root / "profile.json"
            payload = verifier_authority_record_v2_bytes(self.profile)
            real_open = os.open
            real_close = os.close
            real_write = os.write
            real_fchmod = os.fchmod
            writable_descriptor: int | None = None
            writable_closed = False
            observed_precommit_target = False

            def tracked_open(path, flags, mode=0o777, *, dir_fd=None):
                nonlocal writable_descriptor
                descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
                if path == target.name and flags & os.O_RDWR:
                    writable_descriptor = descriptor
                return descriptor

            def tracked_close(descriptor):
                nonlocal writable_closed
                if descriptor == writable_descriptor:
                    writable_closed = True
                return real_close(descriptor)

            def checked_write(descriptor, chunk):
                nonlocal observed_precommit_target
                if descriptor == writable_descriptor:
                    metadata = target.stat(follow_symlinks=False)
                    self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o600)
                    self.assertEqual(metadata.st_nlink, 1)
                    with self.assertRaises(VerificationAuthorityIngestionV2Error):
                        read_verifier_authority_record_v2(target)
                    observed_precommit_target = True
                return real_write(descriptor, chunk)

            def checked_fchmod(descriptor, mode):
                if mode == 0o400:
                    self.assertTrue(writable_closed)
                    self.assertNotEqual(descriptor, writable_descriptor)
                    self.assertEqual(
                        stat.S_IMODE(target.stat(follow_symlinks=False).st_mode),
                        0o600,
                    )
                return real_fchmod(descriptor, mode)

            with (
                mock.patch.object(ingestion.os, "open", side_effect=tracked_open),
                mock.patch.object(ingestion.os, "close", side_effect=tracked_close),
                mock.patch.object(ingestion.os, "write", side_effect=checked_write),
                mock.patch.object(
                    ingestion.os,
                    "fchmod",
                    side_effect=checked_fchmod,
                ),
            ):
                self.assertEqual(
                    write_verifier_authority_record_v2(target, self.profile),
                    target,
                )

            self.assertTrue(observed_precommit_target)
            self.assertTrue(writable_closed)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
            self.assertEqual(target.read_bytes(), payload)
            self.assertEqual(
                read_verifier_authority_record_v2(target),
                self.profile,
            )

    def test_writer_preserves_and_rejects_mode_0600_precommit_residue(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            target = root / "profile.json"
            payload = verifier_authority_record_v2_bytes(self.profile)
            real_sync = publication.durable_sync_v2
            sync_calls = 0

            def fail_first_sync(descriptor):
                nonlocal sync_calls
                sync_calls += 1
                if sync_calls == 1:
                    raise OSError("injected precommit sync failure")
                return real_sync(descriptor)

            with (
                mock.patch.object(
                    publication,
                    "durable_sync_v2",
                    side_effect=fail_first_sync,
                ),
                mock.patch.object(
                    publication.os,
                    "unlink",
                    side_effect=AssertionError("publication must never unlink"),
                ) as unlink,
                self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error,
                    "mode-0600 incomplete target was preserved",
                ),
            ):
                write_verifier_authority_record_v2(target, self.profile)

            unlink.assert_not_called()
            self.assertEqual(sync_calls, 1)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(target.read_bytes(), payload)
            with self.assertRaises(VerificationAuthorityIngestionV2Error):
                read_verifier_authority_record_v2(target)
            with self.assertRaisesRegex(
                VerificationAuthorityIngestionV2Error,
                "already exists",
            ):
                write_verifier_authority_record_v2(target, self.profile)

    def test_postcommit_failure_is_ambiguous_preserved_and_replayable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            target = root / "profile.json"
            payload = verifier_authority_record_v2_bytes(self.profile)
            real_fchmod = os.fchmod
            real_sync = publication.durable_sync_v2
            commit_started = False
            injected = False

            def tracked_fchmod(descriptor, mode):
                nonlocal commit_started
                result = real_fchmod(descriptor, mode)
                if mode == 0o400:
                    commit_started = True
                return result

            def fail_first_postcommit_sync(descriptor):
                nonlocal injected
                if commit_started and not injected:
                    injected = True
                    raise OSError("injected postcommit sync failure")
                return real_sync(descriptor)

            with (
                mock.patch.object(
                    publication.os,
                    "fchmod",
                    side_effect=tracked_fchmod,
                ),
                mock.patch.object(
                    publication,
                    "durable_sync_v2",
                    side_effect=fail_first_postcommit_sync,
                ),
                mock.patch.object(
                    publication.os,
                    "unlink",
                    side_effect=AssertionError("publication must never unlink"),
                ) as unlink,
                self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error,
                    "commit outcome is ambiguous",
                ),
            ):
                write_verifier_authority_record_v2(target, self.profile)

            unlink.assert_not_called()
            self.assertTrue(injected)
            committed = target.stat(follow_symlinks=False)
            self.assertEqual(stat.S_IMODE(committed.st_mode), 0o400)
            self.assertEqual(target.read_bytes(), payload)
            self.assertEqual(
                read_verifier_authority_record_v2(target),
                self.profile,
            )
            with self.assertRaisesRegex(
                VerificationAuthorityIngestionV2Error,
                "already exists",
            ):
                write_verifier_authority_record_v2(target, self.profile)
            replayed = target.stat(follow_symlinks=False)
            self.assertEqual(
                (replayed.st_dev, replayed.st_ino, target.read_bytes()),
                (committed.st_dev, committed.st_ino, payload),
            )

    def test_writer_close_failures_preserve_the_commit_gate(self) -> None:
        for phase in ("writable", "committed-reader"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                target = root / "profile.json"
                real_open = os.open
                real_close = os.close
                writable_descriptor: int | None = None
                reader_descriptor: int | None = None
                injected = False

                def tracked_open(path, flags, mode=0o777, *, dir_fd=None):
                    nonlocal writable_descriptor, reader_descriptor
                    descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
                    if path == target.name:
                        if flags & os.O_RDWR:
                            writable_descriptor = descriptor
                        else:
                            reader_descriptor = descriptor
                    return descriptor

                def close_then_raise(descriptor):
                    nonlocal injected
                    selected = (
                        phase == "writable"
                        and descriptor == writable_descriptor
                    ) or (
                        phase == "committed-reader"
                        and descriptor == reader_descriptor
                    )
                    if selected and not injected:
                        injected = True
                        real_close(descriptor)
                        raise OSError(f"injected {phase} close failure")
                    return real_close(descriptor)

                with (
                    mock.patch.object(
                        ingestion.os,
                        "open",
                        side_effect=tracked_open,
                    ),
                    mock.patch.object(
                        ingestion.os,
                        "close",
                        side_effect=close_then_raise,
                    ),
                    self.assertRaises(VerificationAuthorityIngestionV2Error),
                ):
                    write_verifier_authority_record_v2(target, self.profile)

                self.assertTrue(injected)
                expected_mode = 0o600 if phase == "writable" else 0o400
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), expected_mode)
                if phase == "writable":
                    with self.assertRaises(
                        VerificationAuthorityIngestionV2Error
                    ):
                        read_verifier_authority_record_v2(target)
                else:
                    self.assertEqual(
                        read_verifier_authority_record_v2(target),
                        self.profile,
                    )

    def test_writer_never_overwrites_or_deletes_an_existing_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            target = root / "profile.json"
            foreign = b"foreign-authority-record"
            target.write_bytes(foreign)
            target.chmod(0o400)
            before = target.stat(follow_symlinks=False)

            with (
                mock.patch.object(
                    publication.os,
                    "unlink",
                    side_effect=AssertionError("publication must never unlink"),
                ) as unlink,
                self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error,
                    "already exists",
                ),
            ):
                write_verifier_authority_record_v2(target, self.profile)

            unlink.assert_not_called()
            after = target.stat(follow_symlinks=False)
            self.assertEqual(
                (after.st_dev, after.st_ino, target.read_bytes()),
                (before.st_dev, before.st_ino, foreign),
            )

    def test_parent_substitution_preserves_residue_in_pinned_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            container = Path(temporary).resolve()
            parent = container / "authority"
            parent.mkdir(mode=0o700)
            displaced = container / "displaced-authority"
            target = parent / "profile.json"
            real_require_parent_stable = ingestion._require_parent_stable
            checks = 0

            def swap_after_initial_check(*args, **kwargs):
                nonlocal checks
                real_require_parent_stable(*args, **kwargs)
                checks += 1
                if checks == 1:
                    parent.rename(displaced)
                    parent.mkdir(mode=0o700)

            with (
                mock.patch.object(
                    ingestion,
                    "_require_parent_stable",
                    side_effect=swap_after_initial_check,
                ),
                mock.patch.object(
                    publication.os,
                    "unlink",
                    side_effect=AssertionError("publication must never unlink"),
                ) as unlink,
                self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error,
                    "mode-0600 incomplete target was preserved",
                ),
            ):
                write_verifier_authority_record_v2(target, self.profile)

            unlink.assert_not_called()
            self.assertGreaterEqual(checks, 1)
            self.assertFalse(target.exists())
            residue = displaced / target.name
            self.assertTrue(residue.is_file())
            self.assertEqual(stat.S_IMODE(residue.stat().st_mode), 0o600)
            with self.assertRaises(VerificationAuthorityIngestionV2Error):
                read_verifier_authority_record_v2(residue)

    def test_writer_normalizes_a_restrictive_umask(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "profile.json"
            previous_umask = os.umask(0o777)
            try:
                self.assertEqual(
                    write_verifier_authority_record_v2(target, self.profile),
                    target,
                )
            finally:
                os.umask(previous_umask)

            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
            self.assertEqual(
                read_verifier_authority_record_v2(target),
                self.profile,
            )

    def test_reader_cleanup_failure_does_not_mask_custody_error(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary).resolve() / "incomplete-profile.json"
            write_verifier_authority_record_v2(target, self.profile)
            real_close = os.close

            def close_then_report(descriptor: int) -> None:
                real_close(descriptor)
                raise OSError("injected read-only close failure")

            with mock.patch.object(
                ingestion.os,
                "close",
                side_effect=close_then_report,
            ):
                self.assertEqual(
                    read_verifier_authority_record_v2(target),
                    self.profile,
                )

            target.chmod(0o600)
            with mock.patch.object(
                ingestion.os,
                "close",
                side_effect=close_then_report,
            ), self.assertRaisesRegex(
                VerificationAuthorityIngestionV2Error,
                "trusted-owner 0400 regular inode",
            ):
                read_verifier_authority_record_v2(target)

    def test_parser_rejects_noncanonical_ambiguous_and_resource_abuse(self) -> None:
        payload = verifier_authority_record_v2_bytes(self.profile)
        duplicate = (
            b'{"record_type":"proofgraph.verifier-profile/2",'
            + payload.removeprefix(b"{")
        )
        attacks = (
            duplicate,
            b" " + payload,
            payload + b"\n",
            b"[" * 15 + b"0" + b"]" * 15,
            payload.replace(
                b'"profile_version":1',
                b'"profile_version":999999999999999999999999999999999999',
            ),
            payload.replace(b'"profile_version":1', b'"profile_version":1.0'),
            b'{"record_type":["proofgraph.verifier-profile/2"]}',
            b'{"record_type":"proofgraph.unsupported/2"}',
            b"x" * (MAX_VERIFIER_AUTHORITY_RECORD_V2_BYTES + 1),
        )
        for attack in attacks:
            with self.subTest(attack=attack[:80]):
                with self.assertRaises(VerificationAuthorityIngestionV2Error):
                    parse_verifier_authority_record_v2(attack)

        with self.assertRaises(VerificationAuthorityIngestionV2Error):
            parse_verifier_authority_record_v2(bytearray(payload))  # type: ignore[arg-type]
        with self.assertRaises(VerificationAuthorityIngestionV2Error):
            parse_verifier_authority_record_v2(
                payload, expected_type=str  # type: ignore[arg-type]
            )

    def test_parser_rejects_tampered_or_malformed_self_digest(self) -> None:
        decoded = json.loads(verifier_authority_record_v2_bytes(self.profile))
        decoded["profile_id"] = "substituted-profile"
        with self.assertRaisesRegex(
            VerificationAuthorityIngestionV2Error, "invalid self-digest"
        ):
            parse_verifier_authority_record_v2(canonical_json_bytes(decoded))

        decoded["profile_digest"] = "sha256:" + "A" * 64
        with self.assertRaisesRegex(
            VerificationAuthorityIngestionV2Error, "invalid self-digest"
        ):
            parse_verifier_authority_record_v2(canonical_json_bytes(decoded))

        mutated = replace(self.profile, profile_id="post-construction-mutation")
        with self.assertRaises(VerificationAuthorityIngestionV2Error):
            verifier_authority_record_v2_bytes(mutated)

    def test_safe_file_boundary_rejects_links_permissions_and_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            original = root / "profile.json"
            write_verifier_authority_record_v2(original, self.profile)

            symlink = root / "profile-link.json"
            symlink.symlink_to(original)
            with self.assertRaises(VerificationAuthorityIngestionV2Error):
                read_verifier_authority_record_v2(symlink)

            os.chmod(original, 0o600)
            with self.assertRaises(VerificationAuthorityIngestionV2Error):
                read_verifier_authority_record_v2(original)
            os.chmod(original, 0o400)

            hardlink = root / "profile-hardlink.json"
            os.link(original, hardlink)
            with self.assertRaises(VerificationAuthorityIngestionV2Error):
                read_verifier_authority_record_v2(original)
            hardlink.unlink()

            actual_parent = root / "actual"
            actual_parent.mkdir(mode=0o700)
            actual = actual_parent / "approval.json"
            write_verifier_authority_record_v2(actual, self.approval)
            alias_parent = root / "alias"
            alias_parent.symlink_to(actual_parent, target_is_directory=True)
            with self.assertRaisesRegex(
                VerificationAuthorityIngestionV2Error, "symbolic link"
            ):
                read_verifier_authority_record_v2(alias_parent / actual.name)

            unsafe_parent = root / "unsafe"
            unsafe_parent.mkdir(mode=0o700)
            os.chmod(unsafe_parent, 0o777)
            try:
                with self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error, "shared-writable"
                ):
                    write_verifier_authority_record_v2(
                        unsafe_parent / "activation.json", self.activation
                    )
            finally:
                os.chmod(unsafe_parent, 0o700)

            replacement = root / "replacement.json"
            write_verifier_authority_record_v2(replacement, self.profile)
            moved = root / "moved-original.json"
            original_parser = ingestion.parse_verifier_authority_record_v2

            def substitute(payload: bytes, *, expected_type=None):
                original.rename(moved)
                replacement.rename(original)
                return original_parser(payload, expected_type=expected_type)

            with mock.patch.object(
                ingestion,
                "parse_verifier_authority_record_v2",
                side_effect=substitute,
            ):
                with self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error, "path changed"
                ):
                    read_verifier_authority_record_v2(original)

    def test_loaded_files_never_self_approve_enable_or_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            loaded = []
            for index, record in enumerate(self.records):
                path = root / f"authority-{index}.json"
                write_verifier_authority_record_v2(path, record)
                loaded.append(read_verifier_authority_record_v2(path))

        with self.assertRaisesRegex(VerifierAuthorityError, "complete authority state"):
            self._resolve(
                self._assembly(
                    loaded,
                    trust_approval=True,
                    enable_activation=False,
                    trust_revocation=False,
                )
            )
        with self.assertRaisesRegex(VerifierAuthorityError, "complete authority state"):
            self._resolve(
                self._assembly(
                    loaded,
                    trust_approval=False,
                    enable_activation=True,
                    trust_revocation=False,
                )
            )

        # File presence does not trust the retained revocation either.
        active = self._resolve(
            self._assembly(
                loaded,
                trust_approval=True,
                enable_activation=True,
                trust_revocation=False,
            )
        )
        self.assertEqual(active.activation, self.activation)

        with self.assertRaisesRegex(VerifierAuthorityError, "explicitly revoked"):
            self._resolve(
                self._assembly(
                    loaded,
                    trust_approval=True,
                    enable_activation=True,
                    trust_revocation=True,
                )
            )

    def test_trusted_revocation_deletion_fails_closed_on_reassembly(self) -> None:
        retained_without_revocation = tuple(
            record for record in self.records if record is not self.revocation
        )
        with self.assertRaisesRegex(
            VerifierAuthorityError, "trusted revocation record is unavailable"
        ):
            self._assembly(
                retained_without_revocation,
                trust_approval=True,
                enable_activation=True,
                trust_revocation=True,
            )

    def test_resolver_assembly_requires_exact_deployment_reviews_and_trust_inputs(self) -> None:
        store = make_authority_state_store_v2(
            approvals=(),
            enabled=(),
            label=f"assembly-inputs:{self.id()}",
        )
        with self.assertRaises(VerifierAuthorityError):
            assemble_verifier_authority_resolver_v2(
                records=self.records,
                deployment_reviews=(object(),),  # type: ignore[arg-type]
                authority_state_store=store,
            )
        with self.assertRaises(TypeError):
            assemble_verifier_authority_resolver_v2(  # type: ignore[call-arg]
                records=self.records,
                deployment_reviews=(self.review,),
            )
        with self.assertRaisesRegex(
            VerificationAuthorityIngestionV2Error, "authenticated store"
        ):
            assemble_verifier_authority_resolver_v2(
                records=self.records,
                deployment_reviews=(self.review,),
                authority_state_store=object(),  # type: ignore[arg-type]
            )
        with self.assertRaises(TypeError):
            assemble_verifier_authority_resolver_v2(
                records=self.records,
                deployment_reviews=(self.review,),
                authority_state_store=store,
                trusted_approval_digests=(),  # type: ignore[call-arg]
            )

    def test_resolver_assembly_bounds_every_independent_input(self) -> None:
        store = make_authority_state_store_v2(
            approvals=(),
            enabled=(),
            label=f"assembly-bounds:{self.id()}",
        )
        with self.assertRaisesRegex(
            VerificationAuthorityIngestionV2Error, "records exceeds"
        ):
            assemble_verifier_authority_resolver_v2(
                records=itertools.repeat(
                    self.profile,
                    MAX_VERIFIER_AUTHORITY_RECORD_SET_V2_RECORDS + 1,
                ),
                deployment_reviews=(),
                authority_state_store=store,
            )

        with self.assertRaisesRegex(
            VerificationAuthorityIngestionV2Error, "deployment_reviews exceeds"
        ):
            assemble_verifier_authority_resolver_v2(
                records=(),
                deployment_reviews=itertools.repeat(
                    self.review,
                    MAX_VERIFIER_AUTHORITY_DEPLOYMENT_REVIEWS_V2 + 1,
                ),
                authority_state_store=store,
            )

        for field in ("records", "deployment_reviews"):
            with self.subTest(text_field=field):
                arguments = {
                    "records": (),
                    "deployment_reviews": (),
                    "authority_state_store": store,
                }
                arguments[field] = "not-an-iterable-of-records"
                with self.assertRaisesRegex(
                    VerificationAuthorityIngestionV2Error, "not text or bytes"
                ):
                    assemble_verifier_authority_resolver_v2(**arguments)


if __name__ == "__main__":
    unittest.main()
