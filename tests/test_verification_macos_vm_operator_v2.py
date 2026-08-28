from __future__ import annotations

from contextlib import ExitStack
from dataclasses import replace
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.verification_deployment_v2 import verifier_candidate_v2_bytes
from proofgraph.verification_operational_qualification_v2 import (
    export_operational_qualification_corpus_input_archive_v2,
)
from proofgraph.verification_qualification_archive_v2 import (
    MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
)
import proofgraph.verification_macos_vm_operator_v2 as operator_v2
import proofgraph.verification_macos_vm_operator_cli_v2 as operator_cli_v2
import proofgraph._verification_mode_gated_publication_v2 as publication_v2
from proofgraph.verification_macos_vm_operator_v2 import (
    MacHostedLinuxVMQualificationRequestV2,
    MacOSVMQualificationOperatorV2Error,
    create_macos_vm_qualification_request_v2,
    macos_vm_qualification_operator_v2_implementation_digest,
    parse_macos_vm_qualification_request_v2,
    read_macos_vm_qualification_request_v2,
    run_macos_vm_qualification_v2,
    verify_macos_vm_qualification_output_v2,
    write_macos_vm_qualification_request_v2,
)
from tests import test_verification_deployment_v2 as deployment_tests


class MacHostedLinuxVMQualificationOperatorV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixture = deployment_tests.MacHostedLinuxVMCandidateTests(
            methodName="runTest"
        )
        fixture.setUp()
        cls.addClassCleanup(fixture.doCleanups)
        cls.candidate = fixture.compose()
        cls.corpus_archive = (
            export_operational_qualification_corpus_input_archive_v2(
                fixture.operational_corpus_bundle
            )
        )
        cls.corpus_bundle = fixture.operational_corpus_bundle

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.root.chmod(0o700)
        self.candidate_path = self.root / "candidate-source.json"
        self.corpus_path = self.root / "corpus-source.json"
        self.build_path = self.root / "build-source.json"
        self.publication = self.root / "publication"
        self.build_review = SimpleNamespace(
            bundle_digest=self.candidate.build_review_bundle_digest,
            image_manifest_digest=self.candidate.image_manifest.manifest_digest,
        )
        self.request = MacHostedLinuxVMQualificationRequestV2(
            profile_id=self.candidate.profile.profile_id,
            profile_version=self.candidate.profile.profile_version,
            operator_implementation_digest=(
                macos_vm_qualification_operator_v2_implementation_digest()
            ),
            expected_candidate_digest=self.candidate.candidate_digest,
            candidate_path=self.candidate_path.as_posix(),
            operational_corpus_input_archive_path=self.corpus_path.as_posix(),
            operational_corpus_input_archive_digest=(
                self.corpus_archive.archive_digest
            ),
            operational_corpus_digest=self.corpus_archive.corpus_digest,
            build_review_bundle_path=self.build_path.as_posix(),
            build_review_bundle_digest=self.build_review.bundle_digest,
            image_manifest_digest=self.candidate.image_manifest.manifest_digest,
            host_configuration_digest=self.candidate.host_configuration_digest,
            host_artifacts=operator_v2._host_artifacts(self.candidate),
            temporary_parent=(
                self.candidate.host_configuration["temporary_parent"]["path"]
            ),
            publication_directory=self.publication.as_posix(),
        ).with_digest()
        self.candidate_payload = verifier_candidate_v2_bytes(self.candidate)
        self.build_payload = b"exact-build-review-fixture"
        self.archive_payload = b"exact-live-mac-vm-qualification-fixture"
        self.qualification_archive = QualificationBundleArchiveV2(
            archive_bytes=self.archive_payload,
            archive_digest=sha256_digest(self.archive_payload),
            manifest_digest=sha256_digest(b"qualification-manifest"),
            bundle_kind=MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
            size_bytes=len(self.archive_payload),
        )
        self.report = SimpleNamespace(
            report_digest=sha256_digest(b"qualification-report"),
            lifecycle_report_digest=sha256_digest(b"live-lifecycle-report"),
        )
        self.prepared = operator_v2._PreparedMacVMQualification(
            request=self.request,
            request_payload=self.request.to_bytes(),
            candidate_payload=self.candidate_payload,
            candidate=self.candidate,
            corpus_payload=self.corpus_archive.archive_bytes,
            corpus_archive=self.corpus_archive,
            corpus_bundle=self.corpus_bundle,
            build_review_payload=self.build_payload,
            build_review=self.build_review,
            adapter=object(),
        )

    def _run_patches(self):
        source_values = (
            self.candidate_payload,
            self.candidate,
            self.corpus_archive.archive_bytes,
            self.corpus_archive,
            self.corpus_bundle,
            self.build_payload,
            self.build_review,
        )
        return (
            mock.patch.object(operator_v2, "_prepare", return_value=self.prepared),
            mock.patch.object(
                operator_v2,
                "run_and_export_mac_hosted_linux_vm_qualification_evidence_v2",
                return_value=self.qualification_archive,
            ),
            mock.patch.object(
                operator_v2, "_read_source_inputs", return_value=source_values
            ),
            mock.patch.object(
                operator_v2,
                "_recapture_candidate",
                return_value=(self.candidate, object()),
            ),
            mock.patch.object(
                operator_v2, "_parse_build_review", return_value=self.build_review
            ),
            mock.patch.object(
                operator_v2,
                "_replay_qualification",
                return_value=(self.qualification_archive, self.report),
            ),
        )

    def _enter_run_patches(self, stack: ExitStack) -> tuple[mock.Mock, ...]:
        return tuple(stack.enter_context(patcher) for patcher in self._run_patches())

    def _add_darwin_acl(self, path: Path, entry: str) -> None:
        subprocess.run(
            ["/bin/chmod", "+a", entry, path.as_posix()],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(
            subprocess.run,
            ["/bin/chmod", "-RN", path.as_posix()],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def test_request_round_trip_and_private_custody(self) -> None:
        request_path = self.root / "request.json"
        write_macos_vm_qualification_request_v2(request_path, self.request)

        self.assertEqual(read_macos_vm_qualification_request_v2(request_path), self.request)
        self.assertEqual(
            parse_macos_vm_qualification_request_v2(self.request.to_bytes()),
            self.request,
        )
        self.assertEqual(os.stat(request_path).st_mode & 0o777, 0o400)
        self.assertEqual(os.stat(request_path).st_nlink, 1)
        self.assertTrue(self.request.external_host_signing_and_closure_review_required)
        self.assertEqual(self.request.authority_effect, "none")
        self.assertFalse(self.request.deployment_review_created)

    def test_request_rejects_publication_that_contains_a_source(self) -> None:
        with self.assertRaisesRegex(
            Exception,
            "disjoint from every persisted source",
        ):
            replace(
                self.request,
                request_digest="",
                publication_directory=self.root.as_posix(),
            )

    def test_create_request_binds_only_exact_parsed_inputs(self) -> None:
        with (
            mock.patch.object(
                operator_v2,
                "_read_source_inputs",
                return_value=(
                    self.candidate_payload,
                    self.candidate,
                    self.corpus_archive.archive_bytes,
                    self.corpus_archive,
                    self.corpus_bundle,
                    self.build_payload,
                    self.build_review,
                ),
            ),
        ):
            request = create_macos_vm_qualification_request_v2(
                candidate_path=self.candidate_path,
                operational_corpus_input_archive_path=self.corpus_path,
                build_review_bundle_path=self.build_path,
                publication_directory=self.publication,
            )

        self.assertEqual(request.expected_candidate_digest, self.candidate.candidate_digest)
        self.assertEqual(request.host_artifacts, operator_v2._host_artifacts(self.candidate))
        self.assertEqual(request.build_review_bundle_digest, self.build_review.bundle_digest)
        self.assertEqual(request.operational_corpus_digest, self.corpus_archive.corpus_digest)

    def test_installed_cli_surface_routes_exact_commands_without_abbreviation(
        self,
    ) -> None:
        request_output = self.root / "request-output.json"
        stdout = SimpleNamespace(buffer=io.BytesIO())
        with (
            mock.patch.object(
                operator_cli_v2,
                "create_macos_vm_qualification_request_v2",
                return_value=self.request,
            ) as create,
            mock.patch.object(
                operator_cli_v2,
                "write_macos_vm_qualification_request_v2",
            ) as write,
            mock.patch.object(operator_cli_v2.sys, "stdout", stdout),
        ):
            code = operator_cli_v2.main(
                [
                    "create-request",
                    "--candidate",
                    self.candidate_path.as_posix(),
                    "--corpus-input-archive",
                    self.corpus_path.as_posix(),
                    "--build-review-bundle",
                    self.build_path.as_posix(),
                    "--publication-directory",
                    self.publication.as_posix(),
                    "--request-output",
                    request_output.as_posix(),
                ]
            )
        self.assertEqual(code, 0)
        create.assert_called_once_with(
            candidate_path=self.candidate_path,
            operational_corpus_input_archive_path=self.corpus_path,
            build_review_bundle_path=self.build_path,
            publication_directory=self.publication,
        )
        write.assert_called_once_with(request_output, self.request)
        self.assertEqual(
            stdout.buffer.getvalue(),
            canonical_json_bytes(self.request.to_dict()) + b"\n",
        )

        with (
            mock.patch.object(operator_cli_v2.sys, "stderr", io.StringIO()),
            self.assertRaises(SystemExit),
        ):
            operator_cli_v2._parser().parse_args(
                [
                    "create-request",
                    "--candidate",
                    self.candidate_path.as_posix(),
                    "--corpus-input-archive",
                    self.corpus_path.as_posix(),
                    "--build-review-bundle",
                    self.build_path.as_posix(),
                    "--publication-dir",
                    self.publication.as_posix(),
                    "--request-output",
                    request_output.as_posix(),
                ]
            )

    def test_live_run_publishes_manifest_last_and_replays_independently(self) -> None:
        order: list[str] = []
        real_write = operator_v2._write_publication_member
        real_publish = operator_v2._publish_completion_member

        def observe_write(publication, name, payload, *, label):
            order.append(name)
            return real_write(publication, name, payload, label=label)

        def observe_publish(
            publication,
            payload,
            *,
            publication_state=None,
            precommit_check=None,
        ):
            order.append("manifest.json")
            return real_publish(
                publication,
                payload,
                publication_state=publication_state,
                precommit_check=precommit_check,
            )

        with ExitStack() as stack:
            entered_patches = self._enter_run_patches(stack)
            stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "_write_publication_member",
                    side_effect=observe_write,
                )
            )
            stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "_publish_completion_member",
                    side_effect=observe_publish,
                )
            )
            manifest = run_macos_vm_qualification_v2(self.request)
            independently_replayed = verify_macos_vm_qualification_output_v2(
                self.publication
            )

        self.assertEqual(independently_replayed, manifest)
        self.assertEqual(entered_patches[2].call_count, 2)
        self.assertEqual(entered_patches[3].call_count, 2)
        self.assertEqual(order[-1], "manifest.json")
        self.assertEqual(
            set(path.name for path in self.publication.iterdir()),
            {
                "request.json",
                "candidate.json",
                "operational-corpus-input-v2.json",
                "build-review.json",
                "qualification.tar",
                "manifest.json",
            },
        )
        self.assertTrue(manifest.producer_assertion_only)
        self.assertTrue(
            manifest.external_host_signing_and_closure_review_required
        )
        self.assertEqual(manifest.lifecycle_report_digest, self.report.lifecycle_report_digest)
        self.assertEqual(manifest.authority_effect, "none")
        self.assertFalse(manifest.qualification_created)
        self.assertFalse(manifest.deployment_review_created)
        for member in self.publication.iterdir():
            self.assertEqual(member.stat().st_mode & 0o777, 0o400)
            self.assertEqual(member.stat().st_nlink, 1)

    def test_live_failure_never_publishes_a_completion_manifest(self) -> None:
        with ExitStack() as stack:
            self._enter_run_patches(stack)
            stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "run_and_export_mac_hosted_linux_vm_qualification_evidence_v2",
                    side_effect=RuntimeError("VM did not boot"),
                )
            )
            with self.assertRaisesRegex(RuntimeError, "VM did not boot"):
                run_macos_vm_qualification_v2(self.request)

        self.assertTrue(self.publication.is_dir())
        self.assertFalse((self.publication / "manifest.json").exists())

    def test_post_commit_revalidation_failure_preserves_replayable_manifest(
        self,
    ) -> None:
        real_stability_check = operator_v2._require_snapshot_stable
        with ExitStack() as stack:
            self._enter_run_patches(stack)
            stability_check = stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "_require_snapshot_stable",
                    side_effect=(None, RuntimeError("publication drift")),
                )
            )
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "failed after its completion commit",
            ) as raised:
                run_macos_vm_qualification_v2(self.request)
            self.assertIsInstance(raised.exception.__cause__, RuntimeError)
            stability_check.side_effect = real_stability_check
            independently_replayed = verify_macos_vm_qualification_output_v2(
                self.publication
            )

        manifest = self.publication / "manifest.json"
        self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o400)
        self.assertEqual(
            independently_replayed.output_manifest_digest,
            operator_v2.parse_macos_vm_qualification_output_manifest_v2(
                manifest.read_bytes()
            ).output_manifest_digest,
        )

    def test_call_return_interrupt_preserves_the_committed_manifest(self) -> None:
        real_publish = operator_v2._publish_completion_member

        def publish_then_interrupt(
            publication,
            payload,
            *,
            publication_state=None,
            precommit_check=None,
        ):
            real_publish(
                publication,
                payload,
                publication_state=publication_state,
                precommit_check=precommit_check,
            )
            raise KeyboardInterrupt("injected call-return interruption")

        with ExitStack() as stack:
            self._enter_run_patches(stack)
            stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "_publish_completion_member",
                    side_effect=publish_then_interrupt,
                )
            )
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "failed after its completion commit",
            ) as raised:
                run_macos_vm_qualification_v2(self.request)
            self.assertIsInstance(raised.exception.__cause__, KeyboardInterrupt)
            independently_replayed = verify_macos_vm_qualification_output_v2(
                self.publication
            )

        manifest = self.publication / "manifest.json"
        self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o400)
        self.assertEqual(manifest.read_bytes(), independently_replayed.to_bytes())

    def test_precommit_failure_preserves_a_rejected_mode_0600_residue(
        self,
    ) -> None:
        publication = operator_v2._create_publication(self.publication)
        self.addCleanup(operator_v2._close_publication, publication)
        observed_precommit = False

        def reject_precommit() -> None:
            nonlocal observed_precommit
            observed_precommit = True
            manifest = self.publication / "manifest.json"
            self.assertEqual(manifest.read_bytes(), b"manifest")
            self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o600)
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "mode-0400",
            ):
                operator_v2._read_publication_member(
                    publication,
                    "manifest.json",
                )
            raise RuntimeError("injected precommit rejection")

        with self.assertRaisesRegex(
            MacOSVMQualificationOperatorV2Error,
            "mode-0600 incomplete manifest was preserved",
        ):
            operator_v2._publish_completion_member(
                publication,
                b"manifest",
                precommit_check=reject_precommit,
            )

        manifest = self.publication / "manifest.json"
        self.assertTrue(observed_precommit)
        self.assertEqual(manifest.read_bytes(), b"manifest")
        self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o600)
        self.assertEqual(manifest.stat().st_nlink, 1)

    def test_completion_closes_writable_fd_before_mode_0400_commit(self) -> None:
        publication = operator_v2._create_publication(self.publication)
        self.addCleanup(operator_v2._close_publication, publication)
        real_open = os.open
        real_close = os.close
        real_fchmod = os.fchmod
        writable_descriptor: int | None = None
        closed: set[int] = set()

        def tracked_open(path, flags, *args, **kwargs):
            nonlocal writable_descriptor
            descriptor = real_open(path, flags, *args, **kwargs)
            if path == "manifest.json" and flags & os.O_RDWR:
                writable_descriptor = descriptor
            return descriptor

        def tracked_close(descriptor):
            closed.add(descriptor)
            return real_close(descriptor)

        def checked_fchmod(descriptor, mode):
            if mode == 0o400:
                self.assertIsNotNone(writable_descriptor)
                self.assertIn(writable_descriptor, closed)
                self.assertNotEqual(descriptor, writable_descriptor)
            return real_fchmod(descriptor, mode)

        with (
            mock.patch.object(publication_v2.os, "open", side_effect=tracked_open),
            mock.patch.object(publication_v2.os, "close", side_effect=tracked_close),
            mock.patch.object(
                publication_v2.os,
                "fchmod",
                side_effect=checked_fchmod,
            ),
        ):
            operator_v2._publish_completion_member(publication, b"manifest")

        manifest = self.publication / "manifest.json"
        self.assertEqual(manifest.read_bytes(), b"manifest")
        self.assertEqual(manifest.stat().st_mode & 0o777, 0o400)
        self.assertEqual(manifest.stat().st_nlink, 1)

    def test_post_commit_sync_failure_is_ambiguous_and_non_destructive(
        self,
    ) -> None:
        publication = operator_v2._create_publication(self.publication)
        self.addCleanup(operator_v2._close_publication, publication)
        real_sync = publication_v2.durable_sync_v2
        injected = False

        def fail_after_commit(descriptor: int) -> None:
            nonlocal injected
            metadata = os.fstat(descriptor)
            if (
                not injected
                and stat.S_ISREG(metadata.st_mode)
                and stat.S_IMODE(metadata.st_mode) == 0o400
            ):
                injected = True
                raise OSError("injected post-commit sync failure")
            real_sync(descriptor)

        with mock.patch.object(
            publication_v2,
            "durable_sync_v2",
            side_effect=fail_after_commit,
        ):
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "commit outcome is ambiguous",
            ):
                operator_v2._publish_completion_member(
                    publication,
                    b"manifest",
                )

        payload, _identity = operator_v2._read_publication_member(
            publication,
            "manifest.json",
        )
        self.assertTrue(injected)
        self.assertEqual(payload, b"manifest")
        self.assertEqual(
            stat.S_IMODE((self.publication / "manifest.json").stat().st_mode),
            0o400,
        )

    def test_existing_completion_target_is_never_overwritten_or_deleted(self) -> None:
        publication = operator_v2._create_publication(self.publication)
        self.addCleanup(operator_v2._close_publication, publication)
        manifest = self.publication / "manifest.json"
        manifest.write_bytes(b"pre-existing manifest")
        manifest.chmod(0o400)
        before = manifest.stat()

        with self.assertRaisesRegex(
            MacOSVMQualificationOperatorV2Error,
            "target already exists",
        ):
            operator_v2._publish_completion_member(publication, b"replacement")

        after = manifest.stat()
        self.assertEqual(manifest.read_bytes(), b"pre-existing manifest")
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o400)

    def test_success_is_not_reversed_by_read_only_descriptor_close_error(self) -> None:
        real_close_publication = operator_v2._close_publication

        def close_then_report_cleanup_error(publication):
            real_close_publication(publication)
            return OSError("injected read-only close error")

        with ExitStack() as stack:
            self._enter_run_patches(stack)
            stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "_close_publication",
                    side_effect=close_then_report_cleanup_error,
                )
            )
            manifest = run_macos_vm_qualification_v2(self.request)

        self.assertEqual(
            (self.publication / "manifest.json").read_bytes(),
            manifest.to_bytes(),
        )

    def test_outer_publication_close_interrupt_preserves_committed_manifest(
        self,
    ) -> None:
        real_close_publication = operator_v2._close_publication
        injected = False

        def close_then_interrupt(publication):
            nonlocal injected
            result = real_close_publication(publication)
            injected = True
            raise KeyboardInterrupt("injected outer close interruption")

        with ExitStack() as stack:
            self._enter_run_patches(stack)
            close_publication = stack.enter_context(
                mock.patch.object(
                    operator_v2,
                    "_close_publication",
                    side_effect=close_then_interrupt,
                )
            )
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "failed after its completion commit",
            ) as raised:
                run_macos_vm_qualification_v2(self.request)
            self.assertIsInstance(raised.exception.__cause__, KeyboardInterrupt)
            close_publication.side_effect = real_close_publication
            independently_replayed = verify_macos_vm_qualification_output_v2(
                self.publication
            )

        self.assertTrue(injected)
        manifest = self.publication / "manifest.json"
        self.assertEqual(stat.S_IMODE(manifest.stat().st_mode), 0o400)
        self.assertEqual(manifest.read_bytes(), independently_replayed.to_bytes())

    def test_preflight_rejects_an_existing_publication_target(self) -> None:
        self.publication.mkdir(mode=0o700)

        with self.assertRaisesRegex(
            MacOSVMQualificationOperatorV2Error,
            "publication already exists",
        ):
            operator_v2.preflight_macos_vm_qualification_v2(self.request)

    def test_preflight_rechecks_operator_implementation_at_return(self) -> None:
        with (
            mock.patch.object(operator_v2, "_prepare", return_value=self.prepared),
            mock.patch.object(
                operator_v2,
                "macos_vm_qualification_operator_v2_implementation_digest",
                return_value=sha256_digest(b"changed-operator"),
            ),
        ):
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "changed during preflight",
            ):
                operator_v2.preflight_macos_vm_qualification_v2(self.request)

    def test_preflight_rechecks_publication_absence_at_return(self) -> None:
        def create_target_during_preflight(_request):
            self.publication.mkdir(mode=0o700)
            return self.prepared

        with (
            mock.patch.object(
                operator_v2,
                "_prepare",
                side_effect=create_target_during_preflight,
            ),
            self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "publication already exists",
            ),
        ):
            operator_v2.preflight_macos_vm_qualification_v2(self.request)

    def test_independent_replay_rechecks_request_candidate_fields(self) -> None:
        with ExitStack() as stack:
            self._enter_run_patches(stack)
            run_macos_vm_qualification_v2(self.request)

        changed = (
            ("profile_id", "different-profile"),
            ("profile_version", self.request.profile_version + 1),
            ("temporary_parent", "/different-private-tmp"),
        )
        for field, value in changed:
            with self.subTest(field=field):
                retained_request = replace(self.request, **{field: value})
                with (
                    mock.patch.object(
                        operator_v2,
                        "parse_macos_vm_qualification_request_v2",
                        return_value=retained_request,
                    ),
                    mock.patch.object(
                        operator_v2,
                        "_parse_build_review",
                        return_value=self.build_review,
                    ),
                    mock.patch.object(
                        operator_v2,
                        "_replay_qualification",
                        return_value=(self.qualification_archive, self.report),
                    ),
                ):
                    with self.assertRaisesRegex(
                        MacOSVMQualificationOperatorV2Error,
                        f"retained request {field}",
                    ):
                        verify_macos_vm_qualification_output_v2(
                            self.publication
                        )

    def test_private_reviewer_copy_replays_with_original_path_as_provenance(
        self,
    ) -> None:
        with ExitStack() as stack:
            self._enter_run_patches(stack)
            run_macos_vm_qualification_v2(self.request)
        relocated = self.root / "relocated-publication"
        shutil.copytree(self.publication, relocated)

        with (
            mock.patch.object(
                operator_v2,
                "_parse_build_review",
                return_value=self.build_review,
            ),
            mock.patch.object(
                operator_v2,
                "_replay_qualification",
                return_value=(self.qualification_archive, self.report),
            ),
        ):
            manifest = verify_macos_vm_qualification_output_v2(relocated)

        self.assertEqual(manifest.request_digest, self.request.request_digest)
        self.assertEqual(
            self.request.publication_directory,
            self.publication.as_posix(),
        )

    def test_opened_member_fd_must_retain_full_safe_metadata(self) -> None:
        with ExitStack() as stack:
            self._enter_run_patches(stack)
            run_macos_vm_qualification_v2(self.request)
        real_fstat = os.fstat
        changed = False

        def unsafe_opened_metadata(descriptor):
            nonlocal changed
            observed = real_fstat(descriptor)
            if not changed and os.path.isfile(f"/dev/fd/{descriptor}"):
                changed = True
                values = list(observed)
                values[0] = (values[0] & ~0o777) | 0o600
                return os.stat_result(values)
            return observed

        with mock.patch.object(
            operator_v2.os,
            "fstat",
            side_effect=unsafe_opened_metadata,
        ):
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "mode-0400",
            ):
                verify_macos_vm_qualification_output_v2(self.publication)
        self.assertTrue(changed)

    def test_opened_source_fd_must_retain_full_safe_metadata(self) -> None:
        request_path = self.root / "request.json"
        write_macos_vm_qualification_request_v2(request_path, self.request)
        real_fstat = os.fstat
        changed = False

        def unsafe_opened_metadata(descriptor):
            nonlocal changed
            observed = real_fstat(descriptor)
            if not changed and os.path.isfile(f"/dev/fd/{descriptor}"):
                changed = True
                values = list(observed)
                values[0] = (values[0] & ~0o777) | 0o600
                return os.stat_result(values)
            return observed

        with mock.patch.object(
            operator_v2.os,
            "fstat",
            side_effect=unsafe_opened_metadata,
        ):
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "mode-0400",
            ):
                read_macos_vm_qualification_request_v2(request_path)
        self.assertTrue(changed)

    def test_operator_implementation_identity_closes_over_custody_helpers(
        self,
    ) -> None:
        self.assertIn(
            "_verification_filesystem_safety_v2.py",
            operator_v2._OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES,
        )
        self.assertIn(
            "_verification_mode_gated_publication_v2.py",
            operator_v2._OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES,
        )

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin ACLs")
    def test_named_acl_on_private_request_is_rejected(self) -> None:
        request_path = self.root / "request-with-acl.json"
        write_macos_vm_qualification_request_v2(request_path, self.request)
        self._add_darwin_acl(request_path, "everyone allow read")

        with self.assertRaisesRegex(
            MacOSVMQualificationOperatorV2Error,
            "extended-ACL custody",
        ):
            read_macos_vm_qualification_request_v2(request_path)

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin ACLs")
    def test_inheritable_acl_on_source_parent_is_rejected(self) -> None:
        acl_parent = self.root / "inheritable-acl-parent"
        acl_parent.mkdir(mode=0o700)
        self._add_darwin_acl(
            acl_parent,
            "everyone allow read,search,file_inherit,directory_inherit",
        )
        request_path = acl_parent / "request.json"
        request_path.write_bytes(self.request.to_bytes())
        request_path.chmod(0o400)

        with self.assertRaisesRegex(
            MacOSVMQualificationOperatorV2Error,
            "extended-ACL custody",
        ):
            read_macos_vm_qualification_request_v2(request_path)

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin ACLs")
    def test_named_acl_on_completion_manifest_blocks_independent_replay(
        self,
    ) -> None:
        with ExitStack() as stack:
            self._enter_run_patches(stack)
            run_macos_vm_qualification_v2(self.request)
            self._add_darwin_acl(
                self.publication / "manifest.json",
                "everyone allow read",
            )
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "extended-ACL custody",
            ):
                verify_macos_vm_qualification_output_v2(self.publication)

    def test_publication_inventory_aborts_after_its_hard_entry_cap(self) -> None:
        class ExcessEntries:
            def __init__(self) -> None:
                self.yielded = 0
                self.closed = False

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                self.closed = True

            def __iter__(self):
                return self

            def __next__(self):
                self.yielded += 1
                if self.yielded > 32:
                    raise AssertionError("bounded inventory consumed excessive entries")
                return SimpleNamespace(name=f"attacker-entry-{self.yielded}")

        entries = ExcessEntries()
        with mock.patch.object(operator_v2.os, "scandir", return_value=entries):
            with self.assertRaisesRegex(
                MacOSVMQualificationOperatorV2Error,
                "entry count is excessive",
            ):
                operator_v2._bounded_directory_names(123)

        self.assertEqual(
            entries.yielded,
            operator_v2._MAX_PUBLICATION_DIRECTORY_ENTRIES + 1,
        )
        self.assertTrue(entries.closed)

    def test_independent_replay_rejects_extra_publication_member(self) -> None:
        with ExitStack() as stack:
            self._enter_run_patches(stack)
            run_macos_vm_qualification_v2(self.request)
        unexpected = self.publication / "unexpected.json"
        unexpected.write_bytes(b"{}")
        unexpected.chmod(0o400)

        with self.assertRaisesRegex(
            MacOSVMQualificationOperatorV2Error,
            "inexact inventory",
        ):
            verify_macos_vm_qualification_output_v2(self.publication)


if __name__ == "__main__":
    unittest.main()
