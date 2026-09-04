"""Tests for trace-only native Linux runtime-closure discovery evidence."""

from __future__ import annotations

from dataclasses import replace
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph import _verification_trace_exec_handoff_v2 as trace_handoff
from proofgraph import verification_native_linux_runtime_closure_cli_v2 as trace_cli
from proofgraph import verification_native_linux_runtime_closure_v2 as trace_v2
from proofgraph.verification_environment_v2 import critical_toolchain_manifest_digest
from proofgraph.verification_native_linux_runtime_closure_v2 import (
    NativeLinuxRuntimeClosureTraceV2Error,
    _collect_trace_streams,
    _kill_and_reap_trace_process,
    _locate_target_handoff,
    build_native_linux_runtime_closure_trace_evidence_v2,
    capture_native_linux_runtime_trace_file_v2,
    native_linux_runtime_closure_trace_evidence_v2_bytes,
    parse_native_linux_runtime_closure_trace_evidence_v2,
    read_native_linux_runtime_closure_trace_evidence_v2,
    recheck_native_linux_runtime_closure_trace_evidence_v2,
    write_native_linux_runtime_closure_trace_evidence_v2,
)

from tests.verification_deployment_review_v2_fixtures import (
    make_fixture_native_candidate_v2,
)


_NATIVE_LINUX_V2_PROBE_ENABLED = (
    sys.platform == "linux"
    and os.environ.get("PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE") == "1"
)
_NATIVE_LINUX_V2_PROBE_SKIP = (
    "set PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE=1 in a native Linux V2 lane"
)


class NativeLinuxRuntimeClosureTraceEvidenceV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.root.chmod(0o700)
        self.tracer = self.root / "strace"
        self.tracer.write_bytes(b"\x7fELFfixture strace executable\n")
        self.tracer.chmod(0o500)
        self.observed = self.root / "observed.bin"
        self.observed.write_bytes(b"observed runtime bytes\n")
        self.observed.chmod(0o400)
        self.symlink = self.root / "observed-link"
        self.symlink.symlink_to(self.observed.name)
        self.candidate = make_fixture_native_candidate_v2()

    def tearDown(self) -> None:
        if self.observed.exists():
            self.observed.chmod(0o600)
        if self.tracer.exists():
            self.tracer.chmod(0o700)
        self._temporary.cleanup()

    def _evidence(
        self,
        payloads: dict[str, bytes] | None = None,
        *,
        captured_at: str = "2026-08-28T12:34:56.123456Z",
        trace_capture_profile: str = (
            trace_v2.NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EXTERNAL_CAPTURE_V2
        ),
        target_handoff_stream_id: str | None = None,
        target_handoff_line_number: int | None = None,
        launcher_descriptor: int = 11,
    ):
        if payloads is None:
            payloads = {
                "101": (
                    f'openat(AT_FDCWD</>, "{self.symlink}", '
                    f'O_RDONLY|O_CLOEXEC) = 3<{self.observed}>\n'
                    f'openat(9<{self.root}>, "{self.observed.name}", '
                    f'O_RDONLY) = 4<{self.observed}>\n'
                    'openat2(7, "unbound-child", {flags=O_RDONLY}, 24) = 8\n'
                    'openat(AT_FDCWD, "/proofgraph/absent", O_RDONLY) = '
                    '-1 ENOENT (No such file or directory)\n'
                    'open("/", O_RDONLY|O_DIRECTORY) = 5</>\n'
                ).encode("ascii")
            }
        launcher_file = None
        bound_launcher_descriptor = None
        if trace_capture_profile == (
            trace_v2.NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2
        ):
            launcher_path = self.candidate.deployment_configuration.configuration[
                "launcher_python"
            ]["path"]
            critical = next(
                item
                for item in self.candidate.environment_manifest.critical_files
                if item.absolute_path == launcher_path
            )
            launcher_file = trace_v2.NativeLinuxRuntimeTraceFileV2(
                absolute_path=critical.absolute_path,
                content_digest=critical.content_digest,
                size_bytes=critical.size_bytes,
                mode=critical.mode,
                owner_uid=critical.owner_uid,
                owner_gid=critical.owner_gid,
                device=critical.device,
                inode=critical.inode,
                link_count=critical.link_count,
                mtime_ns=critical.mtime_ns,
                ctime_ns=critical.ctime_ns,
                executable=critical.executable,
                eligible_for_candidate_inventory=True,
            )
            bound_launcher_descriptor = launcher_descriptor
        return build_native_linux_runtime_closure_trace_evidence_v2(
            candidate=self.candidate,
            tracer_file=capture_native_linux_runtime_trace_file_v2(self.tracer),
            launcher_file=launcher_file,
            launcher_descriptor=bound_launcher_descriptor,
            command=("/proofgraph/fixture/bin/checker", "--qualification-probe"),
            trace_cwd=Path("/"),
            trace_environment=(("LANG", "C.UTF-8"),),
            timeout_seconds=10,
            captured_at=captured_at,
            command_return_code=0,
            timed_out=False,
            trace_stream_payloads=payloads,
            trace_capture_profile=trace_capture_profile,
            target_handoff_stream_id=target_handoff_stream_id,
            target_handoff_line_number=target_handoff_line_number,
        )

    def _candidate_with_live_launcher(self, launcher_file):
        old_launcher = next(
            item
            for item in self.candidate.environment_manifest.critical_files
            if item.role == "launcher-python"
        )
        live_launcher = replace(
            old_launcher,
            absolute_path=launcher_file.absolute_path,
            content_digest=launcher_file.content_digest,
            size_bytes=launcher_file.size_bytes,
            mode=launcher_file.mode,
            owner_uid=launcher_file.owner_uid,
            owner_gid=launcher_file.owner_gid,
            device=launcher_file.device,
            inode=launcher_file.inode,
            link_count=launcher_file.link_count,
            mtime_ns=launcher_file.mtime_ns,
            ctime_ns=launcher_file.ctime_ns,
            executable=launcher_file.executable,
        )
        critical_files = tuple(
            sorted(
                (
                    live_launcher if item.role == "launcher-python" else item
                    for item in self.candidate.environment_manifest.critical_files
                ),
                key=lambda item: item.role,
            )
        )
        toolchain_digest = critical_toolchain_manifest_digest(critical_files)
        configuration = dict(self.candidate.deployment_configuration.configuration)
        configuration["launcher_python"] = {
            "path": launcher_file.absolute_path,
            "digest": launcher_file.content_digest,
            "device": launcher_file.device,
            "inode": launcher_file.inode,
            "mode": stat.S_IFREG | launcher_file.mode,
            "size": launcher_file.size_bytes,
            "uid": launcher_file.owner_uid,
            "gid": launcher_file.owner_gid,
            "nlink": launcher_file.link_count,
            "mtime_ns": launcher_file.mtime_ns,
            "ctime_ns": launcher_file.ctime_ns,
        }
        configuration_digest = sha256_digest(canonical_json_bytes(configuration))
        deployment_configuration = replace(
            self.candidate.deployment_configuration,
            configuration_record_digest="",
            executor_configuration_digest=configuration_digest,
            configuration=configuration,
        ).with_digest()
        environment_manifest = replace(
            self.candidate.environment_manifest,
            environment_manifest_digest="",
            executor_configuration_digest=configuration_digest,
            toolchain_manifest_digest=toolchain_digest,
            critical_files=critical_files,
        ).with_digest()
        profile = replace(
            self.candidate.profile,
            profile_digest="",
            toolchain_manifest_digest=toolchain_digest,
        ).with_digest()
        return replace(
            self.candidate,
            candidate_digest="",
            profile=profile,
            environment_manifest=environment_manifest,
            deployment_configuration=deployment_configuration,
            deployment_configuration_digest=configuration_digest,
        ).with_digest()

    def test_round_trip_retains_actual_strace_forms_without_authority(self) -> None:
        evidence = self._evidence()
        self.assertEqual(
            tuple(item.syscall for item in evidence.observations),
            ("openat", "openat", "openat2", "openat", "open"),
        )
        first, second, unresolved, failed, root_open = evidence.observations
        self.assertEqual(first.lexical_absolute_path, self.symlink.as_posix())
        self.assertEqual(first.captured_absolute_path, self.observed.as_posix())
        self.assertEqual(second.captured_absolute_path, self.observed.as_posix())
        self.assertEqual(unresolved.resolution_status, "unresolved-success")
        self.assertEqual(
            unresolved.capture_diagnostic,
            "relative-openat-dirfd-has-no-path-annotation",
        )
        self.assertFalse(failed.succeeded)
        self.assertEqual(failed.failure_errno, "ENOENT")
        self.assertEqual(root_open.lexical_absolute_path, "/")
        self.assertEqual(root_open.captured_absolute_path, "/")
        self.assertEqual(root_open.file_kind, "non-regular")
        self.assertEqual(
            tuple(item.absolute_path for item in evidence.observed_files),
            (self.observed.as_posix(),),
        )
        self.assertEqual(evidence.inventory_source, "runtime-trace-discovery-only")
        self.assertEqual(evidence.closure_completeness, "not-established")
        self.assertTrue(evidence.trace_only_evidence)
        for field in (
            "accepted_as_native_runtime_closure_basis",
            "declarative_closure_basis_created",
            "independent_review_created",
            "qualification_created",
            "deployment_review_created",
            "approval_created",
            "activation_created",
            "trust_allowlist_modified",
            "claim_status_modified",
            "research_journal_modified",
        ):
            self.assertFalse(getattr(evidence, field), field)
        self.assertEqual(evidence.authority_effect, "none")
        payload = native_linux_runtime_closure_trace_evidence_v2_bytes(evidence)
        self.assertEqual(
            parse_native_linux_runtime_closure_trace_evidence_v2(payload),
            evidence,
        )

    def test_relative_cwd_is_never_inferred_and_annotations_are_usable(self) -> None:
        payloads = {
            "200": (
                f'open("{self.observed.name}", O_RDONLY) = 3<{self.observed}>\n'
                f'chdir("{self.root}") = 0\n'
                f'open("{self.observed.name}", O_RDONLY) = 4<{self.observed}>\n'
                f'openat(AT_FDCWD<{self.root}>, "{self.observed.name}", '
                f'O_RDONLY) = 5<{self.observed}>\n'
                f'fchdir(9<{self.root}>) = 0\n'
                f'openat(AT_FDCWD, "{self.observed.name}", O_RDONLY) = '
                f'6<{self.observed}>\n'
            ).encode("ascii"),
            "201": (
                f'open("{self.observed.name}", O_RDONLY) = 7<{self.observed}>\n'
            ).encode("ascii"),
        }
        evidence = self._evidence(payloads)
        self.assertEqual(
            tuple(item.resolution_status for item in evidence.observations),
            (
                "unresolved-success",
                "unresolved-success",
                "resolved-success",
                "unresolved-success",
                "unresolved-success",
            ),
        )
        self.assertEqual(
            tuple(
                item.capture_diagnostic
                for item in evidence.observations
                if item.resolution_status == "unresolved-success"
            ),
            (
                "relative-open-cwd-unbound",
                "relative-open-after-cwd-change",
                "relative-at-fdcwd-after-cwd-change",
                "relative-open-cwd-unbound",
            ),
        )

    def test_parser_ignores_delimiters_inside_paths_and_fd_annotations(self) -> None:
        delimiter_target = self.root / "dependency ) = -1 ENOENT.bin"
        delimiter_target.write_bytes(b"delimiter target\n")
        delimiter_target.chmod(0o400)
        comma_directory = self.root / "dir,with-comma ) = 41"
        comma_directory.mkdir()
        comma_target = comma_directory / "member.bin"
        comma_target.write_bytes(b"comma annotation target\n")
        comma_target.chmod(0o400)
        failed_path = self.root / "absent ) = 9<misleading>"
        control_path = self.root / "cwd ) = -1 ENOENT"
        payload = (
            f"open({json.dumps(delimiter_target.as_posix())}, O_RDONLY) = "
            f"3<{delimiter_target}>\n"
            f"open({json.dumps(failed_path.as_posix())}, O_RDONLY) = "
            "-1 ENOENT (No such file or directory)\n"
            f"openat(9<{comma_directory}>, \"{comma_target.name}\", O_RDONLY) = "
            f"4<{comma_target}>\n"
            f"chdir({json.dumps(control_path.as_posix())}) = 0\n"
            'open("relative-after-control", O_RDONLY) = 5</tmp/relative>\n'
        ).encode("ascii")

        evidence = self._evidence({"225": payload})
        first, failed, annotated, relative = evidence.observations
        self.assertTrue(first.succeeded)
        self.assertEqual(first.raw_path, delimiter_target.as_posix())
        self.assertEqual(first.captured_absolute_path, delimiter_target.as_posix())
        self.assertFalse(failed.succeeded)
        self.assertEqual(failed.raw_path, failed_path.as_posix())
        self.assertEqual(failed.failure_errno, "ENOENT")
        self.assertTrue(annotated.succeeded)
        self.assertEqual(annotated.dirfd_expression, f"9<{comma_directory}>")
        self.assertEqual(annotated.captured_absolute_path, comma_target.as_posix())
        self.assertEqual(relative.resolution_status, "unresolved-success")
        self.assertEqual(relative.capture_diagnostic, "relative-open-after-cwd-change")

    def test_parent_components_are_resolved_after_symlinks_before_capture(self) -> None:
        lexical_root = self.root / "lexical"
        lexical_root.mkdir()
        actual_root = self.root / "actual"
        actual_root.mkdir()
        actual_directory = actual_root / "directory"
        actual_directory.mkdir()
        link = lexical_root / "link"
        link.symlink_to(actual_directory)
        lexical_target = lexical_root / "dependency.bin"
        lexical_target.write_bytes(b"wrong lexical target\n")
        actual_target = actual_root / "dependency.bin"
        actual_target.write_bytes(b"actual kernel target\n")
        traced_path = f"{link.as_posix()}/../{actual_target.name}"

        evidence = self._evidence(
            {
                "250": (
                    f"open({json.dumps(traced_path)}, O_RDONLY) = "
                    f"3<{actual_target}>\n"
                ).encode("ascii")
            }
        )

        observation = evidence.observations[0]
        self.assertEqual(
            observation.lexical_absolute_path,
            lexical_target.as_posix(),
        )
        self.assertEqual(
            observation.captured_absolute_path,
            actual_target.as_posix(),
        )
        self.assertEqual(
            tuple(item.absolute_path for item in evidence.observed_files),
            (actual_target.as_posix(),),
        )

    def test_empty_child_stream_is_retained(self) -> None:
        evidence = self._evidence(
            {
                "300": f'open("{self.observed}", O_RDONLY) = 3\n'.encode("ascii"),
                "301": b"",
            }
        )
        self.assertEqual(tuple(item.stream_id for item in evidence.streams), ("300", "301"))
        self.assertEqual(evidence.streams[1].size_bytes, 0)

    def test_incomplete_resumed_truncated_and_non_utf8_paths_are_rejected(self) -> None:
        malformed = (
            b'openat(AT_FDCWD, "/tmp/x", O_RDONLY <unfinished ...>\n',
            b'<... openat resumed> ) = 3</tmp/x>\n',
            b'open("/tmp/long"..., O_RDONLY) = 3</tmp/long>\n',
            b'open("/tmp/\\377", O_RDONLY) = 3</tmp/x>\n',
        )
        for index, payload in enumerate(malformed):
            with self.subTest(index=index), self.assertRaises(
                NativeLinuxRuntimeClosureTraceV2Error
            ):
                self._evidence({"400": payload})

    def test_schema_rejects_noncanonical_time_command_and_mutation(self) -> None:
        evidence = self._evidence()
        with self.assertRaises(SchemaValidationError):
            replace(evidence, captured_at="2026-08-28T12:34:56.1234567Z")
        with self.assertRaises(SchemaValidationError):
            replace(evidence, command=("/not/a/configured/path",))
        with self.assertRaises(SchemaValidationError):
            replace(
                evidence,
                command=("/proofgraph/fixture/lib/executor-worker.py",),
            )
        payload = native_linux_runtime_closure_trace_evidence_v2_bytes(evidence)
        decoded = json.loads(payload)
        decoded["accepted_as_native_runtime_closure_basis"] = True
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            parse_native_linux_runtime_closure_trace_evidence_v2(
                canonical_json_bytes(decoded)
            )
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            parse_native_linux_runtime_closure_trace_evidence_v2(payload + b"\n")
        duplicate = payload.replace(
            b'{"accepted_as_native_runtime_closure_basis":false,',
            b'{"accepted_as_native_runtime_closure_basis":false,'
            b'"accepted_as_native_runtime_closure_basis":false,',
            1,
        )
        self.assertNotEqual(duplicate, payload)
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            parse_native_linux_runtime_closure_trace_evidence_v2(duplicate)

    def test_exclusive_private_persistence_and_live_drift_recheck(self) -> None:
        evidence = self._evidence()
        output = self.root / "trace-evidence.json"
        write_native_linux_runtime_closure_trace_evidence_v2(output, evidence)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o400)
        self.assertEqual(read_native_linux_runtime_closure_trace_evidence_v2(output), evidence)
        self.assertEqual(
            recheck_native_linux_runtime_closure_trace_evidence_v2(evidence),
            evidence,
        )
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            write_native_linux_runtime_closure_trace_evidence_v2(output, evidence)
        self.observed.chmod(0o600)
        self.observed.write_bytes(b"changed after trace\n")
        self.observed.chmod(0o400)
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            recheck_native_linux_runtime_closure_trace_evidence_v2(evidence)

    def test_writer_uses_final_name_mode_gate_and_closes_writable_before_commit(
        self,
    ) -> None:
        evidence = self._evidence()
        target = self.root / "trace-evidence.json"
        real_open = os.open
        real_close = os.close
        real_write = os.write
        real_fchmod = os.fchmod
        writable_descriptor: int | None = None
        writable_closed = False
        observed_mode_gate = False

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

        def checked_write(descriptor, payload):
            nonlocal observed_mode_gate
            if descriptor == writable_descriptor:
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                observed_mode_gate = True
            return real_write(descriptor, payload)

        def checked_fchmod(descriptor, mode):
            if mode == 0o400:
                self.assertTrue(writable_closed)
                self.assertNotEqual(descriptor, writable_descriptor)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            return real_fchmod(descriptor, mode)

        with (
            mock.patch(
                "proofgraph._verification_mode_gated_publication_v2.os.open",
                side_effect=tracked_open,
            ),
            mock.patch(
                "proofgraph._verification_mode_gated_publication_v2.os.close",
                side_effect=tracked_close,
            ),
            mock.patch(
                "proofgraph._verification_mode_gated_publication_v2.os.write",
                side_effect=checked_write,
            ),
            mock.patch(
                "proofgraph._verification_mode_gated_publication_v2.os.fchmod",
                side_effect=checked_fchmod,
            ),
        ):
            self.assertEqual(
                write_native_linux_runtime_closure_trace_evidence_v2(
                    target,
                    evidence,
                ),
                target,
            )

        self.assertTrue(observed_mode_gate)
        self.assertTrue(writable_closed)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
        self.assertEqual(target.stat().st_nlink, 1)
        self.assertEqual(
            target.read_bytes(),
            native_linux_runtime_closure_trace_evidence_v2_bytes(evidence),
        )

    def test_writer_preserves_precommit_residue_and_reader_rejects_it(self) -> None:
        evidence = self._evidence()
        target = self.root / "incomplete-trace-evidence.json"

        with (
            mock.patch(
                "proofgraph._verification_mode_gated_publication_v2."
                "durable_sync_v2",
                side_effect=OSError("injected precommit sync failure"),
            ),
            self.assertRaisesRegex(
                NativeLinuxRuntimeClosureTraceV2Error,
                "failed before commit.*mode-0600 incomplete target was preserved",
            ),
        ):
            write_native_linux_runtime_closure_trace_evidence_v2(target, evidence)

        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(
            target.read_bytes(),
            native_linux_runtime_closure_trace_evidence_v2_bytes(evidence),
        )
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            read_native_linux_runtime_closure_trace_evidence_v2(target)

    def test_writer_preserves_ambiguous_mode_0400_commit(self) -> None:
        evidence = self._evidence()
        target = self.root / "ambiguous-trace-evidence.json"
        real_fchmod = os.fchmod
        committed = False

        def commit_then_track(descriptor, mode):
            nonlocal committed
            real_fchmod(descriptor, mode)
            if mode == 0o400:
                committed = True

        def fail_postcommit_sync(descriptor):
            if committed:
                raise OSError("injected postcommit sync failure")
            os.fsync(descriptor)

        with (
            mock.patch(
                "proofgraph._verification_mode_gated_publication_v2.os.fchmod",
                side_effect=commit_then_track,
            ),
            mock.patch(
                "proofgraph._verification_mode_gated_publication_v2."
                "durable_sync_v2",
                side_effect=fail_postcommit_sync,
            ),
            self.assertRaisesRegex(
                NativeLinuxRuntimeClosureTraceV2Error,
                "commit outcome is ambiguous.*requires independent verification",
            ),
        ):
            write_native_linux_runtime_closure_trace_evidence_v2(target, evidence)

        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
        self.assertEqual(
            read_native_linux_runtime_closure_trace_evidence_v2(target),
            evidence,
        )

    def test_writer_never_overwrites_or_deletes_existing_target(self) -> None:
        evidence = self._evidence()
        target = self.root / "occupied-trace-evidence.json"
        target.write_bytes(b"foreign record")
        target.chmod(0o400)
        before = target.stat(follow_symlinks=False)

        with self.assertRaisesRegex(
            NativeLinuxRuntimeClosureTraceV2Error,
            "target already exists",
        ):
            write_native_linux_runtime_closure_trace_evidence_v2(target, evidence)

        after = target.stat(follow_symlinks=False)
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(target.read_bytes(), b"foreign record")

    def test_parent_substitution_preserves_residue_in_pinned_original(self) -> None:
        evidence = self._evidence()
        custody = self.root / "trace-custody"
        custody.mkdir(mode=0o700)
        displaced = self.root / "trace-custody-displaced"
        target = custody / "trace-evidence.json"
        real_stability_check = trace_v2._require_trace_evidence_parent_stable
        checks = 0

        def substitute_on_second_check(parent, descriptor, identity):
            nonlocal checks
            checks += 1
            if checks == 2:
                custody.rename(displaced)
                custody.mkdir(mode=0o700)
            return real_stability_check(parent, descriptor, identity)

        with (
            mock.patch.object(
                trace_v2,
                "_require_trace_evidence_parent_stable",
                side_effect=substitute_on_second_check,
            ),
            self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error),
        ):
            write_native_linux_runtime_closure_trace_evidence_v2(target, evidence)

        residue = displaced / target.name
        self.assertEqual(stat.S_IMODE(residue.stat().st_mode), 0o600)
        self.assertEqual(tuple(custody.iterdir()), ())

    def test_operator_implementation_source_set_binds_publication_helpers(self) -> None:
        self.assertIn(
            "_verification_mode_gated_publication_v2.py",
            trace_v2._OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES,
        )
        self.assertIn(
            "_verification_filesystem_safety_v2.py",
            trace_v2._OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES,
        )
        self.assertIn(
            "_verification_trace_exec_handoff_v2.py",
            trace_v2._OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES,
        )

    def test_trace_handoff_reuses_fd_three_and_still_closes_the_tail(self) -> None:
        with (
            mock.patch.object(trace_handoff.os, "dup2") as duplicate,
            mock.patch.object(trace_handoff.os, "set_inheritable") as set_inheritable,
            mock.patch.object(trace_handoff, "_syscall") as close_range,
        ):
            trace_handoff._pin_command_and_close_operator_descriptors(3)

        duplicate.assert_not_called()
        set_inheritable.assert_called_once_with(3, False)
        close_range.assert_called_once()
        syscall_number, first, last, flags = close_range.call_args.args
        self.assertEqual(syscall_number, trace_handoff._CLOSE_RANGE)
        self.assertEqual(first.value, 4)
        self.assertEqual(last.value, trace_handoff._CLOSE_RANGE_MAX_FD)
        self.assertEqual(flags.value, 0)

    def test_target_handoff_is_located_without_discarding_raw_prefix(
        self,
    ) -> None:
        command = self.root / "checker"
        payload = (
            'execve("/proc/self/fd/11", ["python"], 0x1) = 0\n'
            'open("/helper-only", O_RDONLY) = 3</helper-only>\n'
            f'execveat(3<{command}>, "", ["{command}"], 0x2, '
            'AT_EMPTY_PATH) = 0\n'
            f'open("{self.observed}", O_RDONLY) = 3<{self.observed}>\n'
            "+++ exited with 0 +++\n"
        ).encode("ascii")

        boundary = _locate_target_handoff(
            {"101": payload},
            launcher_descriptor=11,
            command_path=command,
        )

        self.assertEqual(boundary, ("101", 3))
        self.assertIn(b"helper-only", payload)

    def test_clean_handoff_record_retains_raw_bootstrap_but_excludes_its_opens(
        self,
    ) -> None:
        command = "/proofgraph/fixture/bin/checker"
        payload = (
            'execve("/proc/self/fd/11", ["python"], 0x1) = 0\n'
            'open("/helper-only", O_RDONLY) = 8</helper-only>\n'
            f'execveat(3<{command}>, "", ["{command}"], 0x2, '
            'AT_EMPTY_PATH) = 0\n'
            f'open("{self.observed}", O_RDONLY) = 3<{self.observed}>\n'
        ).encode("ascii")
        evidence = self._evidence(
            {"101": payload},
            trace_capture_profile=(
                trace_v2.NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2
            ),
            target_handoff_stream_id="101",
            target_handoff_line_number=3,
        )

        self.assertEqual(evidence.streams[0].payload, payload)
        self.assertEqual(
            tuple(item.raw_path for item in evidence.observations),
            (self.observed.as_posix(),),
        )
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            replace(evidence, target_handoff_line_number=2).__post_init__()

    def test_clean_handoff_replay_binds_exact_launcher_fd_and_candidate_file(
        self,
    ) -> None:
        command = "/proofgraph/fixture/bin/checker"
        payload = (
            'execve("/proc/self/fd/11", ["python"], 0x1) = 0\n'
            f'execveat(3<{command}>, "", ["{command}"], 0x2, '
            "AT_EMPTY_PATH) = 0\n"
        ).encode("ascii")
        evidence = self._evidence(
            {"101": payload},
            trace_capture_profile=(
                trace_v2.NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2
            ),
            target_handoff_stream_id="101",
            target_handoff_line_number=2,
            launcher_descriptor=11,
        )

        self.assertEqual(evidence.launcher_descriptor, 11)
        self.assertIsNotNone(evidence.launcher_file)
        self.assertEqual(
            parse_native_linux_runtime_closure_trace_evidence_v2(
                native_linux_runtime_closure_trace_evidence_v2_bytes(evidence)
            ),
            evidence,
        )
        with self.assertRaisesRegex(
            NativeLinuxRuntimeClosureTraceV2Error,
            "exact initial descriptor-bound launcher exec",
        ):
            replace(evidence, launcher_descriptor=12).__post_init__()
        assert evidence.launcher_file is not None
        with self.assertRaises(SchemaValidationError):
            replace(
                evidence,
                launcher_file=replace(
                    evidence.launcher_file,
                    inode=evidence.launcher_file.inode + 1,
                ),
            ).__post_init__()

    def test_strace_version_floor_parser_is_fail_closed(self) -> None:
        self.assertEqual(
            trace_v2._parse_strace_version_output(
                b"strace -- version 6.6\nCopyright fixture\n"
            ),
            (6, 6, 0),
        )
        self.assertEqual(
            trace_v2._parse_strace_version_output(b"strace -- version 7.1.2\n"),
            (7, 1, 2),
        )
        for payload in (
            b"strace -- version 6.5\n",
            b"other -- version 99.0\n",
            b"strace -- version 6\n",
            b"\xffstrace -- version 7.0\n",
        ):
            with self.subTest(payload=payload), self.assertRaises(
                NativeLinuxRuntimeClosureTraceV2Error
            ):
                trace_v2._parse_strace_version_output(payload)

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_strace_version_probe_executes_the_pinned_descriptor(self) -> None:
        pinned = self.root / "pinned-strace"
        pinned.write_bytes(b"#!/bin/sh\nprintf 'strace -- version 6.6\\n'\n")
        pinned.chmod(0o500)
        displaced_name = self.root / "other-strace-name"
        displaced_name.write_bytes(b"#!/bin/sh\nprintf 'strace -- version 6.5\\n'\n")
        displaced_name.chmod(0o500)
        descriptor = os.open(
            pinned,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
        try:
            self.assertEqual(
                trace_v2._require_pinned_strace_version(
                    descriptor=descriptor,
                    tracer_path=displaced_name,
                ),
                (6, 6, 0),
            )
        finally:
            os.close(descriptor)

    def test_trace_command_rejects_a_pinned_shebang_script(self) -> None:
        script = self.root / "checker-script"
        script.write_bytes(b"#!/bin/sh\nexit 0\n")
        script.chmod(0o500)
        descriptor, captured = trace_v2._open_pinned_trace_executable(
            script,
            label="fixture trace command",
        )
        try:
            with self.assertRaisesRegex(
                NativeLinuxRuntimeClosureTraceV2Error,
                "must be one pinned ELF executable",
            ):
                trace_v2._require_pinned_elf_executable(
                    descriptor,
                    captured,
                    label="fixture trace command",
                )
        finally:
            os.close(descriptor)

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_linux_trace_handoff_removes_every_operator_capability(self) -> None:
        launcher = Path(sys.executable).resolve(strict=True)
        handoff = (
            Path(trace_v2.__file__)
            .resolve(strict=True)
            .with_name("_verification_trace_exec_handoff_v2.py")
        )
        command_descriptor = os.open(
            launcher,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0),
        )
        cwd_descriptor = os.open(
            self.root,
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_DIRECTORY", 0),
        )
        sentinels = [
            os.open(self.tracer, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)),
            os.open(self.observed, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)),
        ]
        inherited = (command_descriptor, cwd_descriptor, *sentinels)
        identities = [
            (descriptor, os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino)
            for descriptor in inherited
        ]
        probe = (
            "import errno,json,os,sys; "
            "pairs=json.loads(sys.argv[1]); "
            "bad=[]; "
            "[(bad.append(fd) if [s.st_dev,s.st_ino]==ident else None) "
            "for fd,ident in pairs for s in "
            "([os.fstat(fd)] if os.path.exists('/proc/self/fd/'+str(fd)) else [])]; "
            "bad_environment=(os.environ.get('PROOFGRAPH_HANDOFF_TEST') != "
            "'exact-target-value' or os.environ.get('TZ') != 'UTC' or "
            "any(key in os.environ for key in "
            "('HOME','LANG','PATH','PYTHONHASHSEED'))); "
            "sys.exit(93 if bad_environment else "
            "(92 if os.getcwd()!=sys.argv[2] else (91 if bad else 0)))"
        )
        encoded = json.dumps(
            [[descriptor, [device, inode]] for descriptor, device, inode in identities],
            separators=(",", ":"),
        )
        try:
            completed = subprocess.run(
                (
                    launcher.as_posix(),
                    "-I",
                    "-S",
                    "-B",
                    handoff.as_posix(),
                    "--command-fd",
                    str(command_descriptor),
                    "--cwd-fd",
                    str(cwd_descriptor),
                    "--target-environment-count",
                    "2",
                    "--target-environment",
                    "PROOFGRAPH_HANDOFF_TEST",
                    "exact-target-value",
                    "--target-environment",
                    "TZ",
                    "UTC",
                    "--",
                    launcher.as_posix(),
                    "-I",
                    "-S",
                    "-c",
                    probe,
                    encoded,
                    self.root.as_posix(),
                ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=inherited,
                timeout=10,
                check=False,
            )
        finally:
            for descriptor in reversed(inherited):
                os.close(descriptor)
        self.assertEqual(completed.returncode, 0)

    def test_reader_rejects_hardlinks_symlinks_and_writable_parent(self) -> None:
        evidence = self._evidence()
        output = self.root / "trace-evidence.json"
        write_native_linux_runtime_closure_trace_evidence_v2(output, evidence)
        hardlink = self.root / "trace-hardlink.json"
        os.link(output, hardlink)
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            read_native_linux_runtime_closure_trace_evidence_v2(output)
        hardlink.unlink()
        symlink = self.root / "trace-symlink.json"
        symlink.symlink_to(output.name)
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            read_native_linux_runtime_closure_trace_evidence_v2(symlink)
        output.unlink()
        writable = self.root / "writable"
        writable.mkdir(mode=0o700)
        writable.chmod(0o770)
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            write_native_linux_runtime_closure_trace_evidence_v2(
                writable / "record.json",
                evidence,
            )

    def test_reader_rejects_parent_path_substitution_after_parse(self) -> None:
        evidence = self._evidence()
        custody = self.root / "custody"
        custody.mkdir(mode=0o700)
        output = custody / "trace-evidence.json"
        write_native_linux_runtime_closure_trace_evidence_v2(output, evidence)
        displaced = self.root / "custody-displaced"
        real_parser = trace_v2.parse_native_linux_runtime_closure_trace_evidence_v2

        def substitute_parent(payload: bytes):
            parsed = real_parser(payload)
            custody.rename(displaced)
            custody.mkdir(mode=0o700)
            return parsed

        with mock.patch.object(
            trace_v2,
            "parse_native_linux_runtime_closure_trace_evidence_v2",
            side_effect=substitute_parent,
        ), self.assertRaisesRegex(
            NativeLinuxRuntimeClosureTraceV2Error,
            "parent path was substituted",
        ):
            read_native_linux_runtime_closure_trace_evidence_v2(output)

    def _capture_with_mocked_linux_launch(
        self,
        *,
        substitute: str | None,
        launches: list[tuple[tuple[str, ...], dict[str, object]]],
        launch_failure: BaseException | None = None,
        trace_environment: tuple[tuple[str, str], ...] = (
            trace_v2.DEFAULT_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2
        ),
    ):
        command = self.root / "checker"
        command.write_bytes(b"\x7fELFfixture checker executable\n")
        command.chmod(0o500)
        expected_command = capture_native_linux_runtime_trace_file_v2(command)
        launcher = Path(sys.executable).resolve(strict=True)
        launcher_file = capture_native_linux_runtime_trace_file_v2(launcher)
        candidate = self._candidate_with_live_launcher(launcher_file)

        def require_candidate_command(*, candidate, executable, deadline=None):
            del deadline
            del candidate
            observed = capture_native_linux_runtime_trace_file_v2(executable)
            if executable == launcher:
                return observed
            if observed != expected_command:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "live trace command differs from the captured candidate identity"
                )
            return observed

        def fake_popen(argv, **kwargs):
            argv = tuple(argv)
            launches.append((argv, dict(kwargs)))
            passed = kwargs["pass_fds"]
            assert isinstance(passed, tuple)
            (
                tracer_descriptor,
                directory_descriptor,
                launcher_descriptor,
                command_descriptor,
                cwd_descriptor,
            ) = passed
            self.assertEqual(
                kwargs["executable"],
                f"/proc/self/fd/{tracer_descriptor}",
            )
            self.assertEqual(
                argv[argv.index("--") + 1],
                f"/proc/self/fd/{launcher_descriptor}",
            )
            os.fstat(tracer_descriptor)
            os.fstat(directory_descriptor)
            os.fstat(launcher_descriptor)
            os.fstat(command_descriptor)
            self.assertTrue(stat.S_ISDIR(os.fstat(cwd_descriptor).st_mode))
            self.assertEqual(kwargs["cwd"], "/")
            self.assertIn("_require_closed_descriptor_tail", argv[argv.index("-c") + 1])

            if launch_failure is not None:
                raise launch_failure

            if substitute is not None:
                selected = self.tracer if substitute == "tracer" else command
                selected.rename(selected.with_name(selected.name + "-pinned-original"))
                selected.write_bytes(f"foreign {substitute}\n".encode("ascii"))
                selected.chmod(0o500)

            descriptor = os.open(
                "trace.123",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
                dir_fd=directory_descriptor,
            )
            try:
                payload = (
                    f'execve("/proc/self/fd/{launcher_descriptor}", '
                    f'["{launcher}"], 0x1) = 0\n'
                    'open("/helper-only", O_RDONLY) = 8</helper-only>\n'
                    f'execveat(3<{command}>, "", '
                    f'["{command}"], 0x2, AT_EMPTY_PATH) = 0\n'
                    f'open("{self.observed}", O_RDONLY) = '
                    f'3<{self.observed}>\n'
                ).encode("ascii")
                self.assertEqual(os.write(descriptor, payload), len(payload))
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            return SimpleNamespace(
                pid=12345,
                poll=mock.Mock(return_value=0),
                wait=mock.Mock(return_value=0),
            )

        with (
            mock.patch.object(
                trace_v2,
                "_candidate_executable_paths",
                return_value=(command.as_posix(),),
            ),
            mock.patch.object(trace_v2, "_require_live_operator_python"),
            mock.patch.object(trace_v2, "_require_live_candidate_environment"),
            mock.patch.object(
                trace_v2,
                "_require_pinned_strace_version",
                return_value=(6, 6, 0),
            ),
            mock.patch.object(
                trace_v2,
                "_require_live_command_matches_candidate",
                side_effect=require_candidate_command,
            ),
            mock.patch.object(trace_v2.subprocess, "Popen", side_effect=fake_popen),
            mock.patch.object(
                trace_v2.os,
                "killpg",
                side_effect=ProcessLookupError(),
            ),
        ):
            return trace_v2.capture_native_linux_runtime_closure_trace_evidence_v2(
                candidate=candidate,
                tracer_path=self.tracer,
                command=(command.as_posix(), "--qualification-probe"),
                trace_cwd=self.root,
                scratch_root=self.root,
                timeout_seconds=10,
                trace_environment=trace_environment,
            )

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_linux_capture_executes_pinned_tracer_and_command_descriptors(self) -> None:
        launches: list[tuple[tuple[str, ...], dict[str, object]]] = []
        evidence = self._capture_with_mocked_linux_launch(
            substitute=None,
            launches=launches,
        )

        self.assertEqual(len(launches), 1)
        argv, kwargs = launches[0]
        self.assertEqual(argv[0], self.tracer.as_posix())
        self.assertTrue(str(kwargs["executable"]).startswith("/proc/self/fd/"))
        self.assertEqual(evidence.command[1:], ("--qualification-probe",))
        self.assertEqual(
            evidence.trace_capture_profile,
            trace_v2.NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2,
        )
        self.assertEqual(
            (evidence.target_handoff_stream_id, evidence.target_handoff_line_number),
            ("123", 3),
        )
        self.assertIn(b"helper-only", evidence.streams[0].payload)
        self.assertNotIn(
            "/helper-only",
            tuple(item.raw_path for item in evidence.observations),
        )
        self.assertEqual(tuple(self.root.glob(".proofgraph-runtime-trace-*")), ())

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_linux_capture_keeps_target_loader_environment_out_of_bootstrap(
        self,
    ) -> None:
        launches: list[tuple[tuple[str, ...], dict[str, object]]] = []
        target_environment = (
            ("GCONV_PATH", "/attacker/gconv"),
            ("LD_AUDIT", "/attacker/audit.so"),
            ("LD_LIBRARY_PATH", "/attacker/lib"),
            ("LD_PRELOAD", "/attacker/preload.so"),
        )

        evidence = self._capture_with_mocked_linux_launch(
            substitute=None,
            launches=launches,
            trace_environment=target_environment,
        )

        self.assertEqual(evidence.trace_environment, target_environment)
        self.assertEqual(len(launches), 1)
        argv, kwargs = launches[0]
        bootstrap = dict(
            trace_v2._NATIVE_LINUX_RUNTIME_TRACE_BOOTSTRAP_ENVIRONMENT_V2
        )
        self.assertEqual(kwargs["env"], bootstrap)
        self.assertTrue(set(dict(target_environment)).isdisjoint(bootstrap))
        count_index = argv.index("--target-environment-count")
        self.assertEqual(argv[count_index + 1], str(len(target_environment)))
        separator = argv.index("--", count_index)
        self.assertEqual(
            argv[count_index + 2 : separator],
            tuple(
                item
                for key, value in target_environment
                for item in ("--target-environment", key, value)
            ),
        )

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_linux_capture_detects_tracer_path_substitution_after_pinned_launch(
        self,
    ) -> None:
        launches: list[tuple[tuple[str, ...], dict[str, object]]] = []
        with self.assertRaisesRegex(
            NativeLinuxRuntimeClosureTraceV2Error,
            "pinned strace executable changed",
        ):
            self._capture_with_mocked_linux_launch(
                substitute="tracer",
                launches=launches,
            )
        self.assertEqual(len(launches), 1)
        self.assertTrue(
            str(launches[0][1]["executable"]).startswith("/proc/self/fd/")
        )
        self.assertEqual(tuple(self.root.glob(".proofgraph-runtime-trace-*")), ())

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_linux_capture_detects_command_path_substitution_after_pinned_launch(
        self,
    ) -> None:
        launches: list[tuple[tuple[str, ...], dict[str, object]]] = []
        with self.assertRaisesRegex(
            NativeLinuxRuntimeClosureTraceV2Error,
            "pinned trace command changed",
        ):
            self._capture_with_mocked_linux_launch(
                substitute="command",
                launches=launches,
            )
        self.assertEqual(len(launches), 1)
        argv, kwargs = launches[0]
        passed = kwargs["pass_fds"]
        assert isinstance(passed, tuple)
        command_descriptor = passed[3]
        self.assertGreaterEqual(command_descriptor, 3)
        self.assertEqual(
            argv[-2:],
            ((self.root / "checker").as_posix(), "--qualification-probe"),
        )
        self.assertEqual(tuple(self.root.glob(".proofgraph-runtime-trace-*")), ())

    def test_trace_output_collection_is_bounded_and_detects_drift(self) -> None:
        trace_root = self.root / "raw"
        trace_root.mkdir(mode=0o700)
        prefix = trace_root / "trace"
        stream = trace_root / "trace.55"
        stream.write_bytes(b'open("/", O_RDONLY) = 3</>\n')
        self.assertEqual(_collect_trace_streams(prefix), {"55": stream.read_bytes()})
        real_read = os.read
        calls = 0

        def drifting_read(descriptor: int, size: int) -> bytes:
            nonlocal calls
            result = real_read(descriptor, size)
            calls += 1
            if calls == 1:
                now = time.time_ns() + 1_000_000_000
                os.utime(stream, ns=(now, now), follow_symlinks=False)
            return result

        with mock.patch(
            "proofgraph.verification_native_linux_runtime_closure_v2.os.read",
            side_effect=drifting_read,
        ), self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            _collect_trace_streams(prefix)
        stream.unlink()
        (trace_root / "trace.56").symlink_to(self.observed)
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            _collect_trace_streams(prefix)
        (trace_root / "trace.56").unlink()
        for stream_id in range(513):
            (trace_root / f"trace.{stream_id}").touch()
        with self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            _collect_trace_streams(prefix)

    def test_trace_output_postprocessing_deadline_fails_closed(self) -> None:
        trace_root = self.root / "deadline-raw"
        trace_root.mkdir(mode=0o700)
        (trace_root / "trace.55").write_bytes(
            b'open("/", O_RDONLY) = 3</>\n'
        )
        with self.assertRaisesRegex(
            NativeLinuxRuntimeClosureTraceV2Error,
            "postprocessing exceeded its hard time bound",
        ):
            _collect_trace_streams(
                trace_root / "trace",
                deadline=time.monotonic() - 1.0,
            )

    def test_trace_output_collection_rejects_directory_path_substitution(self) -> None:
        trace_root = self.root / "raw-substitution"
        trace_root.mkdir(mode=0o700)
        prefix = trace_root / "trace"
        (trace_root / "trace.55").write_bytes(
            b'open("/original", O_RDONLY) = 3</original>\n'
        )
        displaced = self.root / "raw-substitution-displaced"
        real_inspector = trace_v2._inspect_trace_output_directory
        substituted = False

        def substitute_directory(*args, **kwargs):
            nonlocal substituted
            entries = real_inspector(*args, **kwargs)
            if not substituted:
                substituted = True
                trace_root.rename(displaced)
                trace_root.mkdir(mode=0o700)
                (trace_root / "trace.55").write_bytes(
                    b'open("/replacement", O_RDONLY) = 3</replacement>\n'
                )
            return entries

        with mock.patch.object(
            trace_v2,
            "_inspect_trace_output_directory",
            side_effect=substitute_directory,
        ), self.assertRaisesRegex(
            NativeLinuxRuntimeClosureTraceV2Error,
            "directory path was substituted",
        ):
            _collect_trace_streams(prefix)

    def test_process_group_teardown_reaps_trace_process(self) -> None:
        process = subprocess.Popen(
            (sys.executable, "-c", "import time; time.sleep(60)"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return_code = _kill_and_reap_trace_process(process)
        self.assertLess(return_code, 0)
        self.assertIsNotNone(process.poll())

    def test_process_group_absence_is_proven_after_bounded_termination(self) -> None:
        lifecycle = trace_v2._TraceProcessGroupLifecycle()
        lifecycle.mark_launch_attempted()
        lifecycle.mark_started()
        process = mock.Mock()
        process.pid = 424242
        process.poll.return_value = None
        process.wait.return_value = -9

        with (
            mock.patch.object(
                trace_v2.os,
                "killpg",
                side_effect=(None, None, ProcessLookupError()),
            ) as killpg,
            mock.patch.object(trace_v2.time, "sleep"),
        ):
            _kill_and_reap_trace_process(process, lifecycle=lifecycle)

        self.assertEqual(killpg.call_count, 3)
        self.assertTrue(lifecycle.absence_proven)
        self.assertTrue(lifecycle.cleanup_safe)

    def test_version_probe_interruption_retains_launch_uncertainty(self) -> None:
        lifecycle = trace_v2._TraceProcessGroupLifecycle()
        primary = KeyboardInterrupt("synthetic version-probe interruption")

        with (
            mock.patch.object(
                trace_v2,
                "_TraceProcessGroupLifecycle",
                return_value=lifecycle,
            ),
            mock.patch.object(trace_v2.subprocess, "Popen", side_effect=primary),
            self.assertRaises(KeyboardInterrupt) as raised,
        ):
            trace_v2._require_pinned_strace_version(
                descriptor=7,
                tracer_path=Path("/usr/bin/strace"),
            )

        self.assertIs(raised.exception, primary)
        self.assertTrue(lifecycle.launch_attempted)
        self.assertFalse(lifecycle.started)
        self.assertFalse(lifecycle.cleanup_safe)
        self.assertIn(
            "launch identity was not captured",
            "\n".join(getattr(primary, "__notes__", ())),
        )

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_interrupted_launch_without_process_identity_preserves_trace_output(
        self,
    ) -> None:
        launches: list[tuple[tuple[str, ...], dict[str, object]]] = []
        primary = KeyboardInterrupt("synthetic trace launch interruption")

        with (
            mock.patch.object(
                trace_v2,
                "_cleanup_trace_output_directory",
                wraps=trace_v2._cleanup_trace_output_directory,
            ) as cleanup,
            self.assertRaises(KeyboardInterrupt) as raised,
        ):
            self._capture_with_mocked_linux_launch(
                substitute=None,
                launches=launches,
                launch_failure=primary,
            )

        self.assertIs(raised.exception, primary)
        cleanup.assert_not_called()
        residues = tuple(self.root.glob(".proofgraph-runtime-trace-*"))
        self.assertEqual(len(residues), 1)
        self.assertIn(
            "strace output residue was preserved",
            "\n".join(getattr(primary, "__notes__", ())),
        )
        for child in residues[0].iterdir():
            child.unlink()
        residues[0].rmdir()

    @unittest.skipUnless(
        _NATIVE_LINUX_V2_PROBE_ENABLED,
        _NATIVE_LINUX_V2_PROBE_SKIP,
    )
    def test_uncertain_process_group_preserves_trace_output_and_primary_failure(
        self,
    ) -> None:
        launches: list[tuple[tuple[str, ...], dict[str, object]]] = []
        primary = NativeLinuxRuntimeClosureTraceV2Error(
            "synthetic process-group uncertainty"
        )

        with (
            mock.patch.object(
                trace_v2,
                "_require_trace_process_group_absent",
                side_effect=primary,
            ),
            mock.patch.object(
                trace_v2,
                "_cleanup_trace_output_directory",
                wraps=trace_v2._cleanup_trace_output_directory,
            ) as cleanup,
            self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error) as raised,
        ):
            self._capture_with_mocked_linux_launch(
                substitute=None,
                launches=launches,
            )

        self.assertIs(raised.exception, primary)
        cleanup.assert_not_called()
        residues = tuple(self.root.glob(".proofgraph-runtime-trace-*"))
        self.assertEqual(len(residues), 1)
        self.assertTrue(any(residues[0].iterdir()))
        self.assertIn(
            "strace output residue was preserved",
            "\n".join(getattr(raised.exception, "__notes__", ())),
        )

        for child in residues[0].iterdir():
            child.unlink()
        residues[0].rmdir()

    def test_process_is_reaped_when_group_kill_reports_an_error(self) -> None:
        process = subprocess.Popen(
            (sys.executable, "-c", "import time; time.sleep(60)"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        with mock.patch(
            "proofgraph.verification_native_linux_runtime_closure_v2.os.killpg",
            side_effect=PermissionError("fixture group-kill failure"),
        ), self.assertRaises(NativeLinuxRuntimeClosureTraceV2Error):
            _kill_and_reap_trace_process(process)
        self.assertIsNotNone(process.poll())

    def test_verify_cli_emits_only_a_bounded_canonical_summary(self) -> None:
        evidence = self._evidence()
        output = self.root / "trace-evidence.json"
        write_native_linux_runtime_closure_trace_evidence_v2(output, evidence)
        source_root = Path(__file__).resolve().parents[1] / "src"
        environment = os.environ.copy()
        environment["PYTHONPATH"] = source_root.as_posix()
        completed = subprocess.run(
            (
                sys.executable,
                "-m",
                "proofgraph.verification_native_linux_runtime_closure_cli_v2",
                "verify",
                output.as_posix(),
            ),
            cwd=self.root,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        self.assertLess(len(completed.stdout), 4096)
        summary = json.loads(completed.stdout)
        self.assertEqual(
            completed.stdout,
            canonical_json_bytes(summary) + b"\n",
        )
        self.assertEqual(
            summary,
            {
                "schema_version": evidence.schema_version,
                "operation": "verify",
                "record_type": evidence.record_type,
                "evidence_digest": evidence.evidence_digest,
                "operator_implementation_digest": (
                    evidence.operator_implementation_digest
                ),
                "candidate_digest": evidence.candidate_digest,
                "configured_runtime_inventory_digest": (
                    evidence.configured_runtime_inventory_digest
                ),
                "trace_streams_digest": evidence.trace_streams_digest,
                "observations_digest": evidence.observations_digest,
                "observed_files_digest": evidence.observed_files_digest,
                "trace_execution_succeeded": True,
                "command_return_code": 0,
                "timed_out": False,
                "successful_unresolved_observation_count": (
                    evidence.successful_unresolved_observation_count
                ),
                "inventory_source": "runtime-trace-discovery-only",
                "closure_completeness": "not-established",
                "trace_only_evidence": True,
                "accepted_as_native_runtime_closure_basis": False,
                "authority_effect": "none",
            },
        )
        self.assertNotIn("streams", summary)
        self.assertNotIn("observations", summary)
        self.assertNotIn("candidate", summary)

    def test_capture_cli_summary_names_persisted_output_without_trace_payload(self) -> None:
        evidence = self._evidence()
        candidate_path = self.root / "candidate.json"
        output = self.root / "new-evidence.json"
        stdout = SimpleNamespace(buffer=io.BytesIO())
        with (
            mock.patch.object(
                trace_cli,
                "read_verifier_candidate_v2",
                return_value=self.candidate,
            ),
            mock.patch.object(
                trace_cli,
                "capture_native_linux_runtime_closure_trace_evidence_v2",
                return_value=evidence,
            ),
            mock.patch.object(
                trace_cli,
                "write_native_linux_runtime_closure_trace_evidence_v2",
            ) as writer,
            mock.patch.object(trace_cli.sys, "stdout", stdout),
        ):
            result = trace_cli.main(
                [
                    "capture",
                    candidate_path.as_posix(),
                    "--tracer",
                    self.tracer.as_posix(),
                    "--scratch-root",
                    self.root.as_posix(),
                    "--cwd",
                    "/",
                    "--timeout-seconds",
                    "10",
                    "--output",
                    output.as_posix(),
                    "--",
                    "/proofgraph/fixture/bin/checker",
                    "--qualification-probe",
                ]
            )
        self.assertEqual(result, 0)
        writer.assert_called_once_with(output, evidence)
        payload = stdout.buffer.getvalue()
        self.assertLess(len(payload), 4096)
        summary = json.loads(payload)
        self.assertEqual(payload, canonical_json_bytes(summary) + b"\n")
        self.assertEqual(summary["operation"], "capture")
        self.assertEqual(summary["output_path"], output.as_posix())
        self.assertEqual(summary["evidence_digest"], evidence.evidence_digest)
        self.assertTrue(summary["trace_execution_succeeded"])
        self.assertEqual(summary["command_return_code"], 0)
        self.assertFalse(summary["timed_out"])
        self.assertNotIn("streams", summary)
        self.assertNotIn("observations", summary)
        self.assertNotIn("candidate", summary)


if __name__ == "__main__":
    unittest.main()
