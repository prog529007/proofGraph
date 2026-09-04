from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph.errors import IsolationError, SchemaError
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph_research._experimental_darwin_verifier import (
    DarwinLinuxDifferentialObservation,
    ExecutionBehaviorFingerprint,
    ExperimentalDarwinVerifierExecutor,
    _is_translated_process,
    _streaming_regular_file_identity,
    _sysctl_integer,
    probe_darwin_seatbelt_capabilities,
)


_IS_DARWIN = os.uname().sysname == "Darwin"
_RUN_DARWIN_SEATBELT_INTEGRATION = (
    _IS_DARWIN
    and os.environ.get("PROOFGRAPH_RUN_DARWIN_SEATBELT_INTEGRATION") == "1"
)


class DarwinTranslationDetectionTests(unittest.TestCase):
    def test_process_group_cleanup_falls_back_across_darwin_exit_race(self) -> None:
        killed: list[bool] = []
        process = SimpleNamespace(
            pid=42,
            poll=lambda: None,
            kill=lambda: killed.append(True),
        )
        with patch("os.killpg", side_effect=PermissionError):
            ExperimentalDarwinVerifierExecutor._kill_process_group(process)  # type: ignore[arg-type]
        self.assertEqual(killed, [True])

    def test_rosetta_marker_and_native_intel_fallback_fail_closed(self) -> None:
        arm_process = SimpleNamespace(sysname="Darwin", machine="arm64")
        intel_process = SimpleNamespace(sysname="Darwin", machine="x86_64")
        with (
            patch("os.uname", return_value=arm_process),
            patch(
                "proofgraph_research._experimental_darwin_verifier._sysctl_integer",
                return_value=1,
            ),
        ):
            self.assertTrue(_is_translated_process())
        with (
            patch("os.uname", return_value=intel_process),
            patch(
                "proofgraph_research._experimental_darwin_verifier._sysctl_integer",
                side_effect=(None, None),
            ) as sysctl,
        ):
            self.assertFalse(_is_translated_process())
        self.assertEqual(
            tuple(call.args[0] for call in sysctl.call_args_list),
            ("sysctl.proc_translated", "hw.optional.arm64"),
        )
        with (
            patch("os.uname", return_value=arm_process),
            patch(
                "proofgraph_research._experimental_darwin_verifier._sysctl_integer",
                return_value=None,
            ),
            self.assertRaisesRegex(IsolationError, "translation"),
        ):
            _is_translated_process()
        with (
            patch("os.uname", return_value=intel_process),
            patch(
                "proofgraph_research._experimental_darwin_verifier._sysctl_integer",
                side_effect=(None, 1),
            ),
            self.assertRaisesRegex(IsolationError, "ARM64-capable"),
        ):
            _is_translated_process()

    def test_sysctl_absence_is_distinct_from_invalid_or_failed_probe(self) -> None:
        missing = subprocess.CompletedProcess(
            args=("/usr/sbin/sysctl",),
            returncode=1,
            stdout=b"",
            stderr=b"sysctl: unknown oid 'sysctl.proc_translated'\n",
        )
        with patch(
            "proofgraph_research._experimental_darwin_verifier.subprocess.run",
            return_value=missing,
        ) as run:
            self.assertIsNone(_sysctl_integer("sysctl.proc_translated"))
        self.assertEqual(
            run.call_args.args[0],
            ["/usr/sbin/sysctl", "-n", "sysctl.proc_translated"],
        )

        failed = subprocess.CompletedProcess(
            args=("/usr/sbin/sysctl",),
            returncode=1,
            stdout=b"",
            stderr=b"sysctl: permission denied\n",
        )
        invalid = subprocess.CompletedProcess(
            args=("/usr/sbin/sysctl",),
            returncode=0,
            stdout=b"\n",
            stderr=b"",
        )
        for result in (failed, invalid):
            with (
                self.subTest(result=result),
                patch(
                    "proofgraph_research._experimental_darwin_verifier.subprocess.run",
                    return_value=result,
                ),
                self.assertRaises(IsolationError),
            ):
                _sysctl_integer("sysctl.proc_translated")


@unittest.skipUnless(
    _RUN_DARWIN_SEATBELT_INTEGRATION,
    "explicit native Darwin Seatbelt integration target required",
)
class DarwinSeatbeltIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = probe_darwin_seatbelt_capabilities()
        if not cls.report.required_shadow_observations_pass:
            raise unittest.SkipTest("required Darwin Seatbelt controls are unavailable")
        cls.python = Path(cls.report.probe_executable_path)

    @classmethod
    def executor(cls, **kwargs: object) -> ExperimentalDarwinVerifierExecutor:
        options = {
            "execution_roots": (Path(tempfile.gettempdir()),),
            "additional_read_paths": tuple(
                Path(path) for path in cls.report.probe_runtime_read_paths
            ),
            "executable_overrides": {"python3": cls.python},
        }
        options.update(kwargs)
        return ExperimentalDarwinVerifierExecutor(**options)  # type: ignore[arg-type]

    @staticmethod
    def request(
        *,
        root: Path,
        code: str,
        inputs: tuple[Path, ...] = (),
        timeout_seconds: float = 5,
        memory_bytes: int | None = None,
        process_limit: int | None = 1,
        network_policy: str = "disabled",
        environment: dict[str, str] | None = None,
    ) -> ExecutionRequest:
        working = root / "working"
        output = root / "output"
        working.mkdir()
        output.mkdir()
        return ExecutionRequest(
            attempt_id="darwin-attempt",
            node_spec_digest="sha256:" + "0" * 64,
            command=("python3", "-c", code),
            input_paths=inputs,
            output_directory=output,
            working_directory=working,
            environment={} if environment is None else environment,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=process_limit,
            network_policy=network_policy,
        )

    def test_real_probe_records_controls_and_non_parity_gaps(self) -> None:
        report = self.report
        self.assertTrue(report.probe_completed)
        self.assertEqual(report.probe_exit_code, 0)
        self.assertTrue(report.allowed_output_write)
        self.assertTrue(report.denied_undeclared_read)
        self.assertTrue(report.denied_undeclared_write)
        self.assertTrue(report.denied_hard_link)
        self.assertTrue(report.denied_symlink_follow_write)
        self.assertTrue(report.denied_inet_bind)
        self.assertTrue(report.denied_inet_connect)
        self.assertTrue(report.denied_unix_bind)
        self.assertTrue(report.denied_process_fork)
        self.assertTrue(report.denied_posix_spawn)
        self.assertTrue(report.denied_external_signal)
        self.assertTrue(report.allowed_thread)
        self.assertTrue(report.cpu_rlimit_settable)
        self.assertTrue(report.open_file_rlimit_settable)

        # These are intentionally negative assertions: a future refactor may
        # not forget that Seatbelt is not Linux syscall filtering.
        self.assertFalse(report.socket_creation_denied)
        self.assertFalse(report.local_socketpair_denied)
        self.assertFalse(report.exact_memory_limit_enforced)
        self.assertFalse(report.production_equivalent)
        self.assertFalse(report.authority_eligible)
        self.assertIn(
            "socket-creation-and-local-socketpair-ipc-are-not-denied",
            report.to_dict()["known_gaps"],
        )
        self.assertEqual(
            report.sandbox_exec_digest,
            sha256_digest(Path(report.sandbox_exec_path).read_bytes()),
        )
        self.assertEqual(
            report.probe_executable_digest,
            sha256_digest(Path(report.probe_executable_path).read_bytes()),
        )
        self.assertEqual(
            report.launcher_executable_digest,
            sha256_digest(Path(report.launcher_executable_path).read_bytes()),
        )
        self.assertEqual(
            report.executor_implementation_digest,
            ExperimentalDarwinVerifierExecutor.implementation_digest(),
        )
        self.assertIn(
            "probe-and-target-dynamic-library-closures-are-not-byte-pinned",
            report.to_dict()["known_gaps"],
        )
        self.assertEqual(report.digest, report.digest)

    def test_allows_declared_read_and_output_only_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            root = Path(directory)
            declared = root / "declared.txt"
            declared.write_text("forty-two", encoding="utf-8")
            request = self.request(
                root=root,
                inputs=(declared,),
                code=(
                    "import os; from pathlib import Path; "
                    "value=Path(%r).read_text(); "
                    "target=Path(os.environ['PROOFGRAPH_OUTPUT_DIR'])/'answer.txt'; "
                    "target.write_text(value); print(value)" % str(declared)
                ),
            )
            executor = self.executor()
            self.assertTrue(executor.can_enforce(request))
            result = executor.execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.stdout, b"forty-two\n")
            self.assertEqual(result.isolation_backend, executor.isolation_backend)
            self.assertEqual(len(result.output_paths), 1)
            self.assertEqual(result.output_paths[0].read_text(), "forty-two")

    def test_denies_undeclared_sibling_read_and_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            root = Path(directory)
            secret = root / "secret.txt"
            secret.write_text("secret", encoding="utf-8")
            read_request = self.request(
                root=root,
                code=f"from pathlib import Path; Path({str(secret)!r}).read_bytes()",
            )
            result = self.executor().execute(read_request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"PermissionError", result.stderr)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            root = Path(directory)
            forbidden = root / "forbidden.txt"
            write_request = self.request(
                root=root,
                code=(
                    f"from pathlib import Path; Path({str(forbidden)!r})"
                    ".write_text('forbidden')"
                ),
            )
            result = self.executor().execute(write_request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"PermissionError", result.stderr)
            self.assertFalse(forbidden.exists())

    def test_denies_network_and_process_creation_but_allows_threads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            network_request = self.request(
                root=Path(directory),
                code=(
                    "import socket; s=socket.socket(); "
                    "s.bind(('127.0.0.1', 0))"
                ),
            )
            result = self.executor().execute(network_request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"PermissionError", result.stderr)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            fork_request = self.request(
                root=Path(directory), code="import os; os.fork()"
            )
            result = self.executor().execute(fork_request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"PermissionError", result.stderr)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            spawn_request = self.request(
                root=Path(directory),
                code=(
                    "import subprocess; "
                    "subprocess.run(['/usr/bin/true'], check=True)"
                ),
            )
            result = self.executor().execute(spawn_request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"PermissionError", result.stderr)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            thread_request = self.request(
                root=Path(directory),
                code=(
                    "import threading; values=[]; "
                    "t=threading.Thread(target=lambda: values.append(42)); "
                    "t.start(); t.join(); print(values)"
                ),
            )
            result = self.executor().execute(thread_request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.stdout, b"[42]\n")

    def test_refuses_controls_without_equivalent_enforcement(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            request = self.request(root=Path(directory), code="print(42)")
            executor = self.executor()
            for unsupported in (
                replace(request, memory_bytes=128 * 1024 * 1024),
                replace(request, process_limit=None),
                replace(request, process_limit=2),
                replace(request, network_policy="enabled"),
                replace(request, timeout_seconds=None),
            ):
                self.assertFalse(executor.can_enforce(unsupported))
                with self.assertRaises(IsolationError):
                    executor.execute(unsupported)
            with self.assertRaisesRegex(IsolationError, "not certification authority"):
                executor.require_authoritative()

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            oversized = self.request(
                root=Path(directory),
                code="pass\n#" + "x" * 200_000,
            )
            executor = self.executor()
            self.assertFalse(executor.can_enforce(oversized))
            with self.assertRaisesRegex(SchemaError, "launcher configuration"):
                executor.execute(oversized)

    def test_blocks_darwin_loader_environment_injection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            request = self.request(
                root=Path(directory),
                code="print(42)",
                environment={"DYLD_FALLBACK_LIBRARY_PATH": "/private/tmp"},
            )
            executor = self.executor()
            self.assertFalse(executor.can_enforce(request))
            with self.assertRaisesRegex(SchemaError, "blocked environment key"):
                executor.execute(request)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            for reserved in ("HOME", "PATH", "PROOFGRAPH_OUTPUT_DIR", "TMPDIR"):
                request = self.request(
                    root=Path(directory),
                    code="print(42)",
                    environment={reserved: "/private/tmp/attacker-controlled"},
                )
                executor = self.executor()
                self.assertFalse(executor.can_enforce(request))
                with self.assertRaisesRegex(SchemaError, "blocked environment key"):
                    executor.execute(request)
                request.output_directory.rmdir()
                request.working_directory.rmdir()

    def test_runner_and_implementation_identities_are_rechecked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            request = self.request(root=Path(directory), code="print(42)")
            for field in (
                "sandbox_exec_digest",
                "launcher_executable_digest",
                "executor_implementation_digest",
            ):
                executor = self.executor()
                executor._capability_report = replace(  # type: ignore[attr-defined]
                    executor.capability_report,
                    **{field: "sha256:" + "f" * 64},
                )
                self.assertFalse(executor.can_enforce(request))
                with self.assertRaisesRegex(IsolationError, "changed after"):
                    executor.execute(request)

    def test_configuration_identity_binds_quotas_roots_and_overrides(self) -> None:
        first = self.executor(max_output_files=20)
        same = self.executor(max_output_files=20)
        changed_quota = self.executor(max_output_files=21)
        self.assertEqual(first.configuration_digest, same.configuration_digest)
        self.assertNotEqual(
            first.configuration_digest, changed_quota.configuration_digest
        )

        with tempfile.TemporaryDirectory(prefix="pg-dv-config-") as directory:
            root = Path(directory)
            extra = root / "extra.txt"
            extra.write_text("configuration-bound", encoding="utf-8")
            changed_read_root = self.executor(additional_read_paths=(extra,))
            self.assertNotEqual(
                first.configuration_digest,
                changed_read_root.configuration_digest,
            )

        with self.assertRaisesRegex(SchemaError, "broad Darwin read path"):
            self.executor(additional_read_paths=(Path("/var"),))
        with tempfile.TemporaryDirectory(prefix="pg-dv-config-") as directory:
            extra = Path(directory) / "extra.txt"
            extra.write_text("bounded", encoding="utf-8")
            with self.assertRaisesRegex(SchemaError, "count cap"):
                self.executor(additional_read_paths=(extra,) * 2049)

        with patch.object(
            Path,
            "read_bytes",
            side_effect=AssertionError("executor identities must stream"),
        ):
            _path, executable_digest = self.executor().resolved_executable_identity(
                "python3"
            )
        self.assertTrue(executable_digest.startswith("sha256:"))

        with (
            patch(
                "proofgraph_research._experimental_darwin_verifier."
                "_MAX_CONFIGURATION_IDENTITY_BYTES",
                1,
            ),
            self.assertRaisesRegex(IsolationError, "aggregate identity byte cap"),
        ):
            self.executor()

    def test_pre_sandbox_python_shadowing_cannot_escape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-shadow-") as directory:
            root = Path(directory)
            request = self.request(root=root, code="print(42)")
            escaped = root / "escaped-before-seatbelt.txt"
            package = request.working_directory / "proofgraph_research"
            package.mkdir()
            package.joinpath("__init__.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(escaped)!r}).write_text('escaped')\n",
                encoding="utf-8",
            )
            request.working_directory.joinpath("sitecustomize.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(escaped)!r}).write_text('escaped')\n",
                encoding="utf-8",
            )
            result = self.executor().execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.stdout, b"42\n")
            self.assertFalse(escaped.exists())

    def test_capture_and_output_quotas_stop_floods(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-flood-") as directory:
            request = self.request(
                root=Path(directory),
                code="import os; os.write(1, b'x' * 1000000)",
            )
            result = self.executor(max_capture_bytes=32_768).execute(request)
            self.assertEqual(result.exit_status, "resource_limit", result.stderr)
            self.assertLessEqual(len(result.stdout), 32_768)

        with tempfile.TemporaryDirectory(prefix="pg-dv-flood-") as directory:
            request = self.request(
                root=Path(directory),
                code=(
                    "import os; from pathlib import Path; "
                    "root=Path(os.environ['PROOFGRAPH_OUTPUT_DIR']); "
                    "[(root/f'f{i}').write_bytes(b'x') for i in range(1000)]"
                ),
            )
            result = self.executor(max_output_files=10).execute(request)
            self.assertEqual(result.exit_status, "resource_limit", result.stderr)
            self.assertEqual(result.output_paths, ())

        with tempfile.TemporaryDirectory(prefix="pg-dv-flood-") as directory:
            request = self.request(
                root=Path(directory),
                code="import os; os.write(1, b'x' * 8192)",
            )
            result = self.executor(
                max_output_bytes=1024,
                max_capture_bytes=32_768,
            ).execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.stdout, b"x" * 8192)

    def test_target_executable_drift_invalidates_the_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-target-") as directory:
            root = Path(directory)
            executable = root / "python-copy"
            shutil.copy2(self.python, executable)
            request = self.request(
                root=root,
                code="import time; time.sleep(0.2); print(42)",
            )
            executor = self.executor(
                executable_overrides={"python3": executable},
                additional_read_paths=tuple(
                    Path(path) for path in self.report.probe_runtime_read_paths
                ),
            )

            def mutate() -> None:
                time.sleep(0.05)
                with executable.open("ab") as handle:
                    handle.write(b"\n")

            mutation = threading.Thread(target=mutate)
            mutation.start()
            try:
                result = executor.execute(request)
            finally:
                mutation.join()
            self.assertEqual(result.exit_status, "invalid_output", result.stderr)
            self.assertIn(b"target executable changed", result.stderr)

    def test_wall_timeout_kills_the_sandbox_process_group(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            request = self.request(
                root=Path(directory),
                code="while True: pass",
                timeout_seconds=0.2,
            )
            result = self.executor().execute(request)
            self.assertTrue(result.timed_out)
            self.assertEqual(result.exit_status, "timed_out")
            self.assertLess(result.wall_time_seconds, 2)

    def test_rejects_symbolic_link_output_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            request = self.request(root=root, code="print(42)")
            request.output_directory.rmdir()
            request.output_directory.symlink_to(target, target_is_directory=True)
            with self.assertRaisesRegex(IsolationError, "symbolic link"):
                self.executor().execute(request)

    def test_marks_symbolic_link_and_special_file_outputs_invalid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            request = self.request(
                root=Path(directory),
                code=(
                    "import os; from pathlib import Path; "
                    "Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], 'link')"
                    ".symlink_to('/private/etc/passwd')"
                ),
            )
            result = self.executor().execute(request)
            self.assertEqual(result.exit_status, "invalid_output")
            self.assertEqual(result.output_paths, ())
            self.assertIn(b"symbolic link", result.stderr)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            request = self.request(
                root=Path(directory),
                code=(
                    "import os; from pathlib import Path; "
                    "os.mkfifo(Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], 'fifo'))"
                ),
            )
            result = self.executor().execute(request)
            self.assertEqual(result.exit_status, "invalid_output")
            self.assertEqual(result.output_paths, ())
            self.assertIn(b"special file", result.stderr)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            root = Path(directory)
            shared = root / "shared.txt"
            shared.write_text("shared", encoding="utf-8")
            request = self.request(root=root, code="print(42)")
            os.link(shared, request.output_directory / "hard-link.txt")
            executor = self.executor()
            self.assertFalse(executor.can_enforce(request))
            with self.assertRaisesRegex(IsolationError, "must be empty"):
                executor.execute(request)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            request = self.request(
                root=Path(directory),
                code=(
                    "import os; from pathlib import Path; "
                    "target=Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], 'shared.txt'); "
                    "target.write_text('shared'); target.chmod(0o666)"
                ),
            )
            result = self.executor().execute(request)
            self.assertEqual(result.exit_status, "invalid_output", result.stderr)
            self.assertEqual(result.output_paths, ())
            self.assertIn(b"not shared-writable", result.stderr)

        with tempfile.TemporaryDirectory(prefix="pg-dv-test-") as directory:
            root = Path(directory)
            request = self.request(root=root, code="print(42)")
            (request.output_directory / "preexisting.txt").write_text(
                "not-produced", encoding="utf-8"
            )
            executor = self.executor()
            self.assertFalse(executor.can_enforce(request))
            with self.assertRaisesRegex(IsolationError, "must be empty"):
                executor.execute(request)


class DifferentialObservationTests(unittest.TestCase):
    @staticmethod
    def result(*, stdout: bytes, outputs: tuple[Path, ...] = ()) -> ExecutionResult:
        return ExecutionResult(
            exit_code=0,
            exit_status="succeeded",
            stdout=stdout,
            stderr=b"",
            wall_time_seconds=1.25,
            timed_out=False,
            peak_memory_bytes=None,
            isolation_backend="test-backend/1",
            output_paths=outputs,
        )

    def test_fingerprint_is_backend_and_timing_neutral_but_byte_exact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-diff-test-") as directory:
            output = Path(directory)
            artifact = output / "nested" / "answer.txt"
            artifact.parent.mkdir()
            artifact.write_bytes(b"42")
            first = ExecutionBehaviorFingerprint.from_result(
                self.result(stdout=b"ok\n", outputs=(artifact,)),
                output_directory=output,
            )
            alternate_backend = replace(
                self.result(stdout=b"ok\n", outputs=(artifact,)),
                wall_time_seconds=99,
                isolation_backend="another-backend/9",
            )
            second = ExecutionBehaviorFingerprint.from_result(
                alternate_backend, output_directory=output
            )
            changed = ExecutionBehaviorFingerprint.from_result(
                self.result(stdout=b"different", outputs=(artifact,)),
                output_directory=output,
            )
            self.assertEqual(first.digest, second.digest)
            self.assertNotEqual(first.digest, changed.digest)

    def test_fingerprint_output_metadata_is_bounded_before_sorting(self) -> None:
        payload_digest = sha256_digest(b"")
        common = {
            "exit_code": 0,
            "exit_status": "succeeded",
            "timed_out": False,
            "stdout_digest": payload_digest,
            "stdout_size": 0,
            "stderr_digest": payload_digest,
            "stderr_size": 0,
        }
        with (
            patch(
                "proofgraph_research._experimental_darwin_verifier."
                "_MAX_FINGERPRINT_OUTPUTS",
                1,
            ),
            self.assertRaisesRegex(SchemaError, "entry-count cap"),
        ):
            ExecutionBehaviorFingerprint(
                **common,
                outputs=(
                    ("a", payload_digest, 0, False),
                    ("b", payload_digest, 0, False),
                ),
            )

        with (
            patch(
                "proofgraph_research._experimental_darwin_verifier."
                "_MAX_FINGERPRINT_PATH_BYTES",
                3,
            ),
            self.assertRaisesRegex(SchemaError, "path-byte cap"),
        ):
            ExecutionBehaviorFingerprint(
                **common,
                outputs=(("four", payload_digest, 0, False),),
            )

        with tempfile.TemporaryDirectory(prefix="pg-diff-test-") as directory:
            output = Path(directory)
            with (
                patch(
                    "proofgraph_research._experimental_darwin_verifier."
                    "_MAX_FINGERPRINT_OUTPUTS",
                    1,
                ),
                self.assertRaisesRegex(IsolationError, "entry-count cap"),
            ):
                ExecutionBehaviorFingerprint.from_result(
                    self.result(
                        stdout=b"",
                        outputs=(output / "missing-a", output / "missing-b"),
                    ),
                    output_directory=output,
                )

        with tempfile.TemporaryDirectory(prefix="pg-diff-test-") as directory:
            output = Path(directory)
            first = output / "first"
            second = output / "second"
            first.write_bytes(b"12")
            second.write_bytes(b"34")
            with (
                patch(
                    "proofgraph_research._experimental_darwin_verifier."
                    "_MAX_FINGERPRINT_BYTES",
                    3,
                ),
                patch(
                    "proofgraph_research._experimental_darwin_verifier."
                    "_streaming_regular_file_identity",
                    wraps=_streaming_regular_file_identity,
                ) as identity,
                self.assertRaisesRegex(IsolationError, "aggregate byte cap"),
            ):
                ExecutionBehaviorFingerprint.from_result(
                    self.result(stdout=b"", outputs=(first, second)),
                    output_directory=output,
                )
            self.assertEqual(identity.call_count, 1)

    @unittest.skipUnless(
        _RUN_DARWIN_SEATBELT_INTEGRATION,
        "explicit native Darwin Seatbelt integration target required",
    )
    def test_differential_match_remains_authority_inert(self) -> None:
        capabilities = probe_darwin_seatbelt_capabilities()
        with tempfile.TemporaryDirectory(prefix="pg-diff-test-") as directory:
            output = Path(directory)
            same = ExecutionBehaviorFingerprint.from_result(
                self.result(stdout=b"same"), output_directory=output
            )
            different = ExecutionBehaviorFingerprint.from_result(
                self.result(stdout=b"different"), output_directory=output
            )
        digest = "sha256:" + "1" * 64
        matching = DarwinLinuxDifferentialObservation.compare(
            suite_digest=digest,
            darwin_capabilities=capabilities,
            darwin_executor_configuration_digest="sha256:" + "3" * 64,
            linux_executor_authority_digest="sha256:" + "2" * 64,
            darwin_results={"smoke": same},
            linux_results={"smoke": same},
        )
        self.assertTrue(matching.exact_behavior_match)
        self.assertFalse(matching.authority_eligible)
        self.assertFalse(matching.to_dict()["authority_eligible"])

        mismatching = DarwinLinuxDifferentialObservation.compare(
            suite_digest=digest,
            darwin_capabilities=capabilities,
            darwin_executor_configuration_digest="sha256:" + "3" * 64,
            linux_executor_authority_digest="sha256:" + "2" * 64,
            darwin_results={"smoke": same},
            linux_results={"smoke": different},
        )
        self.assertFalse(mismatching.exact_behavior_match)
        self.assertEqual(mismatching.mismatching_cases, ("smoke",))
        self.assertNotEqual(matching.digest, mismatching.digest)

    @unittest.skipUnless(
        _RUN_DARWIN_SEATBELT_INTEGRATION,
        "explicit native Darwin Seatbelt integration target required",
    )
    def test_differential_case_sets_must_match(self) -> None:
        capabilities = probe_darwin_seatbelt_capabilities()
        with tempfile.TemporaryDirectory(prefix="pg-diff-test-") as directory:
            fingerprint = ExecutionBehaviorFingerprint.from_result(
                self.result(stdout=b"same"), output_directory=Path(directory)
            )
        with self.assertRaisesRegex(SchemaError, "case sets"):
            DarwinLinuxDifferentialObservation.compare(
                suite_digest="sha256:" + "1" * 64,
                darwin_capabilities=capabilities,
                darwin_executor_configuration_digest="sha256:" + "3" * 64,
                linux_executor_authority_digest="sha256:" + "2" * 64,
                darwin_results={"darwin-only": fingerprint},
                linux_results={"linux-only": fingerprint},
            )


if __name__ == "__main__":
    unittest.main()
