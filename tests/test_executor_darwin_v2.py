from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.errors import IsolationError, SchemaError
from proofgraph.executor_darwin_v2 import (
    DARWIN_V2_DESCRIPTOR_CLOSURE,
    DARWIN_V2_MEMORY_SEMANTICS,
    NativeDarwinCapabilityReportV2,
    NativeDarwinExecutableBindingV2,
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2Policy,
    NativeDarwinExecutorV2X86_64,
    _open_live_loopback_probe_listener,
    native_darwin_v2_cpu_limit_seconds,
)
from proofgraph.interfaces import ExecutionRequest
import proofgraph._executor_darwin_v2_worker as darwin_worker


_DIGEST = "sha256:" + "0" * 64
_XCODE_RUNTIME = Path(
    os.environ.get(
        "PROOFGRAPH_DARWIN_V2_TEST_RUNTIME",
        "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/"
        "Python3.framework/Versions/3.9",
    )
)
_XCODE_PYTHON = Path(
    os.environ.get(
        "PROOFGRAPH_DARWIN_V2_TEST_PYTHON",
        str(
            _XCODE_RUNTIME
            / "Resources/Python.app/Contents/MacOS/Python"
        ),
    )
)


def _capability_report(**overrides: object) -> NativeDarwinCapabilityReportV2:
    values: dict[str, object] = {
        "machine": "arm64",
        "kernel_release": "22.6.0",
        "macos_version": "13.5",
        "translated_process": False,
        "probe_run_nonce": "a" * 64,
        "sandbox_exec_path": "/usr/bin/sandbox-exec",
        "sandbox_exec_digest": _DIGEST,
        "launcher_executable_path": "/exact/python",
        "launcher_executable_digest": _DIGEST,
        "worker_digest": _DIGEST,
        "executor_implementation_digest": _DIGEST,
        "executor_configuration_digest": _DIGEST,
        "probe_completed": True,
        "probe_exit_code": 0,
        "allowed_output_write": True,
        "denied_undeclared_read": True,
        "denied_undeclared_write": True,
        "denied_hard_link": True,
        "denied_symlink_follow_write": True,
        "denied_inet_bind": True,
        "denied_inet_connect": True,
        "denied_unix_bind": True,
        "denied_process_fork": True,
        "denied_posix_spawn": True,
        "denied_unapproved_exec": True,
        "denied_external_signal": True,
        "allowed_thread": True,
        "exact_descriptor_table": True,
        "cpu_limit_exact": True,
        "open_file_limit_exact": True,
        "file_size_limit_exact": True,
        "process_limit_zero": True,
        "memory_monitor_available": True,
        "final_peak_rss_available": True,
    }
    values.update(overrides)
    return NativeDarwinCapabilityReportV2(**values)  # type: ignore[arg-type]


class NativeDarwinV2PortableSchemaTests(unittest.TestCase):
    def test_cpu_limit_never_preempts_a_valid_wall_budget(self) -> None:
        self.assertEqual(darwin_worker._CPU_WALL_MARGIN_SECONDS, 2)
        self.assertEqual(
            {value: native_darwin_v2_cpu_limit_seconds(value) for value in (0.1, 1, 1.1, 5)},
            {0.1: 3, 1: 3, 1.1: 4, 5: 7},
        )
        for invalid in (True, 0, -1, float("inf"), float("nan"), "1"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                SchemaError, "positive finite"
            ):
                native_darwin_v2_cpu_limit_seconds(invalid)  # type: ignore[arg-type]

    def test_worker_rejects_a_cpu_ceiling_that_preempts_wall_time(self) -> None:
        config: dict[str, object] = {
            "schema_version": 1,
            "command": ["/usr/bin/sandbox-exec"],
            "cpu_seconds": 7,
            "cwd": "/",
            "descriptor_probe_fd": 513,
            "environment": {},
            "executor_configuration_digest": _DIGEST,
            "file_size_bytes": 1024,
            "open_files": 512,
            "wall_timeout_seconds": 5.0,
        }

        def parse(value: dict[str, object]) -> dict[str, object]:
            payload = canonical_json_bytes(value)
            read_fd, write_fd = os.pipe()
            try:
                os.write(write_fd, payload)
                os.close(write_fd)
                write_fd = -1
                return darwin_worker._read_config(read_fd, sha256_digest(payload))
            finally:
                os.close(read_fd)
                if write_fd >= 0:
                    os.close(write_fd)

        self.assertEqual(parse(config), config)
        with self.assertRaisesRegex(darwin_worker.SetupFailure, "wall-time margin"):
            parse(dict(config, cpu_seconds=3))

    def test_policy_digest_binds_every_limit(self) -> None:
        policy = NativeDarwinExecutorV2Policy()
        changed = replace(policy, memory_poll_interval_milliseconds=11)
        validate_digest(policy.digest)
        self.assertNotEqual(policy.digest, changed.digest)
        with self.assertRaisesRegex(SchemaError, "must be positive"):
            NativeDarwinExecutorV2Policy(max_stdout_bytes=True)
        with self.assertRaisesRegex(SchemaError, "per-file"):
            NativeDarwinExecutorV2Policy(
                max_output_file_bytes=2, max_aggregate_output_bytes=1
            )

    def test_capability_requires_zero_probe_exit_and_all_distinct_facts(self) -> None:
        report = _capability_report()
        self.assertTrue(report.enforceable)
        self.assertFalse(_capability_report(probe_exit_code=1).enforceable)
        self.assertFalse(_capability_report(denied_undeclared_read=False).enforceable)
        self.assertTrue(_capability_report(denied_undeclared_write=True).enforceable)
        self.assertFalse(_capability_report(denied_undeclared_write=False).enforceable)

    def test_stable_identity_binds_contract_but_excludes_fresh_nonce(self) -> None:
        first = _capability_report(probe_run_nonce="a" * 64)
        second = _capability_report(probe_run_nonce="b" * 64)
        self.assertEqual(first.stable_digest, second.stable_digest)
        self.assertNotEqual(first.digest, second.digest)
        stable = first.stable_identity_object()
        self.assertIn("required_observation_contract", stable)
        self.assertIn("probe_exit_code_zero", stable["required_observation_contract"])
        self.assertNotIn("probe_run_nonce", stable)

    def test_architecture_classes_and_semantics_are_exact_and_distinct(self) -> None:
        self.assertFalse(NativeDarwinExecutorV2Arm64.authority_eligible)
        self.assertFalse(NativeDarwinExecutorV2X86_64.authority_eligible)
        self.assertEqual(NativeDarwinExecutorV2Arm64.interface_version, "core.darwin-executor/2")
        self.assertEqual(NativeDarwinExecutorV2Arm64.native_machine, "arm64")
        self.assertEqual(NativeDarwinExecutorV2X86_64.native_machine, "x86_64")
        self.assertNotEqual(
            NativeDarwinExecutorV2Arm64.isolation_backend,
            NativeDarwinExecutorV2X86_64.isolation_backend,
        )
        self.assertEqual(NativeDarwinExecutorV2Arm64.memory_semantics, DARWIN_V2_MEMORY_SEMANTICS)
        self.assertEqual(NativeDarwinExecutorV2Arm64.descriptor_closure, DARWIN_V2_DESCRIPTOR_CLOSURE)

    def test_binding_schema_rejects_ambient_or_mutable_shapes(self) -> None:
        with self.assertRaisesRegex(SchemaError, "absolute Path"):
            NativeDarwinExecutableBindingV2(Path("python"), _DIGEST)
        with self.assertRaisesRegex(SchemaError, "exact tuple"):
            NativeDarwinExecutableBindingV2(
                Path("/python"), _DIGEST, runtime_read_paths=[]  # type: ignore[arg-type]
            )


@unittest.skipUnless(sys.platform == "darwin", "native Darwin integration test")
class NativeDarwinV2IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _XCODE_PYTHON.is_file() or not _XCODE_RUNTIME.is_dir():
            raise unittest.SkipTest("exact Xcode Python runtime is unavailable")
        cls.temporary = tempfile.TemporaryDirectory(prefix="pg-darwin-v2-test-")
        cls.root = Path(cls.temporary.name).resolve(strict=True)
        digest = "sha256:" + hashlib.sha256(_XCODE_PYTHON.read_bytes()).hexdigest()
        binding = NativeDarwinExecutableBindingV2(
            _XCODE_PYTHON, digest, (_XCODE_RUNTIME,), ()
        )
        executor_type = (
            NativeDarwinExecutorV2Arm64
            if os.uname().machine == "arm64"
            else NativeDarwinExecutorV2X86_64
        )
        cls.executor = executor_type(
            executable_bindings={"python": binding},
            execution_roots=(cls.root,),
            launcher_python=_XCODE_PYTHON,
            launcher_runtime_read_paths=(_XCODE_RUNTIME,),
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _directories(self, name: str) -> tuple[Path, Path, Path]:
        root = self.root / name
        working, inputs, output = root / "working", root / "inputs", root / "output"
        working.mkdir(parents=True)
        inputs.mkdir()
        output.mkdir()
        return working, inputs, output

    def test_connect_probe_endpoint_is_live_outside_seatbelt(self) -> None:
        listener, port = _open_live_loopback_probe_listener()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2.0):
                accepted, _address = listener.accept()
                accepted.close()
        finally:
            listener.close()

    def test_fresh_capabilities_pass_and_have_distinct_evidence(self) -> None:
        first = self.executor.capability_report()
        second = self.executor.capability_report()
        self.assertTrue(first.enforceable)
        self.assertTrue(second.enforceable)
        self.assertNotEqual(first.probe_run_nonce, second.probe_run_nonce)
        self.assertNotEqual(first.digest, second.digest)
        self.assertEqual(first.stable_digest, second.stable_digest)

    def test_configuration_binds_execution_root_identity_across_restart(self) -> None:
        configuration = json.loads(self.executor.configuration_bytes)
        retained = configuration["execution_roots"][0]
        observed = self.root.stat(follow_symlinks=False)
        self.assertEqual(
            retained,
            {
                "path": self.root.as_posix(),
                "device": observed.st_dev,
                "inode": observed.st_ino,
                "mode": observed.st_mode,
                "uid": observed.st_uid,
            },
        )

        from proofgraph.verification_native_darwin_deployment_v2 import (
            NativeDarwinDeploymentV2Error,
            native_darwin_executor_deployment_configuration_v2,
            reconstruct_native_darwin_executor_v2,
        )

        replay_root = self.root / "restart-root"
        replay_root.mkdir(mode=0o700)
        executor_type = type(self.executor)
        binding = NativeDarwinExecutableBindingV2(
            _XCODE_PYTHON,
            "sha256:" + hashlib.sha256(_XCODE_PYTHON.read_bytes()).hexdigest(),
            (_XCODE_RUNTIME,),
            (),
        )
        original = executor_type(
            executable_bindings={"python": binding},
            execution_roots=(replay_root,),
            launcher_python=_XCODE_PYTHON,
            launcher_runtime_read_paths=(_XCODE_RUNTIME,),
        )
        retained_configuration = (
            native_darwin_executor_deployment_configuration_v2(original)
        )
        replay_root.rmdir()
        replay_root.mkdir(mode=0o700)
        replay_root.chmod(0o750)
        with self.assertRaisesRegex(
            NativeDarwinDeploymentV2Error, "cannot be reconstructed"
        ):
            reconstruct_native_darwin_executor_v2(retained_configuration)

    def test_execution_reads_declared_input_and_harvests_output(self) -> None:
        working, inputs, output = self._directories("success")
        (inputs / "value").write_text("proofgraph", encoding="utf-8")
        request = ExecutionRequest(
            attempt_id="1" * 64,
            node_spec_digest=_DIGEST,
            command=(
                "python", "-I", "-S", "-B", "-c",
                "import os,pathlib; pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'],'value').write_text(pathlib.Path('../inputs/value').read_text())",
            ),
            input_paths=(inputs,),
            output_directory=output,
            working_directory=working,
            timeout_seconds=5,
            memory_bytes=256 * 1024 * 1024,
            process_limit=1,
        )
        result = self.executor.execute(request)
        self.assertEqual(result.exit_status, "succeeded", result.stderr)
        self.assertEqual((output / "value").read_text(), "proofgraph")
        self.assertEqual(result.output_paths, (output / "value",))
        self.assertIsNotNone(result.peak_memory_bytes)

    def test_output_symlink_is_rejected_descriptor_relatively(self) -> None:
        working, _inputs, output = self._directories("symlink")
        request = ExecutionRequest(
            attempt_id="2" * 64,
            node_spec_digest=_DIGEST,
            command=(
                "python", "-I", "-S", "-B", "-c",
                "import os,pathlib; pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'],'link').symlink_to('/tmp')",
            ),
            input_paths=(),
            output_directory=output,
            working_directory=working,
            timeout_seconds=5,
            memory_bytes=256 * 1024 * 1024,
            process_limit=1,
        )
        result = self.executor.execute(request)
        self.assertEqual(result.exit_status, "invalid_output")
        self.assertEqual(result.output_paths, ())

    def test_parent_and_wait4_memory_acceptance_ceiling_rejects_excess(self) -> None:
        working, _inputs, output = self._directories("memory")
        request = ExecutionRequest(
            attempt_id="3" * 64,
            node_spec_digest=_DIGEST,
            command=(
                "python", "-I", "-S", "-B", "-c",
                "value=bytearray(128*1024*1024); value[:]=b'x'*len(value)",
            ),
            input_paths=(),
            output_directory=output,
            working_directory=working,
            timeout_seconds=10,
            memory_bytes=64 * 1024 * 1024,
            process_limit=1,
        )
        result = self.executor.execute(request)
        self.assertEqual(result.exit_status, "resource_limit", result.stderr)
        self.assertGreater(result.peak_memory_bytes or 0, request.memory_bytes)

    def test_authority_is_deliberately_not_owned_by_low_level_executor(self) -> None:
        with self.assertRaisesRegex(IsolationError, "authority-ineligible"):
            self.executor.require_authoritative()


if __name__ == "__main__":
    unittest.main()
