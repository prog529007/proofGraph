from __future__ import annotations

from dataclasses import replace
import errno
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import proofgraph.executor_darwin_v2 as executor_darwin_v2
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
    _PROBE_DENIAL_HELPER_SOURCE,
    _PROBE_PROGRAM,
    _anonymous_verified_payload_file,
    _file_identity,
    _isolated_script_interpreter,
    _open_live_loopback_probe_listener,
    _open_live_unix_probe_listener,
    _require_acl_free_directory,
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
        "real_uid": 501,
        "effective_uid": 501,
        "real_gid": 20,
        "effective_gid": 20,
        "credential_taint_absent": True,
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
        "denied_unix_connect": True,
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
        "stable_unprivileged_identity": True,
    }
    values.update(overrides)
    return NativeDarwinCapabilityReportV2(**values)  # type: ignore[arg-type]


class NativeDarwinV2PortableSchemaTests(unittest.TestCase):
    def test_isolated_script_shebang_is_exact_and_ambient_forms_fail_closed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-script-binding-") as raw:
            root = Path(raw).resolve(strict=True)
            interpreter = root / "python"
            interpreter.write_bytes(b"native interpreter placeholder")
            interpreter.chmod(0o555)

            valid = root / "valid"
            valid.write_bytes(
                f"#!{interpreter.as_posix()} -I\nprint('ok')\n".encode("utf-8")
            )
            valid.chmod(0o555)
            self.assertEqual(
                _isolated_script_interpreter(
                    _file_identity(valid, label="valid script"),
                    label="valid script",
                ),
                interpreter,
            )

            for name, shebang in (
                ("ambient", b"#!/usr/bin/env python3\n"),
                ("missing-isolation", f"#!{interpreter}\n".encode("utf-8")),
                ("extra-argument", f"#!{interpreter} -I -S\n".encode("utf-8")),
                ("relative", b"#!python3 -I\n"),
                ("unterminated", b"#!/exact/python -I"),
            ):
                script = root / name
                script.write_bytes(shebang + b"print('unsafe')\n")
                script.chmod(0o555)
                with self.subTest(name=name), self.assertRaises(IsolationError):
                    _isolated_script_interpreter(
                        _file_identity(script, label=name),
                        label=name,
                    )

            alias = root / "python-alias"
            alias.symlink_to(interpreter)
            linked = root / "linked"
            linked.write_bytes(
                f"#!{alias.as_posix()} -I\nprint('unsafe')\n".encode("utf-8")
            )
            linked.chmod(0o555)
            with self.assertRaisesRegex(IsolationError, "canonical executable file"):
                _isolated_script_interpreter(
                    _file_identity(linked, label="linked script"),
                    label="linked script",
                )

    def test_implementation_digest_changes_for_every_declared_source(self) -> None:
        expected = {
            "_verification_filesystem_safety_v2.py",
            "canonical.py",
            "errors.py",
            "interfaces.py",
            "executor_darwin_v2.py",
            "_executor_darwin_v2_worker.py",
        }
        original_file_identity = executor_darwin_v2._file_identity
        observed: set[str] = set()

        def observe(path: Path, *, label: str):
            observed.add(path.name)
            return original_file_identity(path, label=label)

        with mock.patch.object(
            executor_darwin_v2,
            "_file_identity",
            side_effect=observe,
        ):
            baseline = NativeDarwinExecutorV2Arm64.implementation_digest()
        self.assertEqual(observed, expected)

        for target in expected:
            def altered(path: Path, *, label: str, selected: str = target):
                identity = original_file_identity(path, label=label)
                if path.name == selected:
                    return replace(
                        identity,
                        digest=sha256_digest(
                            identity.digest.encode("ascii") + b"identity mutation"
                        ),
                    )
                return identity

            with self.subTest(source=target), mock.patch.object(
                executor_darwin_v2,
                "_file_identity",
                side_effect=altered,
            ):
                self.assertNotEqual(
                    NativeDarwinExecutorV2Arm64.implementation_digest(),
                    baseline,
                )

    def test_worker_payload_is_copied_to_a_digest_bound_linkless_descriptor(
        self,
    ) -> None:
        payload = b"print('trusted worker')\n"
        expected_digest = sha256_digest(payload)
        handle = _anonymous_verified_payload_file(
            payload,
            expected_digest=expected_digest,
            label="test worker",
        )
        try:
            metadata = os.fstat(handle.fileno())
            self.assertEqual(metadata.st_nlink, 0)
            self.assertEqual(handle.read(), payload)
        finally:
            handle.close()

        with self.assertRaisesRegex(IsolationError, "retained payload digest"):
            _anonymous_verified_payload_file(
                payload + b"malicious",
                expected_digest=expected_digest,
                label="test worker",
            )

    def test_probe_denials_reject_unrelated_operating_system_errors(self) -> None:
        namespace: dict[str, object] = {}
        exec(_PROBE_DENIAL_HELPER_SOURCE, namespace)
        expected_denial = namespace["expected_denial"]
        self.assertTrue(callable(expected_denial))
        for error_number in (errno.ENOENT, errno.ENOMEM, errno.EMFILE, errno.ESRCH):
            error = OSError(error_number, "unrelated failure")
            with self.subTest(error_number=error_number, kind="policy"):
                self.assertFalse(expected_denial(error))  # type: ignore[operator]
            with self.subTest(error_number=error_number, kind="process"):
                self.assertFalse(  # type: ignore[operator]
                    expected_denial(error, process_creation=True)
                )
        for error_number in (errno.EACCES, errno.EPERM):
            error = OSError(error_number, "policy denial")
            self.assertTrue(expected_denial(error))  # type: ignore[operator]
        self.assertFalse(expected_denial(OSError(errno.EAGAIN, "limit")))  # type: ignore[operator]
        self.assertTrue(  # type: ignore[operator]
            expected_denial(
                OSError(errno.EAGAIN, "process limit"),
                process_creation=True,
            )
        )
        self.assertIn("os.posix_spawn(\n        allowed_spawn", _PROBE_PROGRAM)
        self.assertNotIn("/usr/bin/true", _PROBE_PROGRAM)

    def test_file_and_directory_custody_reject_unprovable_extended_acls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-acl-unit-") as raw:
            root = Path(raw).resolve(strict=True)
            critical = root / "critical.bin"
            critical.write_bytes(b"critical")
            with mock.patch(
                "proofgraph.executor_darwin_v2."
                "require_no_extended_darwin_acl_v2",
                side_effect=OSError("unsafe ACL"),
            ):
                with self.assertRaisesRegex(IsolationError, "extended-ACL custody"):
                    _file_identity(critical, label="critical file")
                with self.assertRaisesRegex(IsolationError, "extended-ACL custody"):
                    _require_acl_free_directory(
                        root,
                        root.stat(follow_symlinks=False),
                        label="execution root",
                    )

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

    def test_network_policy_identity_binds_unix_connect_probe(self) -> None:
        from proofgraph import verification_runtime_v2

        retained: dict[str, object] = {}

        def observe(value: object) -> bytes:
            if isinstance(value, dict):
                retained.update(value)
            return canonical_json_bytes(value)

        executor = object.__new__(NativeDarwinExecutorV2Arm64)
        with mock.patch.object(
            verification_runtime_v2,
            "canonical_json_bytes",
            side_effect=observe,
        ):
            observed = verification_runtime_v2.native_darwin_v2_network_policy_digest(
                executor
            )
        validate_digest(observed)
        self.assertEqual(
            retained["profile"],
            "proofgraph.native-darwin-v2-network-policy/2",
        )
        self.assertEqual(
            retained["qualification_probes"],
            ["inet-bind", "inet-connect", "unix-bind", "unix-connect"],
        )

    def test_capability_requires_zero_probe_exit_and_all_distinct_facts(self) -> None:
        report = _capability_report()
        self.assertTrue(report.enforceable)
        self.assertFalse(_capability_report(probe_exit_code=1).enforceable)
        self.assertFalse(_capability_report(denied_undeclared_read=False).enforceable)
        self.assertTrue(_capability_report(denied_undeclared_write=True).enforceable)
        self.assertFalse(_capability_report(denied_undeclared_write=False).enforceable)
        self.assertFalse(_capability_report(denied_unix_connect=False).enforceable)
        self.assertFalse(
            _capability_report(
                real_uid=0,
                effective_uid=0,
                stable_unprivileged_identity=False,
            ).enforceable
        )
        self.assertFalse(
            _capability_report(credential_taint_absent=False).enforceable
        )
        with self.assertRaisesRegex(SchemaError, "retained UID/GID facts"):
            _capability_report(real_uid=0, effective_uid=0)

    def test_process_identity_requires_stable_nonroot_credentials(self) -> None:
        valid = (501, 501, 20, 20, True)
        with mock.patch.object(os, "getuid", return_value=valid[0]), mock.patch.object(
            os, "geteuid", return_value=valid[1]
        ), mock.patch.object(os, "getgid", return_value=valid[2]), mock.patch.object(
            os, "getegid", return_value=valid[3]
        ), mock.patch.object(
            executor_darwin_v2,
            "_native_darwin_credential_taint_absent",
            return_value=True,
        ):
            self.assertEqual(
                executor_darwin_v2._native_darwin_process_identity(), valid
            )

        for identity in (
            (0, 0, 20, 20),
            (501, 0, 20, 20),
            (501, 501, 0, 0),
            (501, 501, 20, 0),
        ):
            with self.subTest(identity=identity), mock.patch.object(
                os, "getuid", return_value=identity[0]
            ), mock.patch.object(
                os, "geteuid", return_value=identity[1]
            ), mock.patch.object(
                os, "getgid", return_value=identity[2]
            ), mock.patch.object(
                os, "getegid", return_value=identity[3]
            ), mock.patch.object(
                executor_darwin_v2,
                "_native_darwin_credential_taint_absent",
                return_value=True,
            ), self.assertRaisesRegex(IsolationError, "equal nonzero"):
                executor_darwin_v2._native_darwin_process_identity()

        with mock.patch.object(os, "getuid", return_value=501), mock.patch.object(
            os, "geteuid", return_value=501
        ), mock.patch.object(os, "getgid", return_value=20), mock.patch.object(
            os, "getegid", return_value=20
        ), mock.patch.object(
            executor_darwin_v2,
            "_native_darwin_credential_taint_absent",
            return_value=False,
        ), self.assertRaisesRegex(IsolationError, "credential taint"):
            executor_darwin_v2._native_darwin_process_identity()

    def test_native_intel_accepts_absent_translation_and_arm_capability_oids(
        self,
    ) -> None:
        identity = SimpleNamespace(
            sysname="Darwin",
            machine="x86_64",
            release="25.6.0",
        )
        process_identity = (501, 501, 20, 20, True)
        with (
            mock.patch.object(os, "uname", return_value=identity),
            mock.patch.object(
                executor_darwin_v2.platform,
                "mac_ver",
                return_value=("26.6", ("", "", ""), ""),
            ),
            mock.patch.object(
                executor_darwin_v2,
                "_sysctl_integer",
                side_effect=(None, None),
            ) as sysctl,
            mock.patch.object(
                executor_darwin_v2,
                "_native_darwin_process_identity",
                return_value=process_identity,
            ),
        ):
            observed = executor_darwin_v2._native_darwin_identity("x86_64")

        self.assertEqual(observed, ("25.6.0", "26.6", False, *process_identity))
        self.assertEqual(
            tuple(call.args[0] for call in sysctl.call_args_list),
            (b"sysctl.proc_translated", b"hw.optional.arm64"),
        )

    def test_sysctl_treats_only_enoent_as_an_absent_darwin_oid(self) -> None:
        class MissingSysctlLibrary:
            @staticmethod
            def sysctlbyname(*_arguments: object) -> int:
                return -1

        with (
            mock.patch.object(
                executor_darwin_v2.ctypes,
                "CDLL",
                return_value=MissingSysctlLibrary(),
            ),
            mock.patch.object(
                executor_darwin_v2.ctypes,
                "get_errno",
                return_value=errno.ENOENT,
            ),
            mock.patch.object(
                executor_darwin_v2.os,
                "uname",
                return_value=SimpleNamespace(sysname="Darwin"),
            ),
        ):
            self.assertIsNone(
                executor_darwin_v2._sysctl_integer(b"sysctl.proc_translated")
            )

        with (
            mock.patch.object(
                executor_darwin_v2.ctypes,
                "CDLL",
                return_value=MissingSysctlLibrary(),
            ),
            mock.patch.object(
                executor_darwin_v2.ctypes,
                "get_errno",
                return_value=errno.ENOTSUP,
            ),
            mock.patch.object(
                executor_darwin_v2.os,
                "uname",
                return_value=SimpleNamespace(sysname="Darwin"),
            ),
            self.assertRaisesRegex(IsolationError, "cannot read sysctl"),
        ):
            executor_darwin_v2._sysctl_integer(b"sysctl.proc_translated")

    def test_native_identity_rejects_missing_arm_marker_or_arm_capable_x86(
        self,
    ) -> None:
        identities = {
            "arm64": SimpleNamespace(
                sysname="Darwin",
                machine="arm64",
                release="25.6.0",
            ),
            "x86_64": SimpleNamespace(
                sysname="Darwin",
                machine="x86_64",
                release="25.6.0",
            ),
        }
        for machine, values in (
            ("arm64", (None,)),
            ("x86_64", (None, 1)),
        ):
            with (
                self.subTest(machine=machine, values=values),
                mock.patch.object(os, "uname", return_value=identities[machine]),
                mock.patch.object(
                    executor_darwin_v2,
                    "_sysctl_integer",
                    side_effect=values,
                ),
                self.assertRaisesRegex(IsolationError, "translation state"),
            ):
                executor_darwin_v2._native_darwin_identity(machine)

    def test_credential_taint_probe_is_exact_and_fails_closed(self) -> None:
        class FakeFunction:
            def __init__(self, result: object) -> None:
                self.result = result

            def __call__(self) -> object:
                return self.result

        class FakeLibrary:
            def __init__(self, result: object) -> None:
                self.issetugid = FakeFunction(result)

        for observed, expected in ((0, True), (1, False)):
            with self.subTest(observed=observed), mock.patch.object(
                executor_darwin_v2.ctypes,
                "CDLL",
                return_value=FakeLibrary(observed),
            ):
                self.assertIs(
                    executor_darwin_v2._native_darwin_credential_taint_absent(),
                    expected,
                )
        with mock.patch.object(
            executor_darwin_v2.ctypes, "CDLL", return_value=object()
        ), self.assertRaisesRegex(IsolationError, "cannot establish"):
            executor_darwin_v2._native_darwin_credential_taint_absent()
        with mock.patch.object(
            executor_darwin_v2.ctypes,
            "CDLL",
            return_value=FakeLibrary(2),
        ), self.assertRaisesRegex(IsolationError, "invalid credential-taint"):
            executor_darwin_v2._native_darwin_credential_taint_absent()

    def test_stable_identity_binds_contract_but_excludes_fresh_nonce(self) -> None:
        first = _capability_report(probe_run_nonce="a" * 64)
        second = _capability_report(probe_run_nonce="b" * 64)
        self.assertEqual(first.stable_digest, second.stable_digest)
        self.assertNotEqual(first.digest, second.digest)
        stable = first.stable_identity_object()
        self.assertIn("required_observation_contract", stable)
        self.assertIn("probe_exit_code_zero", stable["required_observation_contract"])
        self.assertIn("denied_unix_connect", stable["required_observation_contract"])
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

        with tempfile.TemporaryDirectory(
            prefix=".pg-darwin-unix-listener-test-", dir="/private/tmp"
        ) as raw_unix_directory:
            unix_path = Path(raw_unix_directory).resolve(strict=True) / "listener.sock"
            unix_listener = _open_live_unix_probe_listener(unix_path)
            try:
                control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    control.settimeout(2.0)
                    control.connect(unix_path.as_posix())
                    accepted, _address = unix_listener.accept()
                    accepted.close()
                finally:
                    control.close()
            finally:
                unix_listener.close()

    def test_fresh_capabilities_pass_and_have_distinct_evidence(self) -> None:
        first = self.executor.capability_report()
        second = self.executor.capability_report()
        self.assertTrue(first.enforceable)
        self.assertTrue(second.enforceable)
        self.assertTrue(first.denied_unix_connect)
        self.assertTrue(second.denied_unix_connect)
        self.assertNotEqual(first.probe_run_nonce, second.probe_run_nonce)
        self.assertNotEqual(first.digest, second.digest)
        self.assertEqual(first.stable_digest, second.stable_digest)

    def test_retained_worker_bytes_are_digest_bound_at_every_launch(self) -> None:
        original = self.executor._worker_source
        self.assertEqual(
            sha256_digest(original),
            self.executor._worker_identity.digest,
        )
        try:
            self.executor._worker_source = original + b"\n# substituted worker\n"
            with self.assertRaisesRegex(IsolationError, "retained payload digest"):
                self.executor.capability_report()
        finally:
            self.executor._worker_source = original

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

    def test_exact_isolated_script_binding_executes_and_reconstructs(self) -> None:
        from proofgraph.verification_native_darwin_deployment_v2 import (
            native_darwin_executor_deployment_configuration_v2,
            reconstruct_native_darwin_executor_v2,
        )

        script = self.root / "exact-isolated-script"
        script.write_bytes(
            (
                f"#!{_XCODE_PYTHON.as_posix()} -I\n"
                "import os, pathlib, sys\n"
                "pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], 'result')."
                "write_text(str(sys.flags.isolated) + ':' + sys.argv[1])\n"
            ).encode("utf-8")
        )
        script.chmod(0o555)
        binding = NativeDarwinExecutableBindingV2(
            script,
            sha256_digest(script.read_bytes()),
            (_XCODE_RUNTIME,),
            (_XCODE_PYTHON,),
        )
        executor = type(self.executor)(
            executable_bindings={"isolated-script": binding},
            execution_roots=(self.root,),
            launcher_python=_XCODE_PYTHON,
            launcher_runtime_read_paths=(_XCODE_RUNTIME,),
        )
        retained = native_darwin_executor_deployment_configuration_v2(executor)
        reconstructed = reconstruct_native_darwin_executor_v2(retained)
        working, _inputs, output = self._directories("isolated-script")
        result = reconstructed.execute(
            ExecutionRequest(
                attempt_id="4" * 64,
                node_spec_digest=_DIGEST,
                command=("isolated-script", "proofgraph"),
                input_paths=(),
                output_directory=output,
                working_directory=working,
                timeout_seconds=5,
                memory_bytes=256 * 1024 * 1024,
                process_limit=1,
            )
        )
        self.assertEqual(result.exit_status, "succeeded", result.stderr)
        self.assertEqual((output / "result").read_text(), "1:proofgraph")

    def test_isolated_script_binding_requires_exact_shebang_interpreter(self) -> None:
        script = self.root / "missing-interpreter-binding"
        script.write_bytes(
            f"#!{_XCODE_PYTHON.as_posix()} -I\nprint('never')\n".encode("utf-8")
        )
        script.chmod(0o555)
        binding = NativeDarwinExecutableBindingV2(
            script,
            sha256_digest(script.read_bytes()),
            (_XCODE_RUNTIME,),
            (),
        )
        with self.assertRaisesRegex(IsolationError, "exact shebang interpreter"):
            type(self.executor)(
                executable_bindings={"isolated-script": binding},
                execution_roots=(self.root,),
                launcher_python=_XCODE_PYTHON,
                launcher_runtime_read_paths=(_XCODE_RUNTIME,),
            )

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
