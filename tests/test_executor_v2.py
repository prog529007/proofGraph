from __future__ import annotations

from dataclasses import asdict, replace
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph.errors import IsolationError, SchemaError
from proofgraph.executor_v2 import (
    ExecutableBindingV2,
    LANDLOCK_V2_HANDLED_ACCESS_FS,
    LANDLOCK_V2_HANDLED_ACCESS_NET,
    LANDLOCK_V2_MINIMUM_ABI,
    LANDLOCK_V2_SCOPED,
    LINUX_V2_CPU_LIMIT_SEMANTICS,
    LINUX_V2_CPU_WALL_MARGIN_SECONDS,
    LINUX_V2_DESCRIPTOR_CLOSURE,
    PROOFGRAPH_DESCRIPTOR_PROBE_FD_ENVIRONMENT_KEY,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Arm64CapabilityReport,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
    local_executor_v2_cpu_limit_seconds,
    native_elf_interpreter_v2,
)
from proofgraph.interfaces import ExecutionRequest
from proofgraph.models import ValidatorResultProtocol
from proofgraph.reproduction import (
    ReproductionExecutionError,
    run_and_issue_reproduction,
)
from proofgraph.runtime import RuntimeWorkspace, ValidationExecutionError
from proofgraph.verification_execution_v2 import (
    VERIFICATION_EXECUTION_GENERATION_V2,
    review_validator_result_bytes_v2,
)
import proofgraph._executor_v2_worker as worker
import proofgraph.executor_v2 as executor_v2
from tests._linux_runtime_trace_support import (
    read_traced_runtime_directories,
    trace_python_runtime_files,
)


_RUNTIME_IMPORT_PROBE = """
from __future__ import annotations
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import pathlib
import resource
import signal
import socket
import stat
import sys
import threading
ctypes.CDLL("libseccomp.so.2")
"""
_NATIVE_LINUX_V2_PROBE_ENABLED = (
    sys.platform.startswith("linux")
    and os.environ.get("PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE") == "1"
)
_NATIVE_LINUX_V2_PROBE_SKIP = (
    "set PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE=1 in a native Linux V2 lane"
)
_NATIVE_LINUX_V2_X86_64_PROBE_ENABLED = (
    _NATIVE_LINUX_V2_PROBE_ENABLED and os.uname().machine == "x86_64"
)
_NATIVE_LINUX_V2_ARM64_PROBE_ENABLED = (
    _NATIVE_LINUX_V2_PROBE_ENABLED and os.uname().machine == "aarch64"
)


def _trace_python_runtime_files(root: Path) -> tuple[Path, ...] | None:
    """Discover a liveness allowlist; the sandbox still enforces exact files.

    The trace is never authority evidence and never runs the adversarial probe.
    It only discovers the regular files used by the fixed Python/worker import
    surface.  An incomplete trace causes the later sandbox execution to fail
    closed.
    """

    return trace_python_runtime_files(
        root,
        import_probe=_RUNTIME_IMPORT_PROBE,
        required=False,
    )


def _minimal_elf(machine: int) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    header[16:18] = (2).to_bytes(2, "little")
    header[18:20] = machine.to_bytes(2, "little")
    return bytes(header)


def _minimal_x86_64_elf() -> bytes:
    return _minimal_elf(62)


def _minimal_aarch64_elf() -> bytes:
    return _minimal_elf(183)


def _dynamic_elf(machine: int, interpreter: str) -> bytes:
    encoded = interpreter.encode("utf-8") + b"\0"
    header = bytearray(_minimal_elf(machine))
    program_offset = 64
    payload_offset = program_offset + 56
    header[32:40] = program_offset.to_bytes(8, "little")
    header[54:56] = (56).to_bytes(2, "little")
    header[56:58] = (1).to_bytes(2, "little")
    program = bytearray(56)
    program[0:4] = (3).to_bytes(4, "little")  # PT_INTERP
    program[8:16] = payload_offset.to_bytes(8, "little")
    program[32:40] = len(encoded).to_bytes(8, "little")
    return bytes(header + program + encoded)


class LocalExecutorV2PolicyTests(unittest.TestCase):
    def test_cpu_limit_preserves_exact_two_second_wall_margin(self) -> None:
        self.assertEqual(LINUX_V2_CPU_WALL_MARGIN_SECONDS, 2)
        self.assertEqual(worker._CPU_WALL_MARGIN_SECONDS, 2)
        self.assertEqual(
            LINUX_V2_CPU_LIMIT_SEMANTICS,
            "rlimit-cpu-hard-max-one-ceil-wall-timeout-minus-two-seconds-"
            "before-command-execve/1",
        )
        self.assertEqual(
            {
                timeout: local_executor_v2_cpu_limit_seconds(timeout)
                for timeout in (0.1, 1, 2, 3, 3.1, 5)
            },
            {0.1: 1, 1: 1, 2: 1, 3: 1, 3.1: 2, 5: 3},
        )
        for invalid in (True, 0, -1, float("inf"), float("nan"), "3"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                SchemaError,
                "positive finite",
            ):
                local_executor_v2_cpu_limit_seconds(invalid)  # type: ignore[arg-type]

    def test_worker_rejects_cpu_limit_without_exact_wall_margin(self) -> None:
        config: dict[str, object] = {
            "schema_version": 2,
            "command": ["/proc/self/fd/3"],
            "command_fd": 3,
            "command_format": "native-elf",
            "cpu_seconds": 1,
            "cwd_fd": 4,
            "descriptor_probe_fd": 17,
            "environment": {
                PROOFGRAPH_DESCRIPTOR_PROBE_FD_ENVIRONMENT_KEY: "17"
            },
            "executor_configuration_digest": "sha256:" + "0" * 64,
            "file_size_bytes": 1024,
            "launcher_fds": [6, 7],
            "memory_bytes": 1024,
            "open_files": 16,
            "output_fd": 5,
            "execute_fds": [3],
            "read_file_fds": [],
            "read_dir_fds": [],
            "read_tree_fds": [],
            "wall_timeout_seconds": 3.0,
        }
        self.assertIs(worker._validate_config(config), config)
        self.assertIsNotNone(worker._validate_config(dict(config, read_dir_fds=[8])))
        for invalid in ([3], [5], [8, 8], [True], "8"):
            with self.subTest(read_dir_fds=invalid), self.assertRaises(worker.SetupFailure):
                worker._validate_config(dict(config, read_dir_fds=invalid))
        with self.assertRaisesRegex(worker.SetupFailure, "schema is unsupported"):
            worker._validate_config(dict(config, schema_version=1))

        script_chain = dict(
            config,
            command=["/exact/reproducer"],
            command_format="isolated-shebang",
            execute_fds=[3, 8, 9],
        )
        self.assertIs(worker._validate_config(script_chain), script_chain)
        static_script_chain = dict(script_chain, execute_fds=[3, 8])
        self.assertIs(worker._validate_config(static_script_chain), static_script_chain)
        with self.assertRaisesRegex(worker.SetupFailure, "interpreter-chain bound"):
            worker._validate_config(dict(script_chain, execute_fds=[3, 8, 9, 10]))
        with self.assertRaisesRegex(worker.SetupFailure, "interpreter-chain bound"):
            worker._validate_config(dict(script_chain, execute_fds=[3]))
        with self.assertRaisesRegex(worker.SetupFailure, "interpreter-chain bound"):
            worker._validate_config(dict(config, execute_fds=[3, 8, 9]))
        for invalid_format in (True, "script", []):
            with self.subTest(invalid_format=invalid_format), self.assertRaisesRegex(
                worker.SetupFailure,
                "command_format is invalid",
            ):
                worker._validate_config(
                    dict(config, command_format=invalid_format)
                )

        mismatched = dict(config, cpu_seconds=2)
        with self.assertRaisesRegex(worker.SetupFailure, "wall-time margin"):
            worker._validate_config(mismatched)
        with self.assertRaisesRegex(
            worker.SetupFailure,
            "wall_timeout_seconds is invalid",
        ):
            worker._validate_config(dict(config, wall_timeout_seconds=3))

        with mock.patch.object(worker.resource, "setrlimit") as setrlimit:
            worker._apply_resource_limits(config)
        setrlimit.assert_any_call(worker.resource.RLIMIT_CPU, (1, 1))

        with self.assertRaisesRegex(
            worker.SetupFailure,
            "sentinel binding is invalid",
        ):
            worker._validate_config(dict(config, descriptor_probe_fd=16))
        with self.assertRaisesRegex(
            worker.SetupFailure,
            "schema is unsupported",
        ):
            missing_sentinel = dict(config)
            del missing_sentinel["descriptor_probe_fd"]
            worker._validate_config(missing_sentinel)

    def test_policy_digest_binds_every_limit(self) -> None:
        first = LocalExecutorV2Policy()
        second = replace(first, max_stdout_bytes=first.max_stdout_bytes + 1)
        validate_digest(first.digest)
        self.assertNotEqual(first.digest, second.digest)

    def test_policy_rejects_incoherent_and_boolean_limits(self) -> None:
        with self.assertRaisesRegex(SchemaError, "must be positive"):
            LocalExecutorV2Policy(max_stdout_bytes=True)
        with self.assertRaisesRegex(SchemaError, "per-file"):
            LocalExecutorV2Policy(
                max_output_file_bytes=2,
                max_aggregate_output_bytes=1,
            )
        with self.assertRaisesRegex(SchemaError, "leave room"):
            LocalExecutorV2Policy(open_files=32, max_input_paths=32)

    def test_worker_deny_surface_includes_required_isolation_classes(self) -> None:
        denied = worker._denied_syscalls()
        self.assertTrue(
            {
                "socket",
                "socketpair",
                "fork",
                "vfork",
                "msgget",
                "msgsnd",
                "msgrcv",
                "semget",
                "semop",
                "shmget",
                "shmat",
                "mq_open",
                "pidfd_send_signal",
                "unshare",
                "chmod",
                "fchmodat2",
                "chown",
                "capset",
                "finit_module",
                "utimensat",
                "setxattr",
                "removexattr",
                "setgroups",
                "setuid",
                "umask",
                "ioctl",
                "setrlimit",
                "process_madvise",
                "process_mrelease",
                "sched_setaffinity",
                "setpriority",
            }.issubset(denied)
        )
        self.assertNotIn("clone", denied)
        self.assertNotIn("prlimit64", denied)
        self.assertEqual(worker._CLONE_THREAD, 0x00010000)

        arm64_denied = worker._denied_syscalls("aarch64")
        self.assertTrue(
            {
                "socket",
                "socketpair",
                "fchmodat",
                "fchmodat2",
                "fchownat",
                "linkat",
                "mknodat",
                "symlinkat",
                "utimensat",
            }.issubset(arm64_denied)
        )
        self.assertTrue(
            worker._AARCH64_ABSENT_DENIED_SYSCALLS.isdisjoint(arm64_denied)
        )
        self.assertNotIn("clone3", arm64_denied)

    def test_worker_has_no_project_import_boundary(self) -> None:
        source = Path(worker.__file__).read_text(encoding="utf-8")
        self.assertNotIn("from proofgraph", source)
        self.assertNotIn("import proofgraph", source)
        self.assertIn("Linux V2 requires Landlock ABI 6 or newer", source)
        self.assertLess(
            source.index("seccomp_arch_add(context"),
            source.index("for name in sorted(_denied_syscalls(selected_machine))"),
        )

    def test_worker_closes_the_complete_residual_descriptor_table(self) -> None:
        observed: list[tuple[int, int, int, int]] = []

        def fake_syscall(number: int, *arguments: object) -> int:
            observed.append(
                (
                    number,
                    *(argument.value for argument in arguments),  # type: ignore[attr-defined]
                )
            )
            return 0

        with mock.patch.object(worker, "_syscall", side_effect=fake_syscall):
            worker._close_range_except(11, 7)

        self.assertEqual(
            observed,
            [
                (worker._CLOSE_RANGE, 3, 6, 0),
                (worker._CLOSE_RANGE, 8, 10, 0),
                (
                    worker._CLOSE_RANGE,
                    12,
                    worker._CLOSE_RANGE_MAX_FD,
                    0,
                ),
            ],
        )

    def test_dynamic_high_descriptor_sentinel_does_not_replace_ambient_fd(self) -> None:
        if not hasattr(os, "pipe2") or not hasattr(fcntl, "F_DUPFD_CLOEXEC"):
            self.skipTest("atomic CLOEXEC descriptor allocation is unavailable")
        source_read, source_write = os.pipe2(os.O_CLOEXEC)
        occupied = sentinel = -1
        try:
            occupied = fcntl.fcntl(
                source_read,
                fcntl.F_DUPFD_CLOEXEC,
                128,
            )
            occupied_before = os.fstat(occupied)
            sentinel = executor_v2._reserve_descriptor_closure_sentinel(
                occupied
            )
            self.assertGreater(sentinel, occupied)
            occupied_after = os.fstat(occupied)
            self.assertEqual(
                (occupied_after.st_dev, occupied_after.st_ino, occupied_after.st_mode),
                (occupied_before.st_dev, occupied_before.st_ino, occupied_before.st_mode),
            )
            self.assertTrue(worker.stat.S_ISFIFO(os.fstat(sentinel).st_mode))
            self.assertFalse(os.get_inheritable(sentinel))
        finally:
            for descriptor in (sentinel, occupied, source_write, source_read):
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass

        with (
            mock.patch.object(
                executor_v2.fcntl,
                "fcntl",
                side_effect=OSError(errno.EMFILE, "descriptor table full"),
            ),
            self.assertRaisesRegex(
                IsolationError,
                "cannot allocate descriptor-closure sentinel",
            ),
        ):
            executor_v2._reserve_descriptor_closure_sentinel(128)

    def test_worker_close_range_is_mandatory_and_fail_closed(self) -> None:
        unavailable = OSError(errno.ENOSYS, "close_range unavailable")
        with (
            mock.patch.object(worker, "_syscall", side_effect=unavailable),
            self.assertRaisesRegex(
                worker.SetupFailure,
                "cannot close residual launcher descriptors with close_range",
            ),
        ):
            worker._close_range_except(7, 11)

        for descriptors in ((2,), (7, 7), (worker._CLOSE_RANGE_MAX_FD + 1,)):
            with self.subTest(descriptors=descriptors), self.assertRaisesRegex(
                worker.SetupFailure,
                "preserved descriptors are invalid",
            ):
                worker._close_range_except(*descriptors)

    def test_worker_closes_residual_descriptors_before_its_receipt(self) -> None:
        source = Path(worker.__file__).read_text(encoding="utf-8")
        main_source = source[source.index("def main(") :]
        precheck_offset = main_source.index(
            "_require_open_descriptor_closure_sentinel(descriptor_probe_fd)"
        )
        close_offset = main_source.index(
            "_close_range_except(command_fd, status_fd)"
        )
        postcheck_offset = main_source.index(
            "_require_closed_descriptor_closure_sentinel(descriptor_probe_fd)"
        )
        limit_offset = main_source.index("_apply_target_open_file_limit(config)")
        cloexec_offset = main_source.index("os.set_inheritable(command_fd, False)")
        seccomp_offset = main_source.rindex("_apply_seccomp(machine)")
        final_close_offset = main_source.rindex(
            "_close_range_except(command_fd, status_fd)"
        )
        final_postcheck_offset = main_source.rindex(
            "_require_closed_descriptor_closure_sentinel(descriptor_probe_fd)"
        )
        receipt_offset = main_source.index("_write_status(")
        status_close_offset = main_source.index("os.close(status_fd)")
        exec_offset = main_source.index("os.execve(")
        self.assertLess(precheck_offset, close_offset)
        self.assertLess(close_offset, postcheck_offset)
        self.assertLess(postcheck_offset, limit_offset)
        self.assertLess(limit_offset, cloexec_offset)
        self.assertLess(cloexec_offset, seccomp_offset)
        self.assertLess(seccomp_offset, final_close_offset)
        self.assertLess(final_close_offset, final_postcheck_offset)
        self.assertLess(final_postcheck_offset, receipt_offset)
        self.assertLess(receipt_offset, status_close_offset)
        self.assertLess(status_close_offset, exec_offset)
        self.assertNotIn("for descriptor in (", main_source)

    def test_worker_requires_fifo_precondition_and_exact_post_close_ebadf(self) -> None:
        read_descriptor, write_descriptor = os.pipe()
        try:
            worker._require_open_descriptor_closure_sentinel(read_descriptor)
            with self.assertRaisesRegex(worker.SetupFailure, "survived close_range"):
                worker._require_closed_descriptor_closure_sentinel(read_descriptor)
        finally:
            os.close(write_descriptor)
            os.close(read_descriptor)
        worker._require_closed_descriptor_closure_sentinel(read_descriptor)

        with tempfile.TemporaryFile() as regular:
            with self.assertRaisesRegex(worker.SetupFailure, "is not a FIFO"):
                worker._require_open_descriptor_closure_sentinel(regular.fileno())
        with (
            mock.patch.object(
                worker.os,
                "fstat",
                side_effect=OSError(errno.EIO, "unexpected descriptor error"),
            ),
            self.assertRaisesRegex(worker.SetupFailure, "unexpected error"),
        ):
            worker._require_closed_descriptor_closure_sentinel(123)

    def test_worker_requests_the_exact_landlock_abi6_contract(self) -> None:
        self.assertEqual(worker._MINIMUM_LANDLOCK_ABI, LANDLOCK_V2_MINIMUM_ABI)
        self.assertEqual(
            LocalExecutorV2.landlock_minimum_abi,
            LANDLOCK_V2_MINIMUM_ABI,
        )
        self.assertEqual(
            LocalExecutorV2Arm64.landlock_minimum_abi,
            LANDLOCK_V2_MINIMUM_ABI,
        )
        self.assertEqual(
            worker._LANDLOCK_HANDLED_FS,
            LANDLOCK_V2_HANDLED_ACCESS_FS,
        )
        self.assertEqual(
            worker._LANDLOCK_HANDLED_NET,
            LANDLOCK_V2_HANDLED_ACCESS_NET,
        )
        self.assertEqual(worker._LANDLOCK_SCOPED, LANDLOCK_V2_SCOPED)
        self.assertEqual(LocalExecutorV2.landlock_scoped, LANDLOCK_V2_SCOPED)
        self.assertEqual(
            worker._LANDLOCK_SCOPED,
            worker._SCOPE_ABSTRACT_UNIX_SOCKET | worker._SCOPE_SIGNAL,
        )

        with tempfile.TemporaryDirectory() as raw_root:
            output_fd = os.open(raw_root, os.O_RDONLY | os.O_DIRECTORY)
            ruleset_fd = os.open(raw_root, os.O_RDONLY | os.O_DIRECTORY)
            observed: dict[str, int] = {}

            def fake_syscall(number: int, *arguments: object) -> int:
                if number == worker._LANDLOCK_CREATE_RULESET:
                    attributes = worker.ctypes.cast(
                        arguments[0],
                        worker.ctypes.POINTER(worker._RulesetAttr),
                    ).contents
                    observed.update(
                        handled_access_fs=attributes.handled_access_fs,
                        handled_access_net=attributes.handled_access_net,
                        scoped=attributes.scoped,
                    )
                    self.assertEqual(
                        arguments[1],
                        worker.ctypes.sizeof(worker._RulesetAttr),
                    )
                    return ruleset_fd
                self.assertIn(
                    number,
                    {worker._LANDLOCK_ADD_RULE, worker._LANDLOCK_RESTRICT_SELF},
                )
                return 0

            try:
                with (
                    mock.patch.object(
                        worker,
                        "_landlock_abi",
                        return_value=LANDLOCK_V2_MINIMUM_ABI,
                    ),
                    mock.patch.object(worker, "_syscall", side_effect=fake_syscall),
                    mock.patch.object(worker, "_set_no_new_privileges"),
                ):
                    self.assertEqual(
                        worker._apply_landlock(
                            read_file_fds=(),
                            read_tree_fds=(),
                            execute_fds=(),
                            output_fd=output_fd,
                        ),
                        LANDLOCK_V2_MINIMUM_ABI,
                    )
            finally:
                os.close(output_fd)
            self.assertEqual(
                observed,
                {
                    "handled_access_fs": LANDLOCK_V2_HANDLED_ACCESS_FS,
                    "handled_access_net": LANDLOCK_V2_HANDLED_ACCESS_NET,
                    "scoped": LANDLOCK_V2_SCOPED,
                },
            )

    def test_worker_listing_rules_never_grant_file_content_or_execute(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            listed, output = root / "listed", root / "output"
            listed.mkdir()
            output.mkdir()
            declared = listed / "declared"
            declared.write_bytes(b"bound")
            directory_fd = os.open(listed, os.O_RDONLY | os.O_DIRECTORY)
            file_fd = os.open(declared, os.O_RDONLY)
            output_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
            for descriptor in (directory_fd, file_fd, output_fd):
                self.addCleanup(os.close, descriptor)
            rules = {}

            def syscall(number, *arguments):
                if number == worker._LANDLOCK_CREATE_RULESET:
                    return os.dup(directory_fd)
                if number == worker._LANDLOCK_ADD_RULE:
                    rule = worker.ctypes.cast(
                        arguments[2], worker.ctypes.POINTER(worker._PathBeneathAttr)
                    ).contents
                    rules[rule.parent_fd] = rule.allowed_access
                return 0

            with (
                mock.patch.object(worker, "_landlock_abi", return_value=6),
                mock.patch.object(worker, "_syscall", side_effect=syscall),
                mock.patch.object(worker, "_set_no_new_privileges"),
            ):
                worker._apply_landlock(
                    read_file_fds=(file_fd,), read_dir_fds=(directory_fd,),
                    read_tree_fds=(), execute_fds=(), output_fd=output_fd,
                )
                self.assertEqual(rules[directory_fd], worker._ACCESS_READ_DIR)
                self.assertEqual(rules[file_fd], worker._ACCESS_READ_FILE)
                with self.assertRaisesRegex(worker.SetupFailure, "not a directory"):
                    worker._apply_landlock(
                        read_file_fds=(), read_dir_fds=(file_fd,),
                        read_tree_fds=(), execute_fds=(), output_fd=output_fd,
                    )

    def test_arm64_seccomp_loading_does_not_require_x32_symbols(self) -> None:
        library = mock.Mock(
            spec=(
                "seccomp_init",
                "seccomp_release",
                "seccomp_rule_add_array",
                "seccomp_rule_add",
                "seccomp_syscall_resolve_name",
                "seccomp_load",
            )
        )
        with mock.patch.object(worker.ctypes, "CDLL", return_value=library):
            self.assertIs(worker._seccomp_library("aarch64"), library)
            with self.assertRaisesRegex(
                worker.SetupFailure,
                "required native argument filtering",
            ):
                worker._seccomp_library("x86_64")

    def test_seccomp_denies_ioctl_and_only_allows_self_limit_queries(self) -> None:
        for machine in ("x86_64", "aarch64"):
            with self.subTest(machine=machine):
                library = mock.Mock()
                library.seccomp_init.return_value = 1
                library.seccomp_arch_resolve_name.return_value = 2
                library.seccomp_arch_add.return_value = 0
                library.seccomp_rule_add.return_value = 0
                library.seccomp_load.return_value = 0
                numbers = {}
                comparisons = []

                def resolve(name):
                    return numbers.setdefault(name, len(numbers) + 1)

                def add_array(context, action, number, count, pointer):
                    rule = worker.ctypes.cast(
                        pointer, worker.ctypes.POINTER(worker._ScmpArgCmp)
                    ).contents
                    comparisons.append((number, action, rule.arg, rule.op, rule.datum_a))
                    return 0

                library.seccomp_syscall_resolve_name.side_effect = resolve
                library.seccomp_rule_add_array.side_effect = add_array
                with mock.patch.object(worker, "_seccomp_library", return_value=library):
                    worker._apply_seccomp(machine)
                library.seccomp_rule_add.assert_any_call(
                    1, worker._SCMP_ACT_ERRNO | errno.EACCES, numbers[b"ioctl"], 0
                )
                library.seccomp_rule_add.assert_any_call(
                    1, worker._SCMP_ACT_ERRNO | errno.EPERM, numbers[b"setrlimit"], 0
                )
                self.assertEqual(
                    [rule[1:] for rule in comparisons if rule[0] == numbers[b"prlimit64"]],
                    [
                        (worker._SCMP_ACT_ERRNO | errno.EPERM, 0, worker._SCMP_CMP_NE, 0),
                        (worker._SCMP_ACT_ERRNO | errno.EPERM, 2, worker._SCMP_CMP_NE, 0),
                    ],
                )
                library.seccomp_release.assert_called_once_with(1)

    def test_capability_report_is_plain_dataclass_data(self) -> None:
        report = LocalExecutorV2.capability_report()
        encoded = json.dumps(asdict(report), sort_keys=True)
        self.assertIn('"capability_sets_empty"', encoded)
        self.assertIn('"known_qemu_user_indicators_absent"', encoded)
        self.assertIn('"stable_unprivileged_identity"', encoded)

    def test_known_qemu_user_indicators_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            proc_root = Path(raw_root)
            (proc_root / "self").mkdir()
            (proc_root / "cpuinfo").write_text(
                "vendor_id\t: GenuineIntel\nflags\t\t: sse2\n",
                encoding="utf-8",
            )
            maps = proc_root / "self" / "maps"
            maps.write_text("00400000-00401000 r-xp /usr/bin/python\n", encoding="utf-8")
            with (
                mock.patch.object(executor_v2.sys, "platform", "linux"),
                mock.patch.object(
                    executor_v2.os,
                    "uname",
                    return_value=mock.Mock(machine="x86_64"),
                ),
            ):
                self.assertTrue(
                    executor_v2._known_qemu_user_indicators_absent(
                        proc_root=proc_root,
                        environment={},
                    )
                )
                maps.write_text(
                    "00400000-00401000 r-xp /usr/bin/qemu-x86_64-static\n",
                    encoding="utf-8",
                )
                self.assertFalse(
                    executor_v2._known_qemu_user_indicators_absent(
                        proc_root=proc_root,
                        environment={},
                    )
                )
                maps.write_text(
                    "00400000-00401000 r-xp /usr/bin/python\n",
                    encoding="utf-8",
                )
                self.assertFalse(
                    executor_v2._known_qemu_user_indicators_absent(
                        proc_root=proc_root,
                        environment={"QEMU_CPU": "max"},
                    )
                )

    def test_arm64_native_and_qemu_user_indicators_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw_root:
            proc_root = Path(raw_root)
            (proc_root / "self").mkdir()
            (proc_root / "cpuinfo").write_text(
                "processor\t: 0\nFeatures\t: fp asimd\nCPU architecture: 8\n",
                encoding="utf-8",
            )
            maps = proc_root / "self" / "maps"
            maps.write_text(
                "00400000-00401000 r-xp /usr/bin/python\n", encoding="utf-8"
            )
            with (
                mock.patch.object(executor_v2.sys, "platform", "linux"),
                mock.patch.object(
                    executor_v2.os,
                    "uname",
                    return_value=mock.Mock(machine="aarch64"),
                ),
            ):
                self.assertTrue(
                    executor_v2._known_qemu_user_indicators_absent(
                        required_machine="aarch64",
                        proc_root=proc_root,
                        environment={},
                    )
                )
                maps.write_text(
                    "00400000-00401000 r-xp /usr/bin/qemu-aarch64-static\n",
                    encoding="utf-8",
                )
                self.assertFalse(
                    executor_v2._known_qemu_user_indicators_absent(
                        required_machine="aarch64",
                        proc_root=proc_root,
                        environment={},
                    )
                )

    def test_capability_reports_require_their_exact_native_machine(self) -> None:
        facts = {
            "kernel_release": "test",
            "landlock_abi": 6,
            "libseccomp_argument_filtering": True,
            "seccomp_filter_probe_passed": True,
            "descriptor_execve": True,
            "known_qemu_user_indicators_absent": True,
            "stable_unprivileged_identity": True,
            "capability_sets_empty": True,
        }
        self.assertTrue(
            LocalExecutorV2CapabilityReport(machine="x86_64", **facts).enforceable
        )
        self.assertFalse(
            LocalExecutorV2CapabilityReport(machine="aarch64", **facts).enforceable
        )
        self.assertTrue(
            LocalExecutorV2Arm64CapabilityReport(
                machine="aarch64", **facts
            ).enforceable
        )
        self.assertFalse(
            LocalExecutorV2Arm64CapabilityReport(
                machine="x86_64", **facts
            ).enforceable
        )
        for report_type, machine in (
            (LocalExecutorV2CapabilityReport, "x86_64"),
            (LocalExecutorV2Arm64CapabilityReport, "aarch64"),
        ):
            self.assertFalse(
                report_type(
                    machine=machine,
                    **{**facts, "landlock_abi": LANDLOCK_V2_MINIMUM_ABI - 1},
                ).enforceable
            )


@unittest.skipUnless(_NATIVE_LINUX_V2_PROBE_ENABLED, _NATIVE_LINUX_V2_PROBE_SKIP)
class LandlockV2NativeScopeTests(unittest.TestCase):
    def test_abi6_scopes_block_external_ipc_without_seccomp(self) -> None:
        if not sys.platform.startswith("linux"):
            self.skipTest("Landlock scopes require Linux")
        abi = worker._landlock_abi()
        if abi < LANDLOCK_V2_MINIMUM_ABI:
            if os.environ.get("PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE") == "1":
                self.fail(
                    f"required Landlock ABI {LANDLOCK_V2_MINIMUM_ABI} scope "
                    f"probe observed ABI {abi}"
                )
            self.skipTest("Landlock ABI 6 scopes are unavailable")

        abstract_name = f"proofgraph-landlock-scope-{os.getpid()}"
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind("\0" + abstract_name)
        listener.listen(1)
        script = textwrap.dedent(
            r"""
            import errno
            import importlib.util
            import json
            import os
            import socket
            import sys
            import threading

            spec = importlib.util.spec_from_file_location(
                "proofgraph_executor_v2_scope_probe", sys.argv[1]
            )
            module = importlib.util.module_from_spec(spec)
            assert spec.loader is not None
            spec.loader.exec_module(module)
            output_fd = os.open(sys.argv[2], os.O_RDONLY | os.O_DIRECTORY)
            try:
                observed_abi = module._apply_landlock(
                    read_file_fds=(),
                    read_tree_fds=(),
                    execute_fds=(),
                    output_fd=output_fd,
                )
            finally:
                os.close(output_fd)

            facts = {"landlock_abi": observed_abi}
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                client.connect("\0" + sys.argv[4])
            except OSError as exc:
                facts["external_abstract_unix"] = exc.errno == errno.EPERM
            else:
                facts["external_abstract_unix"] = False
            finally:
                client.close()
            try:
                os.kill(int(sys.argv[3]), 0)
            except OSError as exc:
                facts["external_signal"] = exc.errno == errno.EPERM
            else:
                facts["external_signal"] = False
            values = []
            thread = threading.Thread(target=lambda: values.append(7))
            thread.start()
            thread.join()
            facts["same_domain_thread"] = values == [7]
            print(json.dumps(facts, sort_keys=True, separators=(",", ":")))
            """
        )
        with tempfile.TemporaryDirectory() as raw_root:
            completed = subprocess.run(
                (
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    "-c",
                    script,
                    Path(worker.__file__).resolve(strict=True).as_posix(),
                    Path(raw_root).resolve(strict=True).as_posix(),
                    str(os.getpid()),
                    abstract_name,
                ),
                cwd="/",
                env={
                    "HOME": "/nonexistent",
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                    "PATH": "",
                    "PYTHONHASHSEED": "0",
                    "TZ": "UTC",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
        self.assertEqual(
            completed.returncode,
            0,
            completed.stderr.decode("utf-8", errors="replace"),
        )
        self.assertEqual(
            json.loads(completed.stdout),
            {
                "external_abstract_unix": True,
                "external_signal": True,
                "landlock_abi": abi,
                "same_domain_thread": True,
            },
        )


class LocalExecutorV2PortableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.system = self.root / "system"
        self.execution = self.root / "execution"
        self.working = self.root / "working"
        self.output = self.execution / "output"
        for path in (self.system, self.execution, self.working, self.output):
            path.mkdir(mode=0o700)
        self.executable = self.system / "checker"
        self.executable.write_bytes(_minimal_x86_64_elf())
        self.executable.chmod(0o700)
        self.runtime_file = self.system / "runtime.dat"
        self.runtime_file.write_bytes(b"exact runtime bytes")
        self.runtime_file.chmod(0o600)
        self.binding = ExecutableBindingV2(
            path=self.executable,
            digest=sha256_digest(self.executable.read_bytes()),
            runtime_read_paths=(self.runtime_file,),
        )
        self.executor = LocalExecutorV2(
            executable_bindings={"checker": self.binding},
            system_read_paths=(),
            execution_roots=(self.execution,),
        )

    def test_runtime_listing_is_opt_in_identity_bound_and_rechecked(self) -> None:
        from proofgraph.verification_deployment_v2 import (
            _deployment_configuration_from_executor,
            reconstruct_native_linux_executor_v2,
        )

        self.assertEqual(self.binding.runtime_list_paths, ())
        listed = LocalExecutorV2(
            executable_bindings={
                "checker": replace(self.binding, runtime_list_paths=(self.system,))
            },
            system_read_paths=(), execution_roots=(self.execution,),
        )
        self.assertNotEqual(listed.configuration_digest, self.executor.configuration_digest)
        configuration = json.loads(listed.configuration_bytes)
        directory = configuration["executable_bindings"]["checker"]["runtime_list_paths"][0]
        self.assertEqual(directory["path"], self.system.as_posix())
        self.assertNotIn("digest", directory)
        rebuilt = reconstruct_native_linux_executor_v2(
            _deployment_configuration_from_executor(listed)
        )
        self.assertEqual(rebuilt.configuration_bytes, listed.configuration_bytes)
        self.system.chmod(0o500)
        self.addCleanup(self.system.chmod, 0o700)
        with self.assertRaisesRegex(IsolationError, "listing directory identity drifted"):
            _ = listed.configuration_bytes

    def test_runtime_listing_rejects_files_unbound_trees_and_symlinks(self) -> None:
        link = self.root / "runtime-link"
        link.symlink_to(self.system, target_is_directory=True)
        for path, message in (
            (self.runtime_file, "must be a directory"),
            (self.working, "must contain a bound read file"),
            (link, "must not be a symbolic link"),
            (Path("/"), "refusing broad runtime"),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(IsolationError, message):
                LocalExecutorV2(
                    executable_bindings={
                        "checker": replace(self.binding, runtime_list_paths=(path,))
                    },
                    system_read_paths=(), execution_roots=(self.execution,),
                )
        for paths in ([self.system], (self.system, self.system), (Path("relative"),)):
            with self.subTest(paths=paths), self.assertRaises(SchemaError):
                replace(self.binding, runtime_list_paths=paths)

    def request(self, **changes: object) -> ExecutionRequest:
        values: dict[str, object] = {
            "attempt_id": "attempt-1",
            "node_spec_digest": "sha256:" + "1" * 64,
            "command": ("checker", "--verify"),
            "input_paths": (),
            "output_directory": self.output,
            "working_directory": self.working,
            "environment": {"CHECK_MODE": "strict"},
            "timeout_seconds": 5.0,
            "memory_bytes": 256 * 1024 * 1024,
            "process_limit": 1,
            "network_policy": "disabled",
        }
        values.update(changes)
        return ExecutionRequest(**values)  # type: ignore[arg-type]

    def test_configuration_identity_is_stable_and_complete(self) -> None:
        second = LocalExecutorV2(
            executable_bindings={"checker": self.binding},
            system_read_paths=(),
            execution_roots=(self.execution,),
        )
        validate_digest(self.executor.implementation_digest())
        validate_digest(self.executor.configuration_digest)
        self.assertEqual(
            self.executor.configuration_digest,
            second.configuration_digest,
        )
        configuration = json.loads(self.executor.configuration_bytes)
        self.assertEqual(
            set(configuration["executable_bindings"]["checker"]),
            {
                "declared_digest",
                "executable",
                "runtime_read_paths",
                "runtime_list_paths",
                "runtime_execute_paths",
            },
        )
        self.assertEqual(
            set(configuration["execution_roots"][0]),
            {"path", "device", "inode", "mode", "uid", "gid"},
        )
        self.assertTrue(
            {
                "uid",
                "gid",
                "nlink",
                "mtime_ns",
                "ctime_ns",
            }.issubset(configuration["launcher_python"])
        )
        self.assertEqual(
            self.executor.memory_semantics,
            "rlimit-as-virtual-address-space/1",
        )
        self.assertEqual(
            self.executor.descriptor_closure,
            worker._DESCRIPTOR_CLOSURE,
        )

        class AlternateDescriptorClosureExecutor(LocalExecutorV2):
            descriptor_closure = "test-alternate-descriptor-closure/1"

        self.assertNotEqual(
            self.executor.implementation_digest(),
            AlternateDescriptorClosureExecutor.implementation_digest(),
        )
        self.assertFalse(self.executor.authority_eligible)
        self.assertNotIn(
            "post-launch-exec-within-general-landlock-rules-is-not-byte-bound",
            self.executor.qualification_gaps,
        )

    def test_controls_receipt_requires_exact_descriptor_closure(self) -> None:
        launch_digest = "sha256:" + "a" * 64
        receipt: dict[str, object] = {
            "schema_version": 1,
            "status": "controls_installed",
            "landlock_abi": LANDLOCK_V2_MINIMUM_ABI,
            "landlock_handled_access_fs": LANDLOCK_V2_HANDLED_ACCESS_FS,
            "landlock_handled_access_net": LANDLOCK_V2_HANDLED_ACCESS_NET,
            "landlock_scoped": LANDLOCK_V2_SCOPED,
            "executor_configuration_digest": self.executor.configuration_digest,
            "launch_configuration_digest": launch_digest,
            "memory_semantics": self.executor.memory_semantics,
            "descriptor_closure": LINUX_V2_DESCRIPTOR_CLOSURE,
        }
        self.assertTrue(
            self.executor._controls_installed_receipt_matches(
                receipt,
                launch_configuration_digest=launch_digest,
            )
        )

        for field, replacement in (
            ("descriptor_closure", "enumerated-close/1"),
            (
                "descriptor_closure",
                "linux-close-range-fds-ge-3-command-and-status-only-before-"
                "receipt/1",
            ),
            ("landlock_abi", True),
            ("schema_version", True),
        ):
            with self.subTest(field=field):
                mutated = {**receipt, field: replacement}
                self.assertFalse(
                    self.executor._controls_installed_receipt_matches(
                        mutated,
                        launch_configuration_digest=launch_digest,
                    )
                )
        missing = dict(receipt)
        del missing["descriptor_closure"]
        self.assertFalse(
            self.executor._controls_installed_receipt_matches(
                missing,
                launch_configuration_digest=launch_digest,
            )
        )
        self.assertFalse(
            self.executor._controls_installed_receipt_matches(
                {**receipt, "unexpected": "field"},
                launch_configuration_digest=launch_digest,
            )
        )
        self.assertIn(
            "request-read-paths-require-a-trusted-caller-and-staging-policy",
            self.executor.qualification_gaps,
        )

    def test_dynamic_elf_requires_only_its_exact_interpreter_to_execute(self) -> None:
        loader = self.system / "loader"
        loader.write_bytes(_minimal_x86_64_elf())
        loader.chmod(0o700)
        dynamic = self.system / "dynamic-checker"
        dynamic.write_bytes(_dynamic_elf(62, loader.as_posix()))
        dynamic.chmod(0o700)
        digest = sha256_digest(dynamic.read_bytes())

        self.assertEqual(native_elf_interpreter_v2(dynamic), loader)
        with self.assertRaisesRegex(IsolationError, "exactly its resolved ELF interpreter"):
            LocalExecutorV2(
                executable_bindings={
                    "checker": ExecutableBindingV2(path=dynamic, digest=digest)
                },
                system_read_paths=(self.runtime_file,),
                execution_roots=(self.execution,),
            )

        exact = LocalExecutorV2(
            executable_bindings={
                "checker": ExecutableBindingV2(
                    path=dynamic,
                    digest=digest,
                    runtime_execute_paths=(loader,),
                )
            },
            system_read_paths=(self.runtime_file,),
            execution_roots=(self.execution,),
        )
        _binding, _command, _reads, executable_runtime = exact._bindings["checker"]
        self.assertEqual(tuple(item.path for item in executable_runtime), (loader,))

        extra = self.system / "extra"
        extra.write_bytes(_minimal_x86_64_elf())
        extra.chmod(0o700)
        with self.assertRaisesRegex(IsolationError, "exactly its resolved ELF interpreter"):
            LocalExecutorV2(
                executable_bindings={
                    "checker": ExecutableBindingV2(
                        path=dynamic,
                        digest=digest,
                        runtime_execute_paths=tuple(
                            sorted((loader, extra), key=lambda path: path.as_posix())
                        ),
                    )
                },
                system_read_paths=(self.runtime_file,),
                execution_roots=(self.execution,),
            )

    def test_exact_isolated_shebang_binds_native_interpreter_chain(self) -> None:
        loader = self.system / "python-loader"
        loader.write_bytes(_minimal_x86_64_elf())
        loader.chmod(0o500)
        interpreter = self.system / "python3.14"
        interpreter.write_bytes(_dynamic_elf(62, loader.as_posix()))
        interpreter.chmod(0o500)
        script = self.system / "reproducer"
        script.write_bytes(
            f"#!{interpreter.as_posix()} -I\nprint('exact')\n".encode("utf-8")
        )
        script.chmod(0o500)
        expected_execute_paths = tuple(
            sorted((interpreter, loader), key=lambda path: path.as_posix())
        )
        binding = ExecutableBindingV2(
            path=script,
            digest=sha256_digest(script.read_bytes()),
            runtime_execute_paths=expected_execute_paths,
        )

        exact = LocalExecutorV2(
            executable_bindings={"reproducer": binding},
            system_read_paths=(self.runtime_file,),
            execution_roots=(self.execution,),
        )
        _binding, command, _reads, runtime_executables = exact._bindings[
            "reproducer"
        ]
        self.assertEqual(command.path, script)
        self.assertEqual(
            tuple(item.path for item in runtime_executables),
            expected_execute_paths,
        )
        self.assertNotIn(
            "command_format",
            json.loads(exact.configuration_bytes)["executable_bindings"][
                "reproducer"
            ],
        )
        inventory = {
            item.path: item
            for item in exact.critical_file_inventory("reproducer")
        }
        self.assertTrue(inventory[script].execute_permitted)
        self.assertTrue(inventory[interpreter].execute_permitted)
        self.assertTrue(inventory[loader].execute_permitted)

        with self.assertRaisesRegex(IsolationError, "interpreter chain"):
            LocalExecutorV2(
                executable_bindings={
                    "reproducer": ExecutableBindingV2(
                        path=script,
                        digest=sha256_digest(script.read_bytes()),
                        runtime_execute_paths=(interpreter,),
                    )
                },
                system_read_paths=(self.runtime_file,),
                execution_roots=(self.execution,),
            )
        extra = self.system / "extra-runtime-executable"
        extra.write_bytes(_minimal_x86_64_elf())
        extra.chmod(0o500)
        with self.assertRaisesRegex(IsolationError, "interpreter chain"):
            LocalExecutorV2(
                executable_bindings={
                    "reproducer": ExecutableBindingV2(
                        path=script,
                        digest=sha256_digest(script.read_bytes()),
                        runtime_execute_paths=tuple(
                            sorted(
                                (*expected_execute_paths, extra),
                                key=lambda path: path.as_posix(),
                            )
                        ),
                    )
                },
                system_read_paths=(self.runtime_file,),
                execution_roots=(self.execution,),
            )

        for writable in (script, interpreter, loader):
            writable.chmod(0o700)
            with self.subTest(writable=writable), self.assertRaisesRegex(
                IsolationError,
                "writable by the executor identity",
            ):
                LocalExecutorV2(
                    executable_bindings={"reproducer": binding},
                    system_read_paths=(self.runtime_file,),
                    execution_roots=(self.execution,),
                )
            writable.chmod(0o500)

    def test_executable_script_format_fails_closed(self) -> None:
        interpreter = self.system / "python3.14"
        interpreter.write_bytes(_minimal_x86_64_elf())
        interpreter.chmod(0o500)
        malformed_payloads = (
            b"print('no shebang')\n",
            f"#!{interpreter.as_posix()}\n".encode("utf-8"),
            f"#!{interpreter.as_posix()} -I -S\n".encode("utf-8"),
            f"#!{interpreter.as_posix()}\t-I\n".encode("utf-8"),
            b"#!relative-python -I\n",
        )
        for index, payload in enumerate(malformed_payloads):
            script = self.system / f"malformed-{index}"
            script.write_bytes(payload)
            script.chmod(0o500)
            with self.subTest(payload=payload), self.assertRaises(IsolationError):
                LocalExecutorV2(
                    executable_bindings={
                        "reproducer": ExecutableBindingV2(
                            path=script,
                            digest=sha256_digest(payload),
                            runtime_execute_paths=(interpreter,),
                        )
                    },
                    system_read_paths=(self.runtime_file,),
                    execution_roots=(self.execution,),
                )

        interpreter_alias = self.system / "python-alias"
        interpreter_alias.symlink_to(interpreter)
        symlink_script = self.system / "symlink-interpreter"
        symlink_script.write_bytes(
            f"#!{interpreter_alias.as_posix()} -I\n".encode("utf-8")
        )
        symlink_script.chmod(0o500)
        with self.assertRaisesRegex(IsolationError, "not canonical"):
            LocalExecutorV2(
                executable_bindings={
                    "reproducer": ExecutableBindingV2(
                        path=symlink_script,
                        digest=sha256_digest(symlink_script.read_bytes()),
                        runtime_execute_paths=(interpreter,),
                    )
                },
                system_read_paths=(self.runtime_file,),
                execution_roots=(self.execution,),
            )

        non_executable = self.system / "non-executable-script"
        non_executable.write_bytes(
            f"#!{interpreter.as_posix()} -I\n".encode("utf-8")
        )
        non_executable.chmod(0o600)
        with self.assertRaisesRegex(IsolationError, "not executable"):
            LocalExecutorV2(
                executable_bindings={
                    "reproducer": ExecutableBindingV2(
                        path=non_executable,
                        digest=sha256_digest(non_executable.read_bytes()),
                        runtime_execute_paths=(interpreter,),
                    )
                },
                system_read_paths=(self.runtime_file,),
                execution_roots=(self.execution,),
            )

    def test_arm64_is_a_distinct_binding_profile_and_rejects_mutation(self) -> None:
        arm_executable = self.system / "checker-arm64"
        arm_executable.write_bytes(_minimal_aarch64_elf())
        arm_executable.chmod(0o700)
        arm_binding = ExecutableBindingV2(
            path=arm_executable,
            digest=sha256_digest(arm_executable.read_bytes()),
            runtime_read_paths=(self.runtime_file,),
        )
        arm_executor = LocalExecutorV2Arm64(
            executable_bindings={"checker": arm_binding},
            system_read_paths=(),
            execution_roots=(self.execution,),
        )

        self.assertEqual(arm_executor.interface_version, self.executor.interface_version)
        self.assertNotEqual(arm_executor.isolation_backend, self.executor.isolation_backend)
        self.assertNotEqual(
            arm_executor.implementation_profile,
            self.executor.implementation_profile,
        )
        self.assertNotEqual(
            arm_executor.configuration_profile,
            self.executor.configuration_profile,
        )
        self.assertNotEqual(
            arm_executor.implementation_digest(),
            self.executor.implementation_digest(),
        )
        self.assertNotEqual(
            arm_executor.configuration_digest,
            self.executor.configuration_digest,
        )

        with self.assertRaisesRegex(IsolationError, "x86_64 ELF"):
            LocalExecutorV2(
                executable_bindings={"checker": arm_binding},
                system_read_paths=(),
                execution_roots=(self.execution,),
            )
        with self.assertRaisesRegex(IsolationError, "aarch64 ELF"):
            LocalExecutorV2Arm64(
                executable_bindings={"checker": self.binding},
                system_read_paths=(),
                execution_roots=(self.execution,),
            )

        arm_executable.write_bytes(_minimal_x86_64_elf())
        with self.assertRaisesRegex(IsolationError, "identity drifted"):
            arm_executor._require_sealed_configuration()

    def test_configuration_rejects_broad_read_roots(self) -> None:
        with self.assertRaisesRegex(IsolationError, "broad system read root"):
            LocalExecutorV2(
                executable_bindings={"checker": self.binding},
                system_read_paths=(Path("/"),),
                execution_roots=(self.execution,),
            )

    def test_executable_content_drift_fails_closed(self) -> None:
        self.executable.write_bytes(_minimal_x86_64_elf() + b"drift")
        with self.assertRaisesRegex(IsolationError, "identity drifted"):
            self.executor._require_sealed_configuration()

    def test_runtime_reads_are_regular_content_bound_files(self) -> None:
        inventory = self.executor.critical_file_inventory("checker")
        by_path = {item.path: item for item in inventory}
        self.assertEqual(
            by_path[self.runtime_file].digest,
            sha256_digest(b"exact runtime bytes"),
        )
        self.assertFalse(by_path[self.runtime_file].execute_permitted)
        self.assertTrue(by_path[self.executable].execute_permitted)
        self.assertTrue(
            by_path[Path(sys.executable).resolve(strict=True)].execute_permitted
        )

        self.runtime_file.write_bytes(b"mutated runtime bytes")
        with self.assertRaisesRegex(IsolationError, "identity drifted"):
            self.executor._require_sealed_configuration()

    def test_runtime_link_count_drift_fails_closed(self) -> None:
        alias = self.system / "runtime-hardlink.dat"
        os.link(self.runtime_file, alias)
        with self.assertRaisesRegex(IsolationError, "identity drifted"):
            self.executor._require_sealed_configuration()

    def test_runtime_read_directories_and_devices_are_rejected(self) -> None:
        with self.assertRaisesRegex(IsolationError, "regular file"):
            LocalExecutorV2(
                executable_bindings={
                    "checker": ExecutableBindingV2(
                        path=self.executable,
                        digest=sha256_digest(self.executable.read_bytes()),
                        runtime_read_paths=(self.system,),
                    )
                },
                system_read_paths=(),
                execution_roots=(self.execution,),
            )

    def test_request_requires_all_exact_resource_contracts(self) -> None:
        invalid = (
            self.request(timeout_seconds=None),
            self.request(timeout_seconds=float("inf")),
            self.request(memory_bytes=None),
            self.request(process_limit=None),
            self.request(process_limit=True),
            self.request(process_limit=2),
            self.request(network_policy="loopback"),
            self.request(network_policy=True),
        )
        for request in invalid:
            with self.subTest(request=request):
                with self.assertRaises((IsolationError, SchemaError)):
                    self.executor._validate_request(request)

    def test_command_and_environment_are_frozen(self) -> None:
        with self.assertRaisesRegex(IsolationError, "no exact V2"):
            self.executor._validate_request(
                self.request(command=("ambient-checker",))
            )
        with self.assertRaisesRegex(SchemaError, "reserved environment"):
            self.executor._validate_request(
                self.request(environment={"PYTHONPATH": str(self.working)})
            )
        with self.assertRaisesRegex(SchemaError, "reserved environment"):
            self.executor._validate_request(
                self.request(environment={"PATH": "/tmp"})
            )
        with self.assertRaisesRegex(SchemaError, "reserved environment"):
            self.executor._validate_request(
                self.request(
                    environment={
                        PROOFGRAPH_DESCRIPTOR_PROBE_FD_ENVIRONMENT_KEY: "999"
                    }
                )
            )

    def test_output_root_must_be_empty_private_and_below_execution_root(self) -> None:
        (self.output / "stale").write_bytes(b"x")
        with self.assertRaisesRegex(IsolationError, "start empty"):
            self.executor._prepare_output(self.output)
        (self.output / "stale").unlink()

        outside = self.root / "outside"
        outside.mkdir(mode=0o700)
        with self.assertRaisesRegex(IsolationError, "outside configured"):
            self.executor._prepare_output(outside)

        self.output.chmod(0o777)
        with self.assertRaisesRegex(IsolationError, "shared-writable"):
            self.executor._prepare_output(self.output)

    def test_can_enforce_is_false_on_an_unqualified_host(self) -> None:
        report = self.executor.capability_report()
        if report.enforceable:
            self.skipTest("host supplies the complete native V2 capability set")
        self.assertFalse(self.executor.can_enforce(self.request()))

    def test_v1_authority_gates_reject_exact_local_executor_v2(self) -> None:
        with self.assertRaisesRegex(ReproductionExecutionError, "exact LocalExecutor"):
            run_and_issue_reproduction(
                bundle=b"",
                route_subject=None,  # type: ignore[arg-type]
                problem_manifest_digest="",
                policy=None,  # type: ignore[arg-type]
                registry=None,  # type: ignore[arg-type]
                entry=None,  # type: ignore[arg-type]
                output_directory=self.output,
                timestamp="",
                executor=self.executor,  # type: ignore[arg-type]
            )
        runtime_root = self.root / "runtime"
        with RuntimeWorkspace(runtime_root) as workspace, self.assertRaisesRegex(
            ValidationExecutionError,
            "exact LocalExecutor",
        ):
            workspace.run_validator_stage(
                attempt_id="",
                campaign_activation_digest="",
                artifact_digest="",
                capability="",
                command_spec_digest="",
                input_bindings=(),
                executor=self.executor,  # type: ignore[arg-type]
                telemetry=None,  # type: ignore[arg-type]
            )

    def test_request_read_tree_rejects_preexisting_ipc_and_symlinks(self) -> None:
        fifo = self.working / "external.fifo"
        os.mkfifo(fifo, 0o600)
        with self.assertRaisesRegex(IsolationError, "special IPC"):
            self.executor._validate_request_read_trees(
                working=self.working,
                inputs=(),
            )
        fifo.unlink()
        (self.working / "escape").symlink_to(self.system)
        with self.assertRaisesRegex(IsolationError, "symbolic link"):
            self.executor._validate_request_read_trees(
                working=self.working,
                inputs=(),
            )

    def test_preflight_rejection_closes_prepared_output_descriptor(self) -> None:
        fifo = self.working / "external.fifo"
        os.mkfifo(fifo, 0o600)
        output_fd = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        output_metadata = os.fstat(output_fd)
        try:
            with (
                mock.patch.object(
                    self.executor,
                    "capability_report",
                    return_value=mock.Mock(enforceable=True),
                ),
                mock.patch(
                    "proofgraph.executor_v2._require_native_x86_64_elf"
                ),
                mock.patch.object(
                    self.executor,
                    "_prepare_output",
                    return_value=(self.output, output_fd, output_metadata),
                ),
                self.assertRaisesRegex(IsolationError, "special IPC"),
            ):
                self.executor.execute(self.request())
            with self.assertRaises(OSError):
                os.fstat(output_fd)
        finally:
            try:
                os.close(output_fd)
            except OSError:
                pass

    def test_descriptor_relative_harvest_is_bounded_and_sorted(self) -> None:
        nested = self.output / "nested"
        nested.mkdir(mode=0o700)
        (nested / "b.txt").write_bytes(b"bb")
        (self.output / "a.txt").write_bytes(b"a")
        descriptor = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        metadata = os.fstat(descriptor)
        self.addCleanup(os.close, descriptor)
        observed = self.executor._bounded_output_paths(
            output=self.output,
            root_descriptor=descriptor,
            root_metadata=metadata,
        )
        self.assertEqual(observed, (self.output / "a.txt", nested / "b.txt"))

    def test_harvest_rejects_symlinks_hardlinks_and_special_files(self) -> None:
        target = self.output / "target"
        target.write_bytes(b"x")
        link = self.output / "link"
        link.symlink_to(target)
        descriptor = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        metadata = os.fstat(descriptor)
        with self.assertRaisesRegex(IsolationError, "symbolic link"):
            self.executor._bounded_output_paths(
                output=self.output,
                root_descriptor=descriptor,
                root_metadata=metadata,
            )
        os.close(descriptor)
        link.unlink()

        hardlink = self.output / "hardlink"
        os.link(target, hardlink)
        descriptor = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        metadata = os.fstat(descriptor)
        with self.assertRaisesRegex(IsolationError, "link count"):
            self.executor._bounded_output_paths(
                output=self.output,
                root_descriptor=descriptor,
                root_metadata=metadata,
            )
        os.close(descriptor)
        hardlink.unlink()
        target.unlink()

        fifo = self.output / "fifo"
        os.mkfifo(fifo, 0o600)
        descriptor = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        metadata = os.fstat(descriptor)
        with self.assertRaisesRegex(IsolationError, "special file"):
            self.executor._bounded_output_paths(
                output=self.output,
                root_descriptor=descriptor,
                root_metadata=metadata,
            )
        os.close(descriptor)

    def test_harvest_rejects_non_utf8_names_when_host_can_create_them(self) -> None:
        raw_path = os.path.join(os.fsencode(self.output), b"invalid-\xff")
        try:
            descriptor = os.open(raw_path, os.O_WRONLY | os.O_CREAT, 0o600)
        except OSError:
            self.skipTest("host filesystem rejects non-UTF-8 names at creation")
        else:
            os.close(descriptor)
        root_descriptor = os.open(self.output, os.O_RDONLY | os.O_DIRECTORY)
        metadata = os.fstat(root_descriptor)
        try:
            with self.assertRaisesRegex(IsolationError, "valid UTF-8"):
                self.executor._bounded_output_paths(
                    output=self.output,
                    root_descriptor=root_descriptor,
                    root_metadata=metadata,
                )
        finally:
            os.close(root_descriptor)
            os.unlink(raw_path)

    def test_bounded_capture_stops_overflow(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "-c", "import os; os.write(1, b'x' * 1000000)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        stdout, stderr, timed_out, exceeded = self.executor._bounded_capture(
            process,
            stdout_limit=32,
            stderr_limit=32,
            timeout_seconds=10.0,
        )
        self.assertEqual(stdout, b"x" * 32)
        self.assertEqual(stderr, b"")
        self.assertFalse(timed_out)
        self.assertTrue(exceeded)

    def test_bounded_capture_enforces_monotonic_wall_deadline(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        _stdout, _stderr, timed_out, exceeded = self.executor._bounded_capture(
            process,
            stdout_limit=32,
            stderr_limit=32,
            timeout_seconds=0.05,
        )
        self.assertTrue(timed_out)
        self.assertFalse(exceeded)

    def test_closed_capture_streams_do_not_disable_wall_deadline(self) -> None:
        process = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import os,time; os.close(1); os.close(2); time.sleep(10)",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        stdout, stderr, timed_out, exceeded = self.executor._bounded_capture(
            process,
            stdout_limit=32,
            stderr_limit=32,
            timeout_seconds=0.05,
        )
        self.assertEqual(stdout, b"")
        self.assertEqual(stderr, b"")
        self.assertTrue(timed_out)
        self.assertFalse(exceeded)


class _LocalExecutorV2NativeProbeMixin:
    def _assert_native_launcher_handoff(
        self, executor_type: type[LocalExecutorV2]
    ) -> None:
        """Exercise setup ordering without depending on Python target imports."""

        compiler = shutil.which("cc")
        self.assertIsNotNone(compiler, "native launcher regression requires cc")
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root).resolve(strict=True)
            working = root / "working"
            working.mkdir(mode=0o700)
            output = working / "output"
            output.mkdir(mode=0o700)
            source = working / "probe.c"
            executable = root / "probe"
            source.write_text(
                textwrap.dedent(
                    r"""
                    #define _GNU_SOURCE
                    #include <errno.h>
                    #include <fcntl.h>
                    #include <stdio.h>
                    #include <sys/ioctl.h>
                    #include <sys/resource.h>
                    #include <sys/socket.h>
                    #include <sys/syscall.h>
                    #include <unistd.h>

                    int main(int argc, char **argv) {
                        if (argc != 2) return 1;
                        for (int fd = 3; fd < 128; fd++) {
                            errno = 0;
                            if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) return 2;
                        }
                        int descriptors[64];
                        int count = 0;
                        for (; count < 64; count++) {
                            descriptors[count] = open(argv[1], O_RDONLY);
                            if (descriptors[count] == -1) break;
                        }
                        if (count != 61 || errno != EMFILE) return 3;
                        for (int i = 0; i < count; i++) close(descriptors[i]);
                        struct rlimit limit = {64, 64};
                        struct rlimit observed;
                        if (getrlimit(RLIMIT_NOFILE, &observed) != 0 ||
                            observed.rlim_cur != 64 || observed.rlim_max != 64) return 8;
                        errno = 0;
                        if (prlimit(0, RLIMIT_NOFILE, &limit, NULL) != -1 ||
                            errno != EPERM) return 4;
                        if (prlimit(getppid(), RLIMIT_NOFILE, NULL, &observed) != -1 ||
                            errno != EPERM) return 9;
                        if (syscall(SYS_setrlimit, RLIMIT_NOFILE, &limit) != -1 ||
                            errno != EPERM) return 10;
                        errno = 0;
                        if (ioctl(STDOUT_FILENO, FIOCLEX) != -1 ||
                            errno != EACCES) return 5;
                        if (fcntl(STDOUT_FILENO, F_SETFD, FD_CLOEXEC) != 0 ||
                            !(fcntl(STDOUT_FILENO, F_GETFD) & FD_CLOEXEC)) return 7;
                        errno = 0;
                        if (socket(AF_INET, SOCK_STREAM, 0) != -1 ||
                            errno != EPERM) return 6;
                        puts("limits-installed;descriptors-closed;filter-enforced");
                        return 0;
                    }
                    """
                ),
                encoding="utf-8",
            )
            compiled = subprocess.run(
                (
                    compiler, "-static", "-Wall", "-Wextra", "-Werror",
                    source.as_posix(), "-o", executable.as_posix(),
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertIsNone(native_elf_interpreter_v2(executable))
            runtime = _trace_python_runtime_files(root)
            self.assertIsNotNone(runtime, "native launcher regression requires strace")
            executor = executor_type(
                executable_bindings={
                    "probe": ExecutableBindingV2(
                        path=executable,
                        digest=sha256_digest(executable.read_bytes()),
                        runtime_read_paths=runtime,
                        runtime_list_paths=read_traced_runtime_directories(
                            root / "python-runtime-open.trace", root, runtime
                        ),
                    )
                },
                system_read_paths=(),
                execution_roots=(root,),
                policy=LocalExecutorV2Policy(open_files=64, max_input_paths=16),
            )
            result = executor.execute(
                ExecutionRequest(
                    attempt_id="native-launcher-handoff",
                    node_spec_digest="sha256:" + "2" * 64,
                    command=("probe", source.as_posix()),
                    input_paths=(source,),
                    output_directory=output,
                    working_directory=working,
                    timeout_seconds=10.0,
                    memory_bytes=512 * 1024 * 1024,
                    process_limit=1,
                    network_policy="disabled",
                )
            )
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(
                result.stdout,
                b"limits-installed;descriptors-closed;filter-enforced\n",
            )
            self.assertEqual(result.stderr, b"")

    def _assert_native_kernel_boundary(
        self,
        executor_type: type[LocalExecutorV2],
        *,
        machine: str,
    ) -> None:
        report = executor_type.capability_report()
        self.assertTrue(
            report.enforceable,
            f"Linux {machine} V2 capability set is unavailable: {report!r}",
        )
        self.assertEqual(report.machine, machine)

        with (
            tempfile.TemporaryDirectory() as raw_root,
            tempfile.TemporaryDirectory() as raw_runtime,
        ):
            root = Path(raw_root).resolve()
            listed = Path(raw_runtime).resolve()
            declared_runtime = listed / "declared.txt"
            declared_runtime.write_bytes(b"declared")
            (listed / "unbound.txt").write_bytes(b"unbound")
            (listed / "nested").mkdir(mode=0o700)
            (listed / "nested" / "unbound.txt").write_bytes(b"unbound child")
            unbound_executable = listed / "unbound-python"
            shutil.copyfile(sys.executable, unbound_executable)
            unbound_executable.chmod(0o700)
            working = root / "working"
            output = working / "output"
            working.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            probe = working / "probe.py"
            probe.write_text(
                textwrap.dedent(
                    """
                    import ctypes
                    import errno
                    import json
                    import os
                    from pathlib import Path
                    import socket
                    import sys
                    import threading

                    facts = {}
                    def denied_access(function):
                        try:
                            function()
                        except OSError as exc:
                            return exc.errno in {errno.EACCES, errno.EPERM}
                        return False

                    runtime = Path(sys.argv[4])
                    facts["runtime_listing"] = sorted(os.listdir(runtime)) == [
                        "declared.txt", "nested", "unbound-python", "unbound.txt"
                    ]
                    facts["runtime_bound_read"] = (runtime / "declared.txt").read_bytes() == b"declared"
                    facts["runtime_unbound_read"] = denied_access(
                        lambda: (runtime / "unbound.txt").read_bytes()
                    )
                    facts["runtime_nested_unbound_read"] = denied_access(
                        lambda: (runtime / "nested" / "unbound.txt").read_bytes()
                    )
                    facts["runtime_write"] = denied_access(
                        lambda: (runtime / "declared.txt").write_bytes(b"changed")
                    )
                    facts["runtime_unbound_execute"] = denied_access(
                        lambda: os.execv(str(runtime / "unbound-python"), [
                            "unbound-python", "-I", "-S", "-c", "raise SystemExit(98)"
                        ])
                    )
                    facts["undeclared_read"] = denied_access(
                        lambda: Path(sys.argv[1]).read_bytes()
                    )
                    facts["undeclared_write"] = denied_access(
                        lambda: Path(sys.argv[2]).write_bytes(b"escape")
                    )
                    facts["declared_read_only_write"] = denied_access(
                        lambda: Path(__file__).write_bytes(b"mutation")
                    )
                    def attempt_fork():
                        child = os.fork()
                        if child == 0:
                            os._exit(0)
                        os.waitpid(child, 0)
                        return child
                    for name, function in (
                        ("socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM)),
                        ("socketpair", socket.socketpair),
                        ("fork", attempt_fork),
                    ):
                        try:
                            function()
                        except PermissionError:
                            facts[name] = True
                        except OSError as exc:
                            facts[name] = exc.errno == errno.EPERM
                        else:
                            facts[name] = False

                    libc = ctypes.CDLL(None, use_errno=True)
                    facts["sysv_shm"] = libc.shmget(0x5A17F00D, 4096, 0) == -1 and ctypes.get_errno() == errno.EPERM
                    if sys.argv[3] == "x86_64":
                        ctypes.set_errno(0)
                        facts["x32_socket"] = libc.syscall(41 | 0x40000000, 2, 1, 0) == -1 and ctypes.get_errno() == errno.EPERM
                    ctypes.set_errno(0)
                    facts["pdeathsig_clear"] = libc.prctl(1, 0, 0, 0, 0) == -1 and ctypes.get_errno() == errno.EPERM
                    try:
                        os.setuid(os.geteuid())
                    except PermissionError:
                        facts["credential_mutation"] = True
                    except OSError as exc:
                        facts["credential_mutation"] = exc.errno == errno.EPERM
                    else:
                        facts["credential_mutation"] = False
                    for name, function in (
                        ("chmod", lambda: os.chmod(__file__, 0o600)),
                        ("utime", lambda: os.utime(__file__, None)),
                        ("setxattr", lambda: os.setxattr(__file__, b"user.proofgraph", b"x")),
                    ):
                        try:
                            function()
                        except PermissionError:
                            facts[name] = True
                        except OSError as exc:
                            facts[name] = exc.errno == errno.EPERM
                        else:
                            facts[name] = False
                    try:
                        os.kill(os.getppid(), 0)
                    except PermissionError:
                        facts["external_signal"] = True
                    except OSError as exc:
                        facts["external_signal"] = exc.errno == errno.EPERM
                    else:
                        facts["external_signal"] = False
                    values = []
                    thread = threading.Thread(target=lambda: values.append(7))
                    thread.start()
                    thread.join()
                    facts["thread"] = values == [7]
                    Path(os.environ["PROOFGRAPH_OUTPUT_DIR"], "facts.json").write_text(json.dumps(facts, sort_keys=True), encoding="utf-8")
                    """
                ),
                encoding="utf-8",
            )
            undeclared_read = root / "undeclared-read.txt"
            undeclared_write = root / "undeclared-write.txt"
            undeclared_read.write_bytes(b"private")
            executable = Path(sys.executable).resolve(strict=True)
            digest = "sha256:" + hashlib.sha256(executable.read_bytes()).hexdigest()
            interpreter = native_elf_interpreter_v2(executable)
            traced_runtime = _trace_python_runtime_files(root)
            if traced_runtime is None:
                if os.environ.get("PROOFGRAPH_REQUIRE_LINUX_V2_NATIVE_PROBE") == "1":
                    self.fail("required Linux V2 native probe needs strace")
                self.skipTest("strace is unavailable for exact runtime discovery")
            executable_paths = {
                executable,
                *(() if interpreter is None else (interpreter,)),
            }
            runtime = tuple(sorted(
                {declared_runtime, *(path for path in traced_runtime if path not in executable_paths)},
                key=lambda path: path.as_posix(),
            ))
            self.assertTrue(runtime, "runtime discovery returned no regular files")
            executor = executor_type(
                executable_bindings={
                    "python": ExecutableBindingV2(
                        path=executable,
                        digest=digest,
                        runtime_read_paths=runtime,
                        runtime_list_paths=tuple(sorted({
                            listed,
                            *read_traced_runtime_directories(
                                root / "python-runtime-open.trace", root, runtime
                            ),
                        }, key=lambda path: path.as_posix())),
                        runtime_execute_paths=(
                            () if interpreter is None else (interpreter,)
                        ),
                    )
                },
                system_read_paths=(),
                execution_roots=(root,),
            )
            request = ExecutionRequest(
                attempt_id="native-probe",
                node_spec_digest="sha256:" + "2" * 64,
                command=(
                    "python",
                    "-I",
                    "-S",
                    probe.as_posix(),
                    undeclared_read.as_posix(),
                    undeclared_write.as_posix(),
                    machine,
                    listed.as_posix(),
                ),
                input_paths=(probe,),
                output_directory=output,
                working_directory=working,
                timeout_seconds=10.0,
                memory_bytes=512 * 1024 * 1024,
                process_limit=1,
                network_policy="disabled",
            )
            result = executor.execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.output_paths, (output / "facts.json",))
            facts = json.loads((output / "facts.json").read_text(encoding="utf-8"))
            expected = {
                "runtime_listing": True,
                "runtime_bound_read": True,
                "runtime_unbound_read": True,
                "runtime_nested_unbound_read": True,
                "runtime_write": True,
                "runtime_unbound_execute": True,
                "credential_mutation": True,
                "declared_read_only_write": True,
                "external_signal": True,
                "chmod": True,
                "fork": True,
                "pdeathsig_clear": True,
                "setxattr": True,
                "socket": True,
                "socketpair": True,
                "sysv_shm": True,
                "thread": True,
                "undeclared_read": True,
                "undeclared_write": True,
                "utime": True,
            }
            if machine == "x86_64":
                expected["x32_socket"] = True
            self.assertEqual(facts, expected)

            semantic_working = root / "semantic-working"
            semantic_output = semantic_working / "output"
            semantic_working.mkdir(mode=0o700)
            semantic_output.mkdir(mode=0o700)
            semantic_checker = semantic_working / "semantic_checker.py"
            semantic_checker.write_text(
                textwrap.dedent(
                    """
                    import json
                    import os
                    import sys

                    if os.environ.get("LEAN_NUM_THREADS") != "1":
                        raise SystemExit(9)
                    print(json.dumps({
                        "accepted": True,
                        "generation": %r,
                        "record_type": "proofgraph.validator-result/3",
                        "run_nonce": os.environ["PROOFGRAPH_RUN_NONCE"],
                        "schema_version": 1,
                        "stage": sys.argv[2],
                        "subject_digest": sys.argv[1],
                    }, sort_keys=True, separators=(",", ":")))
                    """
                    % VERIFICATION_EXECUTION_GENERATION_V2
                ),
                encoding="utf-8",
            )
            run_nonce = "a" * 64
            subject_digest = "sha256:" + "b" * 64
            semantic_result = executor.execute(
                ExecutionRequest(
                    attempt_id=run_nonce,
                    node_spec_digest="sha256:" + "c" * 64,
                    command=(
                        "python",
                        "-I",
                        "-S",
                        semantic_checker.as_posix(),
                        subject_digest,
                        "artifact_binding",
                    ),
                    input_paths=(semantic_checker,),
                    output_directory=semantic_output,
                    working_directory=semantic_working,
                    environment={"LEAN_NUM_THREADS": "1"},
                    timeout_seconds=10.0,
                    memory_bytes=512 * 1024 * 1024,
                    process_limit=1,
                    network_policy="disabled",
                )
            )
            self.assertEqual(
                semantic_result.exit_status,
                "succeeded",
                semantic_result.stderr,
            )
            self.assertIs(
                review_validator_result_bytes_v2(
                    semantic_result.stdout,
                    subject_digest=subject_digest,
                    stage="artifact_binding",
                    run_nonce=run_nonce,
                    final_stage=True,
                    protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
                ),
                True,
            )


@unittest.skipUnless(
    _NATIVE_LINUX_V2_X86_64_PROBE_ENABLED,
    _NATIVE_LINUX_V2_PROBE_SKIP,
)
class LocalExecutorV2NativeProbeTests(
    _LocalExecutorV2NativeProbeMixin,
    unittest.TestCase,
):
    def test_native_launcher_handoff(self) -> None:
        self._assert_native_launcher_handoff(LocalExecutorV2)

    def test_native_kernel_boundary(self) -> None:
        self._assert_native_kernel_boundary(LocalExecutorV2, machine="x86_64")


@unittest.skipUnless(
    _NATIVE_LINUX_V2_ARM64_PROBE_ENABLED,
    _NATIVE_LINUX_V2_PROBE_SKIP,
)
class LocalExecutorV2Arm64NativeProbeTests(
    _LocalExecutorV2NativeProbeMixin,
    unittest.TestCase,
):
    def test_native_arm64_launcher_handoff(self) -> None:
        self._assert_native_launcher_handoff(LocalExecutorV2Arm64)

    def test_native_arm64_kernel_boundary(self) -> None:
        self._assert_native_kernel_boundary(
            LocalExecutorV2Arm64,
            machine="aarch64",
        )


if __name__ == "__main__":
    unittest.main()
