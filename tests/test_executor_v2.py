from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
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
    LocalExecutorV2,
    LocalExecutorV2Policy,
)
from proofgraph.interfaces import ExecutionRequest
from proofgraph.reproduction import (
    ReproductionExecutionError,
    run_and_issue_reproduction,
)
from proofgraph.runtime import RuntimeWorkspace, ValidationExecutionError
import proofgraph._executor_v2_worker as worker
import proofgraph.executor_v2 as executor_v2


def _minimal_x86_64_elf() -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    header[16:18] = (2).to_bytes(2, "little")
    header[18:20] = (62).to_bytes(2, "little")
    return bytes(header)


class LocalExecutorV2PolicyTests(unittest.TestCase):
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
                "prlimit64",
                "process_madvise",
                "process_mrelease",
                "sched_setaffinity",
                "setpriority",
            }.issubset(denied)
        )
        self.assertNotIn("clone", denied)
        self.assertEqual(worker._CLONE_THREAD, 0x00010000)

    def test_worker_has_no_project_import_boundary(self) -> None:
        source = Path(worker.__file__).read_text(encoding="utf-8")
        self.assertNotIn("from proofgraph", source)
        self.assertNotIn("import proofgraph", source)
        self.assertIn("Linux V2 requires Landlock ABI 6 or newer", source)
        self.assertLess(
            source.index("seccomp_arch_add(context"),
            source.index("for name in sorted(_denied_syscalls())"),
        )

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
        self.binding = ExecutableBindingV2(
            path=self.executable,
            digest=sha256_digest(self.executable.read_bytes()),
            runtime_read_paths=(self.system,),
        )
        self.executor = LocalExecutorV2(
            executable_bindings={"checker": self.binding},
            system_read_paths=(self.system,),
            execution_roots=(self.execution,),
        )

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
            system_read_paths=(self.system,),
            execution_roots=(self.execution,),
        )
        validate_digest(self.executor.implementation_digest())
        validate_digest(self.executor.configuration_digest)
        self.assertEqual(
            self.executor.configuration_digest,
            second.configuration_digest,
        )
        self.assertEqual(
            self.executor.memory_semantics,
            "rlimit-as-virtual-address-space/1",
        )
        self.assertFalse(self.executor.authority_eligible)
        self.assertIn(
            "post-launch-exec-within-general-landlock-rules-is-not-byte-bound",
            self.executor.qualification_gaps,
        )
        self.assertIn(
            "request-read-paths-require-a-trusted-caller-and-staging-policy",
            self.executor.qualification_gaps,
        )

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


class LocalExecutorV2NativeProbeTests(unittest.TestCase):
    def test_native_kernel_boundary(self) -> None:
        report = LocalExecutorV2.capability_report()
        if not report.enforceable:
            self.skipTest("Linux x86_64 V2 capability set is unavailable")

        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root).resolve()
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
            runtime_candidates = (
                Path(sys.prefix).resolve(strict=True),
                Path(sys.base_prefix).resolve(strict=True),
                Path("/usr"),
                Path("/lib"),
                Path("/lib64"),
                Path("/etc/ld.so.cache"),
                Path("/dev/null"),
                Path("/dev/urandom"),
            )
            runtime: list[Path] = []
            for candidate in runtime_candidates:
                if not candidate.exists():
                    continue
                resolved = candidate.resolve(strict=True)
                if resolved not in runtime:
                    runtime.append(resolved)
            executor = LocalExecutorV2(
                executable_bindings={
                    "python": ExecutableBindingV2(
                        path=executable,
                        digest=digest,
                        runtime_read_paths=tuple(runtime),
                    )
                },
                system_read_paths=tuple(runtime),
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
            self.assertEqual(
                facts,
                {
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
                    "x32_socket": True,
                },
            )


if __name__ == "__main__":
    unittest.main()
