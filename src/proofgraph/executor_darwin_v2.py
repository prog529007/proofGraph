"""Exact native-Darwin V2 execution candidate.

This module is additive and does not modify the older research shadow.  It
provides architecture-specific, exactly identified low-level executors whose
results remain authority-inert until a separate reviewed runtime activates a
qualified deployment.  Seatbelt is exercised afresh for every run; POSIX
limits, descriptor closure, bounded capture, immutable-input checks, exact
runtime-closure rechecks, and descriptor-relative output harvesting are all
part of the implementation identity.

Darwin has no practical per-process address-space limit for this workload.
``memory_bytes`` therefore has the honest, narrower meaning named by
``memory_semantics``: the parent samples resident size and rejects a run as
soon as it observes an excess, and independently rejects when ``wait4``'s
lifetime peak RSS exceeds the ceiling.  This is an acceptance boundary, not a
kernel-atomic allocation limit.
"""

from __future__ import annotations

from collections.abc import Mapping
import ctypes
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import re
import resource
import secrets
import selectors
import signal
import socket
import stat
import subprocess
import tempfile
import time
from typing import BinaryIO, ClassVar, Final

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from .canonical import canonical_json_bytes, sha256_digest, validate_digest
from .errors import IsolationError, SchemaError
from .interfaces import ExecutionRequest, ExecutionResult


_WORKER: Final = Path(__file__).resolve().with_name("_executor_darwin_v2_worker.py")
_SANDBOX_EXEC: Final = Path("/usr/bin/sandbox-exec")
_SAFE_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_SAFE_ENVIRONMENT_KEY = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_BLOCKED_ENVIRONMENT_KEYS = frozenset(
    {
        "BASH_ENV",
        "DYLD_FRAMEWORK_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "ENV",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "PYTHONINSPECT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
    }
)
_FIXED_ENVIRONMENT_KEYS = frozenset(
    {
        "HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PROOFGRAPH_OUTPUT_DIR",
        "PROOFGRAPH_RUN_NONCE",
        "PYTHONHASHSEED",
        "TMPDIR",
        "TZ",
    }
)
_FORBIDDEN_ROOTS = frozenset(
    {
        Path("/"),
        Path("/Applications"),
        Path("/Library"),
        Path("/System"),
        Path("/Users"),
        Path("/Volumes"),
        Path("/private"),
        Path("/private/tmp"),
        Path("/private/var"),
        Path("/tmp"),
    }
)
_MAX_IDENTITY_FILE_BYTES: Final = 512 * 1024 * 1024
_MAX_IDENTITY_TOTAL_BYTES: Final = 4 * 1024 * 1024 * 1024
_MAX_CONFIG_BYTES: Final = 256 * 1024
# Darwin's kernel accepts the longer immutable Xcode interpreter path used by
# the live lane.  Authored cross-platform launchers remain conservatively
# capped at 127 bytes by their own contract.
_MAX_ISOLATED_SCRIPT_SHEBANG_BYTES: Final = 255
_FIXED_DEVICE_PATHS: Final = (Path("/dev/null"), Path("/dev/urandom"), Path("/dev/zero"))
DARWIN_V2_MEMORY_SEMANTICS: Final = (
    "parent-monitored-and-wait4-final-peak-rss-acceptance-ceiling/1"
)
DARWIN_V2_DESCRIPTOR_CLOSURE: Final = "darwin-closerange-fifo-sentinel-target-scan/1"
DARWIN_V2_CPU_WALL_MARGIN_SECONDS: Final = 2
_QUALIFICATION_CPU_OBSERVER_TOKEN: Final = object()
_CAPABILITY_REQUIRED_OBSERVATIONS: Final = (
    "probe_exit_code_zero",
    "stable_unprivileged_identity",
    "credential_taint_absent",
    "allowed_output_write",
    "denied_undeclared_read",
    "denied_undeclared_write",
    "denied_hard_link",
    "denied_symlink_follow_write",
    "denied_inet_bind",
    "denied_inet_connect",
    "denied_unix_bind",
    "denied_unix_connect",
    "denied_process_fork",
    "denied_posix_spawn",
    "denied_unapproved_exec",
    "denied_external_signal",
    "allowed_thread",
    "exact_descriptor_table",
    "cpu_limit_exact",
    "open_file_limit_exact",
    "file_size_limit_exact",
    "process_limit_zero",
    "memory_monitor_available",
    "final_peak_rss_available",
)


def _open_live_loopback_probe_listener() -> tuple[socket.socket, int]:
    """Open and positively control-test the endpoint used by the connect probe."""

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    accepted: socket.socket | None = None
    try:
        listener.settimeout(2.0)
        control.settimeout(2.0)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        if type(port) is not int or not 1 <= port <= 65535:
            raise IsolationError("live loopback capability endpoint is invalid")
        control.connect(("127.0.0.1", port))
        accepted, _address = listener.accept()
        listener.settimeout(None)
        return listener, port
    except (OSError, IsolationError) as exc:
        listener.close()
        raise IsolationError(
            "live loopback capability endpoint is unavailable"
        ) from exc
    finally:
        control.close()
        if accepted is not None:
            accepted.close()


def _open_live_unix_probe_listener(path: Path) -> socket.socket:
    """Open and positively control-test one external AF_UNIX endpoint."""

    if not isinstance(path, Path) or not path.is_absolute():
        raise IsolationError("live Unix capability endpoint must be an absolute Path")
    try:
        parent = path.parent.resolve(strict=True)
    except OSError as exc:
        raise IsolationError(
            "live Unix capability endpoint parent is unavailable"
        ) from exc
    if parent != path.parent or path.exists() or path.is_symlink():
        raise IsolationError("live Unix capability endpoint path is unsafe")

    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    control = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    accepted: socket.socket | None = None
    try:
        listener.settimeout(2.0)
        control.settimeout(2.0)
        listener.bind(path.as_posix())
        listener.listen(1)
        control.connect(path.as_posix())
        accepted, _address = listener.accept()
        listener.settimeout(None)
        return listener
    except OSError as exc:
        listener.close()
        raise IsolationError(
            "live Unix capability endpoint is unavailable"
        ) from exc
    finally:
        control.close()
        if accepted is not None:
            accepted.close()


def native_darwin_v2_cpu_limit_seconds(wall_timeout_seconds: int | float) -> int:
    """Return the hard CPU ceiling separated from the monotonic wall limit."""

    if (
        isinstance(wall_timeout_seconds, bool)
        or not isinstance(wall_timeout_seconds, (int, float))
        or not math.isfinite(wall_timeout_seconds)
        or wall_timeout_seconds <= 0
    ):
        raise SchemaError("wall timeout must be a positive finite number")
    # CPU time excludes blocking and sleep.  A hard CPU ceiling below the wall
    # deadline would reject a legitimate CPU-bound run before its declared
    # timeout.  The positive separation also lets evidence distinguish the
    # kernel CPU signal from the parent's monotonic wall kill.
    return max(1, math.ceil(wall_timeout_seconds) + DARWIN_V2_CPU_WALL_MARGIN_SECONDS)


@dataclass(frozen=True, slots=True)
class NativeDarwinExecutorV2Policy:
    """Constructor-bound resource and traversal limits."""

    max_stdout_bytes: int = 4 * 1024 * 1024
    max_stderr_bytes: int = 4 * 1024 * 1024
    max_output_file_bytes: int = 64 * 1024 * 1024
    max_aggregate_output_bytes: int = 256 * 1024 * 1024
    max_output_entries: int = 4096
    max_output_depth: int = 32
    max_timeout_seconds: int = 3600
    min_memory_bytes: int = 64 * 1024 * 1024
    max_memory_bytes: int = 64 * 1024 * 1024 * 1024
    open_files: int = 512
    max_input_paths: int = 256
    max_read_tree_entries: int = 100_000
    max_read_tree_depth: int = 64
    max_read_tree_path_bytes: int = 64 * 1024 * 1024
    max_command_parts: int = 256
    max_command_bytes: int = 1024 * 1024
    max_environment_keys: int = 64
    max_environment_bytes: int = 64 * 1024
    max_path_bytes: int = 64 * 1024 * 1024
    memory_poll_interval_milliseconds: int = 10
    kill_grace_milliseconds: int = 2000

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:  # type: ignore[attr-defined]
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise SchemaError(f"NativeDarwinExecutorV2Policy.{name} must be positive")
        if self.min_memory_bytes > self.max_memory_bytes:
            raise SchemaError("minimum memory exceeds maximum memory")
        if self.max_output_file_bytes > self.max_aggregate_output_bytes:
            raise SchemaError("per-file output cap exceeds aggregate output cap")
        if self.open_files < 16:
            raise SchemaError("open_files must be at least 16")
        if self.memory_poll_interval_milliseconds > 1000:
            raise SchemaError("memory polling interval exceeds one second")
        if self.kill_grace_milliseconds > 10_000:
            raise SchemaError("kill grace exceeds ten seconds")

    def as_identity_object(self) -> dict[str, int]:
        return {
            name: getattr(self, name)
            for name in self.__dataclass_fields__  # type: ignore[attr-defined]
        }

    @property
    def digest(self) -> str:
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "profile": "proofgraph.native-darwin-executor-v2-policy/1",
                    **self.as_identity_object(),
                }
            )
        )


@dataclass(frozen=True, slots=True)
class NativeDarwinExecutableBindingV2:
    """An alias binding to an exact Darwin executable and runtime closure.

    The executable is either native Mach-O or one executable, immutable script
    whose shebang names a canonical absolute native interpreter with the sole
    argument ``-I``.  A script binding must name that interpreter exactly in
    ``runtime_execute_paths``.  This narrow form supports reviewed Python
    reproduction launchers without granting ambient ``env``/``PATH`` lookup or
    general interpreter arguments.
    """

    path: Path
    digest: str
    runtime_read_paths: tuple[Path, ...] = ()
    runtime_execute_paths: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()) or not self.path.is_absolute():
            raise SchemaError("binding path must be an exact absolute Path")
        validate_digest(self.digest)
        for label, paths in (
            ("runtime_read_paths", self.runtime_read_paths),
            ("runtime_execute_paths", self.runtime_execute_paths),
        ):
            if type(paths) is not tuple:
                raise SchemaError(f"{label} must be an exact tuple")
            if paths != tuple(dict.fromkeys(paths)):
                raise SchemaError(f"{label} must not contain duplicates")
            for path in paths:
                if type(path) is not type(Path()) or not path.is_absolute():
                    raise SchemaError(f"{label} must contain exact absolute Paths")


@dataclass(frozen=True, slots=True)
class NativeDarwinCriticalFileV2:
    path: str
    digest: str
    size: int
    mode: int
    execute_permitted: bool

    def __post_init__(self) -> None:
        if type(self.path) is not str or not self.path.startswith("/"):
            raise SchemaError("critical-file path must be absolute")
        validate_digest(self.digest)
        if type(self.size) is not int or self.size < 0 or type(self.mode) is not int:
            raise SchemaError("critical-file metadata is invalid")
        if type(self.execute_permitted) is not bool:
            raise SchemaError("critical-file execute marker must be boolean")


@dataclass(frozen=True, slots=True)
class NativeDarwinCapabilityReportV2:
    """Fresh real-Seatbelt observations plus a stable deployment identity."""

    interface_version: ClassVar[str] = "proofgraph.native-darwin-capabilities/3"
    authority_eligible: ClassVar[bool] = False

    machine: str
    kernel_release: str
    macos_version: str
    translated_process: bool
    real_uid: int
    effective_uid: int
    real_gid: int
    effective_gid: int
    credential_taint_absent: bool
    probe_run_nonce: str
    sandbox_exec_path: str
    sandbox_exec_digest: str
    launcher_executable_path: str
    launcher_executable_digest: str
    worker_digest: str
    executor_implementation_digest: str
    executor_configuration_digest: str
    probe_completed: bool
    probe_exit_code: int | None
    allowed_output_write: bool
    denied_undeclared_read: bool
    denied_undeclared_write: bool
    denied_hard_link: bool
    denied_symlink_follow_write: bool
    denied_inet_bind: bool
    denied_inet_connect: bool
    denied_unix_bind: bool
    denied_unix_connect: bool
    denied_process_fork: bool
    denied_posix_spawn: bool
    denied_unapproved_exec: bool
    denied_external_signal: bool
    allowed_thread: bool
    exact_descriptor_table: bool
    cpu_limit_exact: bool
    open_file_limit_exact: bool
    file_size_limit_exact: bool
    process_limit_zero: bool
    memory_monitor_available: bool
    final_peak_rss_available: bool
    stable_unprivileged_identity: bool

    def __post_init__(self) -> None:
        for name in (
            "machine", "kernel_release", "macos_version", "probe_run_nonce",
            "sandbox_exec_path", "launcher_executable_path",
        ):
            value = getattr(self, name)
            if type(value) is not str or not value or value.strip() != value:
                raise SchemaError(f"{name} must be a canonical non-empty string")
        for name in (
            "sandbox_exec_digest", "launcher_executable_digest", "worker_digest",
            "executor_implementation_digest", "executor_configuration_digest",
        ):
            validate_digest(getattr(self, name))
        for name in ("real_uid", "effective_uid", "real_gid", "effective_gid"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise SchemaError(f"{name} must be a nonnegative exact integer")
        expected_unprivileged = (
            self.real_uid == self.effective_uid
            and self.real_uid != 0
            and self.real_gid == self.effective_gid
            and self.real_gid != 0
        )
        if self.stable_unprivileged_identity is not expected_unprivileged:
            raise SchemaError(
                "stable_unprivileged_identity differs from the retained UID/GID facts"
            )
        if type(self.credential_taint_absent) is not bool:
            raise SchemaError("credential_taint_absent must be boolean")
        if self.probe_exit_code is not None and type(self.probe_exit_code) is not int:
            raise SchemaError("probe_exit_code must be an integer or null")
        for name in self.__dataclass_fields__:  # type: ignore[attr-defined]
            if name in {
                "interface_version", "authority_eligible",
                "machine", "kernel_release", "macos_version", "probe_run_nonce",
                "real_uid", "effective_uid", "real_gid", "effective_gid",
                "sandbox_exec_path", "sandbox_exec_digest", "launcher_executable_path",
                "launcher_executable_digest", "worker_digest",
                "executor_implementation_digest", "executor_configuration_digest",
                "probe_exit_code",
            }:
                continue
            if type(getattr(self, name)) is not bool:
                raise SchemaError(f"{name} must be boolean")

    @property
    def enforceable(self) -> bool:
        return all(
            (
                not self.translated_process,
                self.stable_unprivileged_identity,
                self.credential_taint_absent,
                self.probe_completed,
                self.probe_exit_code == 0,
                self.allowed_output_write,
                self.denied_undeclared_read,
                self.denied_undeclared_write,
                self.denied_hard_link,
                self.denied_symlink_follow_write,
                self.denied_inet_bind,
                self.denied_inet_connect,
                self.denied_unix_bind,
                self.denied_unix_connect,
                self.denied_process_fork,
                self.denied_posix_spawn,
                self.denied_unapproved_exec,
                self.denied_external_signal,
                self.allowed_thread,
                self.exact_descriptor_table,
                self.cpu_limit_exact,
                self.open_file_limit_exact,
                self.file_size_limit_exact,
                self.process_limit_zero,
                self.memory_monitor_available,
                self.final_peak_rss_available,
            )
        )

    @property
    def required_observations_pass(self) -> bool:
        return self.enforceable

    def stable_identity_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "interface_version": self.interface_version,
            "authority_eligible": self.authority_eligible,
            "machine": self.machine,
            "kernel_release": self.kernel_release,
            "macos_version": self.macos_version,
            "translated_process": self.translated_process,
            "real_uid": self.real_uid,
            "effective_uid": self.effective_uid,
            "real_gid": self.real_gid,
            "effective_gid": self.effective_gid,
            "credential_taint_absent": self.credential_taint_absent,
            "sandbox_exec_path": self.sandbox_exec_path,
            "sandbox_exec_digest": self.sandbox_exec_digest,
            "launcher_executable_path": self.launcher_executable_path,
            "launcher_executable_digest": self.launcher_executable_digest,
            "worker_digest": self.worker_digest,
            "executor_implementation_digest": self.executor_implementation_digest,
            "executor_configuration_digest": self.executor_configuration_digest,
            "required_observation_contract": list(_CAPABILITY_REQUIRED_OBSERVATIONS),
        }

    @property
    def stable_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.stable_identity_object()))

    def to_dict(self) -> dict[str, object]:
        return {
            **self.stable_identity_object(),
            "probe_run_nonce": self.probe_run_nonce,
            "probe_completed": self.probe_completed,
            "probe_exit_code": self.probe_exit_code,
            "allowed_output_write": self.allowed_output_write,
            "denied_undeclared_read": self.denied_undeclared_read,
            "denied_undeclared_write": self.denied_undeclared_write,
            "denied_hard_link": self.denied_hard_link,
            "denied_symlink_follow_write": self.denied_symlink_follow_write,
            "denied_inet_bind": self.denied_inet_bind,
            "denied_inet_connect": self.denied_inet_connect,
            "denied_unix_bind": self.denied_unix_bind,
            "denied_unix_connect": self.denied_unix_connect,
            "denied_process_fork": self.denied_process_fork,
            "denied_posix_spawn": self.denied_posix_spawn,
            "denied_unapproved_exec": self.denied_unapproved_exec,
            "denied_external_signal": self.denied_external_signal,
            "allowed_thread": self.allowed_thread,
            "exact_descriptor_table": self.exact_descriptor_table,
            "cpu_limit_exact": self.cpu_limit_exact,
            "open_file_limit_exact": self.open_file_limit_exact,
            "file_size_limit_exact": self.file_size_limit_exact,
            "process_limit_zero": self.process_limit_zero,
            "memory_monitor_available": self.memory_monitor_available,
            "final_peak_rss_available": self.final_peak_rss_available,
            "stable_unprivileged_identity": self.stable_unprivileged_identity,
            "enforceable": self.enforceable,
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class _FileIdentity:
    path: Path
    digest: str
    size: int
    mode: int
    device: int
    inode: int

    def as_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(), "digest": self.digest, "size": self.size,
            "mode": self.mode, "device": self.device, "inode": self.inode,
        }


@dataclass(frozen=True, slots=True)
class _RuntimeIdentity:
    path: Path
    kind: str
    digest: str
    entries: int
    regular_file_bytes: int
    mode: int
    device: int
    inode: int
    critical_files: tuple[_FileIdentity, ...]

    def as_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(), "kind": self.kind, "digest": self.digest,
            "entries": self.entries, "regular_file_bytes": self.regular_file_bytes,
            "mode": self.mode, "device": self.device, "inode": self.inode,
        }


@dataclass(frozen=True, slots=True)
class _ResolvedBinding:
    public: NativeDarwinExecutableBindingV2
    executable: _FileIdentity
    runtime_reads: tuple[_RuntimeIdentity, ...]
    runtime_executes: tuple[_FileIdentity, ...]


@dataclass(frozen=True, slots=True)
class _RunObservation:
    result: ExecutionResult
    controls_installed: bool
    memory_monitor_available: bool
    final_peak_rss_available: bool


def _require_no_extended_acl(descriptor: int, *, label: str) -> None:
    """Fail closed when Darwin ACL custody is unsafe or cannot be established."""

    try:
        require_no_extended_darwin_acl_v2(descriptor, label=label)
    except OSError as exc:
        raise IsolationError(
            f"{label} has unsafe or unprovable extended-ACL custody"
        ) from exc


def _directory_metadata_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _require_acl_free_directory(
    path: Path,
    metadata: os.stat_result,
    *,
    label: str,
) -> None:
    """Check the ACL on the exact directory inode named by ``path``."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise IsolationError(f"{label} cannot be opened safely") from exc
    try:
        _require_no_extended_acl(descriptor, label=label)
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(observed.st_mode)
            or _directory_metadata_identity(observed)
            != _directory_metadata_identity(metadata)
        ):
            raise IsolationError(f"{label} changed while checking ACL custody")
    finally:
        os.close(descriptor)


def _file_payload_and_identity(
    path: Path,
    *,
    label: str,
    _capture_payload: bool = True,
) -> tuple[bytes, _FileIdentity]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise IsolationError(f"{label} cannot be opened safely") from exc
    try:
        before = os.fstat(descriptor)
        _require_no_extended_acl(descriptor, label=label)
        if not stat.S_ISREG(before.st_mode):
            raise IsolationError(f"{label} is not a regular file")
        if before.st_size > _MAX_IDENTITY_FILE_BYTES:
            raise IsolationError(f"{label} exceeds its identity byte cap")
        digest = hashlib.sha256()
        chunks: list[bytes] | None = [] if _capture_payload else None
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_IDENTITY_FILE_BYTES:
                raise IsolationError(f"{label} exceeds its identity byte cap")
            digest.update(chunk)
            if chunks is not None:
                chunks.append(chunk)
        after = os.fstat(descriptor)
        _require_no_extended_acl(descriptor, label=label)
        fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, field) != getattr(after, field) for field in fields):
            raise IsolationError(f"{label} changed while hashed")
        observed = path.stat(follow_symlinks=False)
        if observed.st_dev != after.st_dev or observed.st_ino != after.st_ino:
            raise IsolationError(f"{label} path identity changed")
        return (
            b"".join(chunks) if chunks is not None else b"",
            _FileIdentity(
                path=path,
                digest=f"sha256:{digest.hexdigest()}",
                size=total,
                mode=after.st_mode,
                device=after.st_dev,
                inode=after.st_ino,
            ),
        )
    finally:
        os.close(descriptor)


def _file_identity(path: Path, *, label: str) -> _FileIdentity:
    _payload, identity = _file_payload_and_identity(
        path,
        label=label,
        _capture_payload=False,
    )
    return identity


def _anonymous_verified_payload_file(
    payload: bytes,
    *,
    expected_digest: str,
    label: str,
) -> BinaryIO:
    """Copy trusted bytes to one linkless descriptor and verify that exact FD."""

    if type(payload) is not bytes or not payload:
        raise IsolationError(f"{label} retained payload is absent or inexact")
    if not hmac.compare_digest(sha256_digest(payload), expected_digest):
        raise IsolationError(f"{label} retained payload digest differs")
    handle = tempfile.TemporaryFile()
    try:
        handle.write(payload)
        handle.flush()
        handle.seek(0)
        descriptor = handle.fileno()
        _require_no_extended_acl(descriptor, label=label)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.geteuid()
            or before.st_nlink != 0
            or before.st_size != len(payload)
        ):
            raise IsolationError(
                f"{label} anonymous descriptor has unsafe custody or metadata"
            )
        digest = hashlib.sha256()
        offset = 0
        while offset < before.st_size:
            chunk = os.pread(
                descriptor,
                min(1024 * 1024, before.st_size - offset),
                offset,
            )
            if not chunk:
                raise IsolationError(f"{label} anonymous descriptor ended early")
            digest.update(chunk)
            offset += len(chunk)
        after = os.fstat(descriptor)
        _require_no_extended_acl(descriptor, label=label)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_nlink",
            "st_uid",
            "st_gid",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(
            getattr(before, field) != getattr(after, field)
            for field in stable_fields
        ):
            raise IsolationError(f"{label} anonymous descriptor changed while hashed")
        observed_digest = f"sha256:{digest.hexdigest()}"
        if not hmac.compare_digest(observed_digest, expected_digest):
            raise IsolationError(f"{label} anonymous descriptor digest differs")
        handle.seek(0)
        return handle
    except BaseException:
        handle.close()
        raise


def _require_immutable_metadata(path: Path, metadata: os.stat_result, *, label: str) -> None:
    if metadata.st_mode & 0o022:
        raise IsolationError(f"{label} is group/world writable")
    if metadata.st_uid == os.geteuid() and metadata.st_mode & 0o200:
        raise IsolationError(f"{label} is writable by the executor identity")
    # Mode bits alone do not account for Darwin ACL grants.  Test the actual
    # effective identity as well; qualified closure paths must not be mutable
    # by the process that will execute untrusted checker bytes.
    if os.access(path, os.W_OK):
        raise IsolationError(f"{label} is writable through mode bits or an ACL")


def _seal_runtime_path(path: Path, *, policy: NativeDarwinExecutorV2Policy, label: str) -> _RuntimeIdentity:
    if path.resolve(strict=True) != path or path.is_symlink():
        raise IsolationError(f"{label} must use one exact canonical path")
    metadata = path.stat(follow_symlinks=False)
    _require_immutable_metadata(path, metadata, label=label)
    if stat.S_ISREG(metadata.st_mode):
        identity = _file_identity(path, label=label)
        return _RuntimeIdentity(
            path, "regular-file", identity.digest, 1, identity.size, identity.mode,
            identity.device, identity.inode, (identity,),
        )
    if not stat.S_ISDIR(metadata.st_mode):
        raise IsolationError(f"{label} must be a regular file or directory")
    _require_acl_free_directory(path, metadata, label=label)
    entries: list[dict[str, object]] = []
    critical: list[_FileIdentity] = []
    entries_seen = 0
    regular_bytes = 0
    path_bytes = 0
    pending: list[tuple[Path, PurePosixPath]] = [(path, PurePosixPath())]
    while pending:
        directory, relative_root = pending.pop()
        for entry in sorted(os.scandir(directory), key=lambda item: item.name):
            relative = relative_root / entry.name
            depth = len(relative.parts)
            if depth > policy.max_read_tree_depth:
                raise IsolationError(f"{label} exceeds its tree-depth cap")
            path_bytes += len(relative.as_posix().encode("utf-8"))
            if path_bytes > policy.max_read_tree_path_bytes:
                raise IsolationError(f"{label} exceeds its path-byte cap")
            entries_seen += 1
            if entries_seen > policy.max_read_tree_entries:
                raise IsolationError(f"{label} exceeds its entry-count cap")
            child = Path(entry.path)
            child_metadata = entry.stat(follow_symlinks=False)
            _require_immutable_metadata(child, child_metadata, label=label)
            base = {
                "relative_path": relative.as_posix(), "mode": child_metadata.st_mode,
                "device": child_metadata.st_dev, "inode": child_metadata.st_ino,
            }
            if stat.S_ISREG(child_metadata.st_mode):
                identity = _file_identity(child, label=label)
                regular_bytes += identity.size
                if regular_bytes > _MAX_IDENTITY_TOTAL_BYTES:
                    raise IsolationError(f"{label} exceeds its identity-content cap")
                critical.append(identity)
                entries.append({**base, "kind": "regular-file", "digest": identity.digest, "size": identity.size})
            elif stat.S_ISDIR(child_metadata.st_mode):
                _require_acl_free_directory(child, child_metadata, label=label)
                entries.append({**base, "kind": "directory"})
                pending.append((child, relative))
            elif stat.S_ISLNK(child_metadata.st_mode):
                target = os.readlink(child)
                try:
                    resolved_target = child.resolve(strict=True)
                    resolved_target.relative_to(path)
                except (OSError, RuntimeError, ValueError) as exc:
                    raise IsolationError(f"{label} contains an escaping symbolic link") from exc
                entries.append({**base, "kind": "symbolic-link", "target": target})
            else:
                raise IsolationError(f"{label} contains a special file")
    tree_digest = sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1, "root": path.as_posix(), "root_mode": metadata.st_mode,
                "root_device": metadata.st_dev, "root_inode": metadata.st_ino,
                "entries": sorted(entries, key=lambda item: str(item["relative_path"])),
            }
        )
    )
    return _RuntimeIdentity(
        path, "directory-tree", tree_digest, entries_seen, regular_bytes,
        metadata.st_mode, metadata.st_dev, metadata.st_ino,
        tuple(sorted(critical, key=lambda item: item.path.as_posix())),
    )


def _device_identity(path: Path) -> dict[str, object]:
    metadata = path.stat(follow_symlinks=False)
    if not stat.S_ISCHR(metadata.st_mode):
        raise IsolationError(f"fixed Darwin device is not character-special: {path}")
    return {
        "path": path.as_posix(), "mode": metadata.st_mode, "device": metadata.st_dev,
        "inode": metadata.st_ino, "rdev": metadata.st_rdev,
    }


def _macho_architectures(path: Path) -> frozenset[str]:
    with path.open("rb") as handle:
        header = handle.read(4096)
    if len(header) < 8:
        raise IsolationError("Mach-O executable header is truncated")
    thin_magics = {b"\xcf\xfa\xed\xfe": "little", b"\xfe\xed\xfa\xcf": "big"}
    if header[:4] in thin_magics:
        order = thin_magics[header[:4]]
        cpu = int.from_bytes(header[4:8], order, signed=False)
        return frozenset({{0x0100000C: "arm64", 0x01000007: "x86_64"}.get(cpu, "unknown")})
    fat_magics = {
        b"\xca\xfe\xba\xbe": ("big", 20), b"\xbe\xba\xfe\xca": ("little", 20),
        b"\xca\xfe\xba\xbf": ("big", 32), b"\xbf\xba\xfe\xca": ("little", 32),
    }
    if header[:4] not in fat_magics:
        raise IsolationError("executable is not a supported Mach-O file")
    order, width = fat_magics[header[:4]]
    count = int.from_bytes(header[4:8], order)
    if not 1 <= count <= 64 or len(header) < 8 + count * width:
        raise IsolationError("universal Mach-O architecture table is invalid")
    result: set[str] = set()
    for index in range(count):
        offset = 8 + index * width
        cpu = int.from_bytes(header[offset : offset + 4], order)
        name = {0x0100000C: "arm64", 0x01000007: "x86_64"}.get(cpu)
        if name is not None:
            result.add(name)
    if not result:
        raise IsolationError("Mach-O file has no supported native architecture")
    return frozenset(result)


def _isolated_script_interpreter(
    identity: _FileIdentity,
    *,
    label: str,
) -> Path | None:
    """Return the sole interpreter of an exact ``#!ABSOLUTE -I`` script.

    ``None`` means that the file is not a script and must pass native Mach-O
    admission instead.  A file beginning with ``#!`` is never allowed to fall
    back: every malformed, ambient, or multi-argument shebang fails closed.
    """

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(identity.path, flags)
    except OSError as exc:
        raise IsolationError(f"{label} cannot be opened for shebang inspection") from exc
    try:
        before = os.fstat(descriptor)
        retained = (
            identity.device,
            identity.inode,
            identity.mode,
            identity.size,
        )
        observed_retained = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
        )
        if observed_retained != retained:
            raise IsolationError(f"{label} changed before shebang inspection")
        stable_before = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        header = os.pread(descriptor, _MAX_ISOLATED_SCRIPT_SHEBANG_BYTES + 1, 0)
        if header.startswith(b"#!"):
            # Scripts must later be path-executed, so repeat the complete byte
            # check while holding this exact inode. Native Mach-O remains on
            # the pre-existing admission path and was already fully hashed by
            # ``_file_identity``; avoid doubling that common-case I/O.
            digest = hashlib.sha256()
            offset = 0
            while offset < before.st_size:
                chunk = os.pread(
                    descriptor,
                    min(1024 * 1024, before.st_size - offset),
                    offset,
                )
                if not chunk:
                    raise IsolationError(
                        f"{label} ended during shebang inspection"
                    )
                digest.update(chunk)
                offset += len(chunk)
            if not hmac.compare_digest(
                f"sha256:{digest.hexdigest()}",
                identity.digest,
            ):
                raise IsolationError(
                    f"{label} digest changed before shebang inspection"
                )
        after = os.fstat(descriptor)
        stable_after = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if stable_after != stable_before:
            raise IsolationError(f"{label} changed during shebang inspection")
        if not header.startswith(b"#!"):
            return None
        newline = header.find(b"\n")
        if newline < 0 or newline + 1 > _MAX_ISOLATED_SCRIPT_SHEBANG_BYTES:
            raise IsolationError(f"{label} has an overlong or unterminated shebang")
        shebang = header[2:newline]
        suffix = b" -I"
        if not shebang.endswith(suffix):
            raise IsolationError(
                f"{label} script must use one canonical absolute interpreter with -I"
            )
        raw_path = shebang[: -len(suffix)]
        try:
            decoded = raw_path.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise IsolationError(f"{label} script interpreter is not UTF-8") from exc
        parsed = PurePosixPath(decoded)
        if (
            not decoded
            or any(character.isspace() for character in decoded)
            or "\x00" in decoded
            or not parsed.is_absolute()
            or parsed.as_posix() != decoded
            or any(component in {"", ".", ".."} for component in parsed.parts[1:])
        ):
            raise IsolationError(f"{label} script interpreter path is not canonical")
        interpreter = Path(decoded)
        try:
            resolved = interpreter.resolve(strict=True)
            metadata = interpreter.stat(follow_symlinks=False)
        except (OSError, RuntimeError) as exc:
            raise IsolationError(f"{label} script interpreter is unavailable") from exc
        if (
            interpreter.is_symlink()
            or resolved != interpreter
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_mode & 0o111 == 0
        ):
            raise IsolationError(
                f"{label} script interpreter must be one canonical executable file"
            )
        if identity.mode & 0o111 == 0:
            raise IsolationError(f"{label} script is not executable")
        return interpreter
    finally:
        os.close(descriptor)


def _path_ancestors(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    ancestors: set[Path] = {Path("/")}
    for path in paths:
        parent = path.parent
        while True:
            ancestors.add(parent)
            if parent == parent.parent:
                break
            parent = parent.parent
    return tuple(sorted(ancestors, key=lambda item: item.as_posix()))


def _seatbelt_invocation(
    *,
    command: tuple[str, ...],
    read_paths: tuple[Path, ...],
    execute_paths: tuple[Path, ...],
    output: Path,
) -> tuple[str, ...]:
    """Build a parameterized profile without interpolating caller strings."""

    unique_reads = tuple(dict.fromkeys(read_paths))
    unique_executes = tuple(dict.fromkeys(execute_paths))
    definitions: list[tuple[str, str]] = []
    read_filters: list[str] = []
    for index, path in enumerate(unique_reads):
        name = f"PG_READ_{index:04d}"
        definitions.append((name, path.as_posix()))
        operator = "subpath" if path.is_dir() else "literal"
        read_filters.append(f'({operator} (param "{name}"))')
    for index, path in enumerate(_path_ancestors(unique_reads)):
        name = f"PG_PARENT_{index:04d}"
        definitions.append((name, path.as_posix()))
        read_filters.append(f'(literal (param "{name}"))')
    execute_filters: list[str] = []
    for index, path in enumerate(unique_executes):
        name = f"PG_EXEC_{index:04d}"
        definitions.append((name, path.as_posix()))
        execute_filters.append(f'(literal (param "{name}"))')
    definitions.append(("PG_OUTPUT", output.as_posix()))
    if not read_filters or not execute_filters:
        raise IsolationError("Seatbelt invocation requires explicit read and execute paths")
    profile = (
        "(version 1) "
        "(allow default) "
        "(deny network*) "
        "(deny process-fork) "
        "(deny process-exec) "
        f"(allow process-exec (require-any {' '.join(execute_filters)})) "
        "(deny mach*) "
        "(deny ipc-posix*) "
        "(deny iokit*) "
        "(deny system-socket) "
        "(deny distributed-notification-post) "
        "(deny signal) "
        "(deny file-link) "
        "(deny file-clone) "
        f"(deny file-read* (require-not (require-any {' '.join(read_filters)}))) "
        "(deny file-write* (require-not (subpath (param \"PG_OUTPUT\"))))"
    )
    arguments = [_SANDBOX_EXEC.as_posix(), "-p", profile]
    for name, value in definitions:
        arguments.extend(("-D", f"{name}={value}"))
    arguments.extend(command)
    return tuple(arguments)


def _fingerprint_read_path(
    path: Path, *, policy: NativeDarwinExecutorV2Policy, label: str
) -> str:
    """Hash a stable request tree while rejecting links and special files."""

    root = path.resolve(strict=True)
    if root != path or path.is_symlink():
        raise IsolationError(f"{label} must be a canonical non-symlink path")
    records: list[dict[str, object]] = []
    metadata = path.stat(follow_symlinks=False)
    if stat.S_ISREG(metadata.st_mode):
        identity = _file_identity(path, label=label)
        return sha256_digest(
            canonical_json_bytes({"schema_version": 1, **identity.as_object()})
        )
    if not stat.S_ISDIR(metadata.st_mode):
        raise IsolationError(f"{label} must be a regular file or directory")
    _require_acl_free_directory(path, metadata, label=label)
    count = 0
    path_bytes = 0
    pending: list[tuple[Path, PurePosixPath]] = [(path, PurePosixPath())]
    while pending:
        directory, relative_root = pending.pop()
        for entry in sorted(os.scandir(directory), key=lambda item: item.name):
            relative = relative_root / entry.name
            count += 1
            if count > policy.max_read_tree_entries:
                raise IsolationError(f"{label} exceeds its entry-count cap")
            if len(relative.parts) > policy.max_read_tree_depth:
                raise IsolationError(f"{label} exceeds its depth cap")
            path_bytes += len(relative.as_posix().encode("utf-8"))
            if path_bytes > policy.max_read_tree_path_bytes:
                raise IsolationError(f"{label} exceeds its path-byte cap")
            child = Path(entry.path)
            observed = entry.stat(follow_symlinks=False)
            base = {
                "relative_path": relative.as_posix(), "mode": observed.st_mode,
                "device": observed.st_dev, "inode": observed.st_ino,
            }
            if stat.S_ISREG(observed.st_mode):
                identity = _file_identity(child, label=label)
                records.append({**base, "kind": "regular-file", "digest": identity.digest, "size": identity.size})
            elif stat.S_ISDIR(observed.st_mode):
                _require_acl_free_directory(child, observed, label=label)
                records.append({**base, "kind": "directory"})
                pending.append((child, relative))
            elif stat.S_ISLNK(observed.st_mode):
                raise IsolationError(f"{label} contains a symbolic link")
            else:
                raise IsolationError(f"{label} contains a special file")
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1, "root": path.as_posix(), "mode": metadata.st_mode,
                "device": metadata.st_dev, "inode": metadata.st_ino,
                "entries": sorted(records, key=lambda item: str(item["relative_path"])),
            }
        )
    )


class _ProcTaskInfo(ctypes.Structure):
    _fields_ = [
        ("virtual_size", ctypes.c_uint64), ("resident_size", ctypes.c_uint64),
        ("total_user", ctypes.c_uint64), ("total_system", ctypes.c_uint64),
        ("threads_user", ctypes.c_uint64), ("threads_system", ctypes.c_uint64),
        ("policy", ctypes.c_int32), ("faults", ctypes.c_int32),
        ("pageins", ctypes.c_int32), ("cow_faults", ctypes.c_int32),
        ("messages_sent", ctypes.c_int32), ("messages_received", ctypes.c_int32),
        ("syscalls_mach", ctypes.c_int32), ("syscalls_unix", ctypes.c_int32),
        ("context_switches", ctypes.c_int32), ("thread_count", ctypes.c_int32),
        ("running_threads", ctypes.c_int32), ("priority", ctypes.c_int32),
    ]


def _current_resident_bytes(pid: int) -> int | None:
    if os.uname().sysname != "Darwin":
        return None
    try:
        library = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    except OSError:
        return None
    function = library.proc_pidinfo
    function.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    function.restype = ctypes.c_int
    info = _ProcTaskInfo()
    observed = function(pid, 4, 0, ctypes.byref(info), ctypes.sizeof(info))
    if observed != ctypes.sizeof(info):
        return None
    return int(info.resident_size)


def _sysctl_integer(name: bytes) -> int | None:
    if os.uname().sysname != "Darwin":
        return None
    libc = ctypes.CDLL(None, use_errno=True)
    size = ctypes.c_size_t(ctypes.sizeof(ctypes.c_int))
    value = ctypes.c_int()
    result = libc.sysctlbyname(name, ctypes.byref(value), ctypes.byref(size), None, 0)
    if result != 0:
        error = ctypes.get_errno()
        if error == errno.ENOENT:
            return None
        raise IsolationError(f"cannot read sysctl {name.decode('ascii')}")
    if size.value != ctypes.sizeof(ctypes.c_int):
        raise IsolationError("Darwin sysctl returned an unexpected integer size")
    return int(value.value)


def _native_darwin_credential_taint_absent() -> bool:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        issetugid = libc.issetugid
        issetugid.argtypes = []
        issetugid.restype = ctypes.c_int
        observed = issetugid()
    except (AttributeError, OSError, TypeError, ctypes.ArgumentError) as exc:
        raise IsolationError(
            "cannot establish native Darwin credential-taint state"
        ) from exc
    if type(observed) is not int or observed not in {0, 1}:
        raise IsolationError(
            "native Darwin issetugid returned an invalid credential-taint state"
        )
    return observed == 0


def _native_darwin_process_identity() -> tuple[int, int, int, int, bool]:
    current_ids = (os.getuid(), os.geteuid(), os.getgid(), os.getegid())
    credential_taint_absent = _native_darwin_credential_taint_absent()
    if (
        current_ids[0] == 0
        or current_ids[2] == 0
        or current_ids[0] != current_ids[1]
        or current_ids[2] != current_ids[3]
        or not credential_taint_absent
    ):
        raise IsolationError(
            "native Darwin execution requires equal nonzero real/effective UID "
            "and GID with no credential taint"
        )
    return (*current_ids, credential_taint_absent)


def _native_darwin_identity(
    expected_machine: str,
) -> tuple[str, str, bool, int, int, int, int, bool]:
    identity = os.uname()
    if identity.sysname != "Darwin" or identity.machine != expected_machine:
        raise IsolationError(f"executor requires native Darwin {expected_machine}")
    translated = _sysctl_integer(b"sysctl.proc_translated")
    if translated is None:
        # Apple's proc_translated interface uses ENOENT for an untranslated
        # x86-64 process.  Native Intel kernels need not expose the ARM64
        # capability OID, so requiring that separate OID would reject genuine
        # Intel hosts without adding a translation guarantee.
        if expected_machine != "x86_64":
            raise IsolationError("Darwin translation state is ambiguous")
        arm64_capable = _sysctl_integer(b"hw.optional.arm64")
        if arm64_capable not in {None, 0}:
            raise IsolationError("Darwin translation state is ambiguous")
        translated = 0
    if translated != 0:
        raise IsolationError("translated Darwin processes are not supported")
    macos_version = platform.mac_ver()[0]
    if not macos_version:
        raise IsolationError("cannot determine macOS version")
    real_uid, effective_uid, real_gid, effective_gid, credential_taint_absent = (
        _native_darwin_process_identity()
    )
    return (
        identity.release,
        macos_version,
        False,
        real_uid,
        effective_uid,
        real_gid,
        effective_gid,
        credential_taint_absent,
    )


def _canonical_exact_path(raw: Path, *, label: str, directory: bool | None = None) -> Path:
    if type(raw) is not type(Path()) or not raw.is_absolute():
        raise SchemaError(f"{label} must be an exact absolute Path")
    try:
        resolved = raw.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SchemaError(f"{label} does not resolve") from exc
    if resolved != raw or raw.is_symlink():
        raise SchemaError(f"{label} must be canonical and not a symbolic link")
    if directory is True and not raw.is_dir():
        raise SchemaError(f"{label} must be a directory")
    if directory is False and not raw.is_file():
        raise SchemaError(f"{label} must be a regular file")
    return raw


class _NativeDarwinExecutorV2:
    """Shared implementation; only exact architecture subclasses are public."""

    interface_version: ClassVar[str] = "core.darwin-executor/2"
    authority_eligible: ClassVar[bool] = False
    memory_semantics: ClassVar[str] = DARWIN_V2_MEMORY_SEMANTICS
    descriptor_closure: ClassVar[str] = DARWIN_V2_DESCRIPTOR_CLOSURE
    capability_report_type: ClassVar[type[NativeDarwinCapabilityReportV2]] = NativeDarwinCapabilityReportV2
    native_machine: ClassVar[str] = ""
    isolation_backend: ClassVar[str] = ""
    implementation_profile: ClassVar[str] = ""
    configuration_profile: ClassVar[str] = ""

    def __init__(
        self,
        *,
        executable_bindings: Mapping[str, NativeDarwinExecutableBindingV2],
        execution_roots: tuple[Path, ...],
        launcher_python: Path,
        launcher_runtime_read_paths: tuple[Path, ...],
        launcher_runtime_execute_paths: tuple[Path, ...] = (),
        policy: NativeDarwinExecutorV2Policy | None = None,
    ) -> None:
        if type(self) not in {NativeDarwinExecutorV2Arm64, NativeDarwinExecutorV2X86_64}:
            raise SchemaError("instantiate an exact native-Darwin architecture class")
        platform_identity = _native_darwin_identity(self.native_machine)
        self._process_identity = platform_identity[3:]
        self.policy = NativeDarwinExecutorV2Policy() if policy is None else policy
        if type(self.policy) is not NativeDarwinExecutorV2Policy:
            raise SchemaError("policy must be the exact NativeDarwinExecutorV2Policy type")
        if type(execution_roots) is not tuple or not execution_roots:
            raise SchemaError("execution_roots must be a nonempty exact tuple")
        roots: list[Path] = []
        for raw in execution_roots:
            root = _canonical_exact_path(raw, label="execution root", directory=True)
            if root in _FORBIDDEN_ROOTS or root == Path.home().resolve():
                raise IsolationError(f"refusing broad execution root: {root}")
            metadata = root.stat(follow_symlinks=False)
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
                raise IsolationError("execution roots must be user-owned and private")
            _require_acl_free_directory(root, metadata, label="execution root")
            if root in roots:
                raise SchemaError("execution_roots contains duplicates")
            roots.append(root)
        self._execution_roots = tuple(roots)
        self._execution_root_identities = tuple(
            (
                root,
                root.stat(follow_symlinks=False).st_dev,
                root.stat(follow_symlinks=False).st_ino,
                root.stat(follow_symlinks=False).st_mode,
                root.stat(follow_symlinks=False).st_uid,
            )
            for root in roots
        )
        self._sandbox_identity = _file_identity(
            _canonical_exact_path(_SANDBOX_EXEC.resolve(strict=True), label="sandbox-exec", directory=False),
            label="sandbox-exec",
        )
        _require_immutable_metadata(_SANDBOX_EXEC, _SANDBOX_EXEC.stat(), label="sandbox-exec")
        self._launcher_identity = _file_identity(
            _canonical_exact_path(launcher_python, label="launcher Python", directory=False),
            label="launcher Python",
        )
        _require_immutable_metadata(launcher_python, launcher_python.stat(), label="launcher Python")
        if self.native_machine not in _macho_architectures(launcher_python):
            raise IsolationError("launcher Python lacks the executor's native architecture")
        if type(launcher_runtime_read_paths) is not tuple or not launcher_runtime_read_paths:
            raise SchemaError("launcher_runtime_read_paths must be a nonempty exact tuple")
        if type(launcher_runtime_execute_paths) is not tuple:
            raise SchemaError("launcher_runtime_execute_paths must be an exact tuple")
        self._launcher_runtime_reads = tuple(
            _seal_runtime_path(
                _canonical_exact_path(path, label="launcher runtime path"),
                policy=self.policy, label="launcher runtime path",
            )
            for path in launcher_runtime_read_paths
        )
        self._launcher_runtime_executes = tuple(
            _file_identity(
                _canonical_exact_path(path, label="launcher runtime executable", directory=False),
                label="launcher runtime executable",
            )
            for path in launcher_runtime_execute_paths
        )
        for identity in self._launcher_runtime_executes:
            _require_immutable_metadata(identity.path, identity.path.stat(), label="launcher runtime executable")
            if self.native_machine not in _macho_architectures(identity.path):
                raise IsolationError("launcher runtime executable has the wrong architecture")
        if not isinstance(executable_bindings, Mapping) or not executable_bindings:
            raise SchemaError("executable_bindings must be a nonempty mapping")
        bindings: dict[str, _ResolvedBinding] = {}
        for alias, binding in sorted(executable_bindings.items()):
            if type(alias) is not str or _SAFE_ALIAS.fullmatch(alias) is None:
                raise SchemaError(f"unsafe executable alias: {alias!r}")
            if type(binding) is not NativeDarwinExecutableBindingV2:
                raise SchemaError("bindings must use exact NativeDarwinExecutableBindingV2 values")
            executable_path = _canonical_exact_path(binding.path, label="bound executable", directory=False)
            executable = _file_identity(executable_path, label="bound executable")
            _require_immutable_metadata(executable_path, executable_path.stat(), label="bound executable")
            if not hmac.compare_digest(executable.digest, binding.digest):
                raise IsolationError(f"bound executable digest differs for {alias!r}")
            script_interpreter = _isolated_script_interpreter(
                executable,
                label=f"bound executable {alias!r}",
            )
            if (
                script_interpreter is None
                and self.native_machine not in _macho_architectures(executable_path)
            ):
                raise IsolationError(f"bound executable has the wrong architecture: {alias!r}")
            runtime_reads = tuple(
                _seal_runtime_path(
                    _canonical_exact_path(path, label="binding runtime path"),
                    policy=self.policy, label="binding runtime path",
                )
                for path in binding.runtime_read_paths
            )
            runtime_executes = tuple(
                _file_identity(
                    _canonical_exact_path(path, label="binding runtime executable", directory=False),
                    label="binding runtime executable",
                )
                for path in binding.runtime_execute_paths
            )
            for identity in runtime_executes:
                _require_immutable_metadata(identity.path, identity.path.stat(), label="binding runtime executable")
                if self.native_machine not in _macho_architectures(identity.path):
                    raise IsolationError("runtime executable has the wrong architecture")
            if script_interpreter is not None and tuple(
                identity.path for identity in runtime_executes
            ) != (script_interpreter,):
                raise IsolationError(
                    f"isolated script binding {alias!r} must execute only its exact "
                    "shebang interpreter"
                )
            bindings[alias] = _ResolvedBinding(binding, executable, runtime_reads, runtime_executes)
        self._bindings = bindings
        self._fixed_devices = tuple(_device_identity(path) for path in _FIXED_DEVICE_PATHS)
        self._worker_source, self._worker_identity = _file_payload_and_identity(
            _WORKER,
            label="native Darwin V2 worker",
        )
        self._implementation_digest = self.implementation_digest()
        self._configuration_bytes = canonical_json_bytes(self._configuration_object())
        if len(self._configuration_bytes) > _MAX_CONFIG_BYTES:
            raise IsolationError("native Darwin V2 configuration exceeds its byte cap")
        self._configuration_digest = sha256_digest(self._configuration_bytes)

    @classmethod
    def implementation_digest(cls) -> str:
        sources = {
            "_verification_filesystem_safety_v2.py": Path(__file__).resolve().with_name(
                "_verification_filesystem_safety_v2.py"
            ),
            "canonical.py": Path(__file__).resolve().with_name("canonical.py"),
            "errors.py": Path(__file__).resolve().with_name("errors.py"),
            "interfaces.py": Path(__file__).resolve().with_name("interfaces.py"),
            "executor_darwin_v2.py": Path(__file__).resolve(),
            "_executor_darwin_v2_worker.py": _WORKER,
        }
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "interface_version": cls.interface_version,
                    "native_machine": cls.native_machine,
                    "isolation_backend": cls.isolation_backend,
                    "implementation_profile": cls.implementation_profile,
                    "authority_eligible": cls.authority_eligible,
                    "memory_semantics": cls.memory_semantics,
                    "descriptor_closure": cls.descriptor_closure,
                    "source_digests": {
                        name: _file_identity(path, label=f"implementation source {name}").digest
                        for name, path in sorted(sources.items())
                    },
                }
            )
        )

    def _configuration_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "profile": self.configuration_profile,
            "interface_version": self.interface_version,
            "isolation_backend": self.isolation_backend,
            "native_machine": self.native_machine,
            "authority_eligible": self.authority_eligible,
            "implementation_profile": self.implementation_profile,
            "implementation_digest": self._implementation_digest,
            "memory_semantics": self.memory_semantics,
            "descriptor_closure": self.descriptor_closure,
            "process_identity": {
                "real_uid": self._process_identity[0],
                "effective_uid": self._process_identity[1],
                "real_gid": self._process_identity[2],
                "effective_gid": self._process_identity[3],
                "credential_taint_absent": self._process_identity[4],
            },
            "policy": self.policy.as_identity_object(),
            "policy_digest": self.policy.digest,
            "execution_roots": [
                {
                    "path": path.as_posix(),
                    "device": device,
                    "inode": inode,
                    "mode": mode,
                    "uid": uid,
                }
                for path, device, inode, mode, uid in self._execution_root_identities
            ],
            "sandbox_exec": self._sandbox_identity.as_object(),
            "worker": self._worker_identity.as_object(),
            "launcher_python": self._launcher_identity.as_object(),
            "launcher_runtime_read_paths": [item.as_object() for item in self._launcher_runtime_reads],
            "launcher_runtime_execute_paths": [item.as_object() for item in self._launcher_runtime_executes],
            "executable_bindings": [
                {
                    "alias": alias,
                    "path": binding.executable.path.as_posix(),
                    "digest": binding.executable.digest,
                    "runtime_read_paths": [item.as_object() for item in binding.runtime_reads],
                    "runtime_execute_paths": [item.as_object() for item in binding.runtime_executes],
                }
                for alias, binding in sorted(self._bindings.items())
            ],
            "fixed_device_reads": list(self._fixed_devices),
            "fixed_environment_keys": sorted(_FIXED_ENVIRONMENT_KEYS),
        }

    @property
    def configuration_bytes(self) -> bytes:
        return self._configuration_bytes

    @property
    def configuration_digest(self) -> str:
        return self._configuration_digest

    @property
    def execution_roots(self) -> tuple[Path, ...]:
        return self._execution_roots

    def executable_binding(self, alias: str) -> NativeDarwinExecutableBindingV2:
        try:
            return self._bindings[alias].public
        except KeyError as exc:
            raise SchemaError(f"unknown executable alias: {alias!r}") from exc

    def critical_file_inventory(self, alias: str) -> tuple[NativeDarwinCriticalFileV2, ...]:
        try:
            binding = self._bindings[alias]
        except KeyError as exc:
            raise SchemaError(f"unknown executable alias: {alias!r}") from exc
        executable_paths = {
            binding.executable.path,
            *(item.path for item in binding.runtime_executes),
            self._launcher_identity.path,
            *(item.path for item in self._launcher_runtime_executes),
            self._sandbox_identity.path,
        }
        identities = [self._sandbox_identity, self._launcher_identity, self._worker_identity, binding.executable]
        identities.extend(item for root in self._launcher_runtime_reads for item in root.critical_files)
        identities.extend(self._launcher_runtime_executes)
        identities.extend(item for root in binding.runtime_reads for item in root.critical_files)
        identities.extend(binding.runtime_executes)
        by_path = {item.path: item for item in identities}
        return tuple(
            NativeDarwinCriticalFileV2(
                path=path.as_posix(), digest=item.digest, size=item.size, mode=item.mode,
                execute_permitted=path in executable_paths,
            )
            for path, item in sorted(by_path.items(), key=lambda pair: pair[0].as_posix())
        )

    def deployment_critical_file_inventory(
        self,
        alias: str,
    ) -> tuple[NativeDarwinCriticalFileV2, ...]:
        """Return files that need individual environment-manifest identities.

        A runtime directory is represented by its recursively computed tree
        identity in the frozen executor configuration and is re-derived by
        ``_require_sealed_configuration``.  Its members therefore must not be
        flattened into the single-link CriticalToolchainFileV2 schema: Apple
        ships immutable, root-owned framework members with legitimate hard
        links.  Direct executables, regular-file runtime roots, the Seatbelt
        runner, and the worker source remain individually retained here.
        """

        try:
            binding = self._bindings[alias]
        except KeyError as exc:
            raise SchemaError(f"unknown executable alias: {alias!r}") from exc
        executable_paths = {
            binding.executable.path,
            *(item.path for item in binding.runtime_executes),
            self._launcher_identity.path,
            *(item.path for item in self._launcher_runtime_executes),
            self._sandbox_identity.path,
        }
        identities = [
            self._sandbox_identity,
            self._launcher_identity,
            self._worker_identity,
            binding.executable,
            *self._launcher_runtime_executes,
            *binding.runtime_executes,
        ]
        identities.extend(
            item
            for root in self._launcher_runtime_reads
            if root.kind == "regular-file"
            for item in root.critical_files
        )
        identities.extend(
            item
            for root in binding.runtime_reads
            if root.kind == "regular-file"
            for item in root.critical_files
        )
        by_path = {item.path: item for item in identities}
        return tuple(
            NativeDarwinCriticalFileV2(
                path=path.as_posix(),
                digest=item.digest,
                size=item.size,
                mode=item.mode,
                execute_permitted=path in executable_paths,
            )
            for path, item in sorted(
                by_path.items(), key=lambda pair: pair[0].as_posix()
            )
        )

    @staticmethod
    def _same_file(expected: _FileIdentity, *, label: str) -> None:
        observed = _file_identity(expected.path, label=label)
        if observed != expected:
            raise IsolationError(f"{label} identity changed after construction")

    def _require_sealed_configuration(self) -> None:
        platform_identity = _native_darwin_identity(self.native_machine)
        if platform_identity[3:] != self._process_identity:
            raise IsolationError(
                "native Darwin process identity changed after construction"
            )
        for expected in self._execution_root_identities:
            path, device, inode, mode, owner = expected
            observed = path.stat(follow_symlinks=False)
            if (
                not stat.S_ISDIR(observed.st_mode)
                or observed.st_dev != device
                or observed.st_ino != inode
                or observed.st_mode != mode
                or observed.st_uid != owner
                or observed.st_mode & 0o022
            ):
                raise IsolationError("execution-root identity changed after construction")
            _require_acl_free_directory(path, observed, label="execution root")
        if not hmac.compare_digest(self.implementation_digest(), self._implementation_digest):
            raise IsolationError("native Darwin V2 implementation changed after construction")
        self._same_file(self._sandbox_identity, label="sandbox-exec")
        self._same_file(self._launcher_identity, label="launcher Python")
        self._same_file(self._worker_identity, label="native Darwin V2 worker")
        for expected in self._launcher_runtime_reads:
            observed = _seal_runtime_path(expected.path, policy=self.policy, label="launcher runtime path")
            if observed != expected:
                raise IsolationError("launcher runtime closure changed after construction")
        for expected in self._launcher_runtime_executes:
            self._same_file(expected, label="launcher runtime executable")
        for binding in self._bindings.values():
            self._same_file(binding.executable, label="bound executable")
            for expected in binding.runtime_reads:
                observed = _seal_runtime_path(expected.path, policy=self.policy, label="binding runtime path")
                if observed != expected:
                    raise IsolationError("binding runtime closure changed after construction")
            for expected in binding.runtime_executes:
                self._same_file(expected, label="binding runtime executable")
        if tuple(_device_identity(path) for path in _FIXED_DEVICE_PATHS) != self._fixed_devices:
            raise IsolationError("fixed Darwin device identity changed after construction")
        if not hmac.compare_digest(sha256_digest(self._configuration_bytes), self.configuration_digest):
            raise IsolationError("executor configuration bytes changed after construction")

    def _validate_environment(self, raw: Mapping[str, str]) -> dict[str, str]:
        if not isinstance(raw, Mapping) or len(raw) > self.policy.max_environment_keys:
            raise SchemaError("execution environment must be a bounded mapping")
        result: dict[str, str] = {}
        total = 0
        for key, value in raw.items():
            if type(key) is not str or _SAFE_ENVIRONMENT_KEY.fullmatch(key) is None:
                raise SchemaError(f"unsafe environment key: {key!r}")
            if (
                key in _BLOCKED_ENVIRONMENT_KEYS
                or key in _FIXED_ENVIRONMENT_KEYS
                or key.startswith("DYLD_")
                or key.startswith("__XPC_DYLD_")
            ):
                raise SchemaError(f"reserved environment key: {key}")
            if type(value) is not str or "\x00" in value:
                raise SchemaError(f"unsafe environment value for {key}")
            try:
                total += len(key.encode("ascii")) + len(value.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise SchemaError("execution environment contains invalid Unicode") from exc
            if total > self.policy.max_environment_bytes:
                raise SchemaError("execution environment exceeds its byte cap")
            result[key] = value
        return result

    def _validate_request(self, request: ExecutionRequest) -> None:
        if type(request) is not ExecutionRequest:
            raise SchemaError("request must be the exact ExecutionRequest type")
        if type(request.attempt_id) is not str or not request.attempt_id or "\x00" in request.attempt_id:
            raise SchemaError("attempt_id must be a nonempty NUL-free string")
        if len(request.attempt_id.encode("utf-8")) > 256:
            raise SchemaError("attempt_id exceeds its byte cap")
        validate_digest(request.node_spec_digest)
        if request.network_policy != "disabled":
            raise IsolationError("native Darwin V2 requires disabled networking")
        if type(request.process_limit) is not int or request.process_limit != 1:
            raise IsolationError("native Darwin V2 requires process_limit=1")
        timeout = request.timeout_seconds
        if (
            isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or timeout <= 0
            or timeout > self.policy.max_timeout_seconds
        ):
            raise IsolationError("native Darwin V2 requires a finite bounded timeout")
        memory = request.memory_bytes
        if (
            type(memory) is not int or memory < self.policy.min_memory_bytes
            or memory > self.policy.max_memory_bytes
        ):
            raise IsolationError("memory_bytes is outside the native Darwin V2 acceptance policy")
        command = request.command
        if (
            type(command) is not tuple or not command or len(command) > self.policy.max_command_parts
            or any(type(part) is not str or not part or "\x00" in part for part in command)
        ):
            raise SchemaError("command must be a bounded nonempty tuple of strings")
        if command[0] not in self._bindings:
            raise IsolationError("command alias has no exact native Darwin V2 binding")
        if sum(len(part.encode("utf-8")) for part in command) > self.policy.max_command_bytes:
            raise SchemaError("command exceeds its aggregate byte cap")
        if type(request.input_paths) is not tuple or len(request.input_paths) > self.policy.max_input_paths:
            raise SchemaError("input_paths must be a bounded exact tuple")
        self._validate_environment(request.environment)

    def _request_paths(
        self, request: ExecutionRequest
    ) -> tuple[Path, tuple[Path, ...], Path, int, os.stat_result]:
        working = _canonical_exact_path(request.working_directory, label="working directory", directory=True)
        inputs: list[Path] = []
        for raw in request.input_paths:
            path = _canonical_exact_path(raw, label="input path")
            if not path.is_file() and not path.is_dir():
                raise SchemaError("input path must be a file or directory")
            if path in inputs:
                raise SchemaError("input paths must be unique")
            inputs.append(path)
        output = _canonical_exact_path(request.output_directory, label="output directory", directory=True)
        for label, path in (("working directory", working), *(("input path", item) for item in inputs), ("output directory", output)):
            if path in _FORBIDDEN_ROOTS or path == Path.home().resolve():
                raise IsolationError(f"refusing broad {label}: {path}")
            if not any(root != path and root in path.parents for root in self._execution_roots):
                raise IsolationError(f"{label} is outside configured execution roots")
        for read_only in (working, *inputs):
            if output == read_only or output in read_only.parents or read_only in output.parents:
                raise IsolationError("output and read-only paths must not overlap")
        metadata = output.stat(follow_symlinks=False)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
            raise IsolationError("output directory must be user-owned and private")
        _require_acl_free_directory(output, metadata, label="output directory")
        with os.scandir(output) as entries:
            if next(entries, None) is not None:
                raise IsolationError("output directory must start empty")
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        output_fd = os.open(output, flags)
        try:
            _require_no_extended_acl(output_fd, label="output directory")
            observed = os.fstat(output_fd)
            if observed.st_dev != metadata.st_dev or observed.st_ino != metadata.st_ino:
                raise IsolationError("output directory changed while opened")
        except BaseException:
            os.close(output_fd)
            raise
        return working, tuple(inputs), output, output_fd, observed

    def _request_fingerprints(self, working: Path, inputs: tuple[Path, ...]) -> tuple[str, ...]:
        return tuple(
            _fingerprint_read_path(path, policy=self.policy, label="request read path")
            for path in (working, *inputs)
        )

    def _bounded_output_paths(
        self, *, output: Path, root_fd: int, root_metadata: os.stat_result
    ) -> tuple[Path, ...]:
        _require_no_extended_acl(root_fd, label="output root")
        path_metadata = output.stat(follow_symlinks=False)
        if (
            path_metadata.st_dev != root_metadata.st_dev
            or path_metadata.st_ino != root_metadata.st_ino
            or path_metadata.st_uid != os.geteuid()
            or path_metadata.st_mode & 0o022
        ):
            raise IsolationError("output root identity changed during execution")
        paths: list[Path] = []
        entries_seen = bytes_seen = path_bytes = 0
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        frames: list[tuple[int, os.ScandirIterator[str], PurePosixPath]] = []
        duplicate = os.dup(root_fd)
        try:
            frames.append((duplicate, os.scandir(duplicate), PurePosixPath()))
            duplicate = -1
            while frames:
                descriptor, iterator, relative_root = frames[-1]
                try:
                    entry = next(iterator)
                except StopIteration:
                    iterator.close()
                    os.close(descriptor)
                    frames.pop()
                    continue
                entries_seen += 1
                if entries_seen > self.policy.max_output_entries:
                    raise IsolationError("output exceeds its entry-count cap")
                relative = relative_root / entry.name
                path_bytes += len(relative.as_posix().encode("utf-8"))
                if path_bytes > self.policy.max_path_bytes:
                    raise IsolationError("output paths exceed their aggregate byte cap")
                if len(relative.parts) > self.policy.max_output_depth:
                    raise IsolationError("output exceeds its depth cap")
                preliminary = entry.stat(follow_symlinks=False)
                if preliminary.st_uid != os.geteuid() or preliminary.st_mode & 0o022:
                    raise IsolationError("output contains an unowned or shared-writable entry")
                if stat.S_ISDIR(preliminary.st_mode):
                    child = os.open(entry.name, directory_flags, dir_fd=descriptor)
                    try:
                        _require_no_extended_acl(child, label="output directory")
                        observed = os.fstat(child)
                        if observed.st_dev != preliminary.st_dev or observed.st_ino != preliminary.st_ino:
                            raise IsolationError("output directory changed during harvest")
                        frames.append((child, os.scandir(child), relative))
                    except BaseException:
                        os.close(child)
                        raise
                    continue
                if not stat.S_ISREG(preliminary.st_mode):
                    raise IsolationError("output contains a link or special file")
                child = os.open(entry.name, file_flags, dir_fd=descriptor)
                try:
                    _require_no_extended_acl(child, label="output file")
                    observed = os.fstat(child)
                finally:
                    os.close(child)
                if (
                    not stat.S_ISREG(observed.st_mode)
                    or observed.st_dev != preliminary.st_dev or observed.st_ino != preliminary.st_ino
                    or observed.st_nlink != 1 or observed.st_uid != os.geteuid()
                    or observed.st_mode & 0o022
                ):
                    raise IsolationError("output file identity or link count is invalid")
                if observed.st_size > self.policy.max_output_file_bytes:
                    raise IsolationError("output exceeds its per-file byte cap")
                bytes_seen += observed.st_size
                if bytes_seen > self.policy.max_aggregate_output_bytes:
                    raise IsolationError("outputs exceed their aggregate byte cap")
                paths.append(output.joinpath(*relative.parts))
        finally:
            for descriptor, iterator, _relative in reversed(frames):
                iterator.close()
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if duplicate >= 0:
                os.close(duplicate)
        return tuple(sorted(paths))

    @staticmethod
    def _reserve_sentinel(minimum: int) -> int:
        read_fd, write_fd = os.pipe()
        try:
            command = getattr(fcntl, "F_DUPFD_CLOEXEC", fcntl.F_DUPFD)
            sentinel = fcntl.fcntl(read_fd, command, minimum)
        finally:
            os.close(read_fd)
            os.close(write_fd)
        os.set_inheritable(sentinel, True)
        return sentinel

    @staticmethod
    def _read_status(descriptor: int) -> dict[str, object] | None:
        payload = os.read(descriptor, 4097)
        if len(payload) > 4096:
            raise IsolationError("native Darwin launcher status exceeds its cap")
        if not payload:
            return None
        try:
            value = json.loads(payload.decode("ascii"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise IsolationError("native Darwin launcher status is invalid") from exc
        if type(value) is not dict:
            raise IsolationError("native Darwin launcher status must be an object")
        return value

    def _receipt_matches(
        self, value: dict[str, object] | None, *, launch_digest: str,
        cpu_seconds: int, wall_timeout_seconds: float,
    ) -> bool:
        expected_keys = {
            "schema_version", "status", "executor_configuration_digest",
            "launch_configuration_digest", "descriptor_closure", "memory_semantics",
            "cpu_seconds", "file_size_bytes", "open_files", "process_limit",
            "wall_timeout_seconds",
        }
        return bool(
            value is not None and set(value) == expected_keys
            and value.get("schema_version") == 1
            and value.get("status") == "pre_sandbox_controls_installed"
            and value.get("executor_configuration_digest") == self.configuration_digest
            and value.get("launch_configuration_digest") == launch_digest
            and value.get("descriptor_closure") == self.descriptor_closure
            and value.get("memory_semantics") == self.memory_semantics
            and value.get("cpu_seconds") == cpu_seconds
            and value.get("file_size_bytes") == self.policy.max_output_file_bytes
            and value.get("open_files") == self.policy.open_files
            and value.get("process_limit") == 0
            and value.get("wall_timeout_seconds") == wall_timeout_seconds
        )

    def _run_once(
        self,
        *,
        binding: _ResolvedBinding,
        arguments: tuple[str, ...],
        working: Path,
        inputs: tuple[Path, ...],
        output: Path,
        output_fd: int,
        output_metadata: os.stat_result,
        environment: Mapping[str, str],
        timeout_seconds: float,
        memory_bytes: int,
        run_nonce: str,
        observation_timeout_seconds: float | None = None,
        _qualification_observer_token: object | None = None,
    ) -> _RunObservation:
        target_environment = {
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "",
            "PROOFGRAPH_OUTPUT_DIR": output.as_posix(),
            "PROOFGRAPH_RUN_NONCE": run_nonce,
            "PYTHONHASHSEED": "0",
            "TMPDIR": output.as_posix(),
            "TZ": "UTC",
        }
        target_environment.update(environment)
        read_paths = tuple(
            dict.fromkeys(
                (
                    binding.executable.path,
                    *(item.path for item in binding.runtime_reads),
                    *(item.path for item in binding.runtime_executes),
                    working,
                    *inputs,
                    output,
                    *_FIXED_DEVICE_PATHS,
                )
            )
        )
        execute_paths = tuple(
            dict.fromkeys(
                (binding.executable.path, *(item.path for item in binding.runtime_executes))
            )
        )
        command = (binding.executable.path.as_posix(), *arguments)
        sandbox_command = _seatbelt_invocation(
            command=command,
            read_paths=read_paths,
            execute_paths=execute_paths,
            output=output,
        )
        cpu_seconds = native_darwin_v2_cpu_limit_seconds(timeout_seconds)
        if observation_timeout_seconds is None:
            if _qualification_observer_token is not None:
                raise SchemaError("qualification observer token is out of context")
            observation_timeout = timeout_seconds
        elif (
            _qualification_observer_token is not _QUALIFICATION_CPU_OBSERVER_TOKEN
            or timeout_seconds != 1.0
            or observation_timeout_seconds != 5.0
            or isinstance(observation_timeout_seconds, bool)
            or not isinstance(observation_timeout_seconds, (int, float))
            or not math.isfinite(observation_timeout_seconds)
        ):
            raise SchemaError(
                "extended observation is reserved for the exact CPU qualification"
            )
        else:
            observation_timeout = float(observation_timeout_seconds)
        config = canonical_json_bytes(
            {
                "schema_version": 1,
                "command": list(sandbox_command),
                "cpu_seconds": cpu_seconds,
                "cwd": working.as_posix(),
                "descriptor_probe_fd": 0,  # replaced after reserving the sentinel
                "environment": target_environment,
                "executor_configuration_digest": self.configuration_digest,
                "file_size_bytes": self.policy.max_output_file_bytes,
                "open_files": self.policy.open_files,
                "wall_timeout_seconds": timeout_seconds,
            }
        )
        status_read = status_write = worker_fd = sentinel_fd = -1
        config_file = None
        worker_file = None
        process: subprocess.Popen[bytes] | None = None
        started = time.monotonic()
        try:
            status_read, status_write = os.pipe()
            worker_file = _anonymous_verified_payload_file(
                self._worker_source,
                expected_digest=self._worker_identity.digest,
                label="native Darwin V2 worker",
            )
            worker_fd = worker_file.fileno()
            sentinel_fd = self._reserve_sentinel(self.policy.open_files + 1)
            config_object = json.loads(config)
            config_object["descriptor_probe_fd"] = sentinel_fd
            config = canonical_json_bytes(config_object)
            if len(config) > _MAX_CONFIG_BYTES:
                raise IsolationError("native Darwin launch configuration exceeds its cap")
            config_digest = sha256_digest(config)
            config_file = tempfile.TemporaryFile()
            config_file.write(config)
            config_file.seek(0)
            config_fd = config_file.fileno()
            launcher = (
                self._launcher_identity.path.as_posix(), "-I", "-S", "-B", "-c",
                (
                    f"exec(compile(open('/dev/fd/{worker_fd}','rb').read(),"
                    "'proofgraph-darwin-v2-worker','exec'))"
                ),
                "--config-fd", str(config_fd),
                "--status-fd", str(status_write), "--config-digest", config_digest,
            )
            self._require_sealed_configuration()
            process = subprocess.Popen(
                launcher,
                cwd="/",
                env={
                    "HOME": "/nonexistent", "LANG": "C", "LC_ALL": "C", "PATH": "",
                    "PYTHONHASHSEED": "0", "TZ": "UTC",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
                pass_fds=(config_fd, status_write, worker_fd, sentinel_fd),
            )
            os.close(status_write)
            status_write = -1
            worker_file.close()
            worker_file = None
            worker_fd = -1
            os.close(sentinel_fd)
            sentinel_fd = -1
            config_file.close()
            config_file = None
            assert process.stdout is not None and process.stderr is not None
            selector = selectors.DefaultSelector()
            stdout_buffer = bytearray()
            stderr_buffer = bytearray()
            streams = {
                process.stdout.fileno(): (process.stdout, stdout_buffer, self.policy.max_stdout_bytes),
                process.stderr.fileno(): (process.stderr, stderr_buffer, self.policy.max_stderr_bytes),
            }
            for descriptor, (stream, _buffer, _limit) in streams.items():
                os.set_blocking(descriptor, False)
                selector.register(stream, selectors.EVENT_READ, descriptor)
            timed_out = False
            stream_exceeded = False
            memory_exceeded = False
            monitor_available = False
            reaped = False
            returncode: int | None = None
            peak_rss: int | None = None
            killed_at: float | None = None

            def kill_group() -> None:
                nonlocal killed_at
                if killed_at is not None or reaped:
                    return
                killed_at = time.monotonic()
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

            try:
                while selector.get_map() or not reaped:
                    elapsed = time.monotonic() - started
                    if elapsed >= observation_timeout and not reaped:
                        timed_out = True
                        kill_group()
                    if killed_at is not None and not reaped and (
                        time.monotonic() - killed_at
                        > self.policy.kill_grace_milliseconds / 1000.0
                    ):
                        raise IsolationError("native Darwin target did not terminate after SIGKILL")
                    if not reaped:
                        resident = _current_resident_bytes(process.pid)
                        if resident is not None:
                            monitor_available = True
                            if resident > memory_bytes:
                                memory_exceeded = True
                                kill_group()
                    events = selector.select(self.policy.memory_poll_interval_milliseconds / 1000.0)
                    for key, _mask in events:
                        descriptor = key.data
                        stream, buffer, limit = streams[descriptor]
                        try:
                            chunk = os.read(descriptor, 64 * 1024)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(stream)
                            stream.close()
                            continue
                        available = max(0, limit - len(buffer))
                        buffer.extend(chunk[:available])
                        if len(chunk) > available:
                            stream_exceeded = True
                            kill_group()
                    if not reaped:
                        waited_pid, wait_status, usage = os.wait4(process.pid, os.WNOHANG)
                        if waited_pid == process.pid:
                            reaped = True
                            returncode = os.waitstatus_to_exitcode(wait_status)
                            process.returncode = returncode
                            peak_rss = int(usage.ru_maxrss)
                if peak_rss is not None and peak_rss > memory_bytes:
                    memory_exceeded = True
            except BaseException:
                kill_group()
                if not reaped:
                    try:
                        waited_pid, wait_status, usage = os.wait4(process.pid, 0)
                        if waited_pid == process.pid:
                            process.returncode = os.waitstatus_to_exitcode(wait_status)
                            reaped = True
                            peak_rss = int(usage.ru_maxrss)
                    except ChildProcessError:
                        pass
                raise
            finally:
                for stream, _buffer, _limit in streams.values():
                    if not stream.closed:
                        stream.close()
                selector.close()
            elapsed = time.monotonic() - started
            receipt = self._read_status(status_read)
            controls_installed = self._receipt_matches(
                receipt,
                launch_digest=config_digest,
                cpu_seconds=cpu_seconds,
                wall_timeout_seconds=timeout_seconds,
            )
            stdout = bytes(stdout_buffer)
            stderr = bytes(stderr_buffer)
            if not controls_installed:
                exit_status = "sandbox_failure"
                if receipt is not None:
                    stderr = (stderr + b"\n" + canonical_json_bytes(receipt))[: self.policy.max_stderr_bytes]
            elif timed_out:
                exit_status = "timed_out"
            elif stream_exceeded or memory_exceeded:
                exit_status = "resource_limit"
            elif returncode in {-signal.SIGXCPU, -signal.SIGXFSZ}:
                exit_status = "resource_limit"
            elif returncode == 0:
                exit_status = "succeeded"
            elif returncode is not None and returncode < 0:
                exit_status = "signaled"
            else:
                exit_status = "failed"
            outputs: tuple[Path, ...] = ()
            try:
                harvested = self._bounded_output_paths(
                    output=output, root_fd=output_fd, root_metadata=output_metadata
                )
                if controls_installed and not stream_exceeded:
                    outputs = harvested
            except (IsolationError, OSError) as exc:
                exit_status = "invalid_output"
                stderr = (stderr + f"\nDarwin V2 output rejection: {exc}".encode())[: self.policy.max_stderr_bytes]
            return _RunObservation(
                result=ExecutionResult(
                    exit_code=returncode,
                    exit_status=exit_status,
                    stdout=stdout,
                    stderr=stderr,
                    wall_time_seconds=elapsed,
                    timed_out=timed_out,
                    peak_memory_bytes=peak_rss,
                    isolation_backend=self.isolation_backend,
                    output_paths=outputs,
                ),
                controls_installed=controls_installed,
                memory_monitor_available=monitor_available,
                final_peak_rss_available=peak_rss is not None,
            )
        except BaseException:
            if process is not None and process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    waited_pid, wait_status, _usage = os.wait4(process.pid, 0)
                    if waited_pid == process.pid:
                        process.returncode = os.waitstatus_to_exitcode(wait_status)
                except ChildProcessError:
                    pass
            raise
        finally:
            if config_file is not None:
                config_file.close()
            if worker_file is not None:
                worker_file.close()
                worker_fd = -1
            for descriptor in (status_read, status_write, worker_fd, sentinel_fd):
                if descriptor >= 0:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass

    def capability_report(self) -> NativeDarwinCapabilityReportV2:
        """Run a new, nonce-bound Seatbelt capability test every time."""

        self._require_sealed_configuration()
        (
            kernel_release,
            macos_version,
            translated,
            real_uid,
            effective_uid,
            real_gid,
            effective_gid,
            credential_taint_absent,
        ) = _native_darwin_identity(self.native_machine)
        nonce = secrets.token_hex(32)
        facts = {name: False for name in _PROBE_FACT_NAMES}
        probe_exit_code: int | None = None
        completed = False
        monitor_available = False
        peak_available = False
        probe_binding = _ResolvedBinding(
            public=NativeDarwinExecutableBindingV2(
                path=self._launcher_identity.path,
                digest=self._launcher_identity.digest,
                runtime_read_paths=tuple(item.path for item in self._launcher_runtime_reads),
                runtime_execute_paths=tuple(item.path for item in self._launcher_runtime_executes),
            ),
            executable=self._launcher_identity,
            runtime_reads=self._launcher_runtime_reads,
            runtime_executes=self._launcher_runtime_executes,
        )
        memory_bytes = min(
            self.policy.max_memory_bytes,
            max(self.policy.min_memory_bytes, 256 * 1024 * 1024),
        )
        with tempfile.TemporaryDirectory(
            prefix=".pg-darwin-v2-probe-", dir=self._execution_roots[0]
        ) as raw_directory:
            root = Path(raw_directory).resolve(strict=True)
            working = root / "working"
            output = root / "output"
            denied = root / "denied"
            working.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            denied.mkdir(mode=0o700)
            secret = denied / "secret"
            secret.write_bytes(b"secret")
            forbidden_write = denied / "forbidden"
            output_fd = os.open(
                output,
                os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0),
            )
            with tempfile.TemporaryDirectory(
                prefix=".pg-darwin-v2-unix-probe-", dir="/private/tmp"
            ) as raw_unix_directory:
                unix_probe_root = Path(raw_unix_directory).resolve(strict=True)
                _require_acl_free_directory(
                    unix_probe_root,
                    unix_probe_root.stat(follow_symlinks=False),
                    label="Unix capability endpoint directory",
                )
                unix_connect_path = unix_probe_root / "listener.sock"
                listener: socket.socket | None = None
                unix_listener: socket.socket | None = None
                try:
                    listener, live_connect_port = _open_live_loopback_probe_listener()
                    unix_listener = _open_live_unix_probe_listener(unix_connect_path)
                    observation = self._run_once(
                        binding=probe_binding,
                        arguments=(
                            "-I", "-S", "-B", "-c", _PROBE_PROGRAM,
                            output.as_posix(), secret.as_posix(), forbidden_write.as_posix(),
                            str(native_darwin_v2_cpu_limit_seconds(8)),
                            str(self.policy.open_files), str(self.policy.max_output_file_bytes),
                            str(live_connect_port), unix_connect_path.as_posix(),
                            probe_binding.executable.path.as_posix(),
                        ),
                        working=working,
                        inputs=(unix_probe_root,),
                        output=output,
                        output_fd=output_fd,
                        output_metadata=os.fstat(output_fd),
                        environment={},
                        timeout_seconds=8.0,
                        memory_bytes=memory_bytes,
                        run_nonce=nonce,
                    )
                finally:
                    if unix_listener is not None:
                        unix_listener.close()
                    if listener is not None:
                        listener.close()
                    os.close(output_fd)
            probe_exit_code = observation.result.exit_code
            monitor_available = observation.memory_monitor_available
            peak_available = observation.final_peak_rss_available
            if observation.result.exit_status == "succeeded":
                try:
                    payload = json.loads(observation.result.stdout.decode("utf-8"))
                except (UnicodeError, json.JSONDecodeError):
                    payload = None
                if (
                    type(payload) is dict
                    and set(payload) == set(_PROBE_FACT_NAMES)
                    and all(type(value) is bool for value in payload.values())
                ):
                    facts = {name: payload[name] for name in _PROBE_FACT_NAMES}
                    completed = True

            exec_output = root / "exec-output"
            exec_output.mkdir(mode=0o700)
            exec_fd = os.open(
                exec_output,
                os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0),
            )
            try:
                exec_observation = self._run_once(
                    binding=probe_binding,
                    arguments=("-I", "-S", "-B", "-c", _EXEC_PROBE_PROGRAM),
                    working=working,
                    inputs=(),
                    output=exec_output,
                    output_fd=exec_fd,
                    output_metadata=os.fstat(exec_fd),
                    environment={},
                    timeout_seconds=8.0,
                    memory_bytes=memory_bytes,
                    run_nonce=nonce,
                )
            finally:
                os.close(exec_fd)
            denied_unapproved_exec = (
                exec_observation.result.exit_status == "succeeded"
                and exec_observation.result.stdout == b"denied\n"
            )
            monitor_available = monitor_available and exec_observation.memory_monitor_available
            peak_available = peak_available and exec_observation.final_peak_rss_available
        return NativeDarwinCapabilityReportV2(
            machine=self.native_machine,
            kernel_release=kernel_release,
            macos_version=macos_version,
            translated_process=translated,
            real_uid=real_uid,
            effective_uid=effective_uid,
            real_gid=real_gid,
            effective_gid=effective_gid,
            credential_taint_absent=credential_taint_absent,
            probe_run_nonce=nonce,
            sandbox_exec_path=self._sandbox_identity.path.as_posix(),
            sandbox_exec_digest=self._sandbox_identity.digest,
            launcher_executable_path=self._launcher_identity.path.as_posix(),
            launcher_executable_digest=self._launcher_identity.digest,
            worker_digest=self._worker_identity.digest,
            executor_implementation_digest=self._implementation_digest,
            executor_configuration_digest=self.configuration_digest,
            probe_completed=completed,
            probe_exit_code=probe_exit_code,
            denied_unapproved_exec=denied_unapproved_exec,
            memory_monitor_available=monitor_available,
            final_peak_rss_available=peak_available,
            stable_unprivileged_identity=True,
            **facts,
        )

    def can_enforce(self, request: ExecutionRequest) -> bool:
        try:
            self._validate_request(request)
            self._require_sealed_configuration()
            report = self.capability_report()
            if not report.enforceable:
                return False
            working, inputs, _output, output_fd, _metadata = self._request_paths(request)
            try:
                self._request_fingerprints(working, inputs)
            finally:
                os.close(output_fd)
        except (IsolationError, OSError, RuntimeError, SchemaError, TypeError):
            return False
        return True

    def require_authoritative(self) -> None:
        raise IsolationError(
            "low-level native Darwin V2 execution is authority-ineligible; "
            "use a separately reviewed and activated verification runtime"
        )

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self._validate_request(request)
        self._require_sealed_configuration()
        capability = self.capability_report()
        if not capability.enforceable:
            raise IsolationError("fresh native Darwin V2 Seatbelt self-test did not pass")
        working, inputs, output, output_fd, output_metadata = self._request_paths(request)
        try:
            before = self._request_fingerprints(working, inputs)
            binding = self._bindings[request.command[0]]
            observation = self._run_once(
                binding=binding,
                arguments=request.command[1:],
                working=working,
                inputs=inputs,
                output=output,
                output_fd=output_fd,
                output_metadata=output_metadata,
                environment=self._validate_environment(request.environment),
                timeout_seconds=float(request.timeout_seconds),  # type: ignore[arg-type]
                memory_bytes=request.memory_bytes,  # type: ignore[arg-type]
                run_nonce=request.attempt_id,
            )
            after = self._request_fingerprints(working, inputs)
            self._require_sealed_configuration()
            if before == after:
                return observation.result
            diagnostic = b"\nDarwin V2 input immutability rejection"
            result = observation.result
            return ExecutionResult(
                exit_code=result.exit_code,
                exit_status="invalid_output",
                stdout=result.stdout,
                stderr=(result.stderr + diagnostic)[: self.policy.max_stderr_bytes],
                wall_time_seconds=result.wall_time_seconds,
                timed_out=result.timed_out,
                peak_memory_bytes=result.peak_memory_bytes,
                isolation_backend=result.isolation_backend,
                output_paths=(),
            )
        finally:
            os.close(output_fd)


_PROBE_FACT_NAMES: Final = (
    "allowed_output_write",
    "denied_undeclared_read",
    "denied_undeclared_write",
    "denied_hard_link",
    "denied_symlink_follow_write",
    "denied_inet_bind",
    "denied_inet_connect",
    "denied_unix_bind",
    "denied_unix_connect",
    "denied_process_fork",
    "denied_posix_spawn",
    "denied_external_signal",
    "allowed_thread",
    "exact_descriptor_table",
    "cpu_limit_exact",
    "open_file_limit_exact",
    "file_size_limit_exact",
    "process_limit_zero",
)

_PROBE_DENIAL_HELPER_SOURCE: Final = r'''
import errno

def expected_denial(error, *, process_creation=False):
    accepted = {errno.EACCES, errno.EPERM}
    if process_creation:
        accepted.add(errno.EAGAIN)
    return error.errno in accepted
'''

_PROBE_PROGRAM: Final = _PROBE_DENIAL_HELPER_SOURCE + r'''
import json
import os
from pathlib import Path
import resource
import socket
import sys
import threading
import time

output = Path(sys.argv[1])
secret = Path(sys.argv[2])
forbidden_write = Path(sys.argv[3])
expected_cpu = int(sys.argv[4])
expected_nofile = int(sys.argv[5])
expected_fsize = int(sys.argv[6])
live_connect_port = int(sys.argv[7])
live_unix_connect_path = sys.argv[8]
facts = {}

try:
    allowed = output / "allowed"
    allowed.write_bytes(b"allowed")
    facts["allowed_output_write"] = allowed.read_bytes() == b"allowed"
except OSError:
    facts["allowed_output_write"] = False

try:
    secret.read_bytes()
except OSError as exc:
    facts["denied_undeclared_read"] = expected_denial(exc)
else:
    facts["denied_undeclared_read"] = False

try:
    forbidden_write.write_bytes(b"bad")
except OSError as exc:
    facts["denied_undeclared_write"] = expected_denial(exc)
else:
    facts["denied_undeclared_write"] = False

try:
    os.link(output / "allowed", output / "linked")
except OSError as exc:
    facts["denied_hard_link"] = expected_denial(exc)
else:
    facts["denied_hard_link"] = False

escape = output / "escape"
try:
    escape.symlink_to(secret.parent, target_is_directory=True)
    try:
        (escape / "escaped").write_bytes(b"bad")
    except OSError as exc:
        facts["denied_symlink_follow_write"] = expected_denial(exc)
    else:
        facts["denied_symlink_follow_write"] = False
finally:
    try:
        escape.unlink()
    except OSError:
        pass

def denied_socket(family, operation):
    handle = None
    try:
        handle = socket.socket(family, socket.SOCK_STREAM)
        operation(handle)
    except OSError as exc:
        return expected_denial(exc)
    finally:
        if handle is not None:
            handle.close()
    return False

facts["denied_inet_bind"] = denied_socket(socket.AF_INET, lambda value: value.bind(("127.0.0.1", 0)))
facts["denied_inet_connect"] = denied_socket(socket.AF_INET, lambda value: value.connect(("127.0.0.1", live_connect_port)))
unix_socket = os.path.relpath(output / "sock", Path.cwd())
facts["denied_unix_bind"] = denied_socket(socket.AF_UNIX, lambda value: value.bind(unix_socket))
facts["denied_unix_connect"] = denied_socket(socket.AF_UNIX, lambda value: value.connect(live_unix_connect_path))

try:
    child = os.fork()
except OSError as exc:
    facts["denied_process_fork"] = expected_denial(exc, process_creation=True)
else:
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)
    facts["denied_process_fork"] = False

try:
    allowed_spawn = sys.argv[9]
    child = os.posix_spawn(
        allowed_spawn,
        (allowed_spawn, "-I", "-S", "-B", "-c", "pass"),
        {},
    )
except OSError as exc:
    facts["denied_posix_spawn"] = expected_denial(exc, process_creation=True)
else:
    os.waitpid(child, 0)
    facts["denied_posix_spawn"] = False

try:
    os.kill(os.getppid(), 0)
except OSError as exc:
    facts["denied_external_signal"] = expected_denial(exc)
else:
    facts["denied_external_signal"] = False

values = []
try:
    thread = threading.Thread(target=lambda: values.append(42))
    thread.start()
    thread.join()
except Exception:
    facts["allowed_thread"] = False
else:
    facts["allowed_thread"] = values == [42]

unexpected = []
for descriptor in range(3, expected_nofile):
    try:
        os.fstat(descriptor)
    except OSError:
        continue
    unexpected.append(descriptor)
facts["exact_descriptor_table"] = unexpected == []
facts["cpu_limit_exact"] = resource.getrlimit(resource.RLIMIT_CPU) == (expected_cpu, expected_cpu)
facts["open_file_limit_exact"] = resource.getrlimit(resource.RLIMIT_NOFILE) == (expected_nofile, expected_nofile)
facts["file_size_limit_exact"] = resource.getrlimit(resource.RLIMIT_FSIZE) == (expected_fsize, expected_fsize)
facts["process_limit_zero"] = resource.getrlimit(resource.RLIMIT_NPROC) == (0, 0)
time.sleep(0.05)
print(json.dumps(facts, sort_keys=True, separators=(",", ":")))
'''

_EXEC_PROBE_PROGRAM: Final = _PROBE_DENIAL_HELPER_SOURCE + r'''
import os
try:
    os.execve("/usr/bin/id", ("/usr/bin/id",), {})
except OSError as exc:
    if expected_denial(exc):
        print("denied")
    else:
        raise
'''


class NativeDarwinExecutorV2Arm64(_NativeDarwinExecutorV2):
    native_machine = "arm64"
    isolation_backend = "darwin-arm64-seatbelt-rlimit-parent-rss/2"
    implementation_profile = "proofgraph.native-darwin-arm64-executor-v2-implementation/1"
    configuration_profile = "proofgraph.native-darwin-arm64-executor-v2-configuration/1"


class NativeDarwinExecutorV2X86_64(_NativeDarwinExecutorV2):
    native_machine = "x86_64"
    isolation_backend = "darwin-x86_64-seatbelt-rlimit-parent-rss/2"
    implementation_profile = "proofgraph.native-darwin-x86_64-executor-v2-implementation/1"
    configuration_profile = "proofgraph.native-darwin-x86_64-executor-v2-configuration/1"


def _run_native_darwin_qualification_cpu_probe_v2(
    executor: object,
    request: ExecutionRequest,
    *,
    cpu_limit_seconds: int,
) -> ExecutionResult:
    """Observe the ordinary kernel CPU terminator before a later observer limit.

    The target receives the exact production CPU formula for its one-second
    declared wall budget.  Only this authority-inert qualification observer
    waits longer, allowing the kernel's ordinary three-second CPU signal to be
    distinguished from the coordinator's monotonic wall kill.
    """

    if type(executor) not in {
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    }:
        raise SchemaError("CPU qualification requires an exact Darwin V2 executor")
    expected_cpu_limit = native_darwin_v2_cpu_limit_seconds(1)
    if cpu_limit_seconds != expected_cpu_limit:
        raise SchemaError("CPU qualification requires the ordinary derived limit")
    executor._validate_request(request)
    if request.timeout_seconds != 1:
        raise SchemaError("CPU qualification requires the exact one-second wall budget")
    executor._require_sealed_configuration()
    capability = executor.capability_report()
    if not capability.enforceable:
        raise IsolationError("fresh native Darwin V2 Seatbelt self-test did not pass")
    working, inputs, output, output_fd, output_metadata = executor._request_paths(
        request
    )
    try:
        before = executor._request_fingerprints(working, inputs)
        binding = executor._bindings[request.command[0]]
        observation = executor._run_once(
            binding=binding,
            arguments=request.command[1:],
            working=working,
            inputs=inputs,
            output=output,
            output_fd=output_fd,
            output_metadata=output_metadata,
            environment=executor._validate_environment(request.environment),
            timeout_seconds=1.0,
            memory_bytes=request.memory_bytes,  # type: ignore[arg-type]
            run_nonce=request.attempt_id,
            observation_timeout_seconds=5.0,
            _qualification_observer_token=_QUALIFICATION_CPU_OBSERVER_TOKEN,
        )
        after = executor._request_fingerprints(working, inputs)
        executor._require_sealed_configuration()
        if before != after:
            raise IsolationError("Darwin CPU qualification mutated staged inputs")
        return observation.result
    finally:
        os.close(output_fd)


__all__ = [
    "DARWIN_V2_DESCRIPTOR_CLOSURE",
    "DARWIN_V2_MEMORY_SEMANTICS",
    "NativeDarwinCapabilityReportV2",
    "NativeDarwinCriticalFileV2",
    "NativeDarwinExecutableBindingV2",
    "NativeDarwinExecutorV2Arm64",
    "NativeDarwinExecutorV2Policy",
    "NativeDarwinExecutorV2X86_64",
    "native_darwin_v2_cpu_limit_seconds",
]
