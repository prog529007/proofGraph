"""Linux sandbox primitives used by the local executor.

ProofGraph cannot treat a timeout wrapper as isolation. This module combines
Landlock path rules, seccomp syscall filtering, no-new-privileges, and POSIX
resource limits. It deliberately fails closed when the host cannot enforce a
requested control.

The implementation is intentionally small and dependency-free. It is not a
general container runtime: it supports the Phase 1 policy of no network,
read-only declared inputs, and one writable output tree.
"""

from __future__ import annotations

from dataclasses import dataclass
import ctypes
import errno
import math
import os
from pathlib import Path
import resource
import stat
from typing import Final

from .errors import IsolationError


# Linux syscall numbers for x86_64. Refuse other architectures rather than
# silently running without Landlock.
_LANDLOCK_CREATE_RULESET: Final = 444
_LANDLOCK_ADD_RULE: Final = 445
_LANDLOCK_RESTRICT_SELF: Final = 446
_LANDLOCK_CREATE_RULESET_VERSION: Final = 1
_LANDLOCK_RULE_PATH_BENEATH: Final = 1

_ACCESS_EXECUTE: Final = 1 << 0
_ACCESS_WRITE_FILE: Final = 1 << 1
_ACCESS_READ_FILE: Final = 1 << 2
_ACCESS_READ_DIR: Final = 1 << 3
_ACCESS_REMOVE_DIR: Final = 1 << 4
_ACCESS_REMOVE_FILE: Final = 1 << 5
_ACCESS_MAKE_CHAR: Final = 1 << 6
_ACCESS_MAKE_DIR: Final = 1 << 7
_ACCESS_MAKE_REG: Final = 1 << 8
_ACCESS_MAKE_SOCK: Final = 1 << 9
_ACCESS_MAKE_FIFO: Final = 1 << 10
_ACCESS_MAKE_BLOCK: Final = 1 << 11
_ACCESS_MAKE_SYM: Final = 1 << 12
_ACCESS_REFER: Final = 1 << 13
_ACCESS_TRUNCATE: Final = 1 << 14
_ACCESS_IOCTL_DEV: Final = 1 << 15

_ACCESS_NET_BIND_TCP: Final = 1 << 0
_ACCESS_NET_CONNECT_TCP: Final = 1 << 1
_SCOPE_ABSTRACT_UNIX_SOCKET: Final = 1 << 0
_SCOPE_SIGNAL: Final = 1 << 1

_PR_SET_NO_NEW_PRIVS: Final = 38
_SCMP_ACT_ALLOW: Final = 0x7FFF0000
_SCMP_ACT_ERRNO: Final = 0x00050000
_SCMP_CMP_MASKED_EQ: Final = 7

# Linux ``clone(2)`` flags.  CLONE_THREAD implies CLONE_SIGHAND and CLONE_VM
# at the kernel boundary, so admitting clone only when this bit is present
# permits threads without admitting another process into a new thread group.
_CLONE_THREAD: Final = 0x00010000

_READ_ACCESS: Final = _ACCESS_EXECUTE | _ACCESS_READ_FILE | _ACCESS_READ_DIR
_WRITE_ACCESS_BASE: Final = (
    _READ_ACCESS
    | _ACCESS_WRITE_FILE
    | _ACCESS_REMOVE_DIR
    | _ACCESS_REMOVE_FILE
    | _ACCESS_MAKE_DIR
    | _ACCESS_MAKE_REG
    | _ACCESS_MAKE_SOCK
    | _ACCESS_MAKE_FIFO
    | _ACCESS_MAKE_SYM
)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class _PathBeneathAttr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
        ("reserved", ctypes.c_uint32),
    ]


class _ScmpArgCmp(ctypes.Structure):
    """ctypes spelling of libseccomp's ``struct scmp_arg_cmp``."""

    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("datum_a", ctypes.c_uint64),
        ("datum_b", ctypes.c_uint64),
    ]


@dataclass(frozen=True, slots=True)
class SandboxCapabilities:
    landlock_abi: int
    seccomp: bool
    filesystem_isolation: bool
    network_isolation: bool
    resource_limits: bool


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    cpu_seconds: float | None = None
    memory_bytes: int | None = None
    file_size_bytes: int | None = None
    open_files: int | None = 128
    process_limit: int | None = None


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def _syscall(number: int, *arguments: object) -> int:
    result = int(_libc().syscall(number, *arguments))
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def landlock_abi_version() -> int:
    """Return the supported Landlock ABI, or zero when unavailable."""

    if os.uname().machine != "x86_64":
        return 0
    try:
        return _syscall(
            _LANDLOCK_CREATE_RULESET,
            ctypes.c_void_p(),
            ctypes.c_size_t(0),
            ctypes.c_uint(_LANDLOCK_CREATE_RULESET_VERSION),
        )
    except OSError as exc:
        if exc.errno in {errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL}:
            return 0
        raise


def _seccomp_library() -> ctypes.CDLL | None:
    try:
        library = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    except OSError:
        return None
    try:
        rule_add_array = library.seccomp_rule_add_array
    except AttributeError:
        # Argument-filtered clone is mandatory for process isolation that does
        # not also break threads.  An older library is therefore unavailable
        # for this backend rather than grounds for a weaker filter.
        return None
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_syscall_resolve_name.restype = ctypes.c_int
    library.seccomp_rule_add.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    library.seccomp_rule_add.restype = ctypes.c_int
    rule_add_array.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.POINTER(_ScmpArgCmp),
    ]
    rule_add_array.restype = ctypes.c_int
    library.seccomp_load.argtypes = [ctypes.c_void_p]
    library.seccomp_load.restype = ctypes.c_int
    return library


def sandbox_capabilities() -> SandboxCapabilities:
    abi = landlock_abi_version()
    seccomp = _seccomp_library() is not None
    return SandboxCapabilities(
        landlock_abi=abi,
        seccomp=seccomp,
        filesystem_isolation=abi >= 1,
        network_isolation=seccomp,
        resource_limits=hasattr(resource, "setrlimit"),
    )


def _set_no_new_privileges() -> None:
    libc = _libc()
    result = libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if result != 0:
        error = ctypes.get_errno()
        raise IsolationError(f"cannot set no-new-privileges: {os.strerror(error)}")


def _handled_filesystem_access(abi: int) -> int:
    access = (
        _ACCESS_EXECUTE
        | _ACCESS_WRITE_FILE
        | _ACCESS_READ_FILE
        | _ACCESS_READ_DIR
        | _ACCESS_REMOVE_DIR
        | _ACCESS_REMOVE_FILE
        | _ACCESS_MAKE_CHAR
        | _ACCESS_MAKE_DIR
        | _ACCESS_MAKE_REG
        | _ACCESS_MAKE_SOCK
        | _ACCESS_MAKE_FIFO
        | _ACCESS_MAKE_BLOCK
        | _ACCESS_MAKE_SYM
    )
    if abi >= 2:
        access |= _ACCESS_REFER
    if abi >= 3:
        access |= _ACCESS_TRUNCATE
    if abi >= 5:
        access |= _ACCESS_IOCTL_DEV
    return access


def _access_for_path(path: Path, *, writable: bool, abi: int) -> int:
    mode = path.stat().st_mode
    if stat.S_ISDIR(mode):
        access = _WRITE_ACCESS_BASE if writable else _READ_ACCESS
        if writable and abi >= 2:
            access |= _ACCESS_REFER
        if writable and abi >= 3:
            access |= _ACCESS_TRUNCATE
        return access
    access = _ACCESS_READ_FILE | _ACCESS_EXECUTE
    if writable:
        access |= _ACCESS_WRITE_FILE
        if abi >= 3:
            access |= _ACCESS_TRUNCATE
    if abi >= 5 and path.as_posix().startswith("/dev/"):
        access |= _ACCESS_IOCTL_DEV
    return access


def apply_landlock(
    *, read_only_paths: tuple[Path, ...], read_write_paths: tuple[Path, ...]
) -> int:
    """Restrict this process and descendants to explicitly allowed paths."""

    abi = landlock_abi_version()
    if abi < 1:
        raise IsolationError("Landlock is unavailable; filesystem isolation refused")
    handled_fs = _handled_filesystem_access(abi)
    handled_net = (
        _ACCESS_NET_BIND_TCP | _ACCESS_NET_CONNECT_TCP if abi >= 4 else 0
    )
    scoped = (
        _SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL if abi >= 6 else 0
    )
    attr = _RulesetAttr(handled_fs, handled_net, scoped)
    try:
        ruleset_fd = _syscall(
            _LANDLOCK_CREATE_RULESET,
            ctypes.byref(attr),
            ctypes.sizeof(attr),
            0,
        )
    except OSError as exc:
        raise IsolationError(f"cannot create Landlock ruleset: {exc}") from exc

    seen: set[tuple[Path, bool]] = set()
    try:
        entries = tuple((path, False) for path in read_only_paths) + tuple(
            (path, True) for path in read_write_paths
        )
        # Writable rules are applied last; duplicate read-only parents remain
        # harmless because Landlock permissions compose by rule union.
        for raw_path, writable in entries:
            path = raw_path.resolve(strict=True)
            marker = (path, writable)
            if marker in seen:
                continue
            seen.add(marker)
            descriptor = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = _PathBeneathAttr(
                    _access_for_path(path, writable=writable, abi=abi), descriptor, 0
                )
                _syscall(
                    _LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    _LANDLOCK_RULE_PATH_BENEATH,
                    ctypes.byref(rule),
                    0,
                )
            except OSError as exc:
                raise IsolationError(f"cannot allow sandbox path {path}: {exc}") from exc
            finally:
                os.close(descriptor)

        _set_no_new_privileges()
        try:
            _syscall(_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0)
        except OSError as exc:
            raise IsolationError(f"cannot enforce Landlock ruleset: {exc}") from exc
    finally:
        os.close(ruleset_fd)
    return abi


def apply_network_seccomp(*, block_process_creation: bool = False) -> None:
    """Deny network and privilege-expanding syscalls for this process tree.

    With ``block_process_creation``, thread creation remains available because
    runtimes such as Lean require worker threads.  ``clone`` is allowed only
    when its flags contain ``CLONE_THREAD``; fork, vfork, and process-forming
    clone calls fail with ``EPERM``.  ``clone3`` is intentionally reported as
    unavailable so libc can fall back to ``clone``, whose flags seccomp can
    inspect with a stable argument position.
    """

    library = _seccomp_library()
    if library is None:
        raise IsolationError("libseccomp is unavailable; network isolation refused")
    context = library.seccomp_init(_SCMP_ACT_ALLOW)
    if not context:
        raise IsolationError("seccomp filter allocation failed")
    denied = {
        "accept",
        "accept4",
        "bind",
        "bpf",
        "connect",
        "getpeername",
        "getsockname",
        "getsockopt",
        "io_uring_setup",
        "listen",
        "mount",
        "move_mount",
        "open_tree",
        "perf_event_open",
        "ptrace",
        "recvfrom",
        "recvmmsg",
        "recvmsg",
        "sendmmsg",
        "sendmsg",
        "sendto",
        "setns",
        "setsockopt",
        "shutdown",
        "socket",
        "socketpair",
        "umount2",
        "unshare",
    }
    if block_process_creation:
        denied.update({"fork", "vfork"})
    action = _SCMP_ACT_ERRNO | errno.EPERM
    try:
        for name in sorted(denied):
            syscall_number = library.seccomp_syscall_resolve_name(name.encode("ascii"))
            if syscall_number < 0:
                continue
            result = library.seccomp_rule_add(context, action, syscall_number, 0)
            if result != 0:
                raise IsolationError(f"cannot add seccomp rule for {name}: {-result}")
        if block_process_creation:
            clone_number = library.seccomp_syscall_resolve_name(b"clone")
            if clone_number < 0:
                raise IsolationError("cannot resolve clone for process isolation")
            clone_without_thread = _ScmpArgCmp(
                0,
                _SCMP_CMP_MASKED_EQ,
                _CLONE_THREAD,
                0,
            )
            result = library.seccomp_rule_add_array(
                context,
                action,
                clone_number,
                1,
                ctypes.byref(clone_without_thread),
            )
            if result != 0:
                raise IsolationError(
                    f"cannot add filtered seccomp rule for clone: {-result}"
                )

            clone3_number = library.seccomp_syscall_resolve_name(b"clone3")
            if clone3_number >= 0:
                clone3_action = _SCMP_ACT_ERRNO | errno.ENOSYS
                result = library.seccomp_rule_add(
                    context, clone3_action, clone3_number, 0
                )
                if result != 0:
                    raise IsolationError(
                        f"cannot add seccomp fallback rule for clone3: {-result}"
                    )
        result = library.seccomp_load(context)
        if result != 0:
            raise IsolationError(f"cannot load seccomp filter: {-result}")
    finally:
        library.seccomp_release(context)


def apply_resource_limits(limits: SandboxLimits) -> None:
    """Apply only limits the kernel can enforce exactly in this environment."""

    if limits.cpu_seconds is not None:
        if limits.cpu_seconds <= 0 or not math.isfinite(limits.cpu_seconds):
            raise IsolationError("cpu_seconds must be finite and positive")
        seconds = max(1, math.ceil(limits.cpu_seconds))
        resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    if limits.memory_bytes is not None:
        if limits.memory_bytes <= 0:
            raise IsolationError("memory_bytes must be positive")
        resource.setrlimit(
            resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes)
        )
    if limits.file_size_bytes is not None:
        if limits.file_size_bytes <= 0:
            raise IsolationError("file_size_bytes must be positive")
        resource.setrlimit(
            resource.RLIMIT_FSIZE,
            (limits.file_size_bytes, limits.file_size_bytes),
        )
    if limits.open_files is not None:
        if limits.open_files < 3:
            raise IsolationError("open_files must be at least 3")
        resource.setrlimit(
            resource.RLIMIT_NOFILE, (limits.open_files, limits.open_files)
        )
    if limits.process_limit not in {None, 1}:
        raise IsolationError(
            "this executor can enforce process_limit=1 or no explicit limit only"
        )
