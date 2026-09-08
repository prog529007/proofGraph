"""Private stdlib-only launcher for the experimental Linux V2 executor.

This file is executed by absolute descriptor path under ``python -I -S -B``.
It intentionally has no ProofGraph imports: request-controlled working-directory
content is never placed on ``sys.path`` before the kernel controls are active.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import math
import os
import resource
import signal
import stat
import sys


_LANDLOCK_CREATE_RULESET = 444
_LANDLOCK_ADD_RULE = 445
_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1

_ACCESS_EXECUTE = 1 << 0
_ACCESS_WRITE_FILE = 1 << 1
_ACCESS_READ_FILE = 1 << 2
_ACCESS_READ_DIR = 1 << 3
_ACCESS_REMOVE_DIR = 1 << 4
_ACCESS_REMOVE_FILE = 1 << 5
_ACCESS_MAKE_CHAR = 1 << 6
_ACCESS_MAKE_DIR = 1 << 7
_ACCESS_MAKE_REG = 1 << 8
_ACCESS_MAKE_SOCK = 1 << 9
_ACCESS_MAKE_FIFO = 1 << 10
_ACCESS_MAKE_BLOCK = 1 << 11
_ACCESS_MAKE_SYM = 1 << 12
_ACCESS_REFER = 1 << 13
_ACCESS_TRUNCATE = 1 << 14
_ACCESS_IOCTL_DEV = 1 << 15

_ACCESS_NET_BIND_TCP = 1 << 0
_ACCESS_NET_CONNECT_TCP = 1 << 1
_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
_SCOPE_SIGNAL = 1 << 1

# ABI 6 is the first Landlock ABI that can isolate a domain from external
# abstract-UNIX sockets and signals.  The seccomp layer below also denies new
# sockets, but it intentionally permits threads and therefore is not a sound
# substitute for domain-aware signal scoping.  Keep these masks explicit: the
# trusted parent checks the worker's installation receipt against them.
_MINIMUM_LANDLOCK_ABI = 6
_LANDLOCK_HANDLED_NET = _ACCESS_NET_BIND_TCP | _ACCESS_NET_CONNECT_TCP
_LANDLOCK_SCOPED = _SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL

_FILE_READ_ACCESS = _ACCESS_READ_FILE
_TREE_READ_ACCESS = _ACCESS_READ_FILE | _ACCESS_READ_DIR
_WRITE_ACCESS = (
    _TREE_READ_ACCESS
    | _ACCESS_WRITE_FILE
    | _ACCESS_REMOVE_DIR
    | _ACCESS_REMOVE_FILE
    | _ACCESS_MAKE_DIR
    | _ACCESS_MAKE_REG
    | _ACCESS_REFER
    | _ACCESS_TRUNCATE
)
_LANDLOCK_HANDLED_FS = (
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
    | _ACCESS_REFER
    | _ACCESS_TRUNCATE
    | _ACCESS_IOCTL_DEV
)

_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_PDEATHSIG = 1
_SCMP_ACT_ALLOW = 0x7FFF0000
_SCMP_ACT_ERRNO = 0x00050000
_SCMP_CMP_NE = 1
_SCMP_CMP_EQ = 4
_SCMP_CMP_MASKED_EQ = 7
_CLONE_THREAD = 0x00010000
_CLOSE_RANGE = 436
_CLOSE_RANGE_MAX_FD = (1 << 32) - 1
_DESCRIPTOR_CLOSURE = (
    "linux-close-range-fds-ge-3-dynamic-high-fifo-sentinel-preopen-"
    "post-ebadf-command-and-status-only-before-receipt/2"
)
_DESCRIPTOR_PROBE_ENVIRONMENT_KEY = "PROOFGRAPH_DESCRIPTOR_PROBE_FD"
_CPU_WALL_MARGIN_SECONDS = 2
_MAX_CONFIG_BYTES = 256 * 1024
_SUPPORTED_MACHINES = frozenset({"x86_64", "aarch64"})
# AArch64 uses the asm-generic *at and clone entry points instead of these
# legacy or x86-specific syscall numbers.  Their available replacements remain
# in the deny surface, and process-forming clone is filtered separately.
_AARCH64_ABSENT_DENIED_SYSCALLS = frozenset(
    {
        "chmod",
        "chown",
        "fork",
        "futimesat",
        "ioperm",
        "iopl",
        "lchown",
        "link",
        "mknod",
        "symlink",
        "utime",
        "utimes",
        "vfork",
    }
)


class SetupFailure(Exception):
    """A mandatory kernel control could not be installed exactly."""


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
    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("datum_a", ctypes.c_uint64),
        ("datum_b", ctypes.c_uint64),
    ]


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def _syscall(number: int, *arguments: object) -> int:
    result = int(_libc().syscall(number, *arguments))
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def _landlock_abi() -> int:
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


def _set_no_new_privileges() -> None:
    result = _libc().prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if result != 0:
        error = ctypes.get_errno()
        raise SetupFailure(
            f"cannot set no-new-privileges: {os.strerror(error)}"
        )


def _set_parent_death_signal() -> None:
    """Ensure a lost trusted parent cannot leave an unmonitored target."""

    parent_before = os.getppid()
    result = _libc().prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
    if result != 0:
        error = ctypes.get_errno()
        raise SetupFailure(
            f"cannot set parent-death signal: {os.strerror(error)}"
        )
    if parent_before == 1 or os.getppid() != parent_before:
        raise SetupFailure("launcher parent changed before monitoring was armed")


def _require_unprivileged_identity() -> None:
    """Reject mutable/root credentials and capability-bearing launchers."""

    user_ids = os.getresuid()
    group_ids = os.getresgid()
    if (
        len(set(user_ids)) != 1
        or user_ids[0] == 0
        or len(set(group_ids)) != 1
        or group_ids[0] == 0
    ):
        raise SetupFailure(
            "Linux V2 requires stable non-root real, effective, and saved IDs"
        )
    required = {"CapInh", "CapPrm", "CapEff", "CapAmb"}
    observed: dict[str, int] = {}
    try:
        with open("/proc/self/status", "r", encoding="ascii") as status:
            for line in status:
                name, separator, raw_value = line.partition(":")
                if separator and name in required:
                    observed[name] = int(raw_value.strip(), 16)
    except (OSError, UnicodeError, ValueError) as exc:
        raise SetupFailure("cannot inspect Linux capability sets") from exc
    if set(observed) != required or any(observed.values()):
        raise SetupFailure("Linux V2 requires empty process capability sets")


def _apply_landlock(
    *,
    read_file_fds: tuple[int, ...],
    read_tree_fds: tuple[int, ...],
    execute_fds: tuple[int, ...],
    output_fd: int,
    read_dir_fds: tuple[int, ...] = (),
) -> int:
    abi = _landlock_abi()
    if abi < _MINIMUM_LANDLOCK_ABI:
        raise SetupFailure("Linux V2 requires Landlock ABI 6 or newer")
    attributes = _RulesetAttr(
        _LANDLOCK_HANDLED_FS,
        _LANDLOCK_HANDLED_NET,
        _LANDLOCK_SCOPED,
    )
    try:
        ruleset_fd = _syscall(
            _LANDLOCK_CREATE_RULESET,
            ctypes.byref(attributes),
            ctypes.sizeof(attributes),
            0,
        )
    except OSError as exc:
        raise SetupFailure(f"cannot create Landlock V2 ruleset: {exc}") from exc
    try:
        access_by_descriptor: dict[int, int] = {}
        for descriptor in read_dir_fds:
            if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise SetupFailure("listing descriptor is not a directory")
            access_by_descriptor[descriptor] = _ACCESS_READ_DIR
        for descriptor in read_file_fds:
            access_by_descriptor[descriptor] = (
                access_by_descriptor.get(descriptor, 0) | _FILE_READ_ACCESS
            )
        for descriptor in read_tree_fds:
            access_by_descriptor[descriptor] = (
                access_by_descriptor.get(descriptor, 0) | _TREE_READ_ACCESS
            )
        for descriptor in execute_fds:
            access_by_descriptor[descriptor] = (
                access_by_descriptor.get(descriptor, 0)
                | _FILE_READ_ACCESS
                | _ACCESS_EXECUTE
            )
        access_by_descriptor[output_fd] = (
            access_by_descriptor.get(output_fd, 0) | _WRITE_ACCESS
        )

        for descriptor, access in access_by_descriptor.items():
            metadata = os.fstat(descriptor)
            writable = descriptor == output_fd
            if writable and not stat.S_ISDIR(metadata.st_mode):
                raise SetupFailure("output descriptor is not a directory")
            if stat.S_ISDIR(metadata.st_mode):
                if access & (_ACCESS_EXECUTE | _ACCESS_READ_FILE):
                    # File rights on a directory rule apply recursively to its
                    # descendants.  They are intentional only for private
                    # staged input/output trees; configured runtime reads are
                    # exact regular files.
                    if descriptor not in read_tree_fds and not writable:
                        raise SetupFailure(
                            "non-staged directory received recursive file rights"
                        )
            else:
                access &= ~_ACCESS_READ_DIR
                if access & (
                    _ACCESS_WRITE_FILE
                    | _ACCESS_REMOVE_DIR
                    | _ACCESS_REMOVE_FILE
                    | _ACCESS_MAKE_DIR
                    | _ACCESS_MAKE_REG
                    | _ACCESS_REFER
                ):
                    raise SetupFailure(
                        "non-directory Landlock rule received directory write rights"
                    )
            if access == 0:
                raise SetupFailure("Landlock rule has no applicable access rights")
            rule = _PathBeneathAttr(access, descriptor, 0)
            try:
                _syscall(
                    _LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    _LANDLOCK_RULE_PATH_BENEATH,
                    ctypes.byref(rule),
                    0,
                )
            except OSError as exc:
                raise SetupFailure(
                    "cannot add a descriptor-bound Landlock rule"
                ) from exc
        _set_no_new_privileges()
        try:
            # This launcher has exactly one thread.  The target is executed
            # only after restriction, and every target-created thread inherits
            # this domain.  ABI 8 TSYNC is therefore neither needed nor claimed
            # for the ABI 6 execution profile.
            _syscall(_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0)
        except OSError as exc:
            raise SetupFailure("cannot enforce Landlock V2 ruleset") from exc
    finally:
        os.close(ruleset_fd)
    return abi


def _seccomp_library(machine: str) -> ctypes.CDLL:
    if machine not in _SUPPORTED_MACHINES:
        raise SetupFailure("Linux V2 received an unsupported native architecture")
    try:
        library = ctypes.CDLL("libseccomp.so.2", use_errno=True)
        rule_add_array = library.seccomp_rule_add_array
        if machine == "x86_64":
            arch_resolve_name = library.seccomp_arch_resolve_name
            arch_add = library.seccomp_arch_add
    except (OSError, AttributeError) as exc:
        raise SetupFailure(
            "libseccomp with required native argument filtering is unavailable"
        ) from exc
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_release.argtypes = [ctypes.c_void_p]
    if machine == "x86_64":
        arch_resolve_name.argtypes = [ctypes.c_char_p]
        arch_resolve_name.restype = ctypes.c_uint32
        arch_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        arch_add.restype = ctypes.c_int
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


def _denied_syscalls(machine: str = "x86_64") -> frozenset[str]:
    """Return the auditable deny surface for a one-process verifier."""

    if machine not in _SUPPORTED_MACHINES:
        raise SetupFailure("Linux V2 received an unsupported native architecture")
    denied = frozenset(
        {
            # Network and local socket IPC.
            "accept",
            "accept4",
            "bind",
            "connect",
            "getpeername",
            "getsockname",
            "getsockopt",
            "listen",
            "recvfrom",
            "recvmmsg",
            "recvmsg",
            "sendmmsg",
            "sendmsg",
            "sendto",
            "setsockopt",
            "shutdown",
            "socket",
            "socketpair",
            # Process creation. clone is handled separately so threads work.
            "fork",
            "vfork",
            # System V IPC.
            "msgctl",
            "msgget",
            "msgrcv",
            "msgsnd",
            "semctl",
            "semget",
            "semop",
            "semtimedop",
            "shmat",
            "shmctl",
            "shmdt",
            "shmget",
            # POSIX message queues.
            "mq_getsetattr",
            "mq_notify",
            "mq_open",
            "mq_timedreceive",
            "mq_timedsend",
            "mq_unlink",
            # Namespace, tracing, kernel attack, and special-output surfaces.
            "add_key",
            "acct",
            "bpf",
            "capset",
            "chmod",
            "chown",
            "delete_module",
            "fchmod",
            "fchmodat",
            "fchmodat2",
            "fchown",
            "fchownat",
            "finit_module",
            "fremovexattr",
            "fsetxattr",
            "flock",
            "fsconfig",
            "fsmount",
            "fsopen",
            "fspick",
            "futimesat",
            "init_module",
            "ioctl",
            "ioprio_set",
            "ioperm",
            "iopl",
            "io_uring_register",
            "io_uring_setup",
            "get_robust_list",
            "kexec_file_load",
            "kexec_load",
            "keyctl",
            "kcmp",
            "link",
            "linkat",
            "lookup_dcookie",
            "lchown",
            "lremovexattr",
            "lsetxattr",
            "mount",
            "move_mount",
            "mknod",
            "mknodat",
            "migrate_pages",
            "move_pages",
            "open_by_handle_at",
            "open_tree",
            "perf_event_open",
            "pidfd_getfd",
            "pidfd_send_signal",
            "pivot_root",
            "process_vm_readv",
            "process_vm_writev",
            "process_madvise",
            "process_mrelease",
            "setrlimit",
            "ptrace",
            "quotactl",
            "reboot",
            "removexattr",
            "request_key",
            "setdomainname",
            "setfsgid",
            "setfsuid",
            "setgid",
            "setgroups",
            "sethostname",
            "setpriority",
            "setregid",
            "setresgid",
            "setresuid",
            "setreuid",
            "setuid",
            "setxattr",
            "setns",
            "sched_setaffinity",
            "sched_setattr",
            "sched_setparam",
            "sched_setscheduler",
            "swapon",
            "swapoff",
            "symlink",
            "symlinkat",
            "sync",
            "syncfs",
            "syslog",
            "umount2",
            "umask",
            "unshare",
            "utime",
            "utimensat",
            "utimes",
            "userfaultfd",
        }
    )
    if machine == "aarch64":
        return denied - _AARCH64_ABSENT_DENIED_SYSCALLS
    return denied


def _apply_seccomp(machine: str | None = None) -> None:
    selected_machine = os.uname().machine if machine is None else machine
    library = _seccomp_library(selected_machine)
    context = library.seccomp_init(_SCMP_ACT_ALLOW)
    if not context:
        raise SetupFailure("seccomp filter allocation failed")
    denied_action = _SCMP_ACT_ERRNO | errno.EPERM
    try:
        if selected_machine == "x86_64":
            # x86-64 and x32 share AUDIT_ARCH_X86_64.  Adding x32 before any
            # rules makes libseccomp generate both syscall-number forms instead
            # of allowing a raw __X32_SYSCALL_BIT bypass of the deny surface.
            x32_architecture = library.seccomp_arch_resolve_name(b"x32")
            if x32_architecture == 0:
                raise SetupFailure("libseccomp cannot resolve the x32 architecture")
            result = library.seccomp_arch_add(context, x32_architecture)
            if result != 0:
                raise SetupFailure(f"cannot add x32 seccomp architecture: {-result}")

        for name in sorted(_denied_syscalls(selected_machine)):
            number = library.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0:
                raise SetupFailure(
                    f"libseccomp cannot resolve required denied syscall {name}"
                )
            # CPython retries close-on-exec with fcntl when ioctl returns
            # EACCES (or ENOTTY), but treats EPERM as a fatal file-open error.
            # Keep every ioctl denied, including FIOCLEX; only the errno
            # changes. This also works after exec resets CPython's fallback
            # cache, unlike priming it in the launcher.
            action = _SCMP_ACT_ERRNO | (errno.EACCES if name == "ioctl" else errno.EPERM)
            result = library.seccomp_rule_add(context, action, number, 0)
            if result != 0:
                raise SetupFailure(f"cannot deny syscall {name}: {-result}")

        clone_number = library.seccomp_syscall_resolve_name(b"clone")
        if clone_number < 0:
            raise SetupFailure("cannot resolve clone for process isolation")
        without_thread = _ScmpArgCmp(
            0,
            _SCMP_CMP_MASKED_EQ,
            _CLONE_THREAD,
            0,
        )
        result = library.seccomp_rule_add_array(
            context,
            denied_action,
            clone_number,
            1,
            ctypes.byref(without_thread),
        )
        if result != 0:
            raise SetupFailure(f"cannot filter clone: {-result}")

        clone3_number = library.seccomp_syscall_resolve_name(b"clone3")
        if clone3_number < 0:
            raise SetupFailure("libseccomp cannot resolve required clone3 denial")
        result = library.seccomp_rule_add(
            context,
            _SCMP_ACT_ERRNO | errno.ENOSYS,
            clone3_number,
            0,
        )
        if result != 0:
            raise SetupFailure(f"cannot filter clone3: {-result}")

        def deny_argument(
            name: str, argument: int, value: int, *, comparison_operator: int = _SCMP_CMP_EQ
        ) -> None:
            number = library.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0:
                raise SetupFailure(
                    f"libseccomp cannot resolve required filtered syscall {name}"
                )
            comparison = _ScmpArgCmp(argument, comparison_operator, value, 0)
            outcome = library.seccomp_rule_add_array(
                context,
                denied_action,
                number,
                1,
                ctypes.byref(comparison),
            )
            if outcome != 0:
                raise SetupFailure(
                    f"cannot filter {name} argument {argument}: {-outcome}"
                )

        # libc implements getrlimit using prlimit64. Permit only pid=0,
        # new_limit=NULL: observing this process's installed limits. Deny
        # every mutation and every explicit/foreign process lookup. The
        # legacy setrlimit syscall is denied above as well.
        deny_argument("prlimit64", 0, 0, comparison_operator=_SCMP_CMP_NE)
        deny_argument("prlimit64", 2, 0, comparison_operator=_SCMP_CMP_NE)
        deny_argument("prctl", 0, _PR_SET_PDEATHSIG)
        fcntl_commands = {
            fcntl.F_SETLK,
            fcntl.F_SETLKW,
            getattr(fcntl, "F_OFD_SETLK", 37),
            getattr(fcntl, "F_OFD_SETLKW", 38),
            getattr(fcntl, "F_SETLEASE", 1024),
            getattr(fcntl, "F_NOTIFY", 1026),
            getattr(fcntl, "F_SETPIPE_SZ", 1031),
            fcntl.F_SETOWN,
            getattr(fcntl, "F_SETSIG", 10),
        }
        for command in sorted(fcntl_commands):
            deny_argument("fcntl", 1, command)
        result = library.seccomp_load(context)
        if result != 0:
            raise SetupFailure(f"cannot load seccomp filter: {-result}")
    finally:
        library.seccomp_release(context)


def _read_config(descriptor: int, expected_digest: str) -> dict[str, object]:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(descriptor, min(65_536, _MAX_CONFIG_BYTES + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > _MAX_CONFIG_BYTES:
            raise SetupFailure("launcher configuration exceeds its byte cap")
    payload = b"".join(chunks)
    observed_digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    if observed_digest != expected_digest:
        raise SetupFailure("launcher configuration digest mismatch")
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SetupFailure("launcher configuration is not canonical JSON") from exc
    if type(value) is not dict:
        raise SetupFailure("launcher configuration must be an object")
    return value


def _exact_int(value: object, name: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise SetupFailure(f"{name} is invalid")
    return value


def _cpu_limit_seconds(wall_timeout_seconds: object) -> int:
    if (
        type(wall_timeout_seconds) is not float
        or not math.isfinite(wall_timeout_seconds)
        or wall_timeout_seconds <= 0
    ):
        raise SetupFailure("wall_timeout_seconds is invalid")
    return max(1, math.ceil(wall_timeout_seconds) - _CPU_WALL_MARGIN_SECONDS)


def _validate_config(value: dict[str, object]) -> dict[str, object]:
    expected = {
        "schema_version",
        "command",
        "command_fd",
        "command_format",
        "cpu_seconds",
        "cwd_fd",
        "descriptor_probe_fd",
        "environment",
        "executor_configuration_digest",
        "file_size_bytes",
        "launcher_fds",
        "memory_bytes",
        "open_files",
        "output_fd",
        "execute_fds",
        "read_file_fds",
        "read_dir_fds",
        "read_tree_fds",
        "wall_timeout_seconds",
    }
    if set(value) != expected or value.get("schema_version") != 2:
        raise SetupFailure("launcher configuration schema is unsupported")
    for key in (
        "command_fd",
        "cpu_seconds",
        "cwd_fd",
        "descriptor_probe_fd",
        "file_size_bytes",
        "memory_bytes",
        "open_files",
        "output_fd",
    ):
        minimum = 1 if key in {
            "cpu_seconds",
            "file_size_bytes",
            "memory_bytes",
            "open_files",
        } else 0
        _exact_int(value[key], key, minimum=minimum)
    expected_cpu_seconds = _cpu_limit_seconds(value["wall_timeout_seconds"])
    if value["cpu_seconds"] != expected_cpu_seconds:
        raise SetupFailure(
            "cpu_seconds does not preserve the required wall-time margin"
        )
    configuration_digest = value["executor_configuration_digest"]
    if (
        type(configuration_digest) is not str
        or len(configuration_digest) != 71
        or not configuration_digest.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in configuration_digest[7:])
    ):
        raise SetupFailure("executor configuration digest is invalid")
    command = value["command"]
    if (
        type(command) is not list
        or not command
        or any(type(part) is not str or not part or "\x00" in part for part in command)
    ):
        raise SetupFailure("command is invalid")
    command_format = value["command_format"]
    if (
        type(command_format) is not str
        or command_format not in {"native-elf", "isolated-shebang"}
    ):
        raise SetupFailure("command_format is invalid")
    if not os.path.isabs(command[0]) or os.path.normpath(command[0]) != command[0]:
        raise SetupFailure("command executable path is not canonical and absolute")
    environment = value["environment"]
    if type(environment) is not dict or any(
        type(key) is not str or type(item) is not str or "\x00" in item
        for key, item in environment.items()
    ):
        raise SetupFailure("environment is invalid")
    descriptor_probe_fd = value["descriptor_probe_fd"]
    if (
        descriptor_probe_fd < value["open_files"] + 1
        or descriptor_probe_fd > _CLOSE_RANGE_MAX_FD
        or environment.get(_DESCRIPTOR_PROBE_ENVIRONMENT_KEY)
        != str(descriptor_probe_fd)
    ):
        raise SetupFailure(
            "descriptor-closure sentinel binding is invalid"
        )
    for key in (
        "execute_fds",
        "launcher_fds",
        "read_file_fds",
        "read_dir_fds",
        "read_tree_fds",
    ):
        descriptors = value[key]
        if type(descriptors) is not list or any(
            type(descriptor) is not int or descriptor < 0
            for descriptor in descriptors
        ):
            raise SetupFailure(f"{key} is invalid")
        if descriptors != list(dict.fromkeys(descriptors)):
            raise SetupFailure(f"{key} contains duplicate descriptors")
    execute_fds = value["execute_fds"]
    expected_execute_fd_range = (
        range(1, 3) if command_format == "native-elf" else range(2, 4)
    )
    if (
        value["command_fd"] not in execute_fds
        or len(execute_fds) not in expected_execute_fd_range
    ):
        raise SetupFailure(
            "execute_fds do not match the exact native or isolated-shebang "
            "interpreter-chain bound"
        )
    rule_fds = (
        *value["read_file_fds"],
        *value["read_dir_fds"],
        *value["read_tree_fds"],
        *execute_fds,
    )
    if len(set(rule_fds)) != len(rule_fds):
        raise SetupFailure("Landlock descriptor classes must be disjoint")
    if value["output_fd"] in rule_fds:
        raise SetupFailure("output descriptor cannot also be a read/execute rule")
    functional_fds = {
        value["command_fd"],
        value["cwd_fd"],
        value["output_fd"],
        *value["launcher_fds"],
        *rule_fds,
    }
    if descriptor_probe_fd in functional_fds:
        raise SetupFailure(
            "descriptor-closure sentinel overlaps a functional descriptor"
        )
    return value


def _apply_resource_limits(config: dict[str, object]) -> None:
    cpu_seconds = int(config["cpu_seconds"])
    memory_bytes = int(config["memory_bytes"])
    file_size_bytes = int(config["file_size_bytes"])
    open_files = int(config["open_files"])
    if open_files < 16:
        raise SetupFailure("open_files must be at least 16")
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    resource.setrlimit(
        resource.RLIMIT_FSIZE,
        (file_size_bytes, file_size_bytes),
    )
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _apply_target_open_file_limit(config: dict[str, object]) -> None:
    """Install the target limit after descriptor-bound rules are consumed.

    A complete critical closure may require more temporary Landlock rule
    descriptors than the checker is permitted to open.  Lowering RLIMIT_NOFILE
    only after those descriptors are closed preserves the target's narrow
    resource contract without capping the manifest itself.
    """

    open_files = int(config["open_files"])
    resource.setrlimit(resource.RLIMIT_NOFILE, (open_files, open_files))


def _close_range_except(*preserved_descriptors: int) -> None:
    """Close every descriptor at or above 3 except the exact preserved set.

    Linux assigns ``close_range`` syscall number 436 on both native x86_64
    and AArch64.  Explicit gap calls preserve the command descriptor and, for
    long enough to report successful setup, the status descriptor.  This is a
    kernel-enforced closure over the descriptor table rather than an
    enumeration whose result could omit an inherited descriptor.
    """

    if (
        not preserved_descriptors
        or any(
            type(descriptor) is not int
            or descriptor < 3
            or descriptor > _CLOSE_RANGE_MAX_FD
            for descriptor in preserved_descriptors
        )
        or len(set(preserved_descriptors)) != len(preserved_descriptors)
    ):
        raise SetupFailure("close_range preserved descriptors are invalid")

    first = 3
    try:
        for descriptor in sorted(preserved_descriptors):
            if first < descriptor:
                _syscall(
                    _CLOSE_RANGE,
                    ctypes.c_uint(first),
                    ctypes.c_uint(descriptor - 1),
                    ctypes.c_uint(0),
                )
            first = descriptor + 1
        if first <= _CLOSE_RANGE_MAX_FD:
            _syscall(
                _CLOSE_RANGE,
                ctypes.c_uint(first),
                ctypes.c_uint(_CLOSE_RANGE_MAX_FD),
                ctypes.c_uint(0),
            )
    except OSError as exc:
        raise SetupFailure(
            f"cannot close residual launcher descriptors with close_range: {exc}"
        ) from exc


def _require_open_descriptor_closure_sentinel(descriptor: int) -> None:
    """Require the exact harmless inherited FIFO immediately before closure."""

    try:
        metadata = os.fstat(descriptor)
    except OSError as exc:
        raise SetupFailure(
            "descriptor-closure sentinel was not inherited by the launcher"
        ) from exc
    if not stat.S_ISFIFO(metadata.st_mode):
        raise SetupFailure("descriptor-closure sentinel is not a FIFO")


def _require_closed_descriptor_closure_sentinel(descriptor: int) -> None:
    """Require exact EBADF for the inherited sentinel after ``close_range``."""

    try:
        os.fstat(descriptor)
    except OSError as exc:
        if exc.errno == errno.EBADF:
            return
        raise SetupFailure(
            "descriptor-closure sentinel post-check returned an unexpected error"
        ) from exc
    raise SetupFailure("descriptor-closure sentinel survived close_range")


def _write_status(descriptor: int, payload: dict[str, object]) -> None:
    encoded = json.dumps(
        payload,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")
    if len(encoded) > 4096:
        encoded = b'{"schema_version":1,"status":"status_encoding_failure"}'
    view = memoryview(encoded)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise SetupFailure("cannot write launcher status")
        view = view[written:]


def _parse_arguments(arguments: list[str]) -> tuple[int, int, str]:
    if (
        len(arguments) != 6
        or arguments[0] != "--config-fd"
        or arguments[2] != "--status-fd"
        or arguments[4] != "--config-digest"
    ):
        raise SetupFailure("launcher arguments are invalid")
    try:
        config_fd = int(arguments[1], 10)
        status_fd = int(arguments[3], 10)
    except ValueError as exc:
        raise SetupFailure("launcher descriptor argument is invalid") from exc
    if config_fd < 0 or status_fd < 0 or config_fd == status_fd:
        raise SetupFailure("launcher descriptors are invalid")
    config_digest = arguments[5]
    if (
        len(config_digest) != 71
        or not config_digest.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in config_digest[7:])
    ):
        raise SetupFailure("launcher configuration digest argument is invalid")
    return config_fd, status_fd, config_digest


def main(arguments: list[str] | None = None) -> int:
    status_fd: int | None = None
    try:
        identity = os.uname()
        if identity.sysname != "Linux" or identity.machine not in _SUPPORTED_MACHINES:
            raise SetupFailure(
                "Linux V2 worker requires a native x86_64 or aarch64 process"
            )
        machine = identity.machine
        selected_arguments = list(sys.argv[1:] if arguments is None else arguments)
        if selected_arguments == ["--probe-seccomp"]:
            _set_no_new_privileges()
            _apply_seccomp(machine)
            os.write(1, b"seccomp-v2-loaded\n")
            return 0
        config_fd, status_fd, config_digest = _parse_arguments(
            selected_arguments
        )
        config = _validate_config(_read_config(config_fd, config_digest))
        descriptor_probe_fd = int(config["descriptor_probe_fd"])
        if descriptor_probe_fd in {config_fd, status_fd}:
            raise SetupFailure(
                "descriptor-closure sentinel overlaps a launcher control descriptor"
            )
        os.close(config_fd)

        command_fd = int(config["command_fd"])
        cwd_fd = int(config["cwd_fd"])
        output_fd = int(config["output_fd"])
        read_file_fds = tuple(
            int(value) for value in config["read_file_fds"]  # type: ignore[arg-type]
        )
        read_tree_fds = tuple(
            int(value) for value in config["read_tree_fds"]  # type: ignore[arg-type]
        )
        execute_fds = tuple(
            int(value) for value in config["execute_fds"]  # type: ignore[arg-type]
        )
        os.fchdir(cwd_fd)
        os.umask(0o077)
        _require_unprivileged_identity()
        _set_parent_death_signal()
        _apply_resource_limits(config)
        landlock_abi = _apply_landlock(
            read_file_fds=read_file_fds,
            read_dir_fds=tuple(config["read_dir_fds"]),
            read_tree_fds=read_tree_fds,
            execute_fds=execute_fds,
            output_fd=output_fd,
        )
        # The receipt is truthful only after every inherited or launcher-opened
        # descriptor not needed by the target has been closed.  The dynamic
        # inherited FIFO sentinel supplies a positive precondition above the
        # target RLIMIT_NOFILE and an exact post-close EBADF observation.  In
        # this single-threaded launcher, the successful sweep leaves exactly
        # the command and status descriptors at or above 3.  Closing status
        # after the receipt therefore leaves only the descriptor-bound command.
        _require_open_descriptor_closure_sentinel(descriptor_probe_fd)
        _close_range_except(command_fd, status_fd)
        _require_closed_descriptor_closure_sentinel(descriptor_probe_fd)
        _apply_target_open_file_limit(config)
        # Finalize launch state before denying resource mutations and ioctl:
        # CPython may use them for setrlimit and close-on-exec respectively.
        os.set_inheritable(command_fd, False)
        _apply_seccomp(machine)
        # Re-establish descriptor closure after native filter initialization;
        # no descriptor it opens may survive into the checker or setup receipt.
        _close_range_except(command_fd, status_fd)
        _require_closed_descriptor_closure_sentinel(descriptor_probe_fd)

        _write_status(
            status_fd,
            {
                "schema_version": 1,
                "status": "controls_installed",
                "landlock_abi": landlock_abi,
                "landlock_handled_access_fs": _LANDLOCK_HANDLED_FS,
                "landlock_handled_access_net": _LANDLOCK_HANDLED_NET,
                "landlock_scoped": _LANDLOCK_SCOPED,
                "executor_configuration_digest": config["executor_configuration_digest"],
                "launch_configuration_digest": config_digest,
                "memory_semantics": "rlimit-as-virtual-address-space/1",
                "descriptor_closure": _DESCRIPTOR_CLOSURE,
            },
        )
        os.close(status_fd)
        status_fd = None
        if os.execve not in os.supports_fd:
            raise SetupFailure("descriptor-bound execve is unavailable")
        command = tuple(config["command"])  # type: ignore[arg-type]
        environment = config["environment"]  # type: ignore[assignment]
        if config["command_format"] == "isolated-shebang":
            # Descriptor-bound Landlock read+execute rights were installed for
            # the exact script inode above.  Resolving its canonical path now
            # either reaches that inode or fails closed after a replacement or
            # deletion; path exec avoids fexecve's CLOEXEC script-ENOENT trap.
            os.execve(command[0], command, environment)
        os.execve(command_fd, command, environment)
    except (OSError, ValueError, SetupFailure) as exc:
        diagnostic = {
            "schema_version": 1,
            "status": "sandbox_setup_failure",
            "message": str(exc)[:2048],
        }
        if status_fd is not None:
            try:
                _write_status(status_fd, diagnostic)
            except (OSError, SetupFailure):
                pass
        try:
            print(
                json.dumps(diagnostic, sort_keys=True, separators=(",", ":")),
                file=sys.stderr,
            )
        except Exception:
            pass
        return 125
    raise AssertionError("descriptor-bound execve unexpectedly returned")


if __name__ == "__main__":
    raise SystemExit(main())
