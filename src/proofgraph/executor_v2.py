"""Versioned Linux executor-successor foundation.

This module does not replace or alter :mod:`proofgraph.executor`.  It defines
independently identifiable, fail-closed native Linux execution boundaries
whose launchers cannot import modules from a request working directory before
isolation is installed.  The historical V2 candidate remains x86_64-specific;
the ARM64 sibling has separate backend, implementation-profile, and
configuration-profile identities.  Both low-level executor objects remain
standalone authority-ineligible: authority is supplied only by the separately
qualified, approved, activated, one-shot verification runtime.  The explicit
``qualification_gaps`` are exact backend nonclaims used by profile review;
baseline review may accept the baseline-scoped items, while a profile that
claims stronger semantics must close them.

This low-level candidate trusts its caller to select host read files.  Those
files are constructor-bound by content and filesystem identity; request paths
are still confined separately by the coordinator-owned runtime.  Configured
runtime reads must be exact regular files--directory and device grants are
rejected.  Execute permission is limited to the descriptor-bound command and
its exact native runtime chain.  A command may be either a native ELF file or
one digest-bound executable script whose first line is exactly
``#!<canonical-absolute-native-ELF-interpreter> -I``.  Script bindings must
also name that interpreter and its exact ELF loader, when dynamic.  Private
staged input trees remain readable but non-executable.

``ExecutionRequest.memory_bytes`` has one deliberately narrow meaning here:
the hard per-process virtual-address-space ceiling installed with
``RLIMIT_AS``.  It is not RSS, physical memory, or a cgroup/job aggregate.
That distinction is part of the configuration identity and prevents a host
from claiming memory properties this backend does not enforce.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import ctypes
import errno
import fcntl
from functools import lru_cache
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import ClassVar, Final

from .canonical import canonical_json_bytes, sha256_digest, validate_digest
from .errors import IsolationError, SchemaError
from .interfaces import ExecutionRequest, ExecutionResult
from ._executor_v2_worker import _denied_syscalls as _worker_denied_syscalls


_WORKER = Path(__file__).resolve().with_name("_executor_v2_worker.py")
_LANDLOCK_CREATE_RULESET: Final = 444
_LANDLOCK_CREATE_RULESET_VERSION: Final = 1
LANDLOCK_V2_MINIMUM_ABI: Final = 6
LANDLOCK_V2_HANDLED_ACCESS_FS: Final = (1 << 16) - 1
LANDLOCK_V2_HANDLED_ACCESS_NET: Final = (1 << 0) | (1 << 1)
LANDLOCK_V2_SCOPED: Final = (1 << 0) | (1 << 1)
PROOFGRAPH_DESCRIPTOR_PROBE_FD_ENVIRONMENT_KEY: Final = (
    "PROOFGRAPH_DESCRIPTOR_PROBE_FD"
)
LINUX_V2_DESCRIPTOR_CLOSURE: Final = (
    "linux-close-range-fds-ge-3-dynamic-high-fifo-sentinel-preopen-"
    "post-ebadf-command-and-status-only-before-receipt/2"
)
LINUX_V2_CPU_WALL_MARGIN_SECONDS: Final = 2
# Linux reports a subprocess terminated by the RLIMIT_CPU hard ceiling as
# ``-SIGKILL``.  Keep the Linux ABI value explicit so retained evidence can be
# reviewed on Darwin without consulting the review host's signal table.
LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE: Final = -9
LINUX_V2_CPU_LIMIT_SEMANTICS: Final = (
    "rlimit-cpu-hard-max-one-ceil-wall-timeout-minus-two-seconds-before-"
    "command-execve/1"
)
_SAFE_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_SAFE_ENVIRONMENT_KEY = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_BLOCKED_ENVIRONMENT_KEYS = frozenset(
    {
        "BASH_ENV",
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
        PROOFGRAPH_DESCRIPTOR_PROBE_FD_ENVIRONMENT_KEY,
        "PROOFGRAPH_OUTPUT_DIR",
        "PROOFGRAPH_RUN_NONCE",
        "PYTHONHASHSEED",
        "TZ",
    }
)
_MAX_IDENTITY_FILE_BYTES: Final = 512 * 1024 * 1024
_MAX_CONFIG_BYTES: Final = 256 * 1024
_MAX_CONFIGURED_LANDLOCK_RULES: Final = 4096
_MAX_ISOLATED_SHEBANG_BYTES: Final = 255
_NATIVE_ELF_COMMAND_FORMAT: Final = "native-elf"
_ISOLATED_SHEBANG_COMMAND_FORMAT: Final = "isolated-shebang"
_PROC_PROBE_LIMIT_BYTES: Final = 1024 * 1024
_QEMU_USER_ENVIRONMENT_KEYS: Final = ("QEMU_CPU", "QEMU_LD_PREFIX")
_QEMU_USER_MAP_MARKERS: Final[Mapping[str, tuple[str, ...]]] = {
    "x86_64": (
        "qemu-x86_64",
        "qemu-x86_64-static",
        "x86_64-binfmt-p",
    ),
    "aarch64": (
        "qemu-aarch64",
        "qemu-aarch64-static",
        "aarch64-binfmt-p",
    ),
}
_FORBIDDEN_EXECUTION_ROOTS = frozenset(
    {Path("/"), Path("/home"), Path("/root"), Path("/tmp"), Path("/var")}
)
_FORBIDDEN_READ_ROOTS = frozenset(
    {
        Path("/"),
        Path("/dev"),
        Path("/etc"),
        Path("/home"),
        Path("/media"),
        Path("/mnt"),
        Path("/opt"),
        Path("/proc"),
        Path("/root"),
        Path("/run"),
        Path("/sys"),
        Path("/tmp"),
        Path("/var"),
    }
)


def local_executor_v2_cpu_limit_seconds(wall_timeout_seconds: int | float) -> int:
    """Return the exact hard CPU limit installed for one wall deadline.

    The two-second separation lets qualification distinguish a CPU-limit
    signal from the parent executor's independent wall-time termination.  The
    one-second floor keeps every accepted positive wall timeout representable
    by ``RLIMIT_CPU``.
    """

    if (
        isinstance(wall_timeout_seconds, bool)
        or not isinstance(wall_timeout_seconds, (int, float))
        or (
            type(wall_timeout_seconds) is float
            and not math.isfinite(wall_timeout_seconds)
        )
        or wall_timeout_seconds <= 0
    ):
        raise SchemaError("wall timeout must be a positive finite number")
    return max(
        1,
        math.ceil(wall_timeout_seconds) - LINUX_V2_CPU_WALL_MARGIN_SECONDS,
    )


@dataclass(frozen=True, slots=True)
class LocalExecutorV2Policy:
    """Constructor-bound resource and harvest limits for one V2 executor."""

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
    max_path_bytes: int = 64 * 1024

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:  # type: ignore[attr-defined]
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise SchemaError(f"LocalExecutorV2Policy.{name} must be positive")
        if self.min_memory_bytes > self.max_memory_bytes:
            raise SchemaError("minimum memory exceeds maximum memory")
        if self.max_output_file_bytes > self.max_aggregate_output_bytes:
            raise SchemaError("per-file output cap exceeds aggregate output cap")
        if self.open_files < 16:
            raise SchemaError("open_files must be at least 16")
        if self.open_files <= self.max_input_paths + 12:
            raise SchemaError("open_files must leave room beyond configured inputs")

    def as_identity_object(self) -> dict[str, object]:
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
                    "profile": "proofgraph.linux-executor-v2-policy/1",
                    **self.as_identity_object(),
                }
            )
        )


@dataclass(frozen=True, slots=True)
class ExecutableBindingV2:
    """One alias bound to exact executable bytes and runtime paths.

    Every ``runtime_read_paths`` entry names one exact regular dependency.
    Directories and devices are rejected: an authority-bearing runtime cannot
    silently acquire bytes outside its retained critical-file manifest.
    ``runtime_list_paths`` explicitly permits directory enumeration (including
    descendant directory names), never recursive file reads or execution. Each
    listed directory must contain an exact bound runtime read file. It is
    empty by default; Python's filesystem importer needs this separate grant.
    ``runtime_execute_paths`` is narrower still.  For a native ELF command it
    must be exactly that file's resolved ``PT_INTERP`` loader, or empty for a
    static executable.  The only admitted script form has an exact canonical
    absolute ``#!<interpreter> -I`` first line; its execute paths must be
    exactly that native ELF interpreter plus the interpreter's resolved
    ``PT_INTERP`` loader when dynamic.
    """

    path: Path
    digest: str
    runtime_read_paths: tuple[Path, ...] = ()
    runtime_execute_paths: tuple[Path, ...] = ()
    runtime_list_paths: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()) or not self.path.is_absolute():
            raise SchemaError("executable binding path must be an exact absolute Path")
        validate_digest(self.digest)
        if type(self.runtime_read_paths) is not tuple:
            raise SchemaError("runtime_read_paths must be a tuple")
        if type(self.runtime_execute_paths) is not tuple:
            raise SchemaError("runtime_execute_paths must be a tuple")
        if type(self.runtime_list_paths) is not tuple:
            raise SchemaError("runtime_list_paths must be a tuple")
        for path in (
            *self.runtime_read_paths, *self.runtime_execute_paths, *self.runtime_list_paths
        ):
            if type(path) is not type(Path()) or not path.is_absolute():
                raise SchemaError("runtime path must be an exact absolute Path")
        for label, paths in (
            ("runtime_read_paths", self.runtime_read_paths),
            ("runtime_execute_paths", self.runtime_execute_paths),
            ("runtime_list_paths", self.runtime_list_paths),
        ):
            canonical = tuple(sorted(set(paths), key=lambda item: item.as_posix()))
            if paths != canonical:
                raise SchemaError(f"{label} must be path-sorted and unique")


@dataclass(frozen=True, slots=True)
class ExecutorCriticalFileV2:
    """One exact regular file that may affect a selected executor run."""

    path: Path
    digest: str
    executable: bool
    execute_permitted: bool

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()) or not self.path.is_absolute():
            raise SchemaError("critical executor file path must be absolute")
        validate_digest(self.digest)
        if type(self.executable) is not bool:
            raise SchemaError("critical executor executable flag must be exact")
        if type(self.execute_permitted) is not bool:
            raise SchemaError("critical executor execute-permitted flag must be exact")
        if self.execute_permitted and not self.executable:
            raise SchemaError("execute permission requires executable file mode")


@dataclass(frozen=True, slots=True)
class LocalExecutorV2CapabilityReport:
    """Host facts needed before this experimental backend can attempt a run.

    ``enforceable`` does not mean production-qualified or authority-bearing.
    ``capability_sets_empty`` covers CapInh, CapPrm, CapEff, and CapAmb.  The
    capability bounding set is not an active set, and no-new-privileges blocks
    acquiring file capabilities after launch.  The qemu-user field is a
    bounded negative heuristic, not proof of native hardware or host identity.
    """

    required_machine: ClassVar[str] = "x86_64"

    machine: str
    kernel_release: str
    landlock_abi: int
    libseccomp_argument_filtering: bool
    seccomp_filter_probe_passed: bool
    descriptor_execve: bool
    known_qemu_user_indicators_absent: bool
    stable_unprivileged_identity: bool
    capability_sets_empty: bool

    @property
    def enforceable(self) -> bool:
        return (
            self.machine == self.required_machine
            and self.landlock_abi >= LANDLOCK_V2_MINIMUM_ABI
            and self.libseccomp_argument_filtering
            and self.seccomp_filter_probe_passed
            and self.descriptor_execve
            and self.known_qemu_user_indicators_absent
            and self.stable_unprivileged_identity
            and self.capability_sets_empty
        )


@dataclass(frozen=True, slots=True)
class LocalExecutorV2Arm64CapabilityReport(LocalExecutorV2CapabilityReport):
    """Host facts for the distinct native Linux ARM64 V2 boundary."""

    required_machine: ClassVar[str] = "aarch64"


@dataclass(frozen=True, slots=True)
class _PathIdentity:
    path: Path
    device: int
    inode: int
    mode: int
    uid: int
    gid: int

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "uid": self.uid,
            "gid": self.gid,
        }


@dataclass(frozen=True, slots=True)
class _FileIdentity:
    path: Path
    digest: str
    device: int
    inode: int
    mode: int
    size: int
    uid: int
    gid: int
    nlink: int
    mtime_ns: int
    ctime_ns: int

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "digest": self.digest,
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "size": self.size,
            "uid": self.uid,
            "gid": self.gid,
            "nlink": self.nlink,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
        }


def _stream_file_identity(path: Path, *, label: str) -> _FileIdentity:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise IsolationError(f"{label} cannot be opened safely") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise IsolationError(f"{label} is not a regular file")
        if before.st_size > _MAX_IDENTITY_FILE_BYTES:
            raise IsolationError(f"{label} exceeds its identity byte cap")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_IDENTITY_FILE_BYTES:
                raise IsolationError(f"{label} exceeds its identity byte cap")
            digest.update(chunk)
        after = os.fstat(descriptor)
        stable = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_gid",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, item) != getattr(after, item) for item in stable):
            raise IsolationError(f"{label} changed while being hashed")
        return _FileIdentity(
            path=path,
            digest=f"sha256:{digest.hexdigest()}",
            device=after.st_dev,
            inode=after.st_ino,
            mode=after.st_mode,
            size=after.st_size,
            uid=after.st_uid,
            gid=after.st_gid,
            nlink=after.st_nlink,
            mtime_ns=after.st_mtime_ns,
            ctime_ns=after.st_ctime_ns,
        )
    finally:
        os.close(descriptor)


def _require_native_elf(
    identity: _FileIdentity,
    *,
    label: str,
    elf_machine: int,
    machine_label: str,
) -> None:
    if identity.mode & 0o111 == 0:
        raise IsolationError(f"{label} is not executable")
    try:
        with identity.path.open("rb") as stream:
            header = stream.read(20)
    except OSError as exc:
        raise IsolationError(f"{label} ELF header cannot be read") from exc
    if (
        len(header) < 20
        or header[:4] != b"\x7fELF"
        or header[4] != 2
        or header[5] != 1
        or int.from_bytes(header[18:20], "little") != elf_machine
    ):
        raise IsolationError(
            f"{label} must be a native little-endian {machine_label} ELF file"
        )


def _require_native_x86_64_elf(identity: _FileIdentity, *, label: str) -> None:
    _require_native_elf(
        identity,
        label=label,
        elf_machine=62,
        machine_label="x86_64",
    )


def _require_native_aarch64_elf(identity: _FileIdentity, *, label: str) -> None:
    _require_native_elf(
        identity,
        label=label,
        elf_machine=183,
        machine_label="aarch64",
    )


def _isolated_shebang_interpreter_path(
    identity: _FileIdentity,
    *,
    label: str,
) -> Path | None:
    """Return the interpreter for the one accepted executable-script form.

    ``None`` means the selected bytes begin with the ELF magic and are handled
    by the existing native-executable path.  Every other nonconforming format
    fails closed.  This one-argument shebang is intentionally narrower than
    general kernel ``binfmt_script`` parsing: it permits no ``env`` lookup,
    relative path, optional-argument variation, whitespace ambiguity, or
    symlink resolution outside the constructor-bound identities.
    """

    if identity.mode & 0o111 == 0:
        raise IsolationError(f"{label} is not executable")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(identity.path, flags)
    except OSError as exc:
        raise IsolationError(f"{label} cannot be opened for format inspection") from exc
    try:
        before = os.fstat(descriptor)
        if (
            before.st_dev != identity.device
            or before.st_ino != identity.inode
            or before.st_mode != identity.mode
            or before.st_size != identity.size
            or before.st_uid != identity.uid
            or before.st_gid != identity.gid
            or before.st_nlink != identity.nlink
            or before.st_mtime_ns != identity.mtime_ns
            or before.st_ctime_ns != identity.ctime_ns
        ):
            raise IsolationError(f"{label} changed before format inspection")
        prefix = os.pread(descriptor, _MAX_ISOLATED_SHEBANG_BYTES + 1, 0)
        if prefix.startswith(b"#!"):
            # Script execution resolves the command path after isolation, so
            # repeat its complete digest check at format admission.  Native ELF
            # remains fd-executed and was already streamed into ``identity``.
            digest = hashlib.sha256()
            offset = 0
            while offset < before.st_size:
                chunk = os.pread(
                    descriptor,
                    min(1024 * 1024, before.st_size - offset),
                    offset,
                )
                if not chunk:
                    raise IsolationError(f"{label} ended during format inspection")
                digest.update(chunk)
                offset += len(chunk)
            if f"sha256:{digest.hexdigest()}" != identity.digest:
                raise IsolationError(
                    f"{label} digest changed before format inspection"
                )
        after = os.fstat(descriptor)
        stable = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_size",
            "st_uid",
            "st_gid",
            "st_nlink",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, field) != getattr(after, field) for field in stable):
            raise IsolationError(f"{label} changed during format inspection")
    finally:
        os.close(descriptor)

    if prefix.startswith(b"\x7fELF"):
        return None
    if not prefix.startswith(b"#!"):
        raise IsolationError(
            f"{label} must be a native ELF file or an exact isolated shebang script"
        )
    try:
        resolved_script = identity.path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IsolationError(f"{label} script path is unavailable") from exc
    if identity.path != resolved_script or identity.path.is_symlink():
        raise IsolationError(f"{label} script path is not canonical")
    newline = prefix.find(b"\n")
    if newline < 0 or newline >= _MAX_ISOLATED_SHEBANG_BYTES:
        raise IsolationError(f"{label} isolated shebang is missing or too long")
    shebang = prefix[:newline]
    if not shebang.endswith(b" -I"):
        raise IsolationError(
            f"{label} isolated shebang must have exactly the -I argument"
        )
    raw_interpreter = shebang[2:-3]
    if (
        not raw_interpreter
        or b"\x00" in raw_interpreter
        or any(character in b" \t\r\v\f" for character in raw_interpreter)
    ):
        raise IsolationError(f"{label} isolated shebang interpreter is malformed")
    try:
        decoded = raw_interpreter.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise IsolationError(
            f"{label} isolated shebang interpreter is not UTF-8"
        ) from exc
    parsed = PurePosixPath(decoded)
    if (
        not parsed.is_absolute()
        or parsed.as_posix() != decoded
        or any(component in {"", ".", ".."} for component in parsed.parts[1:])
    ):
        raise IsolationError(
            f"{label} isolated shebang interpreter path is not canonical"
        )
    candidate = Path(decoded)
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IsolationError(
            f"{label} isolated shebang interpreter is unavailable"
        ) from exc
    if candidate != resolved or candidate.is_symlink():
        raise IsolationError(
            f"{label} isolated shebang interpreter path is not canonical"
        )
    return candidate


def _require_nonwritable_script_runtime(
    identity: _FileIdentity,
    *,
    label: str,
) -> None:
    """Require the narrow script runtime chain to be immutable to this user.

    Script execution must resolve its path after Landlock is installed because
    descriptor ``execve`` cannot launch a CLOEXEC shebang safely.  Landlock
    rejects path replacement, while these mode and effective-access checks
    reject the ordinary same-inode mutation channels for the script,
    interpreter, and loader.  Stronger deployment custody remains separately
    attested by the production environment profile.
    """

    if identity.mode & 0o022:
        raise IsolationError(f"{label} is group/world writable")
    if identity.uid == os.geteuid() and identity.mode & 0o200:
        raise IsolationError(f"{label} is writable by the executor identity")
    if os.access(identity.path, os.W_OK):
        raise IsolationError(f"{label} is writable through mode bits or an ACL")


def _elf_interpreter_path(identity: _FileIdentity, *, label: str) -> Path | None:
    """Return one exact ELF64 ``PT_INTERP`` target, if present.

    The executor already requires native 64-bit little-endian ELF.  Parsing
    the bounded program-header table here lets the launcher grant execute
    access to the dynamic loader's exact inode without granting it to a whole
    runtime directory.  The kernel still resolves the embedded path at exec;
    a path swap to another inode is consequently denied by Landlock.
    """

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(identity.path, flags)
    except OSError as exc:
        raise IsolationError(f"{label} cannot be opened for ELF inspection") from exc
    try:
        before = os.fstat(descriptor)
        if (
            before.st_dev != identity.device
            or before.st_ino != identity.inode
            or before.st_mode != identity.mode
            or before.st_size != identity.size
        ):
            raise IsolationError(f"{label} changed before ELF inspection")
        header = os.pread(descriptor, 64, 0)
        if (
            len(header) != 64
            or header[:4] != b"\x7fELF"
            or header[4] != 2
            or header[5] != 1
        ):
            raise IsolationError(f"{label} is not a supported ELF64 executable")
        program_offset = int.from_bytes(header[32:40], "little")
        program_entry_size = int.from_bytes(header[54:56], "little")
        program_count = int.from_bytes(header[56:58], "little")
        if program_count == 0:
            return None
        if (
            program_entry_size < 56
            or program_count > 1024
            or program_offset > before.st_size
            or program_entry_size * program_count > before.st_size - program_offset
        ):
            raise IsolationError(f"{label} has an invalid ELF program-header table")
        interpreters: list[Path] = []
        for index in range(program_count):
            offset = program_offset + index * program_entry_size
            program = os.pread(descriptor, 56, offset)
            if len(program) != 56:
                raise IsolationError(f"{label} ELF program header was truncated")
            if int.from_bytes(program[0:4], "little") != 3:  # PT_INTERP
                continue
            payload_offset = int.from_bytes(program[8:16], "little")
            payload_size = int.from_bytes(program[32:40], "little")
            if (
                payload_size < 2
                or payload_size > 4096
                or payload_offset > before.st_size
                or payload_size > before.st_size - payload_offset
            ):
                raise IsolationError(f"{label} has an invalid ELF interpreter entry")
            payload = os.pread(descriptor, payload_size, payload_offset)
            if (
                len(payload) != payload_size
                or not payload.endswith(b"\x00")
                or b"\x00" in payload[:-1]
            ):
                raise IsolationError(f"{label} has a malformed ELF interpreter path")
            try:
                raw_path = os.fsdecode(payload[:-1])
            except UnicodeError as exc:
                raise IsolationError(
                    f"{label} ELF interpreter path is not decodable"
                ) from exc
            candidate = Path(raw_path)
            if not candidate.is_absolute():
                raise IsolationError(f"{label} ELF interpreter path is not absolute")
            try:
                resolved = candidate.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise IsolationError(f"{label} ELF interpreter is unavailable") from exc
            interpreters.append(resolved)
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, field) != getattr(after, field) for field in stable):
            raise IsolationError(f"{label} changed during ELF inspection")
        if len(interpreters) > 1:
            raise IsolationError(f"{label} declares multiple ELF interpreters")
        return None if not interpreters else interpreters[0]
    finally:
        os.close(descriptor)


def native_elf_interpreter_v2(path: Path) -> Path | None:
    """Resolve the exact dynamic loader required by one supported ELF file."""

    if type(path) is not type(Path()) or not path.is_absolute():
        raise SchemaError("ELF interpreter lookup requires an exact absolute Path")
    identity = _stream_file_identity(path, label="ELF interpreter source")
    return _elf_interpreter_path(identity, label="ELF interpreter source")


def _path_identity(path: Path, *, label: str, directory: bool | None = None) -> _PathIdentity:
    if type(path) is not type(Path()) or not path.is_absolute():
        raise SchemaError(f"{label} must be an exact absolute Path")
    if path.is_symlink():
        raise IsolationError(f"{label} must not be a symbolic link")
    try:
        resolved = path.resolve(strict=True)
        metadata = resolved.stat(follow_symlinks=False)
    except (OSError, RuntimeError) as exc:
        raise IsolationError(f"{label} does not resolve") from exc
    if directory is True and not stat.S_ISDIR(metadata.st_mode):
        raise IsolationError(f"{label} must be a directory")
    if directory is False and not stat.S_ISREG(metadata.st_mode):
        raise IsolationError(f"{label} must be a regular file")
    return _PathIdentity(
        resolved,
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _configured_read_file_identity(path: Path, *, label: str) -> _FileIdentity:
    """Capture one exact regular read grant and reject path substitutions."""

    path_identity = _path_identity(path, label=label, directory=False)
    file_identity = _stream_file_identity(path_identity.path, label=label)
    if (
        file_identity.device != path_identity.device
        or file_identity.inode != path_identity.inode
        or file_identity.mode != path_identity.mode
    ):
        raise IsolationError(f"{label} changed while its identity was captured")
    return file_identity


def _recheck_path_identity(identity: _PathIdentity, *, label: str) -> None:
    observed = _path_identity(
        identity.path,
        label=label,
        directory=stat.S_ISDIR(identity.mode),
    )
    if observed != identity:
        raise IsolationError(f"{label} identity drifted")


def _landlock_abi(required_machine: str = "x86_64") -> int:
    if (
        not sys.platform.startswith("linux")
        or os.uname().machine != required_machine
    ):
        return 0
    libc = ctypes.CDLL(None, use_errno=True)
    result = int(
        libc.syscall(
            _LANDLOCK_CREATE_RULESET,
            ctypes.c_void_p(),
            ctypes.c_size_t(0),
            ctypes.c_uint(_LANDLOCK_CREATE_RULESET_VERSION),
        )
    )
    if result >= 0:
        return result
    error = ctypes.get_errno()
    if error in {errno.ENOSYS, errno.EOPNOTSUPP, errno.EINVAL}:
        return 0
    raise IsolationError(f"cannot query Landlock ABI: {os.strerror(error)}")


def _libseccomp_argument_filtering(required_machine: str = "x86_64") -> bool:
    if (
        not sys.platform.startswith("linux")
        or os.uname().machine != required_machine
    ):
        return False
    try:
        library = ctypes.CDLL("libseccomp.so.2", use_errno=True)
        getattr(library, "seccomp_rule_add_array")
        if required_machine == "x86_64":
            getattr(library, "seccomp_arch_resolve_name")
            getattr(library, "seccomp_arch_add")
        resolver = library.seccomp_syscall_resolve_name
        resolver.argtypes = [ctypes.c_char_p]
        resolver.restype = ctypes.c_int
    except (OSError, AttributeError):
        return False
    required = (
        *_worker_denied_syscalls(required_machine),
        "clone",
        "clone3",
        "fcntl",
        "prctl",
    )
    return all(resolver(name.encode("ascii")) >= 0 for name in required)


def _unprivileged_process_state() -> tuple[bool, bool]:
    if not sys.platform.startswith("linux"):
        return False, False
    user_ids = os.getresuid()
    group_ids = os.getresgid()
    stable_unprivileged_identity = (
        len(set(user_ids)) == 1
        and user_ids[0] != 0
        and len(set(group_ids)) == 1
        and group_ids[0] != 0
    )
    required = {"CapInh", "CapPrm", "CapEff", "CapAmb"}
    observed: dict[str, int] = {}
    try:
        with Path("/proc/self/status").open("r", encoding="ascii") as status:
            for line in status:
                name, separator, raw_value = line.partition(":")
                if separator and name in required:
                    observed[name] = int(raw_value.strip(), 16)
    except (OSError, UnicodeError, ValueError):
        return stable_unprivileged_identity, False
    capabilities_empty = set(observed) == required and not any(observed.values())
    return stable_unprivileged_identity, capabilities_empty


def _bounded_proc_text(path: Path) -> str | None:
    try:
        with path.open("rb") as stream:
            payload = stream.read(_PROC_PROBE_LIMIT_BYTES + 1)
    except OSError:
        return None
    if len(payload) > _PROC_PROBE_LIMIT_BYTES:
        return None
    return payload.decode("utf-8", errors="replace")


def _known_qemu_user_indicators_absent(
    *,
    required_machine: str = "x86_64",
    proc_root: Path = Path("/proc"),
    environment: Mapping[str, str] | None = None,
) -> bool:
    """Reject known qemu-user shapes without claiming host attestation."""

    if (
        not sys.platform.startswith("linux")
        or os.uname().machine != required_machine
        or required_machine not in _QEMU_USER_MAP_MARKERS
    ):
        return False
    selected_environment = os.environ if environment is None else environment
    if any(selected_environment.get(name) for name in _QEMU_USER_ENVIRONMENT_KEYS):
        return False
    maps = _bounded_proc_text(proc_root / "self" / "maps")
    cpuinfo = _bounded_proc_text(proc_root / "cpuinfo")
    if maps is None or cpuinfo is None:
        return False
    lowered_maps = maps.lower()
    if any(
        marker in lowered_maps
        for marker in _QEMU_USER_MAP_MARKERS[required_machine]
    ):
        return False
    lowered_cpuinfo = cpuinfo.lower()
    x86_cpu_shape = "vendor_id" in lowered_cpuinfo and "flags" in lowered_cpuinfo
    arm_cpu_shape = (
        "cpu architecture" in lowered_cpuinfo
        or "aarch64" in lowered_cpuinfo
        or "features\t" in lowered_cpuinfo
    )
    if required_machine == "x86_64":
        return x86_cpu_shape and not arm_cpu_shape
    return (
        "processor" in lowered_cpuinfo
        and "features" in lowered_cpuinfo
        and arm_cpu_shape
        and not x86_cpu_shape
    )


def _reserve_descriptor_closure_sentinel(minimum_descriptor: int) -> int:
    """Return one harmless FIFO descriptor at or above ``minimum_descriptor``.

    ``F_DUPFD_CLOEXEC`` chooses an unused descriptor without replacing an
    ambient coordinator descriptor.  The caller passes the returned descriptor
    explicitly to the launcher, which binds its exact number into the canonical
    launch configuration and later closes its parent copy after ``Popen``.
    """

    if type(minimum_descriptor) is not int or minimum_descriptor < 3:
        raise IsolationError("descriptor-closure sentinel minimum is invalid")
    if not hasattr(os, "pipe2") or not hasattr(fcntl, "F_DUPFD_CLOEXEC"):
        raise IsolationError(
            "atomic descriptor-closure sentinel allocation is unavailable"
        )

    read_descriptor = write_descriptor = -1
    sentinel_descriptor = -1
    try:
        read_descriptor, write_descriptor = os.pipe2(os.O_CLOEXEC)
        sentinel_descriptor = int(
            fcntl.fcntl(
                read_descriptor,
                fcntl.F_DUPFD_CLOEXEC,
                minimum_descriptor,
            )
        )
        if sentinel_descriptor < minimum_descriptor:
            os.close(sentinel_descriptor)
            sentinel_descriptor = -1
            raise IsolationError(
                "descriptor-closure sentinel was allocated below its minimum"
            )
        return sentinel_descriptor
    except (OSError, OverflowError, ValueError) as exc:
        if sentinel_descriptor >= 0:
            try:
                os.close(sentinel_descriptor)
            except OSError:
                pass
        raise IsolationError(
            "cannot allocate descriptor-closure sentinel without replacement"
        ) from exc
    finally:
        for descriptor in (read_descriptor, write_descriptor):
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


@lru_cache(maxsize=2)
def _seccomp_filter_probe(required_machine: str = "x86_64") -> bool:
    if (
        not sys.platform.startswith("linux")
        or os.uname().machine != required_machine
    ):
        return False
    if not _libseccomp_argument_filtering(required_machine):
        return False
    try:
        result = subprocess.run(
            [
                str(Path(sys.executable).resolve(strict=True)),
                "-I",
                "-S",
                "-B",
                str(_WORKER),
                "--probe-seccomp",
            ],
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
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


class LocalExecutorV2:
    """Native x86_64 experimental successor to the locked ``LocalExecutor``."""

    interface_version = "core.executor/2"
    isolation_backend = "linux-landlock6-seccomp-rlimit/2"
    landlock_minimum_abi = LANDLOCK_V2_MINIMUM_ABI
    landlock_handled_access_fs = LANDLOCK_V2_HANDLED_ACCESS_FS
    landlock_handled_access_net = LANDLOCK_V2_HANDLED_ACCESS_NET
    landlock_scoped = LANDLOCK_V2_SCOPED
    memory_semantics = "rlimit-as-virtual-address-space/1"
    descriptor_closure = LINUX_V2_DESCRIPTOR_CLOSURE
    native_machine = "x86_64"
    implementation_profile = "proofgraph.linux-executor-v2-implementation/1"
    configuration_profile = "proofgraph.linux-executor-v2-configuration/3"
    capability_report_type = LocalExecutorV2CapabilityReport
    authority_eligible = False
    qualification_gaps = (
        "rlimit-as-is-virtual-address-space-not-rss-or-cgroup-job-memory",
        "no-pid-ipc-user-or-network-namespace-boundary",
        "no-hardware-or-emulation-attestation",
        "python-stdlib-and-dynamic-library-closures-are-not-byte-pinned",
        "request-read-paths-require-a-trusted-caller-and-staging-policy",
        "aggregate-output-cap-is-post-execution-acceptance-not-a-disk-quota",
        "no-job-scoped-aggregate-thread-task-limit",
        "seccomp-is-default-allow-and-requires-versioned-syscall-surface-audit",
        "read-tree-scan-requires-immutable-staging-to-close-toctou",
        "same-inode-executable-mutation-requires-immutable-staging",
        "no-immutable-host-kernel-boot-or-toolchain-attestation",
        "low-level-executor-alone-has-no-certification-or-authority",
    )

    def __init__(
        self,
        *,
        executable_bindings: Mapping[str, ExecutableBindingV2],
        system_read_paths: tuple[Path, ...],
        execution_roots: tuple[Path, ...],
        policy: LocalExecutorV2Policy | None = None,
    ) -> None:
        self.policy = LocalExecutorV2Policy() if policy is None else policy
        if type(self.policy) is not LocalExecutorV2Policy:
            raise SchemaError("policy must be an exact LocalExecutorV2Policy")
        if type(system_read_paths) is not tuple:
            raise SchemaError("system_read_paths must be a tuple")
        if any(
            type(path) is not type(Path()) or not path.is_absolute()
            for path in system_read_paths
        ):
            raise SchemaError("system_read_paths must contain exact absolute Paths")
        for path in system_read_paths:
            if path in _FORBIDDEN_READ_ROOTS:
                raise IsolationError(f"refusing broad system read root: {path}")
        if type(execution_roots) is not tuple or not execution_roots:
            raise SchemaError("execution_roots must be a non-empty tuple")
        if not isinstance(executable_bindings, Mapping) or not executable_bindings:
            raise SchemaError("executable_bindings must be a non-empty mapping")
        if (
            len(system_read_paths) > _MAX_CONFIGURED_LANDLOCK_RULES
            or len(execution_roots) > 64
        ):
            raise SchemaError("configured path collections exceed their count caps")
        if len(executable_bindings) > 256:
            raise SchemaError("executable bindings exceed their count cap")

        if system_read_paths != tuple(
            sorted(set(system_read_paths), key=lambda item: item.as_posix())
        ):
            raise SchemaError("system_read_paths must be path-sorted and unique")
        self._system_read_paths = tuple(
            _configured_read_file_identity(path, label="system read file")
            for path in system_read_paths
        )
        self._execution_roots = tuple(
            _path_identity(path, label="execution root", directory=True)
            for path in execution_roots
        )
        for identity in self._execution_roots:
            if identity.path in _FORBIDDEN_EXECUTION_ROOTS:
                raise IsolationError(f"refusing broad execution root: {identity.path}")
            metadata = identity.path.stat(follow_symlinks=False)
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
                raise IsolationError(
                    "execution root must be current-user-owned and not shared-writable"
                )
        for identity in self._system_read_paths:
            if any(
                identity.path == execution.path
                or identity.path in execution.path.parents
                or execution.path in identity.path.parents
                for execution in self._execution_roots
            ):
                raise IsolationError("system read path overlaps an execution root")

        bindings: dict[
            str,
            tuple[
                ExecutableBindingV2,
                _FileIdentity,
                tuple[_FileIdentity, ...],
                tuple[_FileIdentity, ...],
            ],
        ] = {}
        runtime_lists: dict[str, tuple[_PathIdentity, ...]] = {}
        for alias, binding in executable_bindings.items():
            if type(alias) is not str or _SAFE_ALIAS.fullmatch(alias) is None or "/" in alias:
                raise SchemaError(f"unsafe executable alias: {alias!r}")
            if type(binding) is not ExecutableBindingV2:
                raise SchemaError("executable binding must have the exact V2 type")
            if (
                len(binding.runtime_read_paths) > _MAX_CONFIGURED_LANDLOCK_RULES
                or len(binding.runtime_list_paths) > _MAX_CONFIGURED_LANDLOCK_RULES
                or len(binding.runtime_execute_paths) > 8
            ):
                raise SchemaError("runtime paths exceed their count cap")
            identity = _stream_file_identity(binding.path, label=f"executable {alias!r}")
            if identity.digest != binding.digest:
                raise IsolationError(f"executable {alias!r} differs from its digest binding")
            script_interpreter = _isolated_shebang_interpreter_path(
                identity,
                label=f"executable {alias!r}",
            )
            interpreter_identity: _FileIdentity | None = None
            if script_interpreter is None:
                self._require_native_executable(
                    identity,
                    label=f"executable {alias!r}",
                )
                expected_loader = _elf_interpreter_path(
                    identity,
                    label=f"executable {alias!r}",
                )
                expected_execute_paths = (
                    () if expected_loader is None else (expected_loader,)
                )
            else:
                _require_nonwritable_script_runtime(
                    identity,
                    label=f"isolated script {alias!r}",
                )
                interpreter_identity = _stream_file_identity(
                    script_interpreter,
                    label=f"isolated shebang interpreter for {alias!r}",
                )
                _require_nonwritable_script_runtime(
                    interpreter_identity,
                    label=f"isolated shebang interpreter for {alias!r}",
                )
                self._require_native_executable(
                    interpreter_identity,
                    label=f"isolated shebang interpreter for {alias!r}",
                )
                interpreter_loader = _elf_interpreter_path(
                    interpreter_identity,
                    label=f"isolated shebang interpreter for {alias!r}",
                )
                expected_execute_paths = tuple(
                    sorted(
                        {
                            script_interpreter,
                            *(
                                ()
                                if interpreter_loader is None
                                else (interpreter_loader,)
                            ),
                        },
                        key=lambda path: path.as_posix(),
                    )
                )
            runtime_paths = tuple(
                _configured_read_file_identity(
                    path,
                    label=f"runtime read file for {alias!r}",
                )
                for path in binding.runtime_read_paths
            )
            runtime_executables = tuple(
                _stream_file_identity(
                    path,
                    label=f"runtime executable for {alias!r}",
                )
                for path in binding.runtime_execute_paths
            )
            runtime_lists[alias] = tuple(
                _path_identity(path, label="runtime listing directory", directory=True)
                for path in binding.runtime_list_paths
            )
            for directory in runtime_lists[alias]:
                if not any(
                    directory.path in read.path.parents
                    for read in (*self._system_read_paths, *runtime_paths)
                ):
                    raise IsolationError(
                        "runtime listing directory must contain a bound read file"
                    )
            observed_execute_paths = tuple(
                item.path for item in runtime_executables
            )
            if observed_execute_paths != expected_execute_paths:
                raise IsolationError(
                    f"runtime execute paths for {alias!r} must name exactly its "
                    "resolved ELF interpreter or isolated shebang interpreter chain"
                )
            if script_interpreter is not None:
                retained_interpreter = next(
                    item
                    for item in runtime_executables
                    if item.path == script_interpreter
                )
                if retained_interpreter != interpreter_identity:
                    raise IsolationError(
                        f"isolated shebang interpreter for {alias!r} drifted "
                        "while its runtime chain was captured"
                    )
            for runtime_executable in runtime_executables:
                self._require_native_executable(
                    runtime_executable,
                    label=f"runtime executable for {alias!r}",
                )
                if script_interpreter is not None:
                    _require_nonwritable_script_runtime(
                        runtime_executable,
                        label=f"isolated script runtime executable for {alias!r}",
                    )
            for runtime in (
                *runtime_paths,
                *runtime_executables,
                *runtime_lists[alias],
            ):
                if runtime.path in _FORBIDDEN_READ_ROOTS:
                    raise IsolationError(
                        f"refusing broad runtime read root: {runtime.path}"
                    )
                if any(
                    runtime.path == execution.path
                    or runtime.path in execution.path.parents
                    or execution.path in runtime.path.parents
                    for execution in self._execution_roots
                ):
                    raise IsolationError("runtime read path overlaps an execution root")
            executable_paths = {
                identity.path,
                *(item.path for item in runtime_executables),
            }
            readable_paths = {
                *(item.path for item in self._system_read_paths),
                *(item.path for item in runtime_paths),
            }
            if executable_paths & readable_paths:
                raise IsolationError(
                    "read-only and executable runtime path classes must be disjoint"
                )
            bindings[alias] = (
                binding,
                identity,
                runtime_paths,
                runtime_executables,
            )
        configured_rule_paths = {
            identity.path for identity in self._system_read_paths
        }
        for _binding, _identity, runtime_paths, runtime_executables in bindings.values():
            configured_rule_paths.update(item.path for item in runtime_paths)
            configured_rule_paths.update(item.path for item in runtime_executables)
        for directories in runtime_lists.values():
            configured_rule_paths.update(item.path for item in directories)
        if len(configured_rule_paths) > _MAX_CONFIGURED_LANDLOCK_RULES:
            raise SchemaError("configured Landlock paths exceed their aggregate cap")
        self._bindings = bindings
        self._runtime_list_paths = runtime_lists

        self._worker_identity = _stream_file_identity(_WORKER, label="V2 worker")
        self._python_identity = _stream_file_identity(
            Path(sys.executable).resolve(strict=True), label="launcher Python"
        )
        for alias in self._bindings:
            if len(self.critical_file_inventory(alias)) > _MAX_CONFIGURED_LANDLOCK_RULES:
                raise SchemaError(
                    "executor critical-file inventory exceeds the manifest cap"
                )
        self._configuration_digest = self._compute_configuration_digest()

    @classmethod
    def _require_native_executable(
        cls, identity: _FileIdentity, *, label: str
    ) -> None:
        _require_native_x86_64_elf(identity, label=label)

    @classmethod
    def implementation_digest(cls) -> str:
        """Identify the exact repository source closure for this backend.

        Host kernel, Python-stdlib, dynamic-loader, and libseccomp bytes are
        deliberately outside this digest and remain qualification inputs.
        """

        module_root = Path(__file__).resolve().parent
        source_digests = {
            name: sha256_digest((module_root / name).read_bytes())
            for name in (
                "executor_v2.py",
                "_executor_v2_worker.py",
                "canonical.py",
                "errors.py",
                "interfaces.py",
            )
        }
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "profile": cls.implementation_profile,
                    "interface_version": cls.interface_version,
                    "isolation_backend": cls.isolation_backend,
                    "memory_semantics": cls.memory_semantics,
                    "descriptor_closure": cls.descriptor_closure,
                    "source_digests": source_digests,
                }
            )
        )

    @classmethod
    def capability_report(cls) -> LocalExecutorV2CapabilityReport:
        if sys.platform.startswith("linux"):
            identity = os.uname()
            machine = identity.machine
            release = identity.release
        else:
            machine = os.uname().machine
            release = os.uname().release
        stable_identity, capability_sets_empty = _unprivileged_process_state()
        return cls.capability_report_type(
            machine=machine,
            kernel_release=release,
            landlock_abi=_landlock_abi(cls.native_machine),
            libseccomp_argument_filtering=_libseccomp_argument_filtering(
                cls.native_machine
            ),
            seccomp_filter_probe_passed=_seccomp_filter_probe(cls.native_machine),
            descriptor_execve=os.execve in os.supports_fd,
            known_qemu_user_indicators_absent=(
                _known_qemu_user_indicators_absent(
                    required_machine=cls.native_machine
                )
            ),
            stable_unprivileged_identity=stable_identity,
            capability_sets_empty=capability_sets_empty,
        )

    @property
    def configuration_digest(self) -> str:
        return self._configuration_digest

    @property
    def execution_roots(self) -> tuple[Path, ...]:
        """Return the exact constructor-bound coordinator staging roots."""

        return tuple(identity.path for identity in self._execution_roots)

    def executable_binding(self, alias: str) -> ExecutableBindingV2:
        """Return the immutable public command binding for ``alias``."""

        if type(alias) is not str or alias not in self._bindings:
            raise IsolationError("executable alias is not configured")
        return self._bindings[alias][0]

    def critical_file_inventory(self, alias: str) -> tuple[ExecutorCriticalFileV2, ...]:
        """Return the exact regular-file closure exposed to one command.

        The coordinator uses this public, immutable view to require manifest
        coverage instead of depending on the executor's private tuple layout.
        Directory metadata and request-owned staged input are intentionally not
        part of this inventory.
        """

        if type(alias) is not str or alias not in self._bindings:
            raise IsolationError("critical-file inventory alias is not configured")
        (
            _binding,
            command,
            runtime_reads,
            runtime_executables,
        ) = self._bindings[alias]
        sources = (
            *((identity, False) for identity in self._system_read_paths),
            *((identity, False) for identity in runtime_reads),
            (self._worker_identity, False),
            (self._python_identity, True),
            (command, True),
            *((identity, True) for identity in runtime_executables),
        )
        by_path: dict[Path, ExecutorCriticalFileV2] = {}
        for identity, execute_permitted in sources:
            candidate = ExecutorCriticalFileV2(
                path=identity.path,
                digest=identity.digest,
                executable=bool(identity.mode & 0o111),
                execute_permitted=execute_permitted,
            )
            previous = by_path.get(candidate.path)
            if previous is None:
                by_path[candidate.path] = candidate
                continue
            if (
                previous.digest != candidate.digest
                or previous.executable != candidate.executable
            ):
                raise IsolationError("critical executor file identities conflict")
            if candidate.execute_permitted and not previous.execute_permitted:
                by_path[candidate.path] = ExecutorCriticalFileV2(
                    path=previous.path,
                    digest=previous.digest,
                    executable=previous.executable,
                    execute_permitted=True,
                )
        return tuple(
            by_path[path]
            for path in sorted(by_path, key=lambda item: item.as_posix())
        )

    def _configuration_identity_object(self) -> dict[str, object]:
        """Return the complete deployment-specific constructor identity.

        The object is internal while the executor is being constructed.  The
        public ``configuration_bytes`` view below rechecks all bound paths
        before exposing its canonical immutable representation to candidate
        review/persistence code.
        """

        bindings = {
            alias: {
                "declared_digest": binding.digest,
                "executable": identity.identity_object(),
                "runtime_read_paths": [path.identity_object() for path in runtime],
                "runtime_list_paths": [
                    path.identity_object() for path in self._runtime_list_paths[alias]
                ],
                "runtime_execute_paths": [
                    path.identity_object() for path in runtime_executables
                ],
            }
            for alias, (
                binding,
                identity,
                runtime,
                runtime_executables,
            ) in sorted(self._bindings.items())
        }
        return {
            "schema_version": 1,
            "profile": self.configuration_profile,
            "architecture": self.native_machine,
            "implementation_digest": self.implementation_digest(),
            "interface_version": self.interface_version,
            "isolation_backend": self.isolation_backend,
            "memory_semantics": self.memory_semantics,
            "policy": self.policy.as_identity_object(),
            "policy_digest": self.policy.digest,
            "launcher_python": self._python_identity.identity_object(),
            "worker": self._worker_identity.identity_object(),
            "system_read_paths": [
                path.identity_object() for path in self._system_read_paths
            ],
            "execution_roots": [
                path.identity_object() for path in self._execution_roots
            ],
            "executable_bindings": bindings,
        }

    def _compute_configuration_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self._configuration_identity_object()))

    @property
    def configuration_bytes(self) -> bytes:
        """Return an exact reviewable/reconstructible configuration snapshot.

        This is authority-inert data.  Every bound file/directory is rechecked
        before serialization, and the returned bytes must hash to the same
        constructor-time ``configuration_digest`` used by execution receipts.
        """

        self._require_sealed_configuration()
        payload = canonical_json_bytes(self._configuration_identity_object())
        if sha256_digest(payload) != self._configuration_digest:
            raise IsolationError("V2 executor configuration bytes drifted")
        return payload

    def _require_sealed_configuration(self) -> None:
        for identity in self._system_read_paths:
            observed_read = _configured_read_file_identity(
                identity.path,
                label="configured V2 read file",
            )
            if observed_read != identity:
                raise IsolationError("configured V2 read file identity drifted")
        for identity in self._execution_roots:
            _recheck_path_identity(identity, label="configured V2 execution root")
        observed_worker = _stream_file_identity(_WORKER, label="V2 worker")
        observed_python = _stream_file_identity(
            self._python_identity.path, label="launcher Python"
        )
        if observed_worker != self._worker_identity or observed_python != self._python_identity:
            raise IsolationError("V2 launcher implementation identity drifted")
        for alias, (
            binding,
            expected,
            runtime_paths,
            runtime_executables,
        ) in self._bindings.items():
            observed = _stream_file_identity(binding.path, label=f"executable {alias!r}")
            if observed != expected or observed.digest != binding.digest:
                raise IsolationError(f"executable {alias!r} identity drifted")
            for directory in self._runtime_list_paths[alias]:
                _recheck_path_identity(directory, label="runtime listing directory")
            for runtime in runtime_paths:
                observed_runtime_read = _configured_read_file_identity(
                    runtime.path,
                    label=f"runtime read file for {alias!r}",
                )
                if observed_runtime_read != runtime:
                    raise IsolationError(
                        f"runtime read file for {alias!r} identity drifted"
                    )
            for runtime_executable in runtime_executables:
                observed_runtime = _stream_file_identity(
                    runtime_executable.path,
                    label=f"runtime executable for {alias!r}",
                )
                if observed_runtime != runtime_executable:
                    raise IsolationError(
                        f"runtime executable for {alias!r} identity drifted"
                    )
        if self._compute_configuration_digest() != self._configuration_digest:
            raise IsolationError("V2 executor configuration identity drifted")

    def can_enforce(self, request: ExecutionRequest) -> bool:
        output_fd = -1
        try:
            self._validate_request(request)
            working = _path_identity(
                request.working_directory,
                label="working directory",
                directory=True,
            ).path
            output, output_fd, _metadata = self._prepare_output(
                request.output_directory
            )
            if output == working or output in working.parents:
                raise IsolationError("output directory contains the working directory")
            for path in request.input_paths:
                resolved = _path_identity(path, label="input path").path
                if output == resolved or output in resolved.parents:
                    raise IsolationError("output directory contains a read-only input")
            self._validate_request_read_trees(
                working=working,
                inputs=request.input_paths,
            )
            self._require_sealed_configuration()
            report = self.capability_report()
            if report.enforceable:
                self._require_native_executable(
                    self._python_identity,
                    label="launcher Python",
                )
            return report.enforceable
        except (IsolationError, SchemaError, OSError, ValueError):
            return False
        finally:
            if output_fd >= 0:
                os.close(output_fd)

    def _validate_request(self, request: ExecutionRequest) -> None:
        if type(request) is not ExecutionRequest:
            raise SchemaError("request must be an exact ExecutionRequest")
        if (
            type(request.attempt_id) is not str
            or not request.attempt_id
            or "\x00" in request.attempt_id
        ):
            raise SchemaError("attempt_id must be a nonempty NUL-free string")
        try:
            attempt_id_bytes = request.attempt_id.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SchemaError("attempt_id contains invalid Unicode") from exc
        if len(attempt_id_bytes) > 256:
            raise SchemaError("attempt_id exceeds its byte cap")
        if (
            type(request.network_policy) is not str
            or request.network_policy != "disabled"
        ):
            raise IsolationError("Linux V2 requires disabled networking")
        if type(request.process_limit) is not int or request.process_limit != 1:
            raise IsolationError("Linux V2 requires process_limit=1")
        timeout = request.timeout_seconds
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
            or timeout > self.policy.max_timeout_seconds
        ):
            raise IsolationError("Linux V2 requires a finite bounded timeout")
        memory = request.memory_bytes
        if (
            type(memory) is not int
            or memory < self.policy.min_memory_bytes
            or memory > self.policy.max_memory_bytes
        ):
            raise IsolationError(
                "Linux V2 requires memory_bytes within its RLIMIT_AS policy"
            )
        command = request.command
        if (
            type(command) is not tuple
            or not command
            or len(command) > self.policy.max_command_parts
            or any(type(part) is not str or not part or "\x00" in part for part in command)
        ):
            raise SchemaError("command must be a bounded non-empty tuple of strings")
        if command[0] not in self._bindings:
            raise IsolationError("command alias has no exact V2 executable binding")
        try:
            command_bytes = sum(len(part.encode("utf-8")) for part in command)
        except UnicodeEncodeError as exc:
            raise SchemaError("command contains invalid Unicode") from exc
        if command_bytes > self.policy.max_command_bytes:
            raise SchemaError("command exceeds its byte cap")
        if type(request.input_paths) is not tuple or len(request.input_paths) > self.policy.max_input_paths:
            raise SchemaError("input paths exceed their count cap")
        self._validate_environment(request.environment)

    def _validate_environment(self, raw: Mapping[str, str]) -> dict[str, str]:
        if not isinstance(raw, Mapping) or len(raw) > self.policy.max_environment_keys:
            raise SchemaError("execution environment is not a bounded mapping")
        result: dict[str, str] = {}
        total = 0
        for key, value in raw.items():
            if type(key) is not str or _SAFE_ENVIRONMENT_KEY.fullmatch(key) is None:
                raise SchemaError(f"unsafe environment key: {key!r}")
            if key in _BLOCKED_ENVIRONMENT_KEYS or key in _FIXED_ENVIRONMENT_KEYS:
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

    def _prepare_output(self, raw: Path) -> tuple[Path, int, os.stat_result]:
        identity = _path_identity(raw, label="output directory", directory=True)
        output = identity.path
        if not any(
            root.path != output and root.path in output.parents
            for root in self._execution_roots
        ):
            raise IsolationError("output directory is outside configured execution roots")
        metadata = output.stat(follow_symlinks=False)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
            raise IsolationError(
                "output directory must be current-user-owned and not shared-writable"
            )
        with os.scandir(output) as entries:
            if next(entries, None) is not None:
                raise IsolationError("output directory must start empty")
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(output, flags)
        try:
            observed = os.fstat(descriptor)
            if observed.st_dev != metadata.st_dev or observed.st_ino != metadata.st_ino:
                raise IsolationError("output directory changed while being opened")
        except BaseException:
            os.close(descriptor)
            raise
        return output, descriptor, observed

    def _validate_request_read_trees(
        self,
        *,
        working: Path,
        inputs: tuple[Path, ...],
    ) -> None:
        """Reject special-file IPC and symlinks in request-controlled roots."""

        roots = (working, *inputs)
        entries_seen = 0
        path_bytes = 0
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        for raw_root in roots:
            identity = _path_identity(raw_root, label="request read path")
            if stat.S_ISREG(identity.mode):
                continue
            if not stat.S_ISDIR(identity.mode):
                raise IsolationError("request read path must be regular or a directory")
            root_descriptor = os.open(identity.path, directory_flags)
            frames: list[tuple[int, os.ScandirIterator[str], PurePosixPath]] = []
            try:
                frames.append(
                    (
                        root_descriptor,
                        os.scandir(root_descriptor),
                        PurePosixPath(),
                    )
                )
                root_descriptor = -1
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
                    if entries_seen > self.policy.max_read_tree_entries:
                        raise IsolationError("request read trees exceed their entry cap")
                    relative = relative_root / entry.name
                    path_bytes += len(os.fsencode(relative.as_posix()))
                    if path_bytes > self.policy.max_read_tree_path_bytes:
                        raise IsolationError("request read trees exceed their path-byte cap")
                    if len(relative.parts) > self.policy.max_read_tree_depth:
                        raise IsolationError("request read tree exceeds its depth cap")
                    preliminary = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(preliminary.st_mode):
                        raise IsolationError("request read tree contains a symbolic link")
                    if stat.S_ISREG(preliminary.st_mode):
                        continue
                    if not stat.S_ISDIR(preliminary.st_mode):
                        raise IsolationError(
                            "request read tree contains a special IPC or device entry"
                        )
                    child = os.open(entry.name, directory_flags, dir_fd=descriptor)
                    child_entries: os.ScandirIterator[str] | None = None
                    try:
                        observed = os.fstat(child)
                        if (
                            observed.st_dev != preliminary.st_dev
                            or observed.st_ino != preliminary.st_ino
                        ):
                            raise IsolationError(
                                "request read directory changed during scan"
                            )
                        child_entries = os.scandir(child)
                        frames.append((child, child_entries, relative))
                    except BaseException:
                        if child_entries is not None:
                            child_entries.close()
                        os.close(child)
                        raise
            finally:
                for descriptor, iterator, _relative in reversed(frames):
                    iterator.close()
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
                if root_descriptor >= 0:
                    os.close(root_descriptor)

    @staticmethod
    def _open_rule(path: Path, *, label: str, directory: bool | None = None) -> tuple[Path, int]:
        identity = _path_identity(path, label=label, directory=directory)
        flags = getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(identity.path, flags)
        try:
            observed = os.fstat(descriptor)
            if observed.st_dev != identity.device or observed.st_ino != identity.inode:
                raise IsolationError(f"{label} changed while being opened")
        except BaseException:
            os.close(descriptor)
            raise
        return identity.path, descriptor

    @staticmethod
    def _open_executable(identity: _FileIdentity, *, label: str) -> int:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(identity.path, flags)
        try:
            observed = os.fstat(descriptor)
            if (
                observed.st_dev != identity.device
                or observed.st_ino != identity.inode
                or observed.st_size != identity.size
                or observed.st_mode != identity.mode
                or observed.st_uid != identity.uid
                or observed.st_gid != identity.gid
                or observed.st_nlink != identity.nlink
                or observed.st_mtime_ns != identity.mtime_ns
                or observed.st_ctime_ns != identity.ctime_ns
            ):
                raise IsolationError(f"{label} changed while being opened")
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    @staticmethod
    def _bounded_capture(
        process: subprocess.Popen[bytes],
        *,
        stdout_limit: int,
        stderr_limit: int,
        timeout_seconds: float,
    ) -> tuple[bytes, bytes, bool, bool]:
        if process.stdout is None or process.stderr is None:
            raise IsolationError("V2 capture pipes were not created")
        selector = selectors.DefaultSelector()
        streams = {
            process.stdout.fileno(): (process.stdout, bytearray(), stdout_limit),
            process.stderr.fileno(): (process.stderr, bytearray(), stderr_limit),
        }
        stdout_descriptor = process.stdout.fileno()
        stderr_descriptor = process.stderr.fileno()
        started = time.monotonic()
        timed_out = False
        exceeded = False
        killed = False
        kill_started: float | None = None

        def kill_group() -> None:
            nonlocal killed, kill_started
            if killed:
                return
            killed = True
            kill_started = time.monotonic()
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        try:
            for descriptor, (stream, _buffer, _limit) in streams.items():
                os.set_blocking(descriptor, False)
                selector.register(stream, selectors.EVENT_READ, descriptor)
            while selector.get_map() or process.poll() is None:
                remaining = timeout_seconds - (time.monotonic() - started)
                if remaining <= 0 and not killed:
                    timed_out = True
                    kill_group()
                if (
                    killed
                    and kill_started is not None
                    and time.monotonic() - kill_started > 2.0
                    and process.poll() is None
                ):
                    raise IsolationError(
                        "V2 target did not terminate after process-group kill"
                    )
                if selector.get_map():
                    events = selector.select(max(0.0, min(0.05, remaining)))
                else:
                    time.sleep(0.01 if remaining <= 0 else min(0.05, remaining))
                    events = []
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
                        exceeded = True
                        kill_group()
        except BaseException:
            if process.poll() is None:
                kill_group()
            try:
                process.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
            raise
        finally:
            for stream, _buffer, _limit in streams.values():
                if not stream.closed:
                    stream.close()
            selector.close()
        try:
            process.wait(timeout=2.0)
        except subprocess.TimeoutExpired as exc:
            kill_group()
            raise IsolationError("V2 target could not be reaped") from exc
        return (
            bytes(streams[stdout_descriptor][1]),
            bytes(streams[stderr_descriptor][1]),
            timed_out,
            exceeded,
        )

    def _bounded_output_paths(
        self,
        *,
        output: Path,
        root_descriptor: int,
        root_metadata: os.stat_result,
    ) -> tuple[Path, ...]:
        path_metadata = output.stat(follow_symlinks=False)
        if (
            path_metadata.st_dev != root_metadata.st_dev
            or path_metadata.st_ino != root_metadata.st_ino
            or path_metadata.st_uid != os.geteuid()
            or path_metadata.st_mode & 0o022
        ):
            raise IsolationError("output root identity changed during execution")
        candidates: list[Path] = []
        entries_seen = 0
        bytes_seen = 0
        path_bytes = 0
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        frames: list[tuple[int, os.ScandirIterator[str], PurePosixPath]] = []
        duplicate_root = os.dup(root_descriptor)
        try:
            frames.append((duplicate_root, os.scandir(duplicate_root), PurePosixPath()))
            duplicate_root = -1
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
                try:
                    encoded_path = relative.as_posix().encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise IsolationError("output path is not valid UTF-8") from exc
                path_bytes += len(encoded_path)
                if path_bytes > self.policy.max_path_bytes:
                    raise IsolationError("output paths exceed their aggregate byte cap")
                if len(relative.parts) > self.policy.max_output_depth:
                    raise IsolationError("output exceeds its depth cap")
                preliminary = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(preliminary.st_mode):
                    raise IsolationError("output contains a symbolic link")
                if preliminary.st_uid != os.geteuid() or preliminary.st_mode & 0o022:
                    raise IsolationError("output contains an unowned or shared-writable entry")
                if stat.S_ISDIR(preliminary.st_mode):
                    child = os.open(entry.name, directory_flags, dir_fd=descriptor)
                    child_entries: os.ScandirIterator[str] | None = None
                    try:
                        observed = os.fstat(child)
                        if (
                            observed.st_dev != preliminary.st_dev
                            or observed.st_ino != preliminary.st_ino
                            or observed.st_uid != os.geteuid()
                            or observed.st_mode & 0o022
                        ):
                            raise IsolationError(
                                "output directory changed during harvest"
                            )
                        child_entries = os.scandir(child)
                        frames.append((child, child_entries, relative))
                    except BaseException:
                        if child_entries is not None:
                            child_entries.close()
                        os.close(child)
                        raise
                    continue
                if not stat.S_ISREG(preliminary.st_mode):
                    raise IsolationError("output contains a special file")
                child = os.open(entry.name, file_flags, dir_fd=descriptor)
                try:
                    observed = os.fstat(child)
                finally:
                    os.close(child)
                if (
                    not stat.S_ISREG(observed.st_mode)
                    or observed.st_dev != preliminary.st_dev
                    or observed.st_ino != preliminary.st_ino
                    or observed.st_nlink != 1
                    or observed.st_uid != os.geteuid()
                    or observed.st_mode & 0o022
                ):
                    raise IsolationError("output file identity or link count is invalid")
                if observed.st_size > self.policy.max_output_file_bytes:
                    raise IsolationError("output exceeds its per-file byte cap")
                bytes_seen += observed.st_size
                if bytes_seen > self.policy.max_aggregate_output_bytes:
                    raise IsolationError("outputs exceed their aggregate byte cap")
                candidates.append(output.joinpath(*relative.parts))
        finally:
            for descriptor, iterator, _relative in reversed(frames):
                iterator.close()
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if duplicate_root >= 0:
                os.close(duplicate_root)
        return tuple(sorted(candidates))

    @staticmethod
    def _read_status(descriptor: int) -> dict[str, object] | None:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(4097 - total, 4096))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > 4096:
                raise IsolationError("V2 launcher status exceeds its cap")
        if total == 0:
            return None
        try:
            value = json.loads(b"".join(chunks).decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IsolationError("V2 launcher status is invalid") from exc
        if type(value) is not dict or value.get("schema_version") != 1:
            raise IsolationError("V2 launcher status schema is invalid")
        return value

    def _controls_installed_receipt_matches(
        self,
        setup_status: dict[str, object] | None,
        *,
        launch_configuration_digest: str,
    ) -> bool:
        """Match the complete launcher receipt, including fd-table closure."""

        installed_status_fields = {
            "schema_version",
            "status",
            "landlock_abi",
            "landlock_handled_access_fs",
            "landlock_handled_access_net",
            "landlock_scoped",
            "executor_configuration_digest",
            "launch_configuration_digest",
            "memory_semantics",
            "descriptor_closure",
        }
        if setup_status is None or set(setup_status) != installed_status_fields:
            return False
        observed_abi = setup_status.get("landlock_abi")
        integer_fields = (
            "schema_version",
            "landlock_abi",
            "landlock_handled_access_fs",
            "landlock_handled_access_net",
            "landlock_scoped",
        )
        if (
            any(type(setup_status.get(field)) is not int for field in integer_fields)
            or type(observed_abi) is not int
        ):
            return False
        return (
            setup_status.get("schema_version") == 1
            and setup_status.get("status") == "controls_installed"
            and observed_abi >= LANDLOCK_V2_MINIMUM_ABI
            and setup_status.get("landlock_handled_access_fs")
            == LANDLOCK_V2_HANDLED_ACCESS_FS
            and setup_status.get("landlock_handled_access_net")
            == LANDLOCK_V2_HANDLED_ACCESS_NET
            and setup_status.get("landlock_scoped") == LANDLOCK_V2_SCOPED
            and setup_status.get("executor_configuration_digest")
            == self.configuration_digest
            and setup_status.get("launch_configuration_digest")
            == launch_configuration_digest
            and setup_status.get("memory_semantics") == self.memory_semantics
            and setup_status.get("descriptor_closure") == self.descriptor_closure
        )

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self._validate_request(request)
        self._require_sealed_configuration()
        capabilities = self.capability_report()
        if not capabilities.enforceable:
            raise IsolationError(
                f"host lacks the required Linux {self.native_machine} execution mode, "
                f"Landlock ABI {LANDLOCK_V2_MINIMUM_ABI}, libseccomp filtering, "
                "descriptor execve, "
                "or stable unprivileged process state"
            )
        self._require_native_executable(
            self._python_identity,
            label="launcher Python",
        )

        environment = {
            "HOME": "/nonexistent",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "",
            PROOFGRAPH_DESCRIPTOR_PROBE_FD_ENVIRONMENT_KEY: "",
            "PROOFGRAPH_OUTPUT_DIR": "",
            # This value is executor-owned: caller environment validation
            # rejects the reserved key, while the exact ExecutionRequest
            # attempt identity is carried into the target process.  V2
            # authority runtimes use a canonical 256-bit nonce here so an
            # operational checker can authenticate its semantic envelope.
            "PROOFGRAPH_RUN_NONCE": request.attempt_id,
            "PYTHONHASHSEED": "0",
            "TZ": "UTC",
        }
        environment.update(self._validate_environment(request.environment))

        working = _path_identity(
            request.working_directory,
            label="working directory",
            directory=True,
        ).path
        output, output_fd, output_metadata = self._prepare_output(request.output_directory)
        try:
            if output == working or output in working.parents:
                raise IsolationError("output directory contains the working directory")
            environment["PROOFGRAPH_OUTPUT_DIR"] = output.as_posix()
            self._validate_request_read_trees(
                working=working,
                inputs=request.input_paths,
            )
        except BaseException:
            os.close(output_fd)
            raise

        opened: list[int] = [output_fd]
        status_read = status_write = -1
        config_file = None
        process: subprocess.Popen[bytes] | None = None
        try:
            _working_path, working_fd = self._open_rule(
                working, label="working directory", directory=True
            )
            opened.append(working_fd)
            read_tree_fds: list[int] = [working_fd]
            for raw in request.input_paths:
                path, descriptor = self._open_rule(raw, label="input path")
                opened.append(descriptor)
                if output == path or output in path.parents:
                    raise IsolationError("output directory contains a read-only input")
                read_tree_fds.append(descriptor)
            (
                binding,
                executable_identity,
                runtime_paths,
                runtime_executables,
            ) = self._bindings[request.command[0]]
            launch_script_interpreter = _isolated_shebang_interpreter_path(
                executable_identity,
                label=f"executable {request.command[0]!r}",
            )
            if launch_script_interpreter is None:
                command_format = _NATIVE_ELF_COMMAND_FORMAT
            else:
                command_format = _ISOLATED_SHEBANG_COMMAND_FORMAT
                _require_nonwritable_script_runtime(
                    executable_identity,
                    label=f"isolated script {request.command[0]!r}",
                )
                for runtime_executable in runtime_executables:
                    _require_nonwritable_script_runtime(
                        runtime_executable,
                        label=(
                            "isolated script runtime executable for "
                            f"{request.command[0]!r}"
                        ),
                    )
            del binding
            command_fd = self._open_executable(
                executable_identity, label="command executable"
            )
            opened.append(command_fd)
            execute_fds: list[int] = [command_fd]
            read_file_fds: list[int] = []
            read_dir_fds: list[int] = []
            for directory in self._runtime_list_paths[request.command[0]]:
                _path, descriptor = self._open_rule(
                    directory.path, label="runtime listing directory", directory=True
                )
                opened.append(descriptor)
                metadata = os.fstat(descriptor)
                if (
                    metadata.st_dev, metadata.st_ino, metadata.st_mode,
                    metadata.st_uid, metadata.st_gid,
                ) != (
                    directory.device, directory.inode, directory.mode,
                    directory.uid, directory.gid,
                ):
                    raise IsolationError("runtime listing directory identity drifted")
                read_dir_fds.append(descriptor)
            for configured in (*self._system_read_paths, *runtime_paths):
                _path, descriptor = self._open_rule(
                    configured.path,
                    label="configured read file",
                    directory=False,
                )
                opened.append(descriptor)
                read_file_fds.append(descriptor)
            for runtime_executable in runtime_executables:
                descriptor = self._open_executable(
                    runtime_executable,
                    label="runtime executable",
                )
                opened.append(descriptor)
                execute_fds.append(descriptor)
            rule_fds = tuple(
                dict.fromkeys(
                    (
                        *read_file_fds,
                        *read_dir_fds,
                        *read_tree_fds,
                        *execute_fds,
                    )
                )
            )
            if len(rule_fds) > _MAX_CONFIGURED_LANDLOCK_RULES:
                raise IsolationError("descriptor-bound read rules exceed their cap")

            python_fd = self._open_executable(self._python_identity, label="launcher Python")
            opened.append(python_fd)
            worker_fd = self._open_executable(self._worker_identity, label="V2 worker")
            opened.append(worker_fd)
            status_read, status_write = os.pipe()
            opened.extend((status_read, status_write))
            descriptor_probe_fd = _reserve_descriptor_closure_sentinel(
                self.policy.open_files + 1
            )
            opened.append(descriptor_probe_fd)
            environment[PROOFGRAPH_DESCRIPTOR_PROBE_FD_ENVIRONMENT_KEY] = str(
                descriptor_probe_fd
            )

            command = [executable_identity.path.as_posix(), *request.command[1:]]
            config = {
                "schema_version": 2,
                "command": command,
                "command_fd": command_fd,
                "command_format": command_format,
                "cpu_seconds": local_executor_v2_cpu_limit_seconds(
                    request.timeout_seconds  # type: ignore[arg-type]
                ),
                "cwd_fd": working_fd,
                "descriptor_probe_fd": descriptor_probe_fd,
                "environment": environment,
                "executor_configuration_digest": self.configuration_digest,
                "file_size_bytes": self.policy.max_output_file_bytes,
                "launcher_fds": [python_fd, worker_fd],
                "memory_bytes": request.memory_bytes,
                "open_files": self.policy.open_files,
                "output_fd": output_fd,
                "execute_fds": list(dict.fromkeys(execute_fds)),
                "read_file_fds": list(dict.fromkeys(read_file_fds)),
                "read_dir_fds": list(dict.fromkeys(read_dir_fds)),
                "read_tree_fds": list(dict.fromkeys(read_tree_fds)),
                "wall_timeout_seconds": float(request.timeout_seconds),
            }
            config_bytes = canonical_json_bytes(config)
            if len(config_bytes) > _MAX_CONFIG_BYTES:
                raise IsolationError("V2 launcher configuration exceeds its cap")
            config_file = tempfile.TemporaryFile()
            config_file.write(config_bytes)
            config_file.seek(0)
            config_fd = config_file.fileno()
            launch_configuration_digest = sha256_digest(config_bytes)
            launcher = [
                self._python_identity.path.as_posix(),
                "-I",
                "-S",
                "-B",
                f"/proc/self/fd/{worker_fd}",
                "--config-fd",
                str(config_fd),
                "--status-fd",
                str(status_write),
                "--config-digest",
                launch_configuration_digest,
            ]

            # Recheck every identity immediately before the descriptor-bound spawn.
            self._require_sealed_configuration()
            started = time.monotonic()
            process = subprocess.Popen(
                launcher,
                executable=f"/proc/self/fd/{python_fd}",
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
                start_new_session=True,
                close_fds=True,
                pass_fds=tuple(
                    dict.fromkeys(
                        (
                            *rule_fds,
                            working_fd,
                            output_fd,
                            python_fd,
                            worker_fd,
                            status_write,
                            config_fd,
                            descriptor_probe_fd,
                        )
                    )
                ),
            )
            os.close(descriptor_probe_fd)
            opened.remove(descriptor_probe_fd)
            os.close(status_write)
            opened.remove(status_write)
            status_write = -1
            remaining_wall_seconds = max(
                0.0,
                float(request.timeout_seconds) - (time.monotonic() - started),
            )
            stdout, stderr, timed_out, stream_exceeded = self._bounded_capture(
                process,
                stdout_limit=self.policy.max_stdout_bytes,
                stderr_limit=self.policy.max_stderr_bytes,
                timeout_seconds=remaining_wall_seconds,
            )
            elapsed = time.monotonic() - started
            setup_status = self._read_status(status_read)
            controls_installed = self._controls_installed_receipt_matches(
                setup_status,
                launch_configuration_digest=launch_configuration_digest,
            )
            if not controls_installed:
                exit_status = "sandbox_failure"
            elif timed_out:
                exit_status = "timed_out"
            elif stream_exceeded:
                exit_status = "invalid_output"
            elif process.returncode == 0:
                exit_status = "succeeded"
            elif process.returncode is not None and process.returncode < 0:
                exit_status = "signaled"
            else:
                exit_status = "failed"

            outputs: tuple[Path, ...] = ()
            try:
                harvested = self._bounded_output_paths(
                    output=output,
                    root_descriptor=output_fd,
                    root_metadata=output_metadata,
                )
                if controls_installed and not stream_exceeded:
                    outputs = harvested
            except (IsolationError, OSError) as exc:
                exit_status = "invalid_output"
                diagnostic = f"\nV2 output rejection: {exc}".encode("utf-8")
                stderr = (stderr + diagnostic)[: self.policy.max_stderr_bytes]
                outputs = ()
            return ExecutionResult(
                exit_code=process.returncode,
                exit_status=exit_status,
                stdout=stdout,
                stderr=stderr,
                wall_time_seconds=elapsed,
                timed_out=timed_out,
                peak_memory_bytes=None,
                isolation_backend=self.isolation_backend,
                output_paths=outputs,
            )
        except BaseException:
            if process is not None and process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    pass
            raise
        finally:
            if config_file is not None:
                config_file.close()
            for descriptor in reversed(opened):
                try:
                    os.close(descriptor)
                except OSError:
                    pass


class LocalExecutorV2Arm64(LocalExecutorV2):
    """Distinct native AArch64 sibling of the x86_64 V2 executor."""

    isolation_backend = "linux-arm64-landlock6-seccomp-rlimit/2"
    native_machine = "aarch64"
    implementation_profile = (
        "proofgraph.linux-arm64-executor-v2-implementation/1"
    )
    configuration_profile = (
        "proofgraph.linux-arm64-executor-v2-configuration/3"
    )
    capability_report_type = LocalExecutorV2Arm64CapabilityReport

    @classmethod
    def _require_native_executable(
        cls, identity: _FileIdentity, *, label: str
    ) -> None:
        _require_native_aarch64_elf(identity, label=label)
