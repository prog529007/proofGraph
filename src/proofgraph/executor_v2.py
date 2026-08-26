"""Versioned Linux executor-successor foundation.

This module does not replace or alter :mod:`proofgraph.executor`.  It defines
an independently identifiable, fail-closed Linux x86_64 execution boundary
whose launcher cannot import modules from a request working directory before
isolation is installed.  It remains authority-ineligible: the explicit
``qualification_gaps`` are activation blockers, not informational warnings.

This low-level candidate trusts its caller to select host read paths.  Those
paths are not yet confined to constructor-bound immutable staging roots, so a
hostile path-bearing request must not be passed directly to it.  Descriptor
binding covers the helper and initial target launch; general Landlock read and
output rules still carry execute permission needed by unresolved runtime
closures, and therefore do not bind every possible post-launch executable.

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
from typing import Final

from .canonical import canonical_json_bytes, sha256_digest, validate_digest
from .errors import IsolationError, SchemaError
from .interfaces import ExecutionRequest, ExecutionResult
from ._executor_v2_worker import _denied_syscalls as _worker_denied_syscalls


_WORKER = Path(__file__).resolve().with_name("_executor_v2_worker.py")
_LANDLOCK_CREATE_RULESET: Final = 444
_LANDLOCK_CREATE_RULESET_VERSION: Final = 1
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
        "PROOFGRAPH_OUTPUT_DIR",
        "PYTHONHASHSEED",
        "TZ",
    }
)
_MAX_IDENTITY_FILE_BYTES: Final = 512 * 1024 * 1024
_MAX_CONFIG_BYTES: Final = 256 * 1024
_PROC_PROBE_LIMIT_BYTES: Final = 1024 * 1024
_QEMU_USER_ENVIRONMENT_KEYS: Final = ("QEMU_CPU", "QEMU_LD_PREFIX")
_QEMU_USER_MAP_MARKERS: Final = (
    "qemu-x86_64",
    "qemu-x86_64-static",
    "x86_64-binfmt-p",
)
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
    """One alias bound to exact x86_64 ELF bytes and runtime roots."""

    path: Path
    digest: str
    runtime_read_paths: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if type(self.path) is not type(Path()) or not self.path.is_absolute():
            raise SchemaError("executable binding path must be an exact absolute Path")
        validate_digest(self.digest)
        if type(self.runtime_read_paths) is not tuple:
            raise SchemaError("runtime_read_paths must be a tuple")
        for path in self.runtime_read_paths:
            if type(path) is not type(Path()) or not path.is_absolute():
                raise SchemaError("runtime read path must be an exact absolute Path")


@dataclass(frozen=True, slots=True)
class LocalExecutorV2CapabilityReport:
    """Host facts needed before this experimental backend can attempt a run.

    ``enforceable`` does not mean production-qualified or authority-bearing.
    ``capability_sets_empty`` covers CapInh, CapPrm, CapEff, and CapAmb.  The
    capability bounding set is not an active set, and no-new-privileges blocks
    acquiring file capabilities after launch.  The qemu-user field is a
    bounded negative heuristic, not proof of native hardware or host identity.
    """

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
            self.machine == "x86_64"
            and self.landlock_abi >= 6
            and self.libseccomp_argument_filtering
            and self.seccomp_filter_probe_passed
            and self.descriptor_execve
            and self.known_qemu_user_indicators_absent
            and self.stable_unprivileged_identity
            and self.capability_sets_empty
        )


@dataclass(frozen=True, slots=True)
class _PathIdentity:
    path: Path
    device: int
    inode: int
    mode: int

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
        }


@dataclass(frozen=True, slots=True)
class _FileIdentity:
    path: Path
    digest: str
    device: int
    inode: int
    mode: int
    size: int

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "digest": self.digest,
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "size": self.size,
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
        stable = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, item) != getattr(after, item) for item in stable):
            raise IsolationError(f"{label} changed while being hashed")
        return _FileIdentity(
            path=path,
            digest=f"sha256:{digest.hexdigest()}",
            device=after.st_dev,
            inode=after.st_ino,
            mode=after.st_mode,
            size=after.st_size,
        )
    finally:
        os.close(descriptor)


def _require_native_x86_64_elf(identity: _FileIdentity, *, label: str) -> None:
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
        or int.from_bytes(header[18:20], "little") != 62
    ):
        raise IsolationError(f"{label} must be a native little-endian x86_64 ELF file")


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
    return _PathIdentity(resolved, metadata.st_dev, metadata.st_ino, metadata.st_mode)


def _recheck_path_identity(identity: _PathIdentity, *, label: str) -> None:
    observed = _path_identity(
        identity.path,
        label=label,
        directory=stat.S_ISDIR(identity.mode),
    )
    if observed != identity:
        raise IsolationError(f"{label} identity drifted")


def _landlock_abi() -> int:
    if not sys.platform.startswith("linux") or os.uname().machine != "x86_64":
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


def _libseccomp_argument_filtering() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        library = ctypes.CDLL("libseccomp.so.2", use_errno=True)
        getattr(library, "seccomp_rule_add_array")
        getattr(library, "seccomp_arch_resolve_name")
        getattr(library, "seccomp_arch_add")
        resolver = library.seccomp_syscall_resolve_name
        resolver.argtypes = [ctypes.c_char_p]
        resolver.restype = ctypes.c_int
    except (OSError, AttributeError):
        return False
    required = (*_worker_denied_syscalls(), "clone", "clone3", "fcntl", "prctl")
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
    proc_root: Path = Path("/proc"),
    environment: Mapping[str, str] | None = None,
) -> bool:
    """Reject known qemu-user shapes without claiming host attestation."""

    if not sys.platform.startswith("linux") or os.uname().machine != "x86_64":
        return False
    selected_environment = os.environ if environment is None else environment
    if any(selected_environment.get(name) for name in _QEMU_USER_ENVIRONMENT_KEYS):
        return False
    maps = _bounded_proc_text(proc_root / "self" / "maps")
    cpuinfo = _bounded_proc_text(proc_root / "cpuinfo")
    if maps is None or cpuinfo is None:
        return False
    lowered_maps = maps.lower()
    if any(marker in lowered_maps for marker in _QEMU_USER_MAP_MARKERS):
        return False
    lowered_cpuinfo = cpuinfo.lower()
    x86_cpu_shape = "vendor_id" in lowered_cpuinfo and "flags" in lowered_cpuinfo
    arm_cpu_shape = (
        "cpu architecture" in lowered_cpuinfo
        or "aarch64" in lowered_cpuinfo
        or "features\t" in lowered_cpuinfo
    )
    return x86_cpu_shape and not arm_cpu_shape


@lru_cache(maxsize=1)
def _seccomp_filter_probe() -> bool:
    if not sys.platform.startswith("linux") or os.uname().machine != "x86_64":
        return False
    if not _libseccomp_argument_filtering():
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
    """Independent experimental successor to the locked ``LocalExecutor``."""

    interface_version = "core.executor/2"
    isolation_backend = "linux-landlock6-seccomp-rlimit/2"
    memory_semantics = "rlimit-as-virtual-address-space/1"
    authority_eligible = False
    qualification_gaps = (
        "rlimit-as-is-virtual-address-space-not-rss-or-cgroup-job-memory",
        "no-pid-ipc-user-or-network-namespace-boundary",
        "no-hardware-or-emulation-attestation",
        "python-stdlib-and-dynamic-library-closures-are-not-byte-pinned",
        "configured-directory-contents-are-not-recursively-identity-bound",
        "post-launch-exec-within-general-landlock-rules-is-not-byte-bound",
        "request-read-paths-require-a-trusted-caller-and-staging-policy",
        "aggregate-output-cap-is-post-execution-acceptance-not-a-disk-quota",
        "no-job-scoped-aggregate-thread-task-limit",
        "seccomp-is-default-allow-and-requires-versioned-syscall-surface-audit",
        "read-tree-scan-requires-immutable-staging-to-close-toctou",
        "same-inode-executable-mutation-requires-immutable-staging",
        "no-immutable-host-kernel-boot-or-toolchain-attestation",
        "not-integrated-with-certification-or-distributed-authority",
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
        if type(system_read_paths) is not tuple or not system_read_paths:
            raise SchemaError("system_read_paths must be a non-empty tuple")
        if type(execution_roots) is not tuple or not execution_roots:
            raise SchemaError("execution_roots must be a non-empty tuple")
        if not isinstance(executable_bindings, Mapping) or not executable_bindings:
            raise SchemaError("executable_bindings must be a non-empty mapping")
        if len(system_read_paths) > 256 or len(execution_roots) > 64:
            raise SchemaError("configured path collections exceed their count caps")
        if len(executable_bindings) > 256:
            raise SchemaError("executable bindings exceed their count cap")

        self._system_read_paths = tuple(
            _path_identity(path, label="system read path")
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
            if identity.path in _FORBIDDEN_READ_ROOTS:
                raise IsolationError(f"refusing broad system read root: {identity.path}")
            if any(
                identity.path == execution.path
                or identity.path in execution.path.parents
                or execution.path in identity.path.parents
                for execution in self._execution_roots
            ):
                raise IsolationError("system read path overlaps an execution root")

        bindings: dict[str, tuple[ExecutableBindingV2, _FileIdentity, tuple[_PathIdentity, ...]]] = {}
        for alias, binding in executable_bindings.items():
            if type(alias) is not str or _SAFE_ALIAS.fullmatch(alias) is None or "/" in alias:
                raise SchemaError(f"unsafe executable alias: {alias!r}")
            if type(binding) is not ExecutableBindingV2:
                raise SchemaError("executable binding must have the exact V2 type")
            if len(binding.runtime_read_paths) > 256:
                raise SchemaError("runtime read paths exceed their count cap")
            identity = _stream_file_identity(binding.path, label=f"executable {alias!r}")
            if identity.digest != binding.digest:
                raise IsolationError(f"executable {alias!r} differs from its digest binding")
            _require_native_x86_64_elf(identity, label=f"executable {alias!r}")
            runtime_paths = tuple(
                _path_identity(path, label=f"runtime path for {alias!r}")
                for path in binding.runtime_read_paths
            )
            for runtime in runtime_paths:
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
            bindings[alias] = (binding, identity, runtime_paths)
        self._bindings = bindings

        self._worker_identity = _stream_file_identity(_WORKER, label="V2 worker")
        self._python_identity = _stream_file_identity(
            Path(sys.executable).resolve(strict=True), label="launcher Python"
        )
        self._configuration_digest = self._compute_configuration_digest()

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
                    "profile": "proofgraph.linux-executor-v2-implementation/1",
                    "interface_version": cls.interface_version,
                    "isolation_backend": cls.isolation_backend,
                    "memory_semantics": cls.memory_semantics,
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
        return LocalExecutorV2CapabilityReport(
            machine=machine,
            kernel_release=release,
            landlock_abi=_landlock_abi(),
            libseccomp_argument_filtering=_libseccomp_argument_filtering(),
            seccomp_filter_probe_passed=_seccomp_filter_probe(),
            descriptor_execve=os.execve in os.supports_fd,
            known_qemu_user_indicators_absent=(
                _known_qemu_user_indicators_absent()
            ),
            stable_unprivileged_identity=stable_identity,
            capability_sets_empty=capability_sets_empty,
        )

    @property
    def configuration_digest(self) -> str:
        return self._configuration_digest

    def _compute_configuration_digest(self) -> str:
        bindings = {
            alias: {
                "declared_digest": binding.digest,
                "executable": identity.identity_object(),
                "runtime_read_paths": [path.identity_object() for path in runtime],
            }
            for alias, (binding, identity, runtime) in sorted(self._bindings.items())
        }
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "profile": "proofgraph.linux-executor-v2-configuration/1",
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
            )
        )

    def _require_sealed_configuration(self) -> None:
        for identity in (*self._system_read_paths, *self._execution_roots):
            _recheck_path_identity(identity, label="configured V2 path")
        observed_worker = _stream_file_identity(_WORKER, label="V2 worker")
        observed_python = _stream_file_identity(
            self._python_identity.path, label="launcher Python"
        )
        if observed_worker != self._worker_identity or observed_python != self._python_identity:
            raise IsolationError("V2 launcher implementation identity drifted")
        for alias, (binding, expected, runtime_paths) in self._bindings.items():
            observed = _stream_file_identity(binding.path, label=f"executable {alias!r}")
            if observed != expected or observed.digest != binding.digest:
                raise IsolationError(f"executable {alias!r} identity drifted")
            for runtime in runtime_paths:
                _recheck_path_identity(runtime, label=f"runtime path for {alias!r}")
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
                _require_native_x86_64_elf(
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

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self._validate_request(request)
        self._require_sealed_configuration()
        capabilities = self.capability_report()
        if not capabilities.enforceable:
            raise IsolationError(
                "host lacks the required Linux x86_64 execution mode, "
                "Landlock ABI 6, libseccomp filtering, descriptor execve, "
                "or stable unprivileged process state"
            )
        _require_native_x86_64_elf(
            self._python_identity,
            label="launcher Python",
        )

        environment = {
            "HOME": "/nonexistent",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "",
            "PROOFGRAPH_OUTPUT_DIR": "",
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
            read_fds: list[int] = [working_fd]
            for raw in request.input_paths:
                path, descriptor = self._open_rule(raw, label="input path")
                opened.append(descriptor)
                if output == path or output in path.parents:
                    raise IsolationError("output directory contains a read-only input")
                read_fds.append(descriptor)
            binding, executable_identity, runtime_paths = self._bindings[request.command[0]]
            del binding
            command_fd = self._open_executable(
                executable_identity, label="command executable"
            )
            opened.append(command_fd)
            read_fds.append(command_fd)
            for configured in (*self._system_read_paths, *runtime_paths):
                _path, descriptor = self._open_rule(configured.path, label="configured read path")
                read_fds.append(descriptor)
                opened.append(descriptor)
            if len(read_fds) > self.policy.open_files - 12:
                raise IsolationError("descriptor-bound read rules exceed their cap")

            python_fd = self._open_executable(self._python_identity, label="launcher Python")
            opened.append(python_fd)
            worker_fd = self._open_executable(self._worker_identity, label="V2 worker")
            opened.append(worker_fd)
            status_read, status_write = os.pipe()
            opened.extend((status_read, status_write))

            command = [executable_identity.path.as_posix(), *request.command[1:]]
            config = {
                "schema_version": 1,
                "command": command,
                "command_fd": command_fd,
                "cpu_seconds": math.ceil(float(request.timeout_seconds)),
                "cwd_fd": working_fd,
                "environment": environment,
                "executor_configuration_digest": self.configuration_digest,
                "file_size_bytes": self.policy.max_output_file_bytes,
                "launcher_fds": [python_fd, worker_fd],
                "memory_bytes": request.memory_bytes,
                "open_files": self.policy.open_files,
                "output_fd": output_fd,
                "read_fds": list(dict.fromkeys(read_fds)),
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
                            *read_fds,
                            working_fd,
                            output_fd,
                            python_fd,
                            worker_fd,
                            status_write,
                            config_fd,
                        )
                    )
                ),
            )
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
            observed_abi = None if setup_status is None else setup_status.get("landlock_abi")
            controls_installed = (
                setup_status is not None
                and setup_status.get("status") == "controls_installed"
                and type(observed_abi) is int
                and observed_abi >= 6
                and setup_status.get("executor_configuration_digest")
                == self.configuration_digest
                and setup_status.get("launch_configuration_digest")
                == launch_configuration_digest
                and setup_status.get("memory_semantics") == self.memory_semantics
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
