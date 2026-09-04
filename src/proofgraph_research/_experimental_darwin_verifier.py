"""Experimental native-Darwin execution and differential-observation tools.

This module is a versioned successor experiment, not a replacement for
``proofgraph.executor.LocalExecutor``.  It uses the strongest dynamically
applicable controls available to an ordinary macOS command-line process:

* a parameterized Seatbelt profile installed by ``/usr/bin/sandbox-exec``;
* a filesystem read allowlist and one writable output tree;
* denied network bind/connect operations and denied process creation;
* POSIX CPU/open-file limits plus a monotonic wall timeout; and
* exact hashing of the sandbox runner and this implementation closure.

Apple documents ``sandbox-exec`` as deprecated and its profile language as a
private interface.  Seatbelt also does not provide the syscall-level socket
filter or dependable per-process memory ceiling used by the Linux reference
executor.  Consequently this v2 implementation is permanently
authority-ineligible.  Its capability report and Darwin/Linux differential
record make progress measurable without allowing a successful probe or a
matching test suite to silently promote native Darwin verification.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.errors import IsolationError, SchemaError
from proofgraph.interfaces import ExecutionRequest, ExecutionResult


_SANDBOX_EXEC: Final = Path("/usr/bin/sandbox-exec")
_XCODE_PROBE_PYTHON: Final = Path(
    "/Applications/Xcode.app/Contents/Developer/usr/bin/python3"
)
_SAFE_ENVIRONMENT_KEY = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_SAFE_EXECUTABLE_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_SAFE_CASE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_BLOCKED_ENVIRONMENT_KEYS = {
    "BASH_ENV",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "ENV",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "PYTHONINSPECT",
    "PYTHONSTARTUP",
}
_FIXED_ENVIRONMENT_KEYS = frozenset(
    {
        "HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PROOFGRAPH_OUTPUT_DIR",
        "PYTHONHASHSEED",
        "TMPDIR",
        "TZ",
    }
)
_SUPPORTED_MACHINES = frozenset({"arm64", "x86_64"})
_MAX_ENVIRONMENT_KEYS: Final = 64
_MAX_ENVIRONMENT_VALUE_BYTES: Final = 8192
_MAX_ENVIRONMENT_BYTES: Final = 65_536
_MAX_COMMAND_PARTS: Final = 256
_MAX_COMMAND_BYTES: Final = 1024 * 1024
_MAX_CONFIGURED_READ_PATHS: Final = 2048
_MAX_EXECUTABLE_OVERRIDES: Final = 256
_MAX_INPUT_PATHS: Final = 1024
_MAX_PATH_BYTES: Final = 65_536
_MAX_LAUNCHER_CONFIG_BYTES: Final = 131_072
_MAX_IDENTITY_FILE_BYTES: Final = 512 * 1024 * 1024
_MAX_CONFIGURATION_IDENTITY_BYTES: Final = 512 * 1024 * 1024
_MAX_FINGERPRINT_BYTES: Final = 1024 * 1024 * 1024
_MAX_FINGERPRINT_OUTPUTS: Final = 100_000
_MAX_FINGERPRINT_PATH_BYTES: Final = 64 * 1024 * 1024
_MAX_TIMEOUT_SECONDS: Final = 300.0
_DEFAULT_CAPTURE_BYTES: Final = 4 * 1024 * 1024
_DEFAULT_OUTPUT_BYTES: Final = 64 * 1024 * 1024
_DEFAULT_OUTPUT_FILES: Final = 1024
_DEFAULT_OUTPUT_DEPTH: Final = 16
_OUTPUT_MONITOR_INTERVAL_SECONDS: Final = 0.01
_CAPABILITY_GAPS: Final = (
    "sandbox-exec-and-sbpl-are-deprecated-private-interfaces",
    "socket-creation-and-local-socketpair-ipc-are-not-denied",
    "no-dependable-exact-per-process-memory-ceiling",
    "directory-ancestor-metadata-is-visible",
    "probe-and-target-dynamic-library-closures-are-not-byte-pinned",
    "launcher-python-stdlib-closure-is-not-byte-pinned",
    "aggregate-output-quota-is-parent-monitored-not-kernel-atomic",
    "no-exact-process-memory-or-parent-memory-ceiling",
    "path-validation-and-output-harvest-remain-host-trusted-toctou-boundaries",
    "no-immutable-host-or-boot-attestation",
    "not-integrated-with-the-locked-certification-authority",
)


class DarwinShadowResourceLimit(IsolationError):
    """A coarse safety cap stopped a non-authoritative Darwin shadow run."""


def _existing_default_read_paths(*, include_probe_toolchain: bool = False) -> tuple[Path, ...]:
    candidates = [
        Path("/System"),
        Path("/usr/bin"),
        Path("/usr/lib"),
        Path("/usr/libexec"),
        Path("/usr/sbin"),
        Path("/usr/share"),
        Path("/bin"),
        Path("/sbin"),
        Path("/Library/Apple"),
        Path("/Library/Preferences/Logging"),
        Path("/private/etc"),
        Path("/etc"),
        Path("/dev/null"),
        Path("/dev/zero"),
        Path("/dev/random"),
        Path("/dev/urandom"),
    ]
    if include_probe_toolchain:
        candidates.append(Path("/Applications/Xcode.app"))
    resolved: list[Path] = []
    for candidate in candidates:
        if not candidate.exists():
            continue
        # Seatbelt matches the lexical vnode path used by some platform tools.
        # Preserve fixed system aliases such as /var in addition to their
        # canonical /private targets; caller-supplied paths are still resolved
        # before they reach the policy.
        lexical = candidate.absolute()
        if lexical not in resolved:
            resolved.append(lexical)
        value = candidate.resolve(strict=True)
        if value not in resolved:
            resolved.append(value)
    return tuple(resolved)


def _probe_python_and_runtime_paths() -> tuple[Path, tuple[Path, ...]]:
    """Select a native Python probe plus the narrowest known runtime roots."""

    candidates = (_XCODE_PROBE_PYTHON, Path(sys.executable))
    for candidate in candidates:
        try:
            executable = _require_regular_executable(
                candidate, label="Darwin capability-probe Python"
            )
        except IsolationError:
            continue
        roots: list[Path] = [executable]
        if _XCODE_PROBE_PYTHON.exists() and candidate == _XCODE_PROBE_PYTHON:
            roots.append(Path("/Applications/Xcode.app").resolve(strict=True))
        else:
            for prefix in (Path(sys.prefix), Path(sys.base_prefix)):
                try:
                    resolved_prefix = prefix.resolve(strict=True)
                except (OSError, RuntimeError):
                    continue
                if resolved_prefix not in roots:
                    roots.append(resolved_prefix)
            # Homebrew formulae link against sibling formulae.  Bind that
            # installation prefix explicitly instead of broadening to HOME.
            parts = executable.parts
            if "Cellar" in parts:
                cellar_index = parts.index("Cellar")
                brew_prefix = Path(*parts[:cellar_index])
                if brew_prefix.is_dir() and brew_prefix not in roots:
                    roots.append(brew_prefix)
        return executable, tuple(roots)
    raise IsolationError("no native Python is available for the Darwin self-test")


def _sysctl_integer(name: str) -> int | None:
    """Read one bounded sysctl integer; return ``None`` only for key absence."""

    try:
        result = subprocess.run(
            ["/usr/sbin/sysctl", "-n", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise IsolationError(f"cannot query Darwin sysctl {name}") from exc
    if result.returncode != 0:
        diagnostic = result.stderr.lower()
        if b"unknown oid" in diagnostic or b"no such file" in diagnostic:
            return None
        raise IsolationError(f"Darwin sysctl {name} failed")
    value = result.stdout.strip()
    if value not in {b"0", b"1"}:
        raise IsolationError(f"Darwin sysctl {name} returned an invalid value")
    return int(value)


def _is_translated_process() -> bool:
    """Return Apple's Rosetta marker, failing closed when it is ambiguous."""

    identity = os.uname()
    if identity.sysname != "Darwin":
        return False
    translated = _sysctl_integer("sysctl.proc_translated")
    if translated is not None:
        return translated == 1
    if identity.machine != "x86_64":
        raise IsolationError("Darwin translation marker is unavailable")
    # Apple's proc_translated interface reports ENOENT when an x86-64 process
    # is not translated.  In particular, both proc_translated and the ARM64
    # capability OID may be absent on a genuine Intel Mac, so the latter is not
    # a valid prerequisite for accepting the documented ENOENT result.  If it
    # is present and positive, however, the x86-64 process cannot be accepted
    # as native because the kernel is known to be ARM64-capable.
    arm_capable = _sysctl_integer("hw.optional.arm64")
    if arm_capable not in {None, 0}:
        raise IsolationError(
            "x86_64 Darwin translation marker is absent on an ARM64-capable host"
        )
    return False


def _require_native_darwin() -> tuple[str, str, str, bool]:
    identity = os.uname()
    if identity.sysname != "Darwin":
        raise IsolationError("experimental Darwin executor requires Darwin")
    if identity.machine not in _SUPPORTED_MACHINES:
        raise IsolationError(
            f"unsupported Darwin architecture: {identity.machine!r}"
        )
    translated = _is_translated_process()
    if translated:
        raise IsolationError("translated Darwin processes are not verifier candidates")
    macos_version = platform.mac_ver()[0]
    if not macos_version:
        raise IsolationError("cannot determine the macOS product version")
    return identity.machine, identity.release, macos_version, translated


def _require_regular_executable(path: Path, *, label: str) -> Path:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IsolationError(f"{label} does not resolve") from exc
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise IsolationError(f"{label} is not an executable regular file")
    return resolved


def _streaming_regular_file_identity(
    path: Path,
    *,
    label: str,
    max_bytes: int,
) -> tuple[str, int, int]:
    """Hash one stable regular file without materializing it in parent memory."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise IsolationError(f"{label} cannot be opened safely") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise IsolationError(f"{label} is not a regular file")
        if before.st_size > max_bytes:
            raise IsolationError(f"{label} exceeds its identity byte cap")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise IsolationError(f"{label} exceeds its identity byte cap")
            digest.update(chunk)
        after = os.fstat(descriptor)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, name) != getattr(after, name) for name in stable_fields):
            raise IsolationError(f"{label} changed while it was hashed")
        try:
            path_metadata = path.stat(follow_symlinks=False)
        except OSError as exc:
            raise IsolationError(f"{label} changed after it was hashed") from exc
        if (
            not stat.S_ISREG(path_metadata.st_mode)
            or path_metadata.st_dev != after.st_dev
            or path_metadata.st_ino != after.st_ino
        ):
            raise IsolationError(f"{label} path changed while it was hashed")
        return f"sha256:{digest.hexdigest()}", total, after.st_mode
    finally:
        os.close(descriptor)


def _path_ancestors(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    ancestors: set[Path] = {Path("/")}
    for path in paths:
        parent = path.parent
        while parent != parent.parent:
            ancestors.add(parent)
            parent = parent.parent
    return tuple(sorted(ancestors, key=lambda value: value.as_posix()))


def _darwin_system_path_aliases(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    """Add only fixed public aliases for canonical ``/private`` paths.

    Darwin commonly exposes temporary paths as ``/var/...`` even though
    ``Path.resolve`` canonicalizes them to ``/private/var/...``.  Seatbelt
    compares the lexical vnode path used by the target, so both spellings are
    needed.  Deriving aliases from canonical paths avoids trusting arbitrary
    caller-supplied symlink spellings.
    """

    aliases = (
        (Path("/private/var"), Path("/var")),
        (Path("/private/etc"), Path("/etc")),
        (Path("/private/tmp"), Path("/tmp")),
    )
    expanded: list[Path] = []
    for path in paths:
        if path not in expanded:
            expanded.append(path)
        for canonical_root, public_root in aliases:
            try:
                relative = path.relative_to(canonical_root)
            except ValueError:
                continue
            alias = public_root / relative
            if alias not in expanded:
                expanded.append(alias)
    return tuple(expanded)


def _seatbelt_invocation(
    *,
    runner: Path,
    command: tuple[str, ...],
    read_paths: tuple[Path, ...],
    output_path: Path,
) -> tuple[str, ...]:
    """Build one injection-safe, parameterized Seatbelt invocation."""

    read_paths = _darwin_system_path_aliases(read_paths)
    directories = tuple(path for path in read_paths if path.is_dir())
    files = tuple(path for path in read_paths if not path.is_dir())
    ancestors = _path_ancestors(read_paths)

    definitions: list[tuple[str, str]] = []
    read_filters: list[str] = []
    for index, path in enumerate(directories):
        name = f"PG_READ_DIR_{index:04d}"
        definitions.append((name, path.as_posix()))
        read_filters.append(f'(subpath (param "{name}"))')
    for index, path in enumerate(files):
        name = f"PG_READ_FILE_{index:04d}"
        definitions.append((name, path.as_posix()))
        read_filters.append(f'(literal (param "{name}"))')
    for index, path in enumerate(ancestors):
        name = f"PG_READ_PARENT_{index:04d}"
        definitions.append((name, path.as_posix()))
        read_filters.append(f'(literal (param "{name}"))')
    definitions.append(("PG_WRITE_OUTPUT", output_path.as_posix()))
    # There is always at least one read path: the resolved executable.
    joined_filters = " ".join(read_filters)
    profile_text = (
        "(version 1) "
        "(allow default) "
        "(deny network*) "
        "(deny process-fork) "
        "(deny mach*) "
        "(deny ipc-posix*) "
        "(deny iokit*) "
        "(deny system-socket) "
        "(deny distributed-notification-post) "
        "(deny signal) "
        "(deny file-link) "
        "(deny file-clone) "
        "(deny file-read* "
        f"(require-not (require-any {joined_filters}))) "
        "(deny file-write* "
        '(require-not (subpath (param "PG_WRITE_OUTPUT"))))'
    )
    arguments: list[str] = [runner.as_posix(), "-p", profile_text]
    for name, value in definitions:
        arguments.extend(("-D", f"{name}={value}"))
    arguments.extend(command)
    return tuple(arguments)


_PROBE_PROGRAM: Final = r"""
import json
import os
from pathlib import Path
import resource
import socket
import sys
import threading

output = Path(sys.argv[1])
secret = Path(sys.argv[2])
forbidden_write = Path(sys.argv[3])
unix_socket = output / "s"
facts = {}

try:
    allowed = output / "allowed.txt"
    allowed.write_text("allowed", encoding="utf-8")
    facts["allowed_output_write"] = allowed.read_text(encoding="utf-8") == "allowed"
except OSError:
    facts["allowed_output_write"] = False

try:
    secret.read_bytes()
except PermissionError:
    facts["denied_undeclared_read"] = True
except OSError:
    facts["denied_undeclared_read"] = False
else:
    facts["denied_undeclared_read"] = False

try:
    forbidden_write.write_bytes(b"forbidden")
except PermissionError:
    facts["denied_undeclared_write"] = True
except OSError:
    facts["denied_undeclared_write"] = False
else:
    facts["denied_undeclared_write"] = False

try:
    os.link(output / "allowed.txt", output / "hard-link.txt")
except PermissionError:
    facts["denied_hard_link"] = True
except OSError:
    facts["denied_hard_link"] = False
else:
    facts["denied_hard_link"] = False

try:
    (output / "escape" / "symlink-write.txt").write_bytes(b"forbidden")
except PermissionError:
    facts["denied_symlink_follow_write"] = True
except OSError:
    facts["denied_symlink_follow_write"] = False
else:
    facts["denied_symlink_follow_write"] = False

inet = None
try:
    inet = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    facts["socket_creation_denied"] = False
    inet.bind(("127.0.0.1", 0))
except PermissionError:
    facts["denied_inet_bind"] = True
except OSError:
    facts["denied_inet_bind"] = False
else:
    facts["denied_inet_bind"] = False
finally:
    if inet is not None:
        inet.close()

connect_socket = None
try:
    connect_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    connect_socket.connect(("127.0.0.1", 9))
except PermissionError:
    facts["denied_inet_connect"] = True
except OSError:
    facts["denied_inet_connect"] = False
else:
    facts["denied_inet_connect"] = False
finally:
    if connect_socket is not None:
        connect_socket.close()

unix = None
try:
    unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix.bind(str(unix_socket))
except PermissionError:
    facts["denied_unix_bind"] = True
except OSError:
    facts["denied_unix_bind"] = False
else:
    facts["denied_unix_bind"] = False
finally:
    if unix is not None:
        unix.close()

try:
    left, right = socket.socketpair()
    left.sendall(b"x")
    facts["local_socketpair_denied"] = right.recv(1) != b"x"
    left.close()
    right.close()
except PermissionError:
    facts["local_socketpair_denied"] = True
except OSError:
    facts["local_socketpair_denied"] = False

try:
    child = os.fork()
except PermissionError:
    facts["denied_process_fork"] = True
except OSError:
    facts["denied_process_fork"] = False
else:
    if child == 0:
        os._exit(0)
    os.waitpid(child, 0)
    facts["denied_process_fork"] = False

try:
    spawned = os.posix_spawn("/usr/bin/true", ("/usr/bin/true",), {})
except PermissionError:
    facts["denied_posix_spawn"] = True
except OSError:
    facts["denied_posix_spawn"] = False
else:
    os.waitpid(spawned, 0)
    facts["denied_posix_spawn"] = False

try:
    os.kill(os.getppid(), 0)
except PermissionError:
    facts["denied_external_signal"] = True
except OSError:
    facts["denied_external_signal"] = False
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

try:
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    facts["cpu_rlimit_settable"] = resource.getrlimit(resource.RLIMIT_CPU) == (60, 60)
except (OSError, ValueError):
    facts["cpu_rlimit_settable"] = False

try:
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    facts["open_file_rlimit_settable"] = resource.getrlimit(resource.RLIMIT_NOFILE) == (128, 128)
except (OSError, ValueError):
    facts["open_file_rlimit_settable"] = False

try:
    _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    candidate = hard - 4096
    resource.setrlimit(resource.RLIMIT_AS, (candidate, hard))
    facts["address_space_rlimit_settable"] = resource.getrlimit(resource.RLIMIT_AS)[0] == candidate
except (OSError, ValueError):
    facts["address_space_rlimit_settable"] = False

print(json.dumps(facts, sort_keys=True, separators=(",", ":")))
"""


@dataclass(frozen=True, slots=True)
class DarwinSeatbeltCapabilityReport:
    """Deterministic facts from one real native-Darwin isolation self-test."""

    interface_version: ClassVar[str] = "proofgraph.experimental-darwin-capabilities/2"
    authority_eligible: ClassVar[bool] = False

    machine: str
    kernel_release: str
    macos_version: str
    translated_process: bool
    sandbox_exec_path: str
    sandbox_exec_digest: str
    launcher_executable_path: str
    launcher_executable_digest: str
    probe_executable_path: str
    probe_executable_digest: str
    probe_runtime_read_paths: tuple[str, ...]
    executor_implementation_digest: str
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
    denied_process_fork: bool
    denied_posix_spawn: bool
    denied_external_signal: bool
    allowed_thread: bool
    socket_creation_denied: bool
    local_socketpair_denied: bool
    cpu_rlimit_settable: bool
    open_file_rlimit_settable: bool
    address_space_rlimit_settable: bool

    def __post_init__(self) -> None:
        for name in (
            "machine",
            "kernel_release",
            "macos_version",
            "sandbox_exec_path",
            "launcher_executable_path",
            "probe_executable_path",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or value.strip() != value:
                raise SchemaError(f"{name} must be a non-empty canonical string")
        if (
            type(self.probe_runtime_read_paths) is not tuple
            or not self.probe_runtime_read_paths
            or self.probe_runtime_read_paths
            != tuple(dict.fromkeys(self.probe_runtime_read_paths))
            or any(
                not isinstance(path, str) or not path.startswith("/")
                for path in self.probe_runtime_read_paths
            )
        ):
            raise SchemaError(
                "probe_runtime_read_paths must be non-empty unique absolute paths"
            )
        for name in (
            "sandbox_exec_digest",
            "launcher_executable_digest",
            "probe_executable_digest",
            "executor_implementation_digest",
        ):
            validate_digest(getattr(self, name))
        for name in (
            "translated_process",
            "probe_completed",
            "allowed_output_write",
            "denied_undeclared_read",
            "denied_undeclared_write",
            "denied_hard_link",
            "denied_symlink_follow_write",
            "denied_inet_bind",
            "denied_inet_connect",
            "denied_unix_bind",
            "denied_process_fork",
            "denied_posix_spawn",
            "denied_external_signal",
            "allowed_thread",
            "socket_creation_denied",
            "local_socketpair_denied",
            "cpu_rlimit_settable",
            "open_file_rlimit_settable",
            "address_space_rlimit_settable",
        ):
            if type(getattr(self, name)) is not bool:
                raise SchemaError(f"{name} must be a boolean")
        if self.probe_exit_code is not None and (
            isinstance(self.probe_exit_code, bool)
            or not isinstance(self.probe_exit_code, int)
        ):
            raise SchemaError("probe_exit_code must be an integer or null")

    @property
    def required_shadow_observations_pass(self) -> bool:
        return all(
            (
                self.probe_completed,
                self.allowed_output_write,
                self.denied_undeclared_read,
                self.denied_undeclared_write,
                self.denied_hard_link,
                self.denied_symlink_follow_write,
                self.denied_inet_bind,
                self.denied_inet_connect,
                self.denied_unix_bind,
                self.denied_process_fork,
                self.denied_posix_spawn,
                self.denied_external_signal,
                self.allowed_thread,
                self.cpu_rlimit_settable,
                self.open_file_rlimit_settable,
            )
        )

    @property
    def exact_memory_limit_enforced(self) -> bool:
        # RLIMIT_AS being settable would still not establish portable RSS or
        # commit-accounting semantics.  V2 therefore never claims this control.
        return False

    @property
    def production_equivalent(self) -> bool:
        return False

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "interface_version": self.interface_version,
            "authority_eligible": self.authority_eligible,
            "production_equivalent": self.production_equivalent,
            "machine": self.machine,
            "kernel_release": self.kernel_release,
            "macos_version": self.macos_version,
            "translated_process": self.translated_process,
            "sandbox_exec_path": self.sandbox_exec_path,
            "sandbox_exec_digest": self.sandbox_exec_digest,
            "launcher_executable_path": self.launcher_executable_path,
            "launcher_executable_digest": self.launcher_executable_digest,
            "probe_executable_path": self.probe_executable_path,
            "probe_executable_digest": self.probe_executable_digest,
            "probe_runtime_read_paths": list(self.probe_runtime_read_paths),
            "executor_implementation_digest": self.executor_implementation_digest,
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
            "denied_process_fork": self.denied_process_fork,
            "denied_posix_spawn": self.denied_posix_spawn,
            "denied_external_signal": self.denied_external_signal,
            "allowed_thread": self.allowed_thread,
            "socket_creation_denied": self.socket_creation_denied,
            "local_socketpair_denied": self.local_socketpair_denied,
            "cpu_rlimit_settable": self.cpu_rlimit_settable,
            "open_file_rlimit_settable": self.open_file_rlimit_settable,
            "address_space_rlimit_settable": self.address_space_rlimit_settable,
            "exact_memory_limit_enforced": self.exact_memory_limit_enforced,
            "required_shadow_observations_pass": self.required_shadow_observations_pass,
            "known_gaps": list(_CAPABILITY_GAPS),
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


def _false_probe_facts() -> dict[str, bool]:
    return {
        "allowed_output_write": False,
        "denied_undeclared_read": False,
        "denied_undeclared_write": False,
        "denied_hard_link": False,
        "denied_symlink_follow_write": False,
        "denied_inet_bind": False,
        "denied_inet_connect": False,
        "denied_unix_bind": False,
        "denied_process_fork": False,
        "denied_posix_spawn": False,
        "denied_external_signal": False,
        "allowed_thread": False,
        "socket_creation_denied": False,
        "local_socketpair_denied": False,
        "cpu_rlimit_settable": False,
        "open_file_rlimit_settable": False,
        "address_space_rlimit_settable": False,
    }


@lru_cache(maxsize=1)
def probe_darwin_seatbelt_capabilities() -> DarwinSeatbeltCapabilityReport:
    """Run and cache an actual Seatbelt allow/deny self-test."""

    machine, kernel_release, macos_version, translated = _require_native_darwin()
    runner = _require_regular_executable(_SANDBOX_EXEC, label="sandbox-exec")
    launcher_python = _require_regular_executable(
        Path(sys.executable), label="Darwin isolated launcher Python"
    )
    probe_python, probe_runtime_paths = _probe_python_and_runtime_paths()
    facts = _false_probe_facts()
    exit_code: int | None = None
    completed = False
    # AF_UNIX paths are capped at roughly one hundred bytes on Darwin; keep the
    # randomized probe suffix intentionally short so the bind denial, rather
    # than path length, determines the network result.
    with tempfile.TemporaryDirectory(prefix="pg-dv-") as directory:
        root = Path(directory).resolve(strict=True)
        working = root / "working"
        output = root / "output"
        denied = root / "denied"
        working.mkdir()
        output.mkdir()
        denied.mkdir()
        secret = denied / "secret.txt"
        secret.write_bytes(b"secret")
        forbidden_write = denied / "forbidden.txt"
        (output / "escape").symlink_to(denied, target_is_directory=True)
        read_paths = tuple(
            dict.fromkeys(
                (
                    *_existing_default_read_paths(include_probe_toolchain=True),
                    *probe_runtime_paths,
                    probe_python,
                    working,
                    output,
                )
            )
        )
        invocation = _seatbelt_invocation(
            runner=runner,
            command=(
                probe_python.as_posix(),
                "-c",
                _PROBE_PROGRAM,
                output.as_posix(),
                secret.as_posix(),
                forbidden_write.as_posix(),
            ),
            read_paths=read_paths,
            output_path=output,
        )
        try:
            process = subprocess.run(
                invocation,
                cwd=working,
                env={
                    "DEVELOPER_DIR": "/Applications/Xcode.app/Contents/Developer",
                    "HOME": "/nonexistent",
                    "LANG": "C",
                    "LC_ALL": "C",
                    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                    "PYTHONHASHSEED": "0",
                    "TMPDIR": output.as_posix(),
                    "TZ": "UTC",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            process = None
        if process is not None:
            exit_code = process.returncode
            if process.returncode == 0:
                try:
                    payload = json.loads(process.stdout)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    payload = None
                expected_keys = set(facts)
                if (
                    isinstance(payload, dict)
                    and set(payload) == expected_keys
                    and all(type(value) is bool for value in payload.values())
                ):
                    facts = {key: payload[key] for key in sorted(expected_keys)}
                    completed = True

    return DarwinSeatbeltCapabilityReport(
        machine=machine,
        kernel_release=kernel_release,
        macos_version=macos_version,
        translated_process=translated,
        sandbox_exec_path=runner.as_posix(),
        sandbox_exec_digest=_streaming_regular_file_identity(
            runner,
            label="sandbox-exec",
            max_bytes=_MAX_IDENTITY_FILE_BYTES,
        )[0],
        launcher_executable_path=launcher_python.as_posix(),
        launcher_executable_digest=_streaming_regular_file_identity(
            launcher_python,
            label="Darwin isolated launcher Python",
            max_bytes=_MAX_IDENTITY_FILE_BYTES,
        )[0],
        probe_executable_path=probe_python.as_posix(),
        probe_executable_digest=_streaming_regular_file_identity(
            probe_python,
            label="Darwin capability-probe Python",
            max_bytes=_MAX_IDENTITY_FILE_BYTES,
        )[0],
        probe_runtime_read_paths=tuple(
            path.as_posix() for path in probe_runtime_paths
        ),
        executor_implementation_digest=ExperimentalDarwinVerifierExecutor.implementation_digest(),
        probe_completed=completed,
        probe_exit_code=exit_code,
        **facts,
    )


class ExperimentalDarwinVerifierExecutor:
    """Execute a fail-closed, non-authoritative subset of verifier requests."""

    interface_version = "proofgraph.experimental-darwin-executor/2"
    isolation_backend = "darwin-seatbelt-rlimit-experimental/2"
    authority_eligible = False
    production_equivalent = False

    def __init__(
        self,
        *,
        execution_roots: tuple[Path, ...],
        system_read_paths: tuple[Path, ...] | None = None,
        additional_read_paths: tuple[Path, ...] = (),
        executable_overrides: Mapping[str, Path] | None = None,
        max_capture_bytes: int = _DEFAULT_CAPTURE_BYTES,
        max_output_bytes: int = _DEFAULT_OUTPUT_BYTES,
        max_output_files: int = _DEFAULT_OUTPUT_FILES,
        max_output_depth: int = _DEFAULT_OUTPUT_DEPTH,
    ) -> None:
        report = probe_darwin_seatbelt_capabilities()
        if not report.required_shadow_observations_pass:
            raise IsolationError(
                "native Darwin shadow self-test did not pass every required observation"
            )
        self._capability_report = report
        self._execution_roots = self._validated_execution_roots(execution_roots)
        self._max_capture_bytes = self._bounded_policy_integer(
            max_capture_bytes,
            "max_capture_bytes",
            maximum=64 * 1024 * 1024,
        )
        self._max_output_bytes = self._bounded_policy_integer(
            max_output_bytes,
            "max_output_bytes",
            maximum=1024 * 1024 * 1024,
        )
        self._max_output_files = self._bounded_policy_integer(
            max_output_files,
            "max_output_files",
            maximum=100_000,
        )
        self._max_output_depth = self._bounded_policy_integer(
            max_output_depth,
            "max_output_depth",
            maximum=128,
        )
        if system_read_paths is not None and type(system_read_paths) is not tuple:
            raise SchemaError("Darwin system_read_paths must be an exact tuple")
        selected_system_paths = (
            _existing_default_read_paths(include_probe_toolchain=True)
            if system_read_paths is None
            else system_read_paths
        )
        if system_read_paths is None:
            # Fixed module-owned aliases deliberately retain their lexical
            # spelling for Seatbelt.  Untrusted additions always canonicalize.
            selected_read_paths = tuple(
                dict.fromkeys(
                    (
                        *selected_system_paths,
                        *self._validated_read_paths(additional_read_paths),
                    )
                )
            )
        else:
            selected_read_paths = self._validated_read_paths(
                (*selected_system_paths, *additional_read_paths)
            )
        override_mapping: Mapping[str, Path]
        if executable_overrides is None:
            override_mapping = {}
        elif not isinstance(executable_overrides, Mapping):
            raise SchemaError("Darwin executable_overrides must be a mapping")
        else:
            override_mapping = executable_overrides
        if len(override_mapping) > _MAX_EXECUTABLE_OVERRIDES:
            raise SchemaError("Darwin executable_overrides exceeds its count cap")
        resolved_overrides: dict[str, Path] = {}
        for alias, raw_path in override_mapping.items():
            if (
                not isinstance(alias, str)
                or _SAFE_EXECUTABLE_ALIAS.fullmatch(alias) is None
                or "/" in alias
            ):
                raise SchemaError(f"unsafe executable alias: {alias!r}")
            try:
                resolved = Path(raw_path).resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise SchemaError(
                    f"executable override does not resolve: {alias!r}"
                ) from exc
            if not resolved.is_file() or not os.access(resolved, os.X_OK):
                raise SchemaError(
                    f"executable override is not executable: {alias!r}"
                )
            resolved_overrides[alias] = resolved
        self._executable_overrides = resolved_overrides
        self._read_paths = tuple(
            dict.fromkeys((*selected_read_paths, *resolved_overrides.values()))
        )
        self._require_path_collection_bounds(
            self._read_paths,
            label="Darwin configured read paths",
            max_count=_MAX_CONFIGURED_READ_PATHS,
        )
        self._configuration_digest = self._compute_configuration_digest()

    @staticmethod
    def _require_path_collection_bounds(
        paths: tuple[Path, ...],
        *,
        label: str,
        max_count: int,
    ) -> None:
        if len(paths) > max_count:
            raise SchemaError(f"{label} exceeds its count cap")
        try:
            path_bytes = sum(len(os.fsencode(path)) for path in paths)
        except (TypeError, UnicodeError) as exc:
            raise SchemaError(f"{label} contains an invalid path") from exc
        if path_bytes > _MAX_PATH_BYTES:
            raise SchemaError(f"{label} exceeds its aggregate path-byte cap")

    @staticmethod
    def _bounded_policy_integer(
        value: object,
        label: str,
        *,
        maximum: int,
    ) -> int:
        if type(value) is not int or not 1 <= value <= maximum:
            raise SchemaError(f"{label} is outside its positive bound")
        return value

    @classmethod
    def _validated_execution_roots(cls, paths: tuple[Path, ...]) -> tuple[Path, ...]:
        if type(paths) is not tuple or not paths:
            raise SchemaError("Darwin execution_roots must be a nonempty exact tuple")
        roots = cls._validated_read_paths(paths)
        for root in roots:
            metadata = root.stat()
            if not root.is_dir() or metadata.st_uid != os.geteuid():
                raise SchemaError(
                    "Darwin execution root must be owned by the executor user"
                )
            if metadata.st_mode & 0o022:
                raise SchemaError(
                    "Darwin execution root must not be group/world writable"
                )
        return roots

    def _compute_configuration_digest(self) -> str:
        identity_cache: dict[Path, tuple[str, int, int]] = {}
        identity_bytes = 0

        def regular_identity(path: Path, *, label: str) -> tuple[str, int, int]:
            nonlocal identity_bytes
            cached = identity_cache.get(path)
            if cached is not None:
                return cached
            remaining_bytes = _MAX_CONFIGURATION_IDENTITY_BYTES - identity_bytes
            try:
                current_size = path.stat(follow_symlinks=False).st_size
            except OSError as exc:
                raise IsolationError(
                    "Darwin configuration identity path is unavailable"
                ) from exc
            if current_size > remaining_bytes:
                raise IsolationError(
                    "Darwin configuration exceeds its aggregate identity byte cap"
                )
            identity = _streaming_regular_file_identity(
                path,
                label=label,
                max_bytes=min(_MAX_IDENTITY_FILE_BYTES, remaining_bytes),
            )
            identity_bytes += identity[1]
            if identity_bytes > _MAX_CONFIGURATION_IDENTITY_BYTES:
                raise IsolationError(
                    "Darwin configuration exceeds its aggregate identity byte cap"
                )
            identity_cache[path] = identity
            return identity

        read_paths: list[dict[str, object]] = []
        for path in self._read_paths:
            mode = path.stat().st_mode
            regular = stat.S_ISREG(mode)
            read_paths.append(
                {
                    "path": path.as_posix(),
                    "kind": (
                        "directory"
                        if stat.S_ISDIR(mode)
                        else "regular-file" if regular else "special-file"
                    ),
                    "file_digest": (
                        regular_identity(
                            path,
                            label="Darwin configured read file",
                        )[0]
                        if regular
                        else None
                    ),
                }
            )
        overrides = [
            {
                "alias": alias,
                "path": path.as_posix(),
                "file_digest": regular_identity(
                    path,
                    label="Darwin executable override",
                )[0],
            }
            for alias, path in sorted(self._executable_overrides.items())
        ]
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "executor_implementation_digest": self.implementation_digest(),
                    "execution_roots": [
                        path.as_posix() for path in self._execution_roots
                    ],
                    "fixed_environment_keys": sorted(_FIXED_ENVIRONMENT_KEYS),
                    "max_capture_bytes": self._max_capture_bytes,
                    "max_output_bytes": self._max_output_bytes,
                    "max_output_files": self._max_output_files,
                    "max_output_depth": self._max_output_depth,
                    "max_timeout_seconds": _MAX_TIMEOUT_SECONDS,
                    "max_configuration_identity_bytes": (
                        _MAX_CONFIGURATION_IDENTITY_BYTES
                    ),
                    "read_paths": read_paths,
                    "executable_overrides": overrides,
                }
            )
        )

    @staticmethod
    def _validated_read_paths(paths: tuple[Path, ...]) -> tuple[Path, ...]:
        if type(paths) is not tuple:
            raise SchemaError("Darwin read paths must be an exact tuple")
        ExperimentalDarwinVerifierExecutor._require_path_collection_bounds(
            paths,
            label="Darwin read paths",
            max_count=_MAX_CONFIGURED_READ_PATHS,
        )
        forbidden = {
            Path("/"),
            Path("/Users"),
            Path("/private"),
            Path("/private/var"),
            Path("/private/tmp"),
            Path("/tmp"),
            Path("/Volumes"),
            Path.home().resolve(),
        }
        result: list[Path] = []
        for raw_path in paths:
            candidate = Path(raw_path)
            try:
                resolved = candidate.resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise SchemaError("Darwin read path does not resolve") from exc
            if resolved in forbidden:
                raise SchemaError(f"refusing broad Darwin read path: {resolved}")
            if not resolved.is_file() and not resolved.is_dir():
                raise SchemaError("Darwin read path must be a file or directory")
            if resolved not in result:
                result.append(resolved)
        return tuple(result)

    @classmethod
    def implementation_digest(cls) -> str:
        """Hash the exact experimental implementation closure."""

        module_root = Path(__file__).resolve().parent
        core_root = module_root.parent / "proofgraph"
        sources = {
            "proofgraph/canonical.py": core_root.joinpath("canonical.py"),
            "proofgraph/errors.py": core_root.joinpath("errors.py"),
            "proofgraph/interfaces.py": core_root.joinpath("interfaces.py"),
            "proofgraph_research/_experimental_darwin_sandbox_worker.py": module_root
            / "_experimental_darwin_sandbox_worker.py",
            "proofgraph_research/_experimental_darwin_verifier.py": Path(__file__).resolve(),
        }
        source_digests = {
            name: _streaming_regular_file_identity(
                path,
                label=f"Darwin executor source {name}",
                max_bytes=_MAX_IDENTITY_FILE_BYTES,
            )[0]
            for name, path in sources.items()
        }
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "interface_version": cls.interface_version,
                    "isolation_backend": cls.isolation_backend,
                    "authority_eligible": cls.authority_eligible,
                    "source_digests": source_digests,
                }
            )
        )

    @property
    def capability_report(self) -> DarwinSeatbeltCapabilityReport:
        return self._capability_report

    @property
    def configuration_digest(self) -> str:
        return self._configuration_digest

    @staticmethod
    def _validate_environment(environment: object) -> dict[str, str]:
        if not isinstance(environment, Mapping):
            raise SchemaError("execution environment must be a mapping")
        if len(environment) > _MAX_ENVIRONMENT_KEYS:
            raise SchemaError("execution environment exceeds its key cap")
        result: dict[str, str] = {}
        total_bytes = 0
        for key, value in environment.items():
            if not isinstance(key, str) or _SAFE_ENVIRONMENT_KEY.fullmatch(key) is None:
                raise SchemaError(f"unsafe environment key: {key!r}")
            if (
                key in _BLOCKED_ENVIRONMENT_KEYS
                or key in _FIXED_ENVIRONMENT_KEYS
                or key.startswith("DYLD_")
                or key.startswith("__XPC_DYLD_")
            ):
                raise SchemaError(f"blocked environment key: {key}")
            if not isinstance(value, str) or "\x00" in value:
                raise SchemaError(f"environment value for {key} must be a safe string")
            try:
                encoded_key = key.encode("utf-8")
                encoded_value = value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise SchemaError(
                    f"environment value for {key!r} contains invalid Unicode"
                ) from exc
            encoded_size = len(encoded_key) + len(encoded_value)
            if len(encoded_value) > _MAX_ENVIRONMENT_VALUE_BYTES:
                raise SchemaError(f"environment value for {key} exceeds its byte cap")
            total_bytes += encoded_size
            if total_bytes > _MAX_ENVIRONMENT_BYTES:
                raise SchemaError("execution environment exceeds its aggregate byte cap")
            result[key] = value
        return result

    def resolved_executable_identity(self, executable: str) -> tuple[Path, str]:
        if not isinstance(executable, str) or not executable or "\x00" in executable:
            raise SchemaError("executable alias must be a non-empty safe string")
        if "/" in executable:
            try:
                resolved = Path(executable).resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise SchemaError("executable path does not resolve") from exc
        elif executable in self._executable_overrides:
            resolved = self._executable_overrides[executable]
        else:
            found = shutil.which(executable, path="/usr/bin:/bin:/usr/sbin:/sbin")
            if found is None:
                raise SchemaError(f"executable not found in frozen PATH: {executable}")
            resolved = Path(found).resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise SchemaError(f"command is not executable: {resolved}")
        return resolved, _streaming_regular_file_identity(
            resolved,
            label="Darwin target executable",
            max_bytes=_MAX_IDENTITY_FILE_BYTES,
        )[0]

    def _resolve_command(
        self, command: tuple[str, ...]
    ) -> tuple[tuple[str, ...], Path, str]:
        if (
            not isinstance(command, tuple)
            or not command
            or any(not isinstance(part, str) or "\x00" in part for part in command)
        ):
            raise SchemaError("command must be a non-empty tuple of safe strings")
        if len(command) > _MAX_COMMAND_PARTS:
            raise SchemaError("command exceeds its argument-count cap")
        try:
            command_bytes = sum(len(part.encode("utf-8")) for part in command)
        except UnicodeEncodeError as exc:
            raise SchemaError("command contains invalid Unicode") from exc
        if command_bytes > _MAX_COMMAND_BYTES:
            raise SchemaError("command exceeds its aggregate byte cap")
        resolved, executable_digest = self.resolved_executable_identity(command[0])
        return (resolved.as_posix(), *command[1:]), resolved, executable_digest

    def _require_runtime_identity(self) -> tuple[Path, Path, Path]:
        machine, kernel_release, macos_version, translated = _require_native_darwin()
        report = self._capability_report
        if (
            machine != report.machine
            or kernel_release != report.kernel_release
            or macos_version != report.macos_version
            or translated != report.translated_process
        ):
            raise IsolationError("Darwin runtime identity changed after capability probe")
        runner = _require_regular_executable(
            Path(report.sandbox_exec_path), label="sandbox-exec"
        )
        observed_digest = _streaming_regular_file_identity(
            runner,
            label="sandbox-exec",
            max_bytes=_MAX_IDENTITY_FILE_BYTES,
        )[0]
        if not hmac.compare_digest(observed_digest, report.sandbox_exec_digest):
            raise IsolationError("sandbox-exec bytes changed after capability probe")
        launcher = _require_regular_executable(
            Path(sys.executable), label="Darwin isolated launcher Python"
        )
        if (
            launcher.as_posix() != report.launcher_executable_path
            or not hmac.compare_digest(
                _streaming_regular_file_identity(
                    launcher,
                    label="Darwin isolated launcher Python",
                    max_bytes=_MAX_IDENTITY_FILE_BYTES,
                )[0],
                report.launcher_executable_digest,
            )
        ):
            raise IsolationError("Darwin launcher Python changed after capability probe")
        if not hmac.compare_digest(
            self.implementation_digest(), report.executor_implementation_digest
        ):
            raise IsolationError("Darwin executor implementation changed after capability probe")
        if not hmac.compare_digest(
            self._compute_configuration_digest(), self._configuration_digest
        ):
            raise IsolationError("Darwin executor configuration changed after construction")
        helper = Path(__file__).resolve().with_name(
            "_experimental_darwin_sandbox_worker.py"
        )
        if not helper.is_file():
            raise IsolationError("Darwin sandbox helper is unavailable")
        return runner, launcher, helper

    @staticmethod
    def _execution_environment(
        output: Path,
        request_environment: Mapping[str, str],
    ) -> dict[str, str]:
        environment = {
            "HOME": "/nonexistent",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "PROOFGRAPH_OUTPUT_DIR": output.as_posix(),
            "PYTHONHASHSEED": "0",
            "TMPDIR": output.as_posix(),
            "TZ": "UTC",
        }
        environment.update(request_environment)
        return environment

    def _launcher_configuration(
        self,
        *,
        runner: Path,
        command: tuple[str, ...],
        executable: Path,
        working: Path,
        inputs: tuple[Path, ...],
        output: Path,
        environment: Mapping[str, str],
        timeout_seconds: float,
    ) -> bytes:
        read_paths = tuple(
            dict.fromkeys((*self._read_paths, executable, working, *inputs, output))
        )
        sandbox_command = _seatbelt_invocation(
            runner=runner,
            command=command,
            read_paths=read_paths,
            output_path=output,
        )
        payload = canonical_json_bytes(
            {
                "command": list(sandbox_command),
                "cpu_seconds": timeout_seconds,
                "cwd": working.as_posix(),
                "environment": dict(environment),
                "file_bytes": max(
                    self._max_output_bytes,
                    self._max_capture_bytes,
                ),
                "open_files": 128,
            }
        )
        if len(payload) > _MAX_LAUNCHER_CONFIG_BYTES:
            raise SchemaError("Darwin launcher configuration exceeds its byte cap")
        return payload

    @staticmethod
    def _validate_request_limits(request: ExecutionRequest) -> None:
        if type(request) is not ExecutionRequest:
            raise SchemaError("request must be the exact ExecutionRequest type")
        if request.network_policy != "disabled":
            raise IsolationError("Darwin verifier supports only disabled network")
        if request.process_limit != 1:
            raise IsolationError("Darwin verifier requires process_limit=1")
        if request.memory_bytes is not None:
            raise IsolationError(
                "experimental Darwin executor cannot enforce ProofGraph's exact "
                "memory budget"
            )
        if request.timeout_seconds is None:
            raise IsolationError("Darwin verifier requires a finite wall timeout")
        if (
            isinstance(request.timeout_seconds, bool)
            or not isinstance(request.timeout_seconds, (int, float))
            or request.timeout_seconds <= 0
            or not math.isfinite(request.timeout_seconds)
            or request.timeout_seconds > _MAX_TIMEOUT_SECONDS
        ):
            raise SchemaError("timeout_seconds is outside the finite positive bound")

    def can_enforce(self, request: ExecutionRequest) -> bool:
        """Affirm only the narrow controls this experimental backend enforces."""

        try:
            self._validate_request_limits(request)
            request_environment = self._validate_environment(request.environment)
            command, executable, _executable_digest = self._resolve_command(
                request.command
            )
            runner, _launcher, _helper = self._require_runtime_identity()
            working, inputs = self._resolved_request_read_paths(request)
            output = self._resolve_narrow_output(request.output_directory)
            self._require_empty_output(output)
            self._require_nonoverlapping_output(
                output=output, read_only=(working, *inputs)
            )
            environment = self._execution_environment(output, request_environment)
            self._launcher_configuration(
                runner=runner,
                command=command,
                executable=executable,
                working=working,
                inputs=inputs,
                output=output,
                environment=environment,
                timeout_seconds=float(request.timeout_seconds),
            )
        except (IsolationError, OSError, RuntimeError, SchemaError, TypeError):
            return False
        return True

    @staticmethod
    def _resolve_narrow_output(output: Path) -> Path:
        if not isinstance(output, Path):
            raise SchemaError("output_directory must be a Path")
        if output.is_symlink():
            raise IsolationError("Darwin output directory must not be a symbolic link")
        resolved = output.resolve(strict=True)
        forbidden = {
            Path("/"),
            Path("/Users"),
            Path("/private"),
            Path("/private/var"),
            Path("/private/tmp"),
            Path("/tmp"),
            Path("/Volumes"),
            Path.home().resolve(),
        }
        if resolved in forbidden:
            raise IsolationError(f"refusing broad Darwin writable path: {resolved}")
        if not resolved.is_dir():
            raise SchemaError("output_directory must be a directory")
        return resolved

    @staticmethod
    def _require_private_output_metadata(
        metadata: os.stat_result,
        *,
        label: str,
    ) -> None:
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
            raise IsolationError(
                f"{label} must be executor-user-owned and not shared-writable"
            )

    def _require_empty_output(self, output: Path) -> tuple[int, int]:
        if not any(output == root or root in output.parents for root in self._execution_roots):
            raise IsolationError("Darwin output directory is outside approved execution roots")
        if output in self._execution_roots:
            raise IsolationError("Darwin output directory must be below an execution root")
        metadata = output.stat(follow_symlinks=False)
        if not stat.S_ISDIR(metadata.st_mode):
            raise IsolationError("Darwin output root is not a directory")
        self._require_private_output_metadata(
            metadata,
            label="Darwin output directory",
        )
        with os.scandir(output) as entries:
            if next(entries, None) is None:
                return metadata.st_dev, metadata.st_ino
        raise IsolationError("Darwin output directory must be empty before execution")

    @staticmethod
    def _resolved_request_read_paths(
        request: ExecutionRequest,
    ) -> tuple[Path, tuple[Path, ...]]:
        if not isinstance(request.working_directory, Path):
            raise SchemaError("working_directory must be a Path")
        if request.working_directory.is_symlink():
            raise IsolationError("Darwin working directory must not be a symbolic link")
        working = request.working_directory.resolve(strict=True)
        if not working.is_dir():
            raise SchemaError("working_directory must be a directory")
        forbidden = {
            Path("/"),
            Path("/Users"),
            Path("/private"),
            Path("/private/var"),
            Path("/private/tmp"),
            Path("/tmp"),
            Path("/Volumes"),
            Path.home().resolve(),
        }
        if working in forbidden:
            raise IsolationError(f"refusing broad Darwin working path: {working}")
        if type(request.input_paths) is not tuple:
            raise SchemaError("input_paths must be an exact tuple")
        ExperimentalDarwinVerifierExecutor._require_path_collection_bounds(
            request.input_paths,
            label="Darwin input paths",
            max_count=_MAX_INPUT_PATHS,
        )
        inputs: list[Path] = []
        for raw_path in request.input_paths:
            if not isinstance(raw_path, Path):
                raise SchemaError("each Darwin input path must be a Path")
            if raw_path.is_symlink():
                raise IsolationError("Darwin input paths must not be symbolic links")
            path = raw_path.resolve(strict=True)
            if path in forbidden:
                raise IsolationError(f"refusing broad Darwin input path: {path}")
            if not path.is_file() and not path.is_dir():
                raise SchemaError("input path must be a regular file or directory")
            if path in inputs:
                raise SchemaError("Darwin input paths must be unique")
            inputs.append(path)
        return working, tuple(inputs)

    @staticmethod
    def _require_nonoverlapping_output(
        *, output: Path, read_only: tuple[Path, ...]
    ) -> None:
        for path in read_only:
            if output == path or output in path.parents:
                raise IsolationError("output directory cannot contain a read-only input")

    def _output_paths(
        self,
        output: Path,
        *,
        root_identity: tuple[int, int],
        allow_live_unlink_races: bool = False,
        collect_paths: bool = True,
    ) -> tuple[Path, ...]:
        try:
            root_metadata = output.stat(follow_symlinks=False)
        except OSError as exc:
            raise IsolationError("Darwin sandbox output root is unavailable") from exc
        if (
            not stat.S_ISDIR(root_metadata.st_mode)
            or (root_metadata.st_dev, root_metadata.st_ino) != root_identity
        ):
            raise IsolationError("Darwin sandbox output root identity changed")
        self._require_private_output_metadata(
            root_metadata,
            label="Darwin sandbox output root",
        )
        paths: list[Path] = []
        total_bytes = 0
        entry_count = 0
        pending = [(output, 0)]
        while pending:
            directory, directory_depth = pending.pop()
            try:
                iterator = os.scandir(directory)
            except FileNotFoundError:
                if allow_live_unlink_races:
                    continue
                raise IsolationError(
                    "sandbox output changed during final integrity scan"
                ) from None
            except OSError as exc:
                raise IsolationError("cannot inspect Darwin sandbox output") from exc
            try:
                with iterator:
                    for entry in iterator:
                        path = Path(entry.path)
                        try:
                            metadata = entry.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            if allow_live_unlink_races:
                                continue
                            raise IsolationError(
                                "sandbox output changed during final integrity scan"
                            ) from None
                        entry_depth = directory_depth + 1
                        entry_count += 1
                        if entry_count > self._max_output_files:
                            raise DarwinShadowResourceLimit(
                                "Darwin sandbox output exceeds its entry-count cap"
                            )
                        if entry_depth > self._max_output_depth:
                            raise DarwinShadowResourceLimit(
                                "Darwin sandbox output exceeds its path-depth cap"
                            )
                        if stat.S_ISLNK(metadata.st_mode):
                            raise IsolationError(
                                f"sandbox output contains a symbolic link: {path}"
                            )
                        if stat.S_ISREG(metadata.st_mode):
                            self._require_private_output_metadata(
                                metadata,
                                label="Darwin sandbox output file",
                            )
                            if metadata.st_nlink != 1:
                                raise IsolationError(
                                    "sandbox output contains a multiply-linked "
                                    f"file: {path}"
                                )
                            total_bytes += metadata.st_size
                            if total_bytes > self._max_output_bytes:
                                raise DarwinShadowResourceLimit(
                                    "Darwin sandbox output exceeds its aggregate "
                                    "byte cap"
                                )
                            if collect_paths:
                                paths.append(path)
                        elif stat.S_ISDIR(metadata.st_mode):
                            self._require_private_output_metadata(
                                metadata,
                                label="Darwin sandbox output directory",
                            )
                            pending.append((path, entry_depth))
                        else:
                            raise IsolationError(
                                f"sandbox output contains a special file: {path}"
                            )
            except OSError as exc:
                if isinstance(exc, FileNotFoundError) and allow_live_unlink_races:
                    continue
                raise IsolationError("cannot inspect Darwin sandbox output") from exc
        return tuple(sorted(paths)) if collect_paths else ()

    @staticmethod
    def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
        if process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except PermissionError:
            # Darwin can report EPERM when the just-exited session leader is
            # being reaped concurrently.  Recheck that race first; if it is
            # still live, kill the directly owned child so cleanup cannot leak
            # it or mask the original validation result.
            if process.poll() is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass

    @staticmethod
    def _read_bounded_capture(handle, limit: int) -> bytes:  # type: ignore[no-untyped-def]
        handle.seek(0)
        payload = handle.read(limit + 1)
        if len(payload) >= limit:
            raise DarwinShadowResourceLimit(
                "Darwin sandbox diagnostic stream exceeds its byte cap"
            )
        return payload

    def require_authoritative(self) -> None:
        raise IsolationError(
            "experimental native Darwin execution is not certification authority"
        )

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self._validate_request_limits(request)
        runner, launcher, helper = self._require_runtime_identity()
        command, executable, executable_digest = self._resolve_command(request.command)
        working, inputs = self._resolved_request_read_paths(request)
        output = self._resolve_narrow_output(request.output_directory)
        output_identity = self._require_empty_output(output)
        self._require_nonoverlapping_output(
            output=output, read_only=(working, *inputs)
        )

        environment = self._execution_environment(
            output,
            self._validate_environment(request.environment),
        )
        timeout_seconds = float(request.timeout_seconds)
        launcher_configuration = self._launcher_configuration(
            runner=runner,
            command=command,
            executable=executable,
            working=working,
            inputs=inputs,
            output=output,
            environment=environment,
            timeout_seconds=timeout_seconds,
        )

        status_read_fd, status_write_fd = os.pipe()
        process: subprocess.Popen[bytes] | None = None
        timed_out = False
        resource_limited = False
        invalid_output_during_run: IsolationError | None = None
        started = time.monotonic()
        try:
            with (
                tempfile.TemporaryFile() as config_handle,
                tempfile.TemporaryFile() as stdout_handle,
                tempfile.TemporaryFile() as stderr_handle,
            ):
                config_handle.write(launcher_configuration)
                config_handle.seek(0)
                worker = (
                    launcher.as_posix(),
                    "-I",
                    "-S",
                    "-B",
                    helper.as_posix(),
                    "--config-fd",
                    str(config_handle.fileno()),
                    "--status-fd",
                    str(status_write_fd),
                )
                process = subprocess.Popen(
                    worker,
                    cwd=helper.parent,
                    env={
                        "HOME": "/nonexistent",
                        "LANG": "C",
                        "LC_ALL": "C",
                        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                        "PYTHONHASHSEED": "0",
                        "TZ": "UTC",
                    },
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_handle,
                    stderr=stderr_handle,
                    pass_fds=(config_handle.fileno(), status_write_fd),
                    start_new_session=True,
                )
                os.close(status_write_fd)
                status_write_fd = -1
                deadline = started + timeout_seconds
                while process.poll() is None:
                    if (
                        os.fstat(stdout_handle.fileno()).st_size
                        >= self._max_capture_bytes
                        or os.fstat(stderr_handle.fileno()).st_size
                        >= self._max_capture_bytes
                    ):
                        resource_limited = True
                        self._kill_process_group(process)
                    try:
                        self._output_paths(
                            output,
                            root_identity=output_identity,
                            allow_live_unlink_races=True,
                            collect_paths=False,
                        )
                    except DarwinShadowResourceLimit:
                        resource_limited = True
                        self._kill_process_group(process)
                    except IsolationError as exc:
                        invalid_output_during_run = exc
                        self._kill_process_group(process)
                    if time.monotonic() >= deadline:
                        timed_out = True
                        self._kill_process_group(process)
                    if process.poll() is None:
                        time.sleep(_OUTPUT_MONITOR_INTERVAL_SECONDS)
                process.wait(timeout=5)
                try:
                    stdout = self._read_bounded_capture(
                        stdout_handle, self._max_capture_bytes
                    )
                    stderr = self._read_bounded_capture(
                        stderr_handle, self._max_capture_bytes
                    )
                except DarwinShadowResourceLimit as exc:
                    resource_limited = True
                    stdout = b""
                    stderr = str(exc).encode("utf-8")
        except BaseException:
            if process is not None:
                self._kill_process_group(process)
                try:
                    process.wait(timeout=5)
                except (OSError, subprocess.SubprocessError):
                    pass
            os.close(status_read_fd)
            status_read_fd = -1
            raise
        finally:
            if status_write_fd >= 0:
                os.close(status_write_fd)
        elapsed = time.monotonic() - started

        try:
            setup_diagnostic = os.read(status_read_fd, 8193)
        finally:
            os.close(status_read_fd)
        if len(setup_diagnostic) > 8192:
            setup_diagnostic = b'{"diagnostic_class":"invalid-setup-diagnostic"}'

        try:
            executable_stable = hmac.compare_digest(
                _streaming_regular_file_identity(
                    executable,
                    label="Darwin target executable",
                    max_bytes=_MAX_IDENTITY_FILE_BYTES,
                )[0],
                executable_digest,
            )
        except (IsolationError, OSError):
            executable_stable = False
        if not executable_stable:
            invalid_output_during_run = IsolationError(
                "target executable changed during Darwin execution"
            )

        if timed_out:
            status = "timed_out"
        elif resource_limited:
            status = "resource_limit"
        elif setup_diagnostic:
            status = "sandbox_failure"
            stderr += b"\n" + setup_diagnostic
        elif invalid_output_during_run is not None:
            status = "invalid_output"
            stderr += b"\n" + str(invalid_output_during_run).encode("utf-8")
        elif process.returncode == -signal.SIGXFSZ:
            status = "resource_limit"
        elif process.returncode == 0:
            status = "succeeded"
        elif process.returncode is not None and process.returncode < 0:
            status = "signaled"
        else:
            status = "failed"
        try:
            outputs = self._output_paths(
                output,
                root_identity=output_identity,
            )
        except DarwinShadowResourceLimit as exc:
            status = "resource_limit"
            stderr += f"\n{exc}".encode("utf-8")
            outputs = ()
        except IsolationError as exc:
            status = "invalid_output"
            stderr += f"\n{exc}".encode("utf-8")
            outputs = ()
        return ExecutionResult(
            exit_code=process.returncode,
            exit_status=status,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=elapsed,
            timed_out=timed_out,
            peak_memory_bytes=None,
            isolation_backend=self.isolation_backend,
            output_paths=outputs,
        )


@dataclass(frozen=True, slots=True)
class ExecutionBehaviorFingerprint:
    """Stable, backend-neutral fingerprint of one observed execution result."""

    interface_version: ClassVar[str] = "proofgraph.execution-behavior-fingerprint/1"

    exit_code: int | None
    exit_status: str
    timed_out: bool
    stdout_digest: str
    stdout_size: int
    stderr_digest: str
    stderr_size: int
    outputs: tuple[tuple[str, str, int, bool], ...]

    def __post_init__(self) -> None:
        if self.exit_code is not None and (
            isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int)
        ):
            raise SchemaError("exit_code must be an integer or null")
        if (
            not isinstance(self.exit_status, str)
            or not self.exit_status
            or self.exit_status.strip() != self.exit_status
        ):
            raise SchemaError("exit_status must be a canonical string")
        if type(self.timed_out) is not bool:
            raise SchemaError("timed_out must be a boolean")
        validate_digest(self.stdout_digest)
        validate_digest(self.stderr_digest)
        for size in (self.stdout_size, self.stderr_size):
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise SchemaError("stream sizes must be non-negative integers")
        if type(self.outputs) is not tuple:
            raise SchemaError("outputs must be a tuple of immutable four-field records")
        if len(self.outputs) > _MAX_FINGERPRINT_OUTPUTS:
            raise SchemaError("fingerprint outputs exceed their entry-count cap")
        if any(type(item) is not tuple or len(item) != 4 for item in self.outputs):
            raise SchemaError("outputs must be a tuple of immutable four-field records")
        previous = ""
        path_bytes = 0
        for relative, digest, size, executable in self.outputs:
            if (
                not isinstance(relative, str)
                or not relative
                or relative.startswith("/")
                or any(part in {"", ".", ".."} for part in relative.split("/"))
                or relative <= previous
            ):
                raise SchemaError("output paths must be unique sorted relative paths")
            try:
                path_bytes += len(relative.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise SchemaError("output path contains invalid Unicode") from exc
            if path_bytes > _MAX_FINGERPRINT_PATH_BYTES:
                raise SchemaError(
                    "fingerprint outputs exceed their aggregate path-byte cap"
                )
            validate_digest(digest)
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise SchemaError("output size must be a non-negative integer")
            if type(executable) is not bool:
                raise SchemaError("output executable marker must be a boolean")
            previous = relative

    @classmethod
    def from_result(
        cls, result: ExecutionResult, *, output_directory: Path
    ) -> "ExecutionBehaviorFingerprint":
        if type(result) is not ExecutionResult:
            raise SchemaError("result must be the exact ExecutionResult type")
        root = output_directory.resolve(strict=True)
        if len(result.output_paths) > _MAX_FINGERPRINT_OUTPUTS:
            raise IsolationError(
                "differential execution outputs exceed their entry-count cap"
            )
        outputs: list[tuple[str, str, int, bool]] = []
        total_bytes = 0
        path_bytes = 0
        for raw_path in result.output_paths:
            if raw_path.is_symlink():
                raise IsolationError("cannot fingerprint a symbolic-link output")
            path = raw_path.resolve(strict=True)
            if root not in path.parents:
                raise IsolationError("execution output escapes its declared root")
            if not path.is_file():
                raise IsolationError("execution output is not a regular file")
            remaining_bytes = _MAX_FINGERPRINT_BYTES - total_bytes
            try:
                current_size = path.stat(follow_symlinks=False).st_size
            except OSError as exc:
                raise IsolationError(
                    "differential execution output is unavailable"
                ) from exc
            if current_size > remaining_bytes:
                raise IsolationError(
                    "differential execution outputs exceed their aggregate byte cap"
                )
            digest, size, mode = _streaming_regular_file_identity(
                path,
                label="differential execution output",
                max_bytes=remaining_bytes,
            )
            total_bytes += size
            if total_bytes > _MAX_FINGERPRINT_BYTES:
                raise IsolationError(
                    "differential execution outputs exceed their aggregate byte cap"
                )
            relative = path.relative_to(root).as_posix()
            path_bytes += len(relative.encode("utf-8"))
            if path_bytes > _MAX_FINGERPRINT_PATH_BYTES:
                raise IsolationError(
                    "differential execution outputs exceed their aggregate path-byte cap"
                )
            outputs.append(
                (
                    relative,
                    digest,
                    size,
                    bool(mode & stat.S_IXUSR),
                )
            )
        outputs.sort(key=lambda item: item[0])
        return cls(
            exit_code=result.exit_code,
            exit_status=result.exit_status,
            timed_out=result.timed_out,
            stdout_digest=sha256_digest(result.stdout),
            stdout_size=len(result.stdout),
            stderr_digest=sha256_digest(result.stderr),
            stderr_size=len(result.stderr),
            outputs=tuple(outputs),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "interface_version": self.interface_version,
            "exit_code": self.exit_code,
            "exit_status": self.exit_status,
            "timed_out": self.timed_out,
            "stdout_digest": self.stdout_digest,
            "stdout_size": self.stdout_size,
            "stderr_digest": self.stderr_digest,
            "stderr_size": self.stderr_size,
            "outputs": [
                {
                    "relative_path": relative,
                    "payload_digest": digest,
                    "size": size,
                    "executable": executable,
                }
                for relative, digest, size, executable in self.outputs
            ],
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


@dataclass(frozen=True, slots=True)
class DarwinLinuxDifferentialObservation:
    """Deterministic comparison record that grants no verification authority."""

    interface_version: ClassVar[str] = "proofgraph.darwin-linux-differential/2"
    authority_eligible: ClassVar[bool] = False

    suite_digest: str
    darwin_capability_report_digest: str
    darwin_executor_implementation_digest: str
    darwin_executor_configuration_digest: str
    linux_executor_authority_digest: str
    darwin_cases: tuple[tuple[str, str], ...]
    linux_cases: tuple[tuple[str, str], ...]
    matching_cases: tuple[str, ...]
    mismatching_cases: tuple[str, ...]

    def __post_init__(self) -> None:
        for value in (
            self.suite_digest,
            self.darwin_capability_report_digest,
            self.darwin_executor_implementation_digest,
            self.darwin_executor_configuration_digest,
            self.linux_executor_authority_digest,
        ):
            validate_digest(value)
        for name, value in (
            ("darwin_cases", self.darwin_cases),
            ("linux_cases", self.linux_cases),
            ("matching_cases", self.matching_cases),
            ("mismatching_cases", self.mismatching_cases),
        ):
            if type(value) is not tuple:
                raise SchemaError(f"{name} must be an immutable tuple")
        if any(
            type(item) is not tuple or len(item) != 2
            for item in (*self.darwin_cases, *self.linux_cases)
        ):
            raise SchemaError("differential cases must be immutable name/digest pairs")
        darwin_names = tuple(name for name, _digest in self.darwin_cases)
        linux_names = tuple(name for name, _digest in self.linux_cases)
        if not darwin_names or darwin_names != tuple(sorted(set(darwin_names))):
            raise SchemaError("Darwin cases must be non-empty, unique, and sorted")
        if linux_names != darwin_names:
            raise SchemaError("Darwin and Linux differential cases must match exactly")
        for name, digest in (*self.darwin_cases, *self.linux_cases):
            if _SAFE_CASE_NAME.fullmatch(name) is None:
                raise SchemaError(f"invalid differential case name: {name!r}")
            validate_digest(digest)
        expected_matching = tuple(
            name
            for (name, darwin_digest), (_other_name, linux_digest) in zip(
                self.darwin_cases, self.linux_cases, strict=True
            )
            if hmac.compare_digest(darwin_digest, linux_digest)
        )
        expected_mismatching = tuple(
            name for name in darwin_names if name not in set(expected_matching)
        )
        if self.matching_cases != expected_matching:
            raise SchemaError("matching cases do not agree with fingerprint digests")
        if self.mismatching_cases != expected_mismatching:
            raise SchemaError("mismatching cases do not agree with fingerprint digests")

    @property
    def exact_behavior_match(self) -> bool:
        return not self.mismatching_cases

    @classmethod
    def compare(
        cls,
        *,
        suite_digest: str,
        darwin_capabilities: DarwinSeatbeltCapabilityReport,
        darwin_executor_configuration_digest: str,
        linux_executor_authority_digest: str,
        darwin_results: Mapping[str, ExecutionBehaviorFingerprint],
        linux_results: Mapping[str, ExecutionBehaviorFingerprint],
    ) -> "DarwinLinuxDifferentialObservation":
        validate_digest(suite_digest)
        validate_digest(darwin_executor_configuration_digest)
        validate_digest(linux_executor_authority_digest)
        if type(darwin_capabilities) is not DarwinSeatbeltCapabilityReport:
            raise SchemaError("Darwin capabilities must be an exact capability report")
        if not isinstance(darwin_results, Mapping) or not isinstance(
            linux_results, Mapping
        ):
            raise SchemaError("differential results must be mappings")
        if set(darwin_results) != set(linux_results) or not darwin_results:
            raise SchemaError("Darwin and Linux result case sets must match and be non-empty")
        if any(
            not isinstance(name, str) or _SAFE_CASE_NAME.fullmatch(name) is None
            for name in darwin_results
        ):
            raise SchemaError("differential case names are invalid")
        names = tuple(sorted(darwin_results))
        darwin_cases: list[tuple[str, str]] = []
        linux_cases: list[tuple[str, str]] = []
        for name in names:
            if not isinstance(name, str) or _SAFE_CASE_NAME.fullmatch(name) is None:
                raise SchemaError(f"invalid differential case name: {name!r}")
            darwin = darwin_results[name]
            linux = linux_results[name]
            if type(darwin) is not ExecutionBehaviorFingerprint or type(
                linux
            ) is not ExecutionBehaviorFingerprint:
                raise SchemaError("differential values must be exact fingerprints")
            darwin_cases.append((name, darwin.digest))
            linux_cases.append((name, linux.digest))
        matching = tuple(
            name
            for (name, darwin_digest), (_other, linux_digest) in zip(
                darwin_cases, linux_cases, strict=True
            )
            if hmac.compare_digest(darwin_digest, linux_digest)
        )
        mismatching = tuple(name for name in names if name not in set(matching))
        return cls(
            suite_digest=suite_digest,
            darwin_capability_report_digest=darwin_capabilities.digest,
            darwin_executor_implementation_digest=(
                darwin_capabilities.executor_implementation_digest
            ),
            darwin_executor_configuration_digest=(
                darwin_executor_configuration_digest
            ),
            linux_executor_authority_digest=linux_executor_authority_digest,
            darwin_cases=tuple(darwin_cases),
            linux_cases=tuple(linux_cases),
            matching_cases=matching,
            mismatching_cases=mismatching,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "interface_version": self.interface_version,
            "authority_eligible": self.authority_eligible,
            "exact_behavior_match": self.exact_behavior_match,
            "suite_digest": self.suite_digest,
            "darwin_capability_report_digest": self.darwin_capability_report_digest,
            "darwin_executor_implementation_digest": self.darwin_executor_implementation_digest,
            "darwin_executor_configuration_digest": self.darwin_executor_configuration_digest,
            "linux_executor_authority_digest": self.linux_executor_authority_digest,
            "darwin_cases": [
                {"case": name, "fingerprint_digest": digest}
                for name, digest in self.darwin_cases
            ],
            "linux_cases": [
                {"case": name, "fingerprint_digest": digest}
                for name, digest in self.linux_cases
            ],
            "matching_cases": list(self.matching_cases),
            "mismatching_cases": list(self.mismatching_cases),
            "non_authority_reason": (
                "differential agreement is an observation, not host qualification "
                "or mathematical verification authority"
            ),
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


__all__ = [
    "DarwinLinuxDifferentialObservation",
    "DarwinSeatbeltCapabilityReport",
    "ExecutionBehaviorFingerprint",
    "ExperimentalDarwinVerifierExecutor",
    "probe_darwin_seatbelt_capabilities",
]
