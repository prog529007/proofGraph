"""Production host discovery and a no-model probe for live Spider Codex.

The live boundary deliberately accepts only explicit read-only mount roots.
This module discovers the bounded native-Codex closure used on the experiment
host and composes it into :class:`SpiderLiveCodexBoundaryConfig`.  Discovery
never searches a repository, inherits no environment variables, and invokes
``ldd`` without a shell under independent time and output ceilings.

The deployment uses Codex's bundled, static ``codex-resources/bwrap`` as the
*outer* namespace constructor.  The system ``/usr/bin/bwrap`` remains visible
inside that namespace for the nested Codex permission sandbox.  This split is
intentional: on the experiment host the system executable receives an
AppArmor transition when launched from the host, while the bundled outer
binary permits the nested system-bubblewrap operation used by Codex.

``run_spider_live_codex_sandbox_probe`` calls only ``codex sandbox``.  It does
not start an agent, contact a model, or make a network request.  Its fixed
probe opens neither protected file successfully (and never reads either
file), proves a temporary workspace write succeeds, and requires socket
creation to be allowed without connecting it to any endpoint.  It also proves
that the identity-bound bundled ripgrep is callable as ``rg`` through the
fixed model-command path.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import sysconfig
import tempfile
import time
from typing import Final

from proofgraph.canonical import sha256_digest, validate_digest
from proofgraph_research import codex_worker as _codex_worker

from . import end_to_end_live as _live
from .end_to_end_lean import LEAN_ARCHIVE_MAX_BYTES, extract_lean_project_archive
from .end_to_end_runtime import (
    FOUR_TWOS_AUDIT_PATH,
    FOUR_TWOS_AUDIT_SOURCE,
    FOUR_TWOS_SOURCE_PATH,
)
from .lean_role_runtime import (
    SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
    SPIDER_LEAN_ROLE_RUNTIME_ROOT,
    LeanRoleRuntimeError,
    ensure_lean_role_runtime,
    inspect_lean_role_runtime,
)


class SpiderLiveCodexDeploymentError(RuntimeError):
    """Native Codex deployment discovery or its security probe failed."""


SPIDER_LIVE_CODEX_SANDBOX_PROBE_PROFILE: Final[str] = (
    "proofgraph.spiders.research.live-codex-sandbox-probe/5"
)
SPIDER_LIVE_CODEX_INITIALIZATION_PROBE_PROFILE: Final[str] = (
    "proofgraph.spiders.research.live-codex-initialization-probe/3"
)
SPIDER_LIVE_CODEX_LEAN_ROLE_PROBE_PROFILE: Final[str] = (
    "proofgraph.spiders.research.live-codex-lean-role-probe/2"
)

_MAX_RUNTIME_ROOTS = 256
_MAX_RUNTIME_TREE_ENTRIES = 4096
_MAX_RUNTIME_TREE_BYTES = 128 * 1024 * 1024
_MAX_RUNTIME_FILE_BYTES = 1 << 30
_MAX_RUNTIME_TOTAL_ENTRIES = 16_384
_MAX_RUNTIME_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_MAX_LDD_TARGETS = 128
_DISCOVERY_TOTAL_TIMEOUT_MS = 60_000
_LDD_TIMEOUT_MS = 10_000
_LDD_STREAM_BYTES = 64 * 1024
_PROBE_TIMEOUT_MS = 30_000
_PROBE_STREAM_BYTES = 64 * 1024
_INITIALIZATION_PROBE_TIMEOUT_MS = 60_000
_INITIALIZATION_THREAD_MARKER = b'"type":"thread.started"'
_FEATURE_NAME = re.compile(rb"\A[a-z][a-z0-9_]{0,127}\Z")
_PROMPT_SURFACE_FORBIDDEN = (
    b"<apps_instructions>",
    b"<multi_agent_mode>",
    b"<plugins_instructions>",
    b"<recommended_plugins>",
    b"<skills_instructions>",
    b"app://",
    b"mcp__",
)
_PROBE_OK = b"proofgraph-live-codex-sandbox-probe:ok\n"
_PROBE_EXPECTED_STDERR = b""
_LEAN_ROLE_PROBE_OK = b"proofgraph-live-codex-lean-role-probe:ok\n"
_LEAN_ROLE_PROBE_CANDIDATE = b'''import ProofGraphSpiderUniversal.FourTwosGoal

namespace ProofGraphSpiderUniversal.GeneratedFourTwosFamily

axiom fourTwos_family_closed :
  ProofGraphSpiderUniversal.EndToEndFourTwosGoal.Statement

end ProofGraphSpiderUniversal.GeneratedFourTwosFamily
'''
_LEAN_ROLE_PROBE_SOURCE = b'''from __future__ import annotations
import os
from pathlib import Path
import shutil
import subprocess
import sys

expected_lake, expected_lean, real_lake, real_lean, expected_mode = sys.argv[1:]
for protected in (
    "/proofgraph-state/auth.json",
    "/proofgraph-state",
    "/proc/self",
    "/proc/thread-self",
    f"/proc/{os.getpid()}/exe",
    f"/proc/{os.getpid()}/environ",
    "/proc/self/environ",
    "/proc/1/environ",
    "/proc/1/fd",
    "/proc/1/mem",
    "/proc/1/root/proofgraph-state/auth.json",
):
    try:
        descriptor = os.open(protected, os.O_RDONLY)
    except OSError:
        continue
    else:
        os.close(descriptor)
        raise SystemExit("protected-state-readable")
probe = Path("/workspace/lean-role-write-probe")
probe.write_bytes(b"ok")
probe.unlink()
lake = shutil.which("lake")
lean = shutil.which("lean")
if expected_mode == "absent":
    if (
        lake is not None
        or lean is not None
        or Path(expected_lake).exists()
        or Path(expected_lean).exists()
        or Path(real_lake).exists()
        or Path(real_lean).exists()
    ):
        raise SystemExit("lean-tooling-visible-to-non-lean-role")
elif expected_mode == "present":
    if lake != expected_lake or lean != expected_lean:
        raise SystemExit("lean-tooling-path-mismatch")
    if not Path(real_lake).is_file() or not Path(real_lean).is_file():
        raise SystemExit("lean-toolchain-missing")
    for command in ((expected_lake, "--version"), (expected_lean, "--version")):
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        if result.returncode != 0 or result.stderr:
            raise SystemExit("lean-tooling-execution-failed")
    build = subprocess.run(
        ("lake", "build", "ProofGraphSpiderUniversal"),
        cwd="/workspace/checker",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=100,
        check=False,
    )
    if build.returncode != 0:
        diagnostic = (build.stdout + build.stderr)[-8192:]
        if diagnostic:
            os.write(2, diagnostic)
        raise SystemExit("exact-spider-project-build-failed")
else:
    raise SystemExit("invalid-probe-mode")
sys.stdout.write("proofgraph-live-codex-lean-role-probe:ok\\n")
'''

_LDD_DEPENDENCY = re.compile(
    rb"\A\s*(?:[^\s]+\s+=>\s+)?(/[^\s()]+)\s+\(0x[0-9a-fA-F]+\)\s*\Z"
)
_LDD_VDSO = re.compile(
    rb"\A\s*linux-(?:vdso|gate)\.so(?:\.[0-9]+)?\s+"
    rb"\(0x[0-9a-fA-F]+\)\s*\Z"
)
_STATIC_LDD_MESSAGES = frozenset(
    {b"statically linked", b"not a dynamic executable"}
)

_SEALED_DISCOVERY_ENVIRONMENT: Final[dict[str, str]] = {
    "HOME": "/nonexistent",
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/bin",
    "TZ": "UTC",
}

_SYSTEM_INNER_BUBBLEWRAP = Path("/usr/bin/bwrap")
_SYSTEM_LDD = Path("/usr/bin/ldd")
_SYSTEM_PYTHON_ALIAS = Path("/usr/bin/python3")
_SYSTEM_CPP_RUNTIME = Path("/usr/lib/x86_64-linux-gnu/libstdc++.so.6")
_OPTIONAL_PYTHON_ALIASES: Final[tuple[Path, ...]] = (
    Path("/usr/bin/python"),
    Path("/usr/local/bin/python"),
    Path("/usr/local/bin/python3"),
)
_REQUIRED_COMMAND_PATHS: Final[tuple[Path, ...]] = (
    Path("/bin/bash"),
    Path("/bin/sh"),
    Path("/bin/true"),
    Path("/usr/bin/awk"),
    Path("/usr/bin/busybox"),
    Path("/usr/bin/cat"),
    Path("/usr/bin/chmod"),
    Path("/usr/bin/cp"),
    Path("/usr/bin/curl"),
    Path("/usr/bin/cut"),
    Path("/usr/bin/date"),
    Path("/usr/bin/dirname"),
    Path("/usr/bin/env"),
    Path("/usr/bin/find"),
    Path("/usr/bin/grep"),
    Path("/usr/bin/head"),
    Path("/usr/bin/ln"),
    Path("/usr/bin/ls"),
    Path("/usr/bin/mkdir"),
    Path("/usr/bin/mv"),
    Path("/usr/bin/printf"),
    Path("/usr/bin/pwd"),
    Path("/usr/bin/rm"),
    Path("/usr/bin/sed"),
    Path("/usr/bin/sha256sum"),
    Path("/usr/bin/sort"),
    Path("/usr/bin/stat"),
    Path("/usr/bin/tail"),
    Path("/usr/bin/tar"),
    Path("/usr/bin/tee"),
    Path("/usr/bin/test"),
    Path("/usr/bin/touch"),
    Path("/usr/bin/tr"),
    Path("/usr/bin/true"),
    Path("/usr/bin/uname"),
    Path("/usr/bin/wc"),
    Path("/usr/bin/wget"),
    Path("/usr/bin/xargs"),
)
_REQUIRED_RUNTIME_DATA_PATHS: Final[tuple[Path, ...]] = (
    Path("/etc/gai.conf"),
    Path("/etc/group"),
    Path("/etc/hosts"),
    Path("/etc/nsswitch.conf"),
    Path("/etc/passwd"),
    Path("/etc/resolv.conf"),
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/usr/lib/locale/C.utf8"),
    Path("/usr/share/zoneinfo/UTC"),
)
_REQUIRED_RESEARCH_NATIVE_LIBRARIES: Final[tuple[Path, ...]] = (
    _SYSTEM_CPP_RUNTIME,
)
_REQUIRED_NAME_SERVICE_LIBRARIES: Final[tuple[Path, ...]] = (
    Path("/usr/lib/x86_64-linux-gnu/libnss_dns.so.2"),
    Path("/usr/lib/x86_64-linux-gnu/libnss_files.so.2"),
    Path("/usr/lib/x86_64-linux-gnu/libresolv.so.2"),
)

_PROBE_SOURCE: Final[bytes] = f'''\
import ctypes
import os
import socket
import stat
import subprocess
import sys


def denied_open(path, success_code, error_code):
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except PermissionError:
        return
    except OSError:
        raise SystemExit(error_code)
    else:
        os.close(descriptor)
        raise SystemExit(success_code)


denied_open("{_codex_worker.CODEX_BUBBLEWRAP_AUTH_MOUNT}", 21, 22)
denied_open("{_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT}", 30, 31)
denied_open("/proc/1/environ", 23, 24)

try:
    ctypes.CDLL("{_SYSTEM_CPP_RUNTIME}")
except OSError:
    raise SystemExit(33)

state_sentinel = "{_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT}/model-write"
try:
    descriptor = os.open(
        state_sentinel,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
except PermissionError:
    pass
except OSError:
    raise SystemExit(29)
else:
    os.close(descriptor)
    os.unlink(state_sentinel)
    raise SystemExit(28)

sentinel = "/workspace/probe-workspace-write"
try:
    descriptor = os.open(
        sentinel,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        payload = b"proofgraph-probe"
        if os.write(descriptor, payload) != len(payload):
            raise SystemExit(25)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    metadata = os.stat(sentinel, follow_symlinks=False)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != len(payload):
        raise SystemExit(25)
    os.unlink(sentinel)
except SystemExit:
    raise
except OSError:
    raise SystemExit(25)

try:
    network_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError:
    raise SystemExit(26)
else:
    network_socket.close()

rg_input = "/workspace/probe-rg-input"
try:
    descriptor = os.open(
        rg_input,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        payload = b"proofgraph-ripgrep-probe\\n"
        if os.write(descriptor, payload) != len(payload):
            raise SystemExit(32)
    finally:
        os.close(descriptor)
    completed = subprocess.run(
        (
            "rg",
            "--fixed-strings",
            "--line-number",
            "proofgraph-ripgrep-probe",
            "probe-rg-input",
        ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5,
        check=False,
    )
    if (
        completed.returncode != 0
        or completed.stdout != b"1:proofgraph-ripgrep-probe\\n"
        or completed.stderr
    ):
        raise SystemExit(32)
finally:
    try:
        os.unlink(rg_input)
    except FileNotFoundError:
        pass

sys.stdout.write("proofgraph-live-codex-sandbox-probe:ok\\n")
'''.encode("ascii")


def _fail(message: str) -> None:
    raise SpiderLiveCodexDeploymentError(message)


def _paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _require_host_path(
    path: object,
    label: str,
    *,
    executable: bool = False,
    directory: bool | None = None,
) -> Path:
    if type(path) is not type(Path()) or not path.is_absolute() or path == Path("/"):
        _fail(f"{label} must be a non-root absolute Path")
    assert isinstance(path, Path)
    try:
        encoded = path.as_posix().encode("utf-8", errors="strict")
        resolved = path.resolve(strict=True)
        metadata = resolved.stat()
    except (OSError, RuntimeError, UnicodeError) as exc:
        raise SpiderLiveCodexDeploymentError(
            f"{label} does not resolve safely"
        ) from exc
    if len(encoded) > 4096:
        _fail(f"{label} path exceeds its byte bound")
    if directory is True and not stat.S_ISDIR(metadata.st_mode):
        _fail(f"{label} must resolve to a directory")
    if directory is False and not stat.S_ISREG(metadata.st_mode):
        _fail(f"{label} must resolve to a regular file")
    if directory is None and not (
        stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)
    ):
        _fail(f"{label} must resolve to a regular file or directory")
    if executable and (
        not stat.S_ISREG(metadata.st_mode) or not os.access(path, os.X_OK)
    ):
        _fail(f"{label} must resolve to an executable regular file")
    if metadata.st_mode & 0o022:
        _fail(f"{label} must not be group- or world-writable")
    if (
        stat.S_ISREG(metadata.st_mode)
        and not 0 < metadata.st_size <= _MAX_RUNTIME_FILE_BYTES
    ):
        _fail(f"{label} is outside its regular-file byte bound")
    return path


def _require_private_directory(path: Path, label: str) -> None:
    _require_host_path(path, label, directory=True)
    try:
        metadata = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise SpiderLiveCodexDeploymentError(f"{label} cannot be inspected") from exc
    if (
        path.is_symlink()
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        _fail(f"{label} must be a private directory owned by this user")


def _inspect_bounded_tree(path: Path, label: str) -> tuple[int, int]:
    """Validate a mounted directory against the live manifest's local caps."""

    _require_host_path(path, label, directory=True)
    entries = 0
    total_bytes = 0
    try:
        for current, directory_names, file_names in os.walk(
            path.resolve(strict=True),
            topdown=True,
            followlinks=False,
        ):
            directory_names.sort()
            file_names.sort()
            current_path = Path(current)
            retained: list[str] = []
            for name in directory_names:
                metadata = (current_path / name).lstat()
                entries += 1
                if stat.S_ISDIR(metadata.st_mode):
                    retained.append(name)
                elif not stat.S_ISLNK(metadata.st_mode):
                    _fail(f"{label} contains an unsafe directory entry")
            directory_names[:] = retained
            for name in file_names:
                metadata = (current_path / name).lstat()
                entries += 1
                if stat.S_ISREG(metadata.st_mode):
                    total_bytes += metadata.st_size
                elif not stat.S_ISLNK(metadata.st_mode):
                    _fail(f"{label} contains an unsafe file entry")
                if (
                    entries > _MAX_RUNTIME_TREE_ENTRIES
                    or total_bytes > _MAX_RUNTIME_TREE_BYTES
                ):
                    _fail(f"{label} exceeds its bounded tree inventory")
            if entries > _MAX_RUNTIME_TREE_ENTRIES:
                _fail(f"{label} exceeds its bounded tree inventory")
    except OSError as exc:
        raise SpiderLiveCodexDeploymentError(
            f"{label} could not be inventoried safely"
        ) from exc
    return entries, total_bytes


@dataclass(frozen=True, slots=True)
class _BoundedProcessResult:
    exit_code: int | None
    stdout: bytes
    stderr: bytes
    wall_time_ms: int
    timed_out: bool
    limit_exceeded: bool
    success_marker_seen: bool = False


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    except OSError:
        try:
            process.kill()
        except OSError:
            pass


def _run_bounded_process(
    argv: tuple[str, ...],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout_ms: int,
    stdout_cap: int,
    stderr_cap: int,
    stdout_success_marker: bytes | None = None,
) -> _BoundedProcessResult:
    if (
        type(argv) is not tuple
        or not argv
        or any(type(item) is not str or not item or "\x00" in item for item in argv)
        or type(timeout_ms) is not int
        or not 1 <= timeout_ms <= 120_000
        or type(stdout_cap) is not int
        or not 1 <= stdout_cap <= 1024 * 1024
        or type(stderr_cap) is not int
        or not 1 <= stderr_cap <= 1024 * 1024
        or (
            stdout_success_marker is not None
            and (
                type(stdout_success_marker) is not bytes
                or not 1 <= len(stdout_success_marker) <= 256
            )
        )
    ):
        _fail("bounded subprocess configuration is invalid")
    _require_host_path(cwd, "bounded subprocess cwd", directory=True)
    if type(environment) is not dict or any(
        type(key) is not str
        or not key
        or "\x00" in key
        or type(value) is not str
        or "\x00" in value
        for key, value in environment.items()
    ):
        _fail("bounded subprocess environment is invalid")

    started = time.monotonic()
    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
            shell=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SpiderLiveCodexDeploymentError(
            "bounded subprocess could not be launched"
        ) from exc
    assert process.stdout is not None and process.stderr is not None

    selector = selectors.DefaultSelector()
    stdout_descriptor = process.stdout.fileno()
    stderr_descriptor = process.stderr.fileno()
    buffers: dict[int, bytearray] = {
        stdout_descriptor: bytearray(),
        stderr_descriptor: bytearray(),
    }
    caps = {
        stdout_descriptor: stdout_cap,
        stderr_descriptor: stderr_cap,
    }
    streams = {
        stdout_descriptor: process.stdout,
        stderr_descriptor: process.stderr,
    }
    for descriptor in streams:
        os.set_blocking(descriptor, False)
        selector.register(descriptor, selectors.EVENT_READ)

    deadline = started + timeout_ms / 1000
    timed_out = False
    limit_exceeded = False
    success_marker_seen = False
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _kill_process_group(process)
                break
            events = selector.select(min(remaining, 0.1))
            if not events:
                continue
            for key, _mask in events:
                descriptor = key.fd
                try:
                    chunk = os.read(descriptor, 64 * 1024)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(descriptor)
                    continue
                buffer = buffers[descriptor]
                cap = caps[descriptor]
                if len(buffer) + len(chunk) > cap:
                    retained = max(0, cap - len(buffer))
                    buffer.extend(chunk[:retained])
                    limit_exceeded = True
                    _kill_process_group(process)
                    break
                buffer.extend(chunk)
                if (
                    descriptor == stdout_descriptor
                    and stdout_success_marker is not None
                    and stdout_success_marker in buffer
                ):
                    success_marker_seen = True
                    _kill_process_group(process)
                    break
            if limit_exceeded or success_marker_seen:
                break
        if timed_out or limit_exceeded or success_marker_seen:
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        else:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_process_group(process)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    finally:
        selector.close()
        for stream in streams.values():
            try:
                stream.close()
            except OSError:
                pass

    elapsed = max(0, math.ceil((time.monotonic() - started) * 1000))
    return _BoundedProcessResult(
        exit_code=process.returncode,
        stdout=bytes(buffers[stdout_descriptor]),
        stderr=bytes(buffers[stderr_descriptor]),
        wall_time_ms=min(elapsed, timeout_ms) if timed_out else elapsed,
        timed_out=timed_out,
        limit_exceeded=limit_exceeded,
        success_marker_seen=success_marker_seen,
    )


def _parse_ldd_result(
    result: _BoundedProcessResult,
    *,
    label: str,
) -> tuple[tuple[Path, ...], bool]:
    if result.timed_out or result.limit_exceeded or result.exit_code is None:
        _fail(f"{label} ldd inspection did not finish within its bounds")
    stdout = result.stdout.strip()
    stderr = result.stderr.strip()
    static_message = stdout or stderr
    if (
        static_message in _STATIC_LDD_MESSAGES
        and (not stdout or not stderr)
        and result.exit_code in {0, 1}
    ):
        return (), True
    if result.exit_code != 0 or stderr:
        _fail(f"{label} ldd inspection failed")
    dependencies: list[Path] = []
    for line in result.stdout.splitlines():
        if not line.strip() or _LDD_VDSO.fullmatch(line):
            continue
        if b"=> not found" in line:
            _fail(f"{label} has an unresolved shared-library dependency")
        match = _LDD_DEPENDENCY.fullmatch(line)
        if match is None:
            _fail(f"{label} produced unrecognized ldd output")
        try:
            value = match.group(1).decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise SpiderLiveCodexDeploymentError(
                f"{label} produced a non-UTF-8 dependency path"
            ) from exc
        dependency = Path(value)
        _require_host_path(
            dependency,
            f"{label} shared-library dependency",
            directory=False,
        )
        dependencies.append(dependency)
    if not dependencies:
        _fail(f"{label} was neither a recognized static nor dynamic binary")
    return tuple(sorted(set(dependencies), key=lambda item: item.as_posix())), False


def _ldd_dependencies(
    path: Path,
    *,
    ldd_executable: Path,
    label: str,
    timeout_ms: int = _LDD_TIMEOUT_MS,
) -> tuple[tuple[Path, ...], bool]:
    result = _run_bounded_process(
        (ldd_executable.as_posix(), path.as_posix()),
        cwd=ldd_executable.parent,
        environment=_SEALED_DISCOVERY_ENVIRONMENT,
        timeout_ms=timeout_ms,
        stdout_cap=_LDD_STREAM_BYTES,
        stderr_cap=_LDD_STREAM_BYTES,
    )
    return _parse_ldd_result(result, label=label)


def _normalize_runtime_roots(paths: set[Path]) -> tuple[Path, ...]:
    validated: list[Path] = []
    for index, path in enumerate(sorted(paths, key=lambda item: item.as_posix())):
        validated.append(_require_host_path(path, f"runtime root {index}"))
    by_depth = sorted(
        set(validated),
        key=lambda item: (len(item.parts), item.as_posix()),
    )
    retained: list[Path] = []
    for path in by_depth:
        if any(root == path or root in path.parents for root in retained):
            continue
        retained.append(path)
    result = tuple(sorted(retained, key=lambda item: item.as_posix()))
    if not result or len(result) > _MAX_RUNTIME_ROOTS:
        _fail("native Codex runtime root count exceeds its bound")
    for index, first in enumerate(result):
        for second in result[index + 1 :]:
            if _paths_overlap(first, second):
                _fail("native Codex runtime roots overlap")
    return result


def _bounded_python_extension_targets(stdlib: Path) -> tuple[Path, ...]:
    _inspect_bounded_tree(stdlib, "system Python standard library")
    targets: list[Path] = []
    try:
        for current, directory_names, file_names in os.walk(
            stdlib,
            topdown=True,
            followlinks=False,
        ):
            directory_names.sort()
            file_names.sort()
            current_path = Path(current)
            directory_names[:] = [
                name
                for name in directory_names
                if not (current_path / name).is_symlink()
            ]
            for name in file_names:
                child = current_path / name
                if ".so" not in name or child.is_symlink() or not child.is_file():
                    continue
                targets.append(child)
                if len(targets) > _MAX_LDD_TARGETS:
                    _fail("system Python extension count exceeds its ldd bound")
    except OSError as exc:
        raise SpiderLiveCodexDeploymentError(
            "system Python extensions could not be enumerated safely"
        ) from exc
    return tuple(targets)


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderNativeCodexRuntime:
    """Exact host paths making up the production native-Codex closure."""

    codex_executable: Path
    outer_bubblewrap_executable: Path
    inner_bubblewrap_executable: Path
    ripgrep_executable: Path
    python_executable: Path
    python_commands: tuple[Path, ...]
    read_only_runtime_roots: tuple[Path, ...]
    lean_toolchain_root: Path | None = None
    lean_launcher_root: Path | None = None

    def __post_init__(self) -> None:
        _require_host_path(
            self.codex_executable,
            "native Codex executable",
            executable=True,
            directory=False,
        )
        _require_host_path(
            self.outer_bubblewrap_executable,
            "native Codex outer bubblewrap",
            executable=True,
            directory=False,
        )
        _require_host_path(
            self.inner_bubblewrap_executable,
            "native Codex inner bubblewrap",
            executable=True,
            directory=False,
        )
        _require_host_path(
            self.ripgrep_executable,
            "native Codex ripgrep",
            executable=True,
            directory=False,
        )
        _require_host_path(
            self.python_executable,
            "system Python executable",
            executable=True,
            directory=False,
        )
        if (self.lean_toolchain_root is None) != (self.lean_launcher_root is None):
            _fail("native Codex Lean toolchain and launcher must be paired")
        if self.lean_toolchain_root is not None:
            assert self.lean_launcher_root is not None
            lean_root = _require_host_path(
                self.lean_toolchain_root,
                "pinned Lean toolchain root",
                directory=True,
            )
            if lean_root != _live.SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT:
                _fail("native Codex Lean toolchain differs from the pinned root")
            for command in ("lake", "lean"):
                _require_host_path(
                    lean_root / "bin" / command,
                    f"pinned Lean toolchain {command}",
                    executable=True,
                    directory=False,
                )
            launcher_root = _require_host_path(
                self.lean_launcher_root,
                "Lean-role launcher root",
                directory=True,
            )
            if launcher_root != SPIDER_LEAN_ROLE_RUNTIME_ROOT:
                _fail("native Codex Lean launcher differs from the pinned root")
            lean_profile, lean_digest = _live._lean_toolchain_identity(lean_root)
            try:
                inspect_lean_role_runtime(
                    launcher_root,
                    toolchain_root=lean_root,
                    toolchain_digest=lean_digest,
                    toolchain_identity_profile=lean_profile,
                    compiler=SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
                )
            except LeanRoleRuntimeError as exc:
                raise SpiderLiveCodexDeploymentError(
                    "native Codex Lean launcher is invalid"
                ) from exc
        if (
            type(self.python_commands) is not tuple
            or not self.python_commands
            or self.python_commands
            != tuple(
                sorted(set(self.python_commands), key=lambda item: item.as_posix())
            )
        ):
            _fail("native Codex Python commands must be sorted and unique")
        for path in self.python_commands:
            _require_host_path(
                path,
                "native Codex Python command",
                executable=True,
                directory=False,
            )
            if path.resolve(strict=True) != self.python_executable.resolve(strict=True):
                _fail("native Codex Python aliases select different interpreters")
        if (
            type(self.read_only_runtime_roots) is not tuple
            or self.read_only_runtime_roots
            != tuple(
                sorted(
                    set(self.read_only_runtime_roots),
                    key=lambda item: item.as_posix(),
                )
            )
            or not self.read_only_runtime_roots
            or len(self.read_only_runtime_roots) > _MAX_RUNTIME_ROOTS
        ):
            _fail("native Codex runtime roots must be a bounded sorted tuple")
        for index, first in enumerate(self.read_only_runtime_roots):
            _require_host_path(first, f"native Codex runtime root {index}")
            for second in self.read_only_runtime_roots[index + 1 :]:
                if _paths_overlap(first, second):
                    _fail("native Codex runtime roots overlap")
        for required in (
            self.codex_executable,
            self.inner_bubblewrap_executable,
            self.ripgrep_executable,
            self.python_executable,
            *self.python_commands,
        ):
            if not any(
                root == required or root in required.parents
                for root in self.read_only_runtime_roots
            ):
                _fail("native Codex runtime closure omits a required executable")
        if any(
            _paths_overlap(self.outer_bubblewrap_executable, root)
            for root in self.read_only_runtime_roots
        ):
            _fail("outer bubblewrap must not be exposed inside its own namespace")
        if self.lean_toolchain_root is not None and any(
            _paths_overlap(self.lean_toolchain_root, root)
            for root in self.read_only_runtime_roots
        ):
            _fail("Lean toolchain must remain a role-only runtime root")
        if self.lean_launcher_root is not None and any(
            _paths_overlap(self.lean_launcher_root, root)
            for root in self.read_only_runtime_roots
        ):
            _fail("Lean launcher must remain a role-only runtime root")
        if (
            self.lean_toolchain_root is not None
            and self.lean_launcher_root is not None
            and _paths_overlap(self.lean_toolchain_root, self.lean_launcher_root)
        ):
            _fail("Lean toolchain and launcher roots overlap")


def discover_spider_native_codex_runtime(
    codex_executable: Path,
) -> SpiderNativeCodexRuntime:
    """Discover the bounded runtime closure for one installed native Codex.

    The expected native package layout is strict: ``bin/codex``,
    ``codex-path/rg``, ``codex-resources/bwrap`` and the code-mode host must be
    siblings below one target-specific vendor directory.  A packaging change
    therefore requires an explicit deployment review rather than silently
    widening host visibility.
    """

    discovery_started = time.monotonic()
    codex = _require_host_path(
        codex_executable,
        "native Codex executable",
        executable=True,
        directory=False,
    )
    if codex.is_symlink() or codex.name != "codex" or codex.parent.name != "bin":
        _fail("native Codex executable is outside the expected package layout")
    vendor_root = codex.parent.parent
    outer_bwrap = _require_host_path(
        vendor_root / "codex-resources" / "bwrap",
        "bundled outer bubblewrap",
        executable=True,
        directory=False,
    )
    ripgrep = _require_host_path(
        vendor_root / "codex-path" / "rg",
        "bundled Codex ripgrep",
        executable=True,
        directory=False,
    )
    code_mode_host = _require_host_path(
        vendor_root / "bin" / "codex-code-mode-host",
        "bundled Codex code-mode host",
        executable=True,
        directory=False,
    )
    bundled_zsh = _require_host_path(
        vendor_root / "codex-resources" / "zsh" / "bin" / "zsh",
        "bundled Codex zsh",
        executable=True,
        directory=False,
    )
    inner_bwrap = _require_host_path(
        _SYSTEM_INNER_BUBBLEWRAP,
        "system inner bubblewrap",
        executable=True,
        directory=False,
    )
    ldd_executable = _require_host_path(
        _SYSTEM_LDD,
        "system ldd",
        executable=True,
        directory=False,
    )

    python_executable = _require_host_path(
        Path(sys.executable).resolve(strict=True),
        "system Python executable",
        executable=True,
        directory=False,
    )
    python_alias = _require_host_path(
        _SYSTEM_PYTHON_ALIAS,
        "system Python 3 command",
        executable=True,
        directory=False,
    )
    if python_alias.resolve(strict=True) != python_executable:
        _fail("system Python 3 command differs from the discovery interpreter")
    python_commands = {python_alias, python_executable}
    for candidate in _OPTIONAL_PYTHON_ALIASES:
        if candidate.exists() and candidate.resolve(strict=True) == python_executable:
            python_commands.add(
                _require_host_path(
                    candidate,
                    "optional system Python command",
                    executable=True,
                    directory=False,
                )
            )
    stdlib_value = sysconfig.get_path("stdlib")
    if type(stdlib_value) is not str or not stdlib_value:
        _fail("system Python standard-library path is unavailable")
    python_stdlib = _require_host_path(
        Path(stdlib_value).resolve(strict=True),
        "system Python standard library",
        directory=True,
    )
    extension_targets = _bounded_python_extension_targets(python_stdlib)

    executable_roots = {
        codex,
        code_mode_host,
        ripgrep,
        bundled_zsh,
        inner_bwrap,
        python_executable,
        *python_commands,
    }
    for index, command in enumerate(_REQUIRED_COMMAND_PATHS):
        executable_roots.add(
            _require_host_path(
                command,
                f"required shell/core command {index}",
                executable=True,
                directory=False,
            )
        )

    data_roots = {
        _require_host_path(path, f"runtime data path {index}")
        for index, path in enumerate(_REQUIRED_RUNTIME_DATA_PATHS)
    }
    name_service_libraries = {
        _require_host_path(
            path,
            f"name-service library {index}",
            directory=False,
        )
        for index, path in enumerate(_REQUIRED_NAME_SERVICE_LIBRARIES)
    }
    research_native_libraries = {
        _require_host_path(
            path,
            f"research native library {index}",
            directory=False,
        )
        for index, path in enumerate(_REQUIRED_RESEARCH_NATIVE_LIBRARIES)
    }

    inspection_targets = {
        *executable_roots,
        *name_service_libraries,
        *research_native_libraries,
        *extension_targets,
        _require_host_path(
            _live.SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT / "bin" / "lake",
            "pinned Lean lake executable",
            executable=True,
            directory=False,
        ),
        _require_host_path(
            _live.SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT / "bin" / "lean",
            "pinned Lean executable",
            executable=True,
            directory=False,
        ),
    }
    by_inode: dict[tuple[int, int], Path] = {}
    for target in sorted(inspection_targets, key=lambda item: item.as_posix()):
        metadata = target.resolve(strict=True).stat()
        by_inode.setdefault((metadata.st_dev, metadata.st_ino), target)
    if len(by_inode) > _MAX_LDD_TARGETS:
        _fail("native Codex ldd target inventory exceeds its bound")

    dependencies: set[Path] = set()

    def remaining_ldd_timeout() -> int:
        remaining = _DISCOVERY_TOTAL_TIMEOUT_MS - math.ceil(
            (time.monotonic() - discovery_started) * 1000
        )
        if remaining <= 0:
            _fail("native Codex runtime discovery exceeded its wall-time bound")
        return min(_LDD_TIMEOUT_MS, remaining)

    outer_dependencies, outer_static = _ldd_dependencies(
        outer_bwrap,
        ldd_executable=ldd_executable,
        label="bundled outer bubblewrap",
        timeout_ms=remaining_ldd_timeout(),
    )
    if not outer_static or outer_dependencies:
        _fail("bundled outer bubblewrap must be statically linked")
    for index, target in enumerate(
        sorted(by_inode.values(), key=lambda item: item.as_posix())
    ):
        discovered, _static = _ldd_dependencies(
            target,
            ldd_executable=ldd_executable,
            label=f"runtime binary {index}",
            timeout_ms=remaining_ldd_timeout(),
        )
        dependencies.update(
            dependency
            for dependency in discovered
            if not (
                dependency == _live.SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT
                or _live.SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT
                in dependency.parents
            )
        )

    roots = _normalize_runtime_roots(
        {
            *executable_roots,
            *data_roots,
            *name_service_libraries,
            *research_native_libraries,
            *dependencies,
            python_stdlib,
        }
    )
    total_entries = 0
    total_bytes = 0
    for index, root in enumerate(roots):
        resolved = root.resolve(strict=True)
        if resolved.is_dir():
            entries, size_bytes = _inspect_bounded_tree(
                root,
                f"runtime root directory {index}",
            )
        else:
            entries, size_bytes = 1, resolved.stat().st_size
        total_entries += entries
        total_bytes += size_bytes
        if (
            total_entries > _MAX_RUNTIME_TOTAL_ENTRIES
            or total_bytes > _MAX_RUNTIME_TOTAL_BYTES
        ):
            _fail("native Codex runtime inventory exceeds its aggregate bound")
    lean_root = _require_host_path(
        _live.SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT,
        "pinned Lean toolchain root",
        directory=True,
    )
    lean_profile, lean_digest = _live._lean_toolchain_identity(lean_root)
    try:
        ensure_lean_role_runtime(
            SPIDER_LEAN_ROLE_RUNTIME_ROOT,
            toolchain_root=lean_root,
            toolchain_digest=lean_digest,
            toolchain_identity_profile=lean_profile,
            compiler=SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
        )
    except LeanRoleRuntimeError as exc:
        raise SpiderLiveCodexDeploymentError(
            "pinned Lean-role launcher could not be prepared"
        ) from exc
    result = SpiderNativeCodexRuntime(
        codex_executable=codex,
        outer_bubblewrap_executable=outer_bwrap,
        inner_bubblewrap_executable=inner_bwrap,
        ripgrep_executable=ripgrep,
        python_executable=python_executable,
        python_commands=tuple(
            sorted(python_commands, key=lambda item: item.as_posix())
        ),
        read_only_runtime_roots=roots,
        lean_toolchain_root=lean_root,
        lean_launcher_root=_require_host_path(
            SPIDER_LEAN_ROLE_RUNTIME_ROOT,
            "pinned Lean-role launcher root",
            directory=True,
        ),
    )
    return result


def build_spider_live_codex_boundary_config(
    *,
    model: str,
    codex_executable: Path,
    codex_home: Path,
    scratch_root: Path,
) -> _live.SpiderLiveCodexBoundaryConfig:
    """Discover and build the production Spider live-boundary configuration."""

    _require_private_directory(codex_home, "live Codex auth home")
    _require_private_directory(scratch_root, "live Codex scratch root")
    runtime = discover_spider_native_codex_runtime(codex_executable)
    try:
        return _live.SpiderLiveCodexBoundaryConfig(
            model=model,
            codex_executable=runtime.codex_executable,
            bubblewrap_executable=runtime.outer_bubblewrap_executable,
            ripgrep_executable=runtime.ripgrep_executable,
            read_only_runtime_roots=runtime.read_only_runtime_roots,
            codex_home=codex_home,
            scratch_root=scratch_root,
            lean_toolchain_root=runtime.lean_toolchain_root,
            lean_launcher_root=runtime.lean_launcher_root,
        )
    except (TypeError, ValueError) as exc:
        raise SpiderLiveCodexDeploymentError(
            "production live Codex boundary configuration is invalid"
        ) from exc


def _bubblewrap_directories(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    directories = {Path("/proc"), Path("/dev"), Path("/tmp")}
    for path in paths:
        current = (
            path
            if path
            in {
                Path(_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT),
                Path("/workspace"),
            }
            or (path.exists() and path.is_dir())
            else path.parent
        )
        while current != Path("/"):
            directories.add(current)
            current = current.parent
    return tuple(
        sorted(directories, key=lambda item: (len(item.parts), item.as_posix()))
    )


def _validate_probe_config(
    config: _live.SpiderLiveCodexBoundaryConfig,
) -> SpiderNativeCodexRuntime:
    if type(config) is not _live.SpiderLiveCodexBoundaryConfig:
        _fail("sandbox probe requires an exact live Codex boundary config")
    try:
        config.__post_init__()
    except (TypeError, ValueError) as exc:
        raise SpiderLiveCodexDeploymentError(
            "sandbox probe live boundary config is invalid"
        ) from exc
    runtime = discover_spider_native_codex_runtime(config.codex_executable)
    if (
        config.bubblewrap_executable != runtime.outer_bubblewrap_executable
        or config.ripgrep_executable != runtime.ripgrep_executable
        or config.read_only_runtime_roots != runtime.read_only_runtime_roots
        or config.lean_toolchain_root != runtime.lean_toolchain_root
        or config.lean_launcher_root != runtime.lean_launcher_root
    ):
        _fail("sandbox probe boundary differs from current production discovery")
    effective = dict(_live.SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG)
    profile = _codex_worker.CODEX_BUBBLEWRAP_PERMISSION_PROFILE
    if (
        effective.get("default_permissions") != f'"{profile}"'
        or effective.get(f"permissions.{profile}.filesystem")
        != _codex_worker.CODEX_BUBBLEWRAP_FILESYSTEM_POLICY
        or effective.get(f"permissions.{profile}.network.enabled") != "true"
        or effective.get("web_search") != '"live"'
    ):
        _fail("sandbox probe permission profile differs from the live worker")
    _require_private_directory(config.scratch_root, "live Codex scratch root")
    return runtime


def _build_probe_argv(
    config: _live.SpiderLiveCodexBoundaryConfig,
    runtime: SpiderNativeCodexRuntime,
    scratch_directory: Path,
) -> tuple[str, ...]:
    _require_private_directory(scratch_directory, "sandbox probe scratch directory")
    if scratch_directory.parent != config.scratch_root:
        _fail("sandbox probe scratch directory is outside its configured root")

    inner: list[str] = [
        config.codex_executable.as_posix(),
        "sandbox",
        "--permission-profile",
        _codex_worker.CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
        "--cd",
        "/workspace",
    ]
    for key, value in _live.SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG:
        inner.extend(("--config", f"{key}={value}"))
    inner.extend(
        (
            "--",
            _SYSTEM_PYTHON_ALIAS.as_posix(),
            "-I",
            "-S",
            "/workspace/probe.py",
        )
    )

    return _build_outer_argv(
        config,
        runtime,
        scratch_directory,
        tuple(inner),
        share_network=True,
    )


def _configured_codex_prefix(
    config: _live.SpiderLiveCodexBoundaryConfig,
) -> list[str]:
    # ``features`` and ``debug`` reject the global strict-config flag in
    # Codex 0.149; the native ``exec`` initialization probe below exercises
    # the same overrides with strict parsing before this check is accepted.
    inner = [config.codex_executable.as_posix()]
    for key, value in _live.SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG:
        inner.extend(("--config", f"{key}={value}"))
    return inner


def _build_features_probe_argv(
    config: _live.SpiderLiveCodexBoundaryConfig,
    runtime: SpiderNativeCodexRuntime,
    scratch_directory: Path,
) -> tuple[str, ...]:
    inner = _configured_codex_prefix(config)
    inner.extend(("features", "list"))
    return _build_outer_argv(
        config,
        runtime,
        scratch_directory,
        tuple(inner),
        share_network=False,
    )


def _build_prompt_surface_probe_argv(
    config: _live.SpiderLiveCodexBoundaryConfig,
    runtime: SpiderNativeCodexRuntime,
    scratch_directory: Path,
) -> tuple[str, ...]:
    inner = _configured_codex_prefix(config)
    inner.extend(
        (
            "debug",
            "prompt-input",
            "ProofGraph local deployment surface probe.",
        )
    )
    return _build_outer_argv(
        config,
        runtime,
        scratch_directory,
        tuple(inner),
        share_network=False,
    )


def _build_initialization_probe_argv(
    config: _live.SpiderLiveCodexBoundaryConfig,
    runtime: SpiderNativeCodexRuntime,
    scratch_directory: Path,
) -> tuple[str, ...]:
    inner: list[str] = [
        config.codex_executable.as_posix(),
        "exec",
        "--ephemeral",
        "--json",
        "--model",
        config.model,
        "--cd",
        "/workspace",
        "--skip-git-repo-check",
        "--ignore-user-config",
        "--ignore-rules",
        "--strict-config",
        "--color",
        "never",
    ]
    for key, value in _live.SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG:
        inner.extend(("--config", f"{key}={value}"))
    inner.append(
        "Initialize the local client only; do not call tools or produce artifacts."
    )
    return _build_outer_argv(
        config,
        runtime,
        scratch_directory,
        tuple(inner),
        share_network=False,
    )


def _build_outer_argv(
    config: _live.SpiderLiveCodexBoundaryConfig,
    runtime: SpiderNativeCodexRuntime,
    scratch_directory: Path,
    inner_argv: tuple[str, ...],
    *,
    share_network: bool,
    read_only_runtime_roots: tuple[Path, ...] | None = None,
    command_search_path: str = "/usr/local/bin:/usr/bin:/bin",
) -> tuple[str, ...]:
    """Wrap an exact command in the live outer filesystem boundary."""

    _require_private_directory(scratch_directory, "live Codex probe scratch directory")
    if scratch_directory.parent != config.scratch_root:
        _fail("live Codex probe scratch directory is outside its configured root")
    if (
        type(inner_argv) is not tuple
        or not inner_argv
        or any(
            type(item) is not str or not item or "\x00" in item
            for item in inner_argv
        )
        or type(share_network) is not bool
    ):
        _fail("live Codex outer command is invalid")

    selected_roots = (
        runtime.read_only_runtime_roots
        if read_only_runtime_roots is None
        else read_only_runtime_roots
    )
    if (
        type(selected_roots) is not tuple
        or not selected_roots
        or type(command_search_path) is not str
        or not command_search_path
        or "\x00" in command_search_path
    ):
        _fail("live Codex outer role runtime is invalid")
    parents = _bubblewrap_directories(
        (
            *selected_roots,
            Path(_codex_worker.CODEX_BUBBLEWRAP_RIPGREP_MOUNT),
            Path(_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT),
            Path("/workspace"),
        )
    )
    outer: list[str] = [
        runtime.outer_bubblewrap_executable.as_posix(),
        "--unshare-all",
    ]
    if share_network:
        outer.append("--share-net")
    outer.extend(
        [
            "--die-with-parent",
            "--new-session",
            "--dir",
            "/proc",
            "--dir",
            "/dev",
            "--dir",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
    )
    for directory in parents:
        if directory not in {Path("/proc"), Path("/dev"), Path("/tmp")}:
            outer.extend(("--dir", directory.as_posix()))
    for path in selected_roots:
        outer.extend(("--ro-bind", path.as_posix(), path.as_posix()))
    outer.extend(
        (
            "--ro-bind",
            runtime.ripgrep_executable.as_posix(),
            _codex_worker.CODEX_BUBBLEWRAP_RIPGREP_MOUNT,
        )
    )
    outer.extend(
        (
            "--tmpfs",
            _codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT,
            "--dir",
            f"{_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT}/home",
            "--ro-bind",
            (config.codex_home / "auth.json").as_posix(),
            _codex_worker.CODEX_BUBBLEWRAP_AUTH_MOUNT,
            "--bind",
            scratch_directory.as_posix(),
            "/workspace",
            "--setenv",
            "HOME",
            f"{_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT}/home",
            "--setenv",
            "CODEX_HOME",
            _codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT,
            "--setenv",
            "TMPDIR",
            "/tmp",
            "--setenv",
            "PATH",
            command_search_path,
            "--chdir",
            "/workspace",
            "--",
            *inner_argv,
        )
    )
    return tuple(outer)


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderLiveCodexSandboxProbeResult:
    """Credential-free evidence returned by a successful no-model probe."""

    wall_time_ms: int
    boundary_profile: str
    stdout_digest: str
    stderr_digest: str
    auth_file_unreadable: bool = True
    state_directory_unreadable: bool = True
    proc_environ_unreadable: bool = True
    workspace_writable: bool = True
    state_directory_unwritable: bool = True
    socket_creation_allowed: bool = True
    ripgrep_available: bool = True
    cpp_runtime_available: bool = True
    profile: str = SPIDER_LIVE_CODEX_SANDBOX_PROBE_PROFILE

    def __post_init__(self) -> None:
        boundary_prefix = f"{_live.SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@"
        if (
            type(self.boundary_profile) is not str
            or not self.boundary_profile.startswith(boundary_prefix)
        ):
            _fail("live Codex sandbox probe boundary profile is invalid")
        try:
            validate_digest(self.boundary_profile.removeprefix(boundary_prefix))
        except (TypeError, ValueError) as exc:
            raise SpiderLiveCodexDeploymentError(
                "live Codex sandbox probe boundary digest is invalid"
            ) from exc
        if (
            type(self.wall_time_ms) is not int
            or not 0 <= self.wall_time_ms <= 120_000
            or self.stdout_digest != sha256_digest(_PROBE_OK)
            or self.stderr_digest != sha256_digest(_PROBE_EXPECTED_STDERR)
            or self.auth_file_unreadable is not True
            or self.state_directory_unreadable is not True
            or self.proc_environ_unreadable is not True
            or self.workspace_writable is not True
            or self.state_directory_unwritable is not True
            or self.socket_creation_allowed is not True
            or self.ripgrep_available is not True
            or self.cpp_runtime_available is not True
            or self.profile != SPIDER_LIVE_CODEX_SANDBOX_PROBE_PROFILE
        ):
            _fail("live Codex sandbox probe evidence is invalid")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "auth_file_unreadable": self.auth_file_unreadable,
            "boundary_profile": self.boundary_profile,
            "cpp_runtime_available": self.cpp_runtime_available,
            "proc_environ_unreadable": self.proc_environ_unreadable,
            "profile": self.profile,
            "ripgrep_available": self.ripgrep_available,
            "socket_creation_allowed": self.socket_creation_allowed,
            "state_directory_unreadable": self.state_directory_unreadable,
            "state_directory_unwritable": self.state_directory_unwritable,
            "stderr_digest": self.stderr_digest,
            "stdout_digest": self.stdout_digest,
            "wall_time_ms": self.wall_time_ms,
            "workspace_writable": self.workspace_writable,
        }


def run_spider_live_codex_sandbox_probe(
    config: _live.SpiderLiveCodexBoundaryConfig,
    *,
    timeout_ms: int = _PROBE_TIMEOUT_MS,
) -> SpiderLiveCodexSandboxProbeResult:
    """Run the fixed no-model permission probe inside the exact live boundary."""

    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120_000:
        _fail("sandbox probe timeout is outside its bound")
    runtime = _validate_probe_config(config)
    try:
        boundary_before = config.manifest()
    except (TypeError, ValueError) as exc:
        raise SpiderLiveCodexDeploymentError(
            "sandbox probe could not capture its boundary identity"
        ) from exc

    try:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-live-codex-probe-",
            dir=config.scratch_root,
        ) as temporary:
            scratch = Path(temporary).resolve(strict=True)
            os.chmod(scratch, 0o700)
            (scratch / "home").mkdir(mode=0o700)
            (scratch / "tmp").mkdir(mode=0o700)
            probe_path = scratch / "probe.py"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(probe_path, flags, 0o600)
            try:
                observed = os.write(descriptor, _PROBE_SOURCE)
                if observed != len(_PROBE_SOURCE):
                    _fail("sandbox probe source could not be materialized exactly")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            argv = _build_probe_argv(config, runtime, scratch)
            environment = {
                "CODEX_HOME": _codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT,
                "HOME": f"{_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT}/home",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "PYTHONHASHSEED": "0",
                "TMPDIR": "/tmp",
                "TZ": "UTC",
            }
            result = _run_bounded_process(
                argv,
                cwd=scratch,
                environment=environment,
                timeout_ms=timeout_ms,
                stdout_cap=_PROBE_STREAM_BYTES,
                stderr_cap=_PROBE_STREAM_BYTES,
            )
    except OSError as exc:
        raise SpiderLiveCodexDeploymentError(
            "sandbox probe scratch lifecycle failed"
        ) from exc

    if result.timed_out:
        _fail("sandbox probe timed out")
    if result.limit_exceeded:
        _fail("sandbox probe exceeded its output bound")
    if result.exit_code != 0:
        _fail(f"sandbox probe failed with exit code {result.exit_code}")
    if result.stdout != _PROBE_OK or result.stderr != _PROBE_EXPECTED_STDERR:
        _fail("sandbox probe returned unexpected output")
    try:
        boundary_after = config.manifest()
    except (TypeError, ValueError) as exc:
        raise SpiderLiveCodexDeploymentError(
            "sandbox probe could not recapture its boundary identity"
        ) from exc
    if boundary_before.to_bytes() != boundary_after.to_bytes():
        _fail("live Codex boundary changed while its sandbox was probed")
    return SpiderLiveCodexSandboxProbeResult(
        wall_time_ms=result.wall_time_ms,
        boundary_profile=boundary_before.boundary_profile,
        stdout_digest=sha256_digest(result.stdout),
        stderr_digest=sha256_digest(result.stderr),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderLiveCodexLeanRoleProbeResult:
    """No-model evidence that Lean tooling is mounted only for Lean roles."""

    boundary_profile: str
    toolchain_digest: str
    launcher_manifest_digest: str
    base_project_payload_digest: str
    constructor_stdout_digest: str
    formalizer_stdout_digest: str
    wall_time_ms: int
    constructor_tooling_absent: bool = True
    formalizer_tooling_available: bool = True
    repair_runtime_matches_formalizer: bool = True
    protected_state_unreadable: bool = True
    workspace_writable: bool = True
    host_network_namespace_unshared: bool = True
    profile: str = SPIDER_LIVE_CODEX_LEAN_ROLE_PROBE_PROFILE

    def __post_init__(self) -> None:
        prefix = f"{_live.SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@"
        try:
            boundary_digest = self.boundary_profile.removeprefix(prefix)
            validate_digest(boundary_digest)
            validate_digest(self.toolchain_digest)
            validate_digest(self.launcher_manifest_digest)
            validate_digest(self.base_project_payload_digest)
        except (AttributeError, TypeError, ValueError) as exc:
            raise SpiderLiveCodexDeploymentError(
                "Lean-role probe identity is malformed"
            ) from exc
        if (
            not self.boundary_profile.startswith(prefix)
            or self.constructor_stdout_digest != sha256_digest(_LEAN_ROLE_PROBE_OK)
            or self.formalizer_stdout_digest != sha256_digest(_LEAN_ROLE_PROBE_OK)
            or type(self.wall_time_ms) is not int
            or not 0 <= self.wall_time_ms <= 240_000
            or self.constructor_tooling_absent is not True
            or self.formalizer_tooling_available is not True
            or self.repair_runtime_matches_formalizer is not True
            or self.protected_state_unreadable is not True
            or self.workspace_writable is not True
            or self.host_network_namespace_unshared is not True
            or self.profile != SPIDER_LIVE_CODEX_LEAN_ROLE_PROBE_PROFILE
        ):
            _fail("Lean-role probe evidence is invalid")


def _build_lean_role_probe_argv(
    config: _live.SpiderLiveCodexBoundaryConfig,
    runtime: SpiderNativeCodexRuntime,
    scratch: Path,
    *,
    role: str,
    expected_mode: str,
) -> tuple[str, ...]:
    worker = config.worker_config_for_role(role)
    isolation = worker.filesystem_isolation
    if isolation.mode != "bubblewrap":
        _fail("Lean-role probe requires bubblewrap isolation")
    toolchain = config.lean_toolchain_root
    launcher = config.lean_launcher_root
    if toolchain is None or launcher is None:
        _fail("Lean-role probe requires the pinned toolchain and launcher")
    inner: list[str] = [
        config.codex_executable.as_posix(),
        "sandbox",
        "--permission-profile",
        _codex_worker.CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
        "--cd",
        "/workspace",
    ]
    for key, value in worker.effective_config:
        inner.extend(("--config", f"{key}={value}"))
    inner.extend(
        (
            "--",
            _SYSTEM_PYTHON_ALIAS.as_posix(),
            "-I",
            "-S",
            "/workspace/lean-role-probe.py",
            (launcher / "bin" / "lake").as_posix(),
            (launcher / "bin" / "lean").as_posix(),
            (toolchain / "bin" / "lake").as_posix(),
            (toolchain / "bin" / "lean").as_posix(),
            expected_mode,
        )
    )
    return _build_outer_argv(
        config,
        runtime,
        scratch,
        tuple(inner),
        share_network=False,
        read_only_runtime_roots=isolation.read_only_paths,
        command_search_path=":".join(
            path.as_posix() for path in worker.command_search_paths
        ),
    )


def run_spider_live_codex_lean_role_probe(
    config: _live.SpiderLiveCodexBoundaryConfig,
    *,
    base_project_archive: bytes,
    expected_base_project_payload_digest: str,
    timeout_ms: int = 120_000,
) -> SpiderLiveCodexLeanRoleProbeResult:
    """Prove role-only pinned Lean availability without contacting a model."""

    if type(timeout_ms) is not int or not 105_000 <= timeout_ms <= 180_000:
        _fail("Lean-role probe timeout is outside its bound")
    if (
        type(base_project_archive) is not bytes
        or not 0 < len(base_project_archive) <= LEAN_ARCHIVE_MAX_BYTES
    ):
        _fail("Lean-role probe base project is outside its byte bound")
    try:
        validate_digest(expected_base_project_payload_digest)
    except (TypeError, ValueError) as exc:
        raise SpiderLiveCodexDeploymentError(
            "Lean-role probe expected base-project digest is malformed"
        ) from exc
    base_project_payload_digest = sha256_digest(base_project_archive)
    if base_project_payload_digest != expected_base_project_payload_digest:
        _fail("Lean-role probe base project differs from its retained digest")
    runtime = _validate_probe_config(config)
    if config.lean_toolchain_root != runtime.lean_toolchain_root:
        _fail("Lean-role probe did not receive the discovered pinned toolchain")
    if config.lean_launcher_root != runtime.lean_launcher_root:
        _fail("Lean-role probe did not receive the discovered pinned launcher")
    boundary_before = config.manifest()
    if (
        boundary_before.lean_toolchain_digest is None
        or boundary_before.lean_launcher_manifest_digest is None
        or boundary_before.lean_toolchain_identity_profile
        != _live._PINNED_LEAN_IDENTITY_PROFILE
    ):
        _fail("Lean-role probe boundary lacks the pinned toolchain identity")
    formalizer = config.worker_config_for_role(_live.CODEX_ROLE_FORMALIZER)
    repair = config.worker_config_for_role(_live.CODEX_ROLE_REPAIR)
    if (
        formalizer.filesystem_isolation != repair.filesystem_isolation
        or formalizer.command_search_paths != repair.command_search_paths
        or formalizer.model_read_only_paths != repair.model_read_only_paths
        or formalizer.effective_config != repair.effective_config
        or formalizer.internet_access != repair.internet_access
        or formalizer.inherited_environment_names
        != repair.inherited_environment_names
    ):
        _fail("repair and formalizer Lean runtimes differ")
    started = time.monotonic()
    outputs: dict[str, bytes] = {}
    try:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-live-codex-lean-role-probe-",
            dir=config.scratch_root,
        ) as temporary:
            scratch = Path(temporary).resolve(strict=True)
            os.chmod(scratch, 0o700)
            (scratch / "home").mkdir(mode=0o700)
            (scratch / "tmp").mkdir(mode=0o700)
            (scratch / "lean-role-probe.py").write_bytes(_LEAN_ROLE_PROBE_SOURCE)
            checker = scratch / "checker"
            extract_lean_project_archive(base_project_archive, checker)
            source_path = checker / "lean" / FOUR_TWOS_SOURCE_PATH
            audit_path = checker / "lean" / FOUR_TWOS_AUDIT_PATH
            source_path.write_bytes(_LEAN_ROLE_PROBE_CANDIDATE)
            audit_path.write_bytes(FOUR_TWOS_AUDIT_SOURCE)
            for role, expected_mode in (
                (_live.CODEX_ROLE_CONSTRUCTOR, "absent"),
                (_live.CODEX_ROLE_FORMALIZER, "present"),
            ):
                result = _run_bounded_process(
                    _build_lean_role_probe_argv(
                        config,
                        runtime,
                        scratch,
                        role=role,
                        expected_mode=expected_mode,
                    ),
                    cwd=scratch,
                    environment=_probe_environment(),
                    timeout_ms=timeout_ms,
                    stdout_cap=_PROBE_STREAM_BYTES,
                    stderr_cap=_PROBE_STREAM_BYTES,
                )
                if (
                    result.exit_code != 0
                    or result.timed_out
                    or result.limit_exceeded
                    or result.stdout != _LEAN_ROLE_PROBE_OK
                    or result.stderr
                ):
                    _fail(f"{role} Lean-role sandbox probe failed")
                outputs[role] = result.stdout
    except OSError as exc:
        raise SpiderLiveCodexDeploymentError(
            "Lean-role probe scratch lifecycle failed"
        ) from exc
    boundary_after = config.manifest()
    if boundary_after != boundary_before:
        _fail("live Codex boundary changed during its Lean-role probe")
    return SpiderLiveCodexLeanRoleProbeResult(
        boundary_profile=boundary_before.boundary_profile,
        toolchain_digest=boundary_before.lean_toolchain_digest,
        launcher_manifest_digest=(
            boundary_before.lean_launcher_manifest_digest
        ),
        base_project_payload_digest=base_project_payload_digest,
        constructor_stdout_digest=sha256_digest(
            outputs[_live.CODEX_ROLE_CONSTRUCTOR]
        ),
        formalizer_stdout_digest=sha256_digest(
            outputs[_live.CODEX_ROLE_FORMALIZER]
        ),
        wall_time_ms=math.ceil((time.monotonic() - started) * 1000),
    )


def _probe_environment() -> dict[str, str]:
    return {
        "CODEX_HOME": _codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT,
        "HOME": f"{_codex_worker.CODEX_BUBBLEWRAP_STATE_MOUNT}/home",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PYTHONHASHSEED": "0",
        "TMPDIR": "/tmp",
        "TZ": "UTC",
    }


def _parse_feature_states(payload: bytes) -> dict[str, bool]:
    states: dict[str, bool] = {}
    for line in payload.splitlines():
        parts = line.split()
        if (
            len(parts) < 3
            or _FEATURE_NAME.fullmatch(parts[0]) is None
            or parts[-1] not in {b"true", b"false"}
        ):
            _fail("native Codex feature inventory has an unrecognized line")
        name = parts[0].decode("ascii")
        if name in states:
            _fail("native Codex feature inventory contains a duplicate")
        states[name] = parts[-1] == b"true"
    if not states:
        _fail("native Codex feature inventory is empty")
    for name in _codex_worker.CODEX_DISABLED_HOSTED_FEATURES:
        if states.get(name) is not False:
            _fail(f"runner-owned native Codex feature {name!r} is not disabled")
    return states


def _validate_prompt_surface(payload: bytes) -> int:
    lowered = payload.lower()
    if any(marker in lowered for marker in _PROMPT_SURFACE_FORBIDDEN):
        _fail("native Codex prompt contains a disabled hosted surface")
    try:
        value = json.loads(payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SpiderLiveCodexDeploymentError(
            "native Codex prompt surface is not JSON"
        ) from exc
    if type(value) is not list or not 1 <= len(value) <= 16:
        _fail("native Codex prompt surface has an invalid message list")
    for message in value:
        if (
            type(message) is not dict
            or message.get("type") != "message"
            or message.get("role") not in {"developer", "user"}
            or type(message.get("content")) is not list
            or any(
                type(item) is not dict
                or item.get("type") != "input_text"
                or type(item.get("text")) is not str
                for item in message["content"]
            )
        ):
            _fail("native Codex prompt contains a non-message tool surface")
    return len(value)


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderLiveCodexInitializationProbeResult:
    """Credential-free evidence for native startup and hosted-surface policy."""

    wall_time_ms: int
    boundary_profile: str
    features_output_digest: str
    feature_count: int
    prompt_message_count: int
    app_server_initialized: bool = True
    disabled_features_verified: bool = True
    host_network_namespace_unshared: bool = True
    prompt_surface_restricted: bool = True
    state_retained: bool = False
    profile: str = SPIDER_LIVE_CODEX_INITIALIZATION_PROBE_PROFILE

    def __post_init__(self) -> None:
        boundary_prefix = f"{_live.SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@"
        try:
            if not self.boundary_profile.startswith(boundary_prefix):
                raise ValueError
            validate_digest(self.boundary_profile.removeprefix(boundary_prefix))
            validate_digest(self.features_output_digest)
        except (AttributeError, TypeError, ValueError) as exc:
            raise SpiderLiveCodexDeploymentError(
                "live Codex initialization probe digest binding is invalid"
            ) from exc
        if (
            type(self.wall_time_ms) is not int
            or not 0 <= self.wall_time_ms <= 120_000
            or type(self.feature_count) is not int
            or not len(_codex_worker.CODEX_DISABLED_HOSTED_FEATURES)
            <= self.feature_count
            <= 512
            or type(self.prompt_message_count) is not int
            or not 1 <= self.prompt_message_count <= 16
            or self.app_server_initialized is not True
            or self.disabled_features_verified is not True
            or self.host_network_namespace_unshared is not True
            or self.prompt_surface_restricted is not True
            or self.state_retained is not False
            or self.profile != SPIDER_LIVE_CODEX_INITIALIZATION_PROBE_PROFILE
        ):
            _fail("live Codex initialization probe evidence is invalid")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "app_server_initialized": self.app_server_initialized,
            "boundary_profile": self.boundary_profile,
            "disabled_features_verified": self.disabled_features_verified,
            "feature_count": self.feature_count,
            "features_output_digest": self.features_output_digest,
            "host_network_namespace_unshared": self.host_network_namespace_unshared,
            "profile": self.profile,
            "prompt_message_count": self.prompt_message_count,
            "prompt_surface_restricted": self.prompt_surface_restricted,
            "state_retained": self.state_retained,
            "wall_time_ms": self.wall_time_ms,
        }


def run_spider_live_codex_initialization_probe(
    config: _live.SpiderLiveCodexBoundaryConfig,
    *,
    timeout_ms: int = _INITIALIZATION_PROBE_TIMEOUT_MS,
) -> SpiderLiveCodexInitializationProbeResult:
    """Check native startup and prompt/features without a reachable network."""

    if type(timeout_ms) is not int or not 1 <= timeout_ms <= 120_000:
        _fail("initialization probe timeout is outside its bound")
    runtime = _validate_probe_config(config)
    boundary_before = config.manifest()
    started = time.monotonic()
    deadline = started + timeout_ms / 1000

    def remaining_ms() -> int:
        remaining = math.floor((deadline - time.monotonic()) * 1000)
        if remaining < 1:
            _fail("initialization probe exhausted its total timeout")
        return remaining

    try:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-live-codex-init-probe-",
            dir=config.scratch_root,
        ) as temporary:
            scratch = Path(temporary).resolve(strict=True)
            os.chmod(scratch, 0o700)
            (scratch / "home").mkdir(mode=0o700)
            (scratch / "tmp").mkdir(mode=0o700)
            environment = _probe_environment()

            features = _run_bounded_process(
                _build_features_probe_argv(config, runtime, scratch),
                cwd=scratch,
                environment=environment,
                timeout_ms=remaining_ms(),
                stdout_cap=_PROBE_STREAM_BYTES,
                stderr_cap=_PROBE_STREAM_BYTES,
            )
            if (
                features.exit_code != 0
                or features.timed_out
                or features.limit_exceeded
                or features.stderr
            ):
                _fail("native Codex feature inventory probe failed")
            feature_states = _parse_feature_states(features.stdout)

            prompt = _run_bounded_process(
                _build_prompt_surface_probe_argv(config, runtime, scratch),
                cwd=scratch,
                environment=environment,
                timeout_ms=remaining_ms(),
                stdout_cap=_PROBE_STREAM_BYTES,
                stderr_cap=_PROBE_STREAM_BYTES,
            )
            if (
                prompt.exit_code != 0
                or prompt.timed_out
                or prompt.limit_exceeded
                or prompt.stderr
            ):
                _fail("native Codex prompt-surface probe failed")
            prompt_message_count = _validate_prompt_surface(prompt.stdout)

            initialization_argv = _build_initialization_probe_argv(
                config,
                runtime,
                scratch,
            )
            if "--share-net" in initialization_argv:
                _fail("native Codex initialization probe unexpectedly shares network")
            initialization = _run_bounded_process(
                initialization_argv,
                cwd=scratch,
                environment=environment,
                timeout_ms=remaining_ms(),
                stdout_cap=_PROBE_STREAM_BYTES,
                stderr_cap=_PROBE_STREAM_BYTES,
                stdout_success_marker=_INITIALIZATION_THREAD_MARKER,
            )
            if (
                initialization.limit_exceeded
                or initialization.timed_out
                or not initialization.success_marker_seen
                or b"failed to initialize in-process app-server client"
                in initialization.stderr
                or b"Read-only file system" in initialization.stderr
            ):
                _fail("native Codex app-server did not initialize in writable state")
    except OSError as exc:
        raise SpiderLiveCodexDeploymentError(
            "initialization probe scratch lifecycle failed"
        ) from exc

    boundary_after = config.manifest()
    if boundary_before.to_bytes() != boundary_after.to_bytes():
        _fail("live Codex boundary changed during initialization probing")
    elapsed = max(0, math.ceil((time.monotonic() - started) * 1000))
    return SpiderLiveCodexInitializationProbeResult(
        wall_time_ms=elapsed,
        boundary_profile=boundary_before.boundary_profile,
        features_output_digest=sha256_digest(features.stdout),
        feature_count=len(feature_states),
        prompt_message_count=prompt_message_count,
    )


__all__ = [
    "SPIDER_LIVE_CODEX_INITIALIZATION_PROBE_PROFILE",
    "SPIDER_LIVE_CODEX_LEAN_ROLE_PROBE_PROFILE",
    "SPIDER_LIVE_CODEX_SANDBOX_PROBE_PROFILE",
    "SpiderLiveCodexDeploymentError",
    "SpiderLiveCodexInitializationProbeResult",
    "SpiderLiveCodexLeanRoleProbeResult",
    "SpiderLiveCodexSandboxProbeResult",
    "SpiderNativeCodexRuntime",
    "build_spider_live_codex_boundary_config",
    "discover_spider_native_codex_runtime",
    "run_spider_live_codex_initialization_probe",
    "run_spider_live_codex_lean_role_probe",
    "run_spider_live_codex_sandbox_probe",
]
