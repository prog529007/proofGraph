"""Bounded clean-cache prebuild for the real Spider experiment.

This module supplies the callback accepted by
``prepare_spider_lean_sources``.  It deliberately does not accept a command,
environment, or repository path from its caller: it runs the one frozen Lake
target inside the fresh self-contained staging directory prepared by that
function.  Child output is bounded and retained only as digest/size metadata
when reporting a failure.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import time
import tomllib
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .end_to_end_sources import SPIDER_LEAN_CACHE_BUILD_COMMAND


SPIDER_LEAN_PREBUILD_TIMEOUT_SECONDS: Final[int] = 300
SPIDER_LEAN_PREBUILD_MAX_STDOUT_BYTES: Final[int] = 512 * 1024
SPIDER_LEAN_PREBUILD_MAX_STDERR_BYTES: Final[int] = 512 * 1024

_LEAN_TOOLCHAIN: Final[bytes] = b"leanprover/lean4:v4.32.2\n"
_ROOT_LAKE_CONFIG: Final[dict[str, object]] = {
    "defaultTargets": ["ProofGraphSpiderUniversal"],
    "lean_lib": [{"name": "ProofGraphSpiderUniversal", "srcDir": "lean"}],
    "name": "ProofGraphSpiderUniversal",
    "require": [{"name": "ProofGraphSpiders", "path": "spider_pack"}],
    "version": "0.1.0",
    "weakLeanArgs": ["-j", "1"],
}
_CORE_LAKE_CONFIG: Final[dict[str, object]] = {
    "defaultTargets": ["ProofGraphSpiders"],
    "lean_lib": [{"name": "ProofGraphSpiders", "srcDir": "lean"}],
    "name": "ProofGraphSpiders",
    "version": "0.1.0",
    "weakLeanArgs": ["-j", "1"],
}
_ROOT_MANIFEST: Final[dict[str, object]] = {
    "fixedToolchain": False,
    "lakeDir": ".lake",
    "name": "ProofGraphSpiderUniversal",
    "packages": [
        {
            "configFile": "lakefile.toml",
            "dir": "spider_pack",
            "inherited": False,
            "manifestFile": "lake-manifest.json",
            "name": "ProofGraphSpiders",
            "scope": "",
            "type": "path",
        }
    ],
    "packagesDir": ".lake/packages",
    "version": "1.2.0",
}
_REQUIRED_DIRECTORIES: Final[tuple[str, ...]] = (
    "lean",
    "lean/ProofGraphSpiderUniversal",
    "spider_pack",
    "spider_pack/lean",
    "spider_pack/lean/ProofGraphSpiders",
)
_REQUIRED_FILES: Final[tuple[str, ...]] = (
    "lake-manifest.json",
    "lakefile.toml",
    "lean-toolchain",
    "lean/ProofGraphSpiderUniversal.lean",
    "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean",
    "spider_pack/lakefile.toml",
    "spider_pack/lean-toolchain",
    "spider_pack/lean/ProofGraphSpiders.lean",
)
_FORBIDDEN_AMBIENT_NAMES: Final[tuple[str, ...]] = (
    ".env",
    ".git",
    ".netrc",
)


class SpiderLeanPrebuildError(RuntimeError):
    """Base class for a refused or failed clean-cache prebuild."""


class SpiderLeanPrebuildTimeoutError(SpiderLeanPrebuildError):
    """The fixed Lake prebuild exceeded its wall-time ceiling."""

    def __init__(
        self,
        *,
        stdout: bytes,
        stderr: bytes,
    ) -> None:
        self.timeout_seconds = SPIDER_LEAN_PREBUILD_TIMEOUT_SECONDS
        self.stdout_digest = sha256_digest(stdout)
        self.stdout_size_bytes = len(stdout)
        self.stderr_digest = sha256_digest(stderr)
        self.stderr_size_bytes = len(stderr)
        super().__init__("Spider Lean prebuild timed out")


class SpiderLeanPrebuildOutputError(SpiderLeanPrebuildError):
    """The fixed Lake prebuild exceeded a stream byte ceiling."""

    def __init__(
        self,
        *,
        stdout: bytes,
        stderr: bytes,
    ) -> None:
        self.stdout_digest = sha256_digest(stdout)
        self.stdout_size_bytes = len(stdout)
        self.stderr_digest = sha256_digest(stderr)
        self.stderr_size_bytes = len(stderr)
        super().__init__("Spider Lean prebuild output exceeded its bound")


class SpiderLeanPrebuildProcessError(SpiderLeanPrebuildError):
    """The fixed Lake process could not start or exited unsuccessfully."""

    def __init__(
        self,
        *,
        exit_code: int | None,
        stdout: bytes = b"",
        stderr: bytes = b"",
    ) -> None:
        if exit_code is not None and type(exit_code) is not int:
            raise TypeError("prebuild exit code must be an integer or absent")
        self.exit_code = exit_code
        self.stdout_digest = sha256_digest(stdout)
        self.stdout_size_bytes = len(stdout)
        self.stderr_digest = sha256_digest(stderr)
        self.stderr_size_bytes = len(stderr)
        diagnostic = (
            "Spider Lean prebuild could not start"
            if exit_code is None
            else f"Spider Lean prebuild exited with status {exit_code}"
        )
        super().__init__(diagnostic)


def _fail(message: str) -> None:
    raise SpiderLeanPrebuildError(message)


def _safe_staging_root(staging: Path) -> Path:
    if type(staging) is not type(Path()):
        _fail("Lean prebuild staging root must be an exact Path")
    if not staging.is_absolute() or staging != Path(os.path.normpath(staging)):
        _fail("Lean prebuild staging root must be canonical and absolute")
    if staging.is_symlink():
        _fail("Lean prebuild staging root cannot be a symbolic link")
    try:
        resolved = staging.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLeanPrebuildError(
            "Lean prebuild staging root does not resolve"
        ) from exc
    if resolved != staging or not resolved.is_dir():
        _fail("Lean prebuild staging root must be a direct real directory")
    for name in _FORBIDDEN_AMBIENT_NAMES:
        candidate = resolved / name
        if candidate.exists() or candidate.is_symlink():
            _fail("Lean prebuild staging root contains ambient repository data")
    return resolved


def _safe_child(root: Path, relative: str, *, directory: bool) -> Path:
    parts = relative.split("/")
    if (
        not relative
        or relative.startswith("/")
        or "\\" in relative
        or any(part in {"", ".", ".."} for part in parts)
    ):
        _fail("Lean prebuild required path is malformed")
    current = root
    for index, part in enumerate(parts):
        current = current / part
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise SpiderLeanPrebuildError(
                "Lean prebuild staging tree is incomplete"
            ) from exc
        final = index == len(parts) - 1
        expected_directory = directory if final else True
        if stat.S_ISLNK(metadata.st_mode) or (
            expected_directory and not stat.S_ISDIR(metadata.st_mode)
        ) or (
            not expected_directory and not stat.S_ISREG(metadata.st_mode)
        ):
            _fail("Lean prebuild staging tree contains an unsafe required path")
    return current


def _read_required_file(root: Path, relative: str, *, maximum: int) -> bytes:
    path = _safe_child(root, relative, directory=False)
    expected = path.lstat()
    if expected.st_size < 0 or expected.st_size > maximum:
        _fail("Lean prebuild configuration file is outside its byte bound")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise SpiderLeanPrebuildError(
            "Lean prebuild configuration cannot be opened safely"
        ) from exc
    try:
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_dev != expected.st_dev
            or observed.st_ino != expected.st_ino
            or observed.st_size != expected.st_size
        ):
            _fail("Lean prebuild configuration changed during validation")
        chunks: list[bytes] = []
        remaining = expected.st_size
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                _fail("Lean prebuild configuration ended during capture")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            _fail("Lean prebuild configuration grew during capture")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _decode_toml(payload: bytes, *, label: str) -> dict[str, object]:
    try:
        value = tomllib.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SpiderLeanPrebuildError(f"{label} is not valid TOML") from exc
    if type(value) is not dict:
        _fail(f"{label} must decode to an exact object")
    return value


def _decode_manifest(payload: bytes) -> dict[str, object]:
    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                _fail("Lean prebuild manifest contains a duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=unique_object,
        )
    except SpiderLeanPrebuildError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SpiderLeanPrebuildError(
            "Lean prebuild manifest is not valid JSON"
        ) from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        _fail("Lean prebuild manifest must be a canonical exact object")
    return value


def _validate_staging_project(staging: Path) -> Path:
    root = _safe_staging_root(staging)
    for relative in _REQUIRED_DIRECTORIES:
        _safe_child(root, relative, directory=True)
    for relative in _REQUIRED_FILES:
        _safe_child(root, relative, directory=False)
    root_lake = _read_required_file(root, "lakefile.toml", maximum=64 * 1024)
    core_lake = _read_required_file(
        root,
        "spider_pack/lakefile.toml",
        maximum=64 * 1024,
    )
    manifest = _read_required_file(
        root,
        "lake-manifest.json",
        maximum=128 * 1024,
    )
    toolchain = _read_required_file(root, "lean-toolchain", maximum=4 * 1024)
    core_toolchain = _read_required_file(
        root,
        "spider_pack/lean-toolchain",
        maximum=4 * 1024,
    )
    if _decode_toml(root_lake, label="root lakefile") != _ROOT_LAKE_CONFIG:
        _fail("Lean prebuild root lakefile differs from the sealed project")
    if _decode_toml(core_lake, label="core lakefile") != _CORE_LAKE_CONFIG:
        _fail("Lean prebuild core lakefile differs from the sealed project")
    if _decode_manifest(manifest) != _ROOT_MANIFEST:
        _fail("Lean prebuild manifest differs from the sealed project")
    if toolchain != _LEAN_TOOLCHAIN or core_toolchain != _LEAN_TOOLCHAIN:
        _fail("Lean prebuild toolchain differs from the sealed project")
    return root


def _sealed_environment() -> dict[str, str]:
    environment = {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PYTHONHASHSEED": "0",
        "TZ": "UTC",
    }
    elan = Path("/root/.elan")
    if elan.is_dir() and not elan.is_symlink():
        environment["ELAN_HOME"] = str(elan)
    return environment


def _bounded_capture(
    process: subprocess.Popen[bytes],
) -> tuple[bytes, bytes, bool, bool]:
    if process.stdout is None or process.stderr is None:
        raise SpiderLeanPrebuildProcessError(exit_code=None)
    selector = selectors.DefaultSelector()
    streams = {
        process.stdout.fileno(): (
            process.stdout,
            bytearray(),
            SPIDER_LEAN_PREBUILD_MAX_STDOUT_BYTES,
        ),
        process.stderr.fileno(): (
            process.stderr,
            bytearray(),
            SPIDER_LEAN_PREBUILD_MAX_STDERR_BYTES,
        ),
    }
    stdout_descriptor = process.stdout.fileno()
    stderr_descriptor = process.stderr.fileno()
    started = time.monotonic()
    timed_out = False
    exceeded = False
    killed = False

    def kill_group() -> None:
        nonlocal killed
        if killed:
            return
        killed = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    try:
        for descriptor, (stream, _buffer, _limit) in streams.items():
            os.set_blocking(descriptor, False)
            selector.register(stream, selectors.EVENT_READ, descriptor)
        while selector.get_map():
            remaining = SPIDER_LEAN_PREBUILD_TIMEOUT_SECONDS - (
                time.monotonic() - started
            )
            if remaining <= 0 and not killed:
                timed_out = True
                kill_group()
            events = selector.select(0.1 if killed else min(0.1, remaining))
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
        process.wait()
        raise
    finally:
        for stream, _buffer, _limit in streams.values():
            if not stream.closed:
                stream.close()
        selector.close()
    process.wait()
    return (
        bytes(streams[stdout_descriptor][1]),
        bytes(streams[stderr_descriptor][1]),
        timed_out,
        exceeded,
    )


def run_spider_lean_clean_prebuild(staging: Path) -> None:
    """Populate clean Lake caches in one preparer-owned staging directory."""

    root = _validate_staging_project(staging)
    command = SPIDER_LEAN_CACHE_BUILD_COMMAND
    if (
        type(command) is not tuple
        or command != ("lake", "build", "ProofGraphSpiderUniversal")
        or any(type(item) is not str or not item or "\x00" in item for item in command)
    ):
        _fail("Spider Lean prebuild command identity changed")
    try:
        process = subprocess.Popen(
            command,
            cwd=root,
            env=_sealed_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
            shell=False,
        )
    except (OSError, ValueError) as exc:
        raise SpiderLeanPrebuildProcessError(exit_code=None) from exc
    stdout, stderr, timed_out, exceeded = _bounded_capture(process)
    if timed_out:
        raise SpiderLeanPrebuildTimeoutError(stdout=stdout, stderr=stderr)
    if exceeded:
        raise SpiderLeanPrebuildOutputError(stdout=stdout, stderr=stderr)
    if type(process.returncode) is not int or process.returncode != 0:
        raise SpiderLeanPrebuildProcessError(
            exit_code=process.returncode,
            stdout=stdout,
            stderr=stderr,
        )


__all__ = [
    "SPIDER_LEAN_PREBUILD_MAX_STDERR_BYTES",
    "SPIDER_LEAN_PREBUILD_MAX_STDOUT_BYTES",
    "SPIDER_LEAN_PREBUILD_TIMEOUT_SECONDS",
    "SpiderLeanPrebuildError",
    "SpiderLeanPrebuildOutputError",
    "SpiderLeanPrebuildProcessError",
    "SpiderLeanPrebuildTimeoutError",
    "run_spider_lean_clean_prebuild",
]
