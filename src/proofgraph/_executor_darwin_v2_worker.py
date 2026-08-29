"""Stdlib-only pre-Seatbelt launcher for the native Darwin V2 candidate.

The worker deliberately has no ProofGraph imports.  It validates a bounded
configuration, installs the POSIX controls available on Darwin, proves that
the inherited descriptor table was swept, emits a pre-Seatbelt receipt, and
then replaces itself with the exact ``sandbox-exec`` invocation selected by
the trusted parent.  Mathematical authority is outside this module.
"""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import resource
import signal
import stat
import sys


_MAX_CONFIG_BYTES = 256 * 1024
_DESCRIPTOR_CLOSURE = "darwin-closerange-fifo-sentinel-target-scan/1"
_MEMORY_SEMANTICS = "parent-monitored-and-wait4-final-peak-rss-acceptance-ceiling/1"
_CPU_WALL_MARGIN_SECONDS = 2


class SetupFailure(ValueError):
    """A mandatory pre-sandbox control could not be installed exactly."""


def _positive_int(value: object, label: str) -> int:
    if type(value) is not int or value <= 0:
        raise SetupFailure(f"{label} must be a positive integer")
    return value


def _digest(payload: bytes) -> str:
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def _read_config(descriptor: int, expected_digest: str) -> dict[str, object]:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(descriptor, min(16_384, _MAX_CONFIG_BYTES + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > _MAX_CONFIG_BYTES:
            raise SetupFailure("launcher configuration exceeds its byte cap")
    encoded = b"".join(chunks)
    if _digest(encoded) != expected_digest:
        raise SetupFailure("launcher configuration digest differs")
    try:
        value = json.loads(encoded.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise SetupFailure("launcher configuration is not canonical JSON") from exc
    if type(value) is not dict:
        raise SetupFailure("launcher configuration must be an object")
    expected = {
        "schema_version",
        "command",
        "cpu_seconds",
        "cwd",
        "descriptor_probe_fd",
        "environment",
        "executor_configuration_digest",
        "file_size_bytes",
        "open_files",
        "wall_timeout_seconds",
    }
    if set(value) != expected or value.get("schema_version") != 1:
        raise SetupFailure("launcher configuration fields differ")
    command = value["command"]
    if (
        type(command) is not list
        or not command
        or any(type(part) is not str or not part or "\x00" in part for part in command)
    ):
        raise SetupFailure("command must be a non-empty string array")
    cwd = value["cwd"]
    if type(cwd) is not str or not cwd.startswith("/") or "\x00" in cwd:
        raise SetupFailure("cwd must be an absolute path")
    environment = value["environment"]
    if type(environment) is not dict or any(
        type(key) is not str or type(item) is not str or "\x00" in key or "\x00" in item
        for key, item in environment.items()
    ):
        raise SetupFailure("environment must be a safe string mapping")
    for key in (
        "cpu_seconds",
        "descriptor_probe_fd",
        "file_size_bytes",
        "open_files",
    ):
        _positive_int(value[key], key)
    wall_timeout = value["wall_timeout_seconds"]
    if (
        isinstance(wall_timeout, bool)
        or not isinstance(wall_timeout, (int, float))
        or not math.isfinite(wall_timeout)
        or wall_timeout <= 0
    ):
        raise SetupFailure("wall_timeout_seconds must be finite and positive")
    expected_cpu = max(1, math.ceil(float(wall_timeout)) + _CPU_WALL_MARGIN_SECONDS)
    if value["cpu_seconds"] != expected_cpu:
        raise SetupFailure("CPU limit does not preserve the exact wall-time margin")
    configuration_digest = value["executor_configuration_digest"]
    if (
        type(configuration_digest) is not str
        or len(configuration_digest) != 71
        or not configuration_digest.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in configuration_digest[7:])
    ):
        raise SetupFailure("executor configuration digest is invalid")
    return value


def _apply_limits(config: dict[str, object]) -> None:
    cpu_seconds = _positive_int(config["cpu_seconds"], "cpu_seconds")
    open_files = _positive_int(config["open_files"], "open_files")
    file_size_bytes = _positive_int(config["file_size_bytes"], "file_size_bytes")
    if open_files < 16:
        raise SetupFailure("open_files must be at least 16")
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_size_bytes, file_size_bytes))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # Darwin applies this limit to process creation but not pthread creation.
    # A zero hard ceiling makes fork/posix_spawn fail while the existing
    # process can still replace itself through execve.
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))


def _lower_open_file_limit(open_files: int) -> None:
    resource.setrlimit(resource.RLIMIT_NOFILE, (open_files, open_files))


def _require_open_fifo(descriptor: int) -> None:
    try:
        metadata = os.fstat(descriptor)
    except OSError as exc:
        raise SetupFailure("descriptor sentinel was not inherited") from exc
    if not stat.S_ISFIFO(metadata.st_mode):
        raise SetupFailure("descriptor sentinel is not a FIFO")


def _close_all_except(status_fd: int) -> None:
    """Close the complete descriptor range above stdio except status_fd."""

    if type(status_fd) is not int or status_fd < 3:
        raise SetupFailure("status descriptor is invalid")
    _soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard == resource.RLIM_INFINITY:
        hard = 1 << 20
    if type(hard) is not int or hard <= status_fd or hard > (1 << 24):
        raise SetupFailure("descriptor-table hard limit is outside its safe bound")
    if status_fd > 3:
        os.closerange(3, status_fd)
    if status_fd + 1 < hard:
        os.closerange(status_fd + 1, hard)


def _require_closed(descriptor: int) -> None:
    try:
        os.fstat(descriptor)
    except OSError as exc:
        if exc.errno == errno.EBADF:
            return
        raise SetupFailure("descriptor sentinel closure returned an unexpected error") from exc
    raise SetupFailure("descriptor sentinel survived the descriptor sweep")


def _require_exact_descriptor_table(status_fd: int) -> None:
    """Check the target-facing table without trusting directory names alone."""

    try:
        names = os.listdir("/dev/fd")
    except OSError as exc:
        raise SetupFailure("cannot inspect the Darwin descriptor table") from exc
    observed: set[int] = set()
    for name in names:
        try:
            descriptor = int(name, 10)
        except ValueError:
            continue
        try:
            os.fstat(descriptor)
        except OSError as exc:
            # listdir's own transient descriptor is normally closed before it
            # returns; stale directory entries are not inherited capabilities.
            if exc.errno == errno.EBADF:
                continue
            raise SetupFailure("descriptor table changed during inspection") from exc
        observed.add(descriptor)
    if observed != {0, 1, 2, status_fd}:
        raise SetupFailure(f"unexpected launcher descriptors remain: {sorted(observed)!r}")


def _write_status(descriptor: int, payload: dict[str, object]) -> None:
    encoded = json.dumps(
        payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    if len(encoded) > 4096:
        raise SetupFailure("launcher status exceeds its cap")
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
    if config_fd < 3 or status_fd < 3 or config_fd == status_fd:
        raise SetupFailure("launcher descriptors are invalid")
    config_digest = arguments[5]
    if (
        len(config_digest) != 71
        or not config_digest.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in config_digest[7:])
    ):
        raise SetupFailure("launcher configuration digest is invalid")
    return config_fd, status_fd, config_digest


def main(arguments: list[str] | None = None) -> int:
    status_fd: int | None = None
    try:
        identity = os.uname()
        if identity.sysname != "Darwin" or identity.machine not in {"arm64", "x86_64"}:
            raise SetupFailure("native Darwin V2 worker requires arm64 or x86_64 Darwin")
        config_fd, status_fd, config_digest = _parse_arguments(
            list(sys.argv[1:] if arguments is None else arguments)
        )
        config = _read_config(config_fd, config_digest)
        sentinel_fd = int(config["descriptor_probe_fd"])
        if sentinel_fd in {config_fd, status_fd}:
            raise SetupFailure("descriptor sentinel overlaps a control descriptor")
        _require_open_fifo(sentinel_fd)
        os.close(config_fd)
        os.umask(0o077)
        os.chdir(str(config["cwd"]))
        for number in range(1, signal.NSIG):
            try:
                signal.signal(number, signal.SIG_DFL)
            except (OSError, RuntimeError, ValueError):
                pass
        _apply_limits(config)
        _close_all_except(status_fd)
        _require_closed(sentinel_fd)
        _lower_open_file_limit(int(config["open_files"]))
        _require_exact_descriptor_table(status_fd)
        _write_status(
            status_fd,
            {
                "schema_version": 1,
                "status": "pre_sandbox_controls_installed",
                "executor_configuration_digest": config[
                    "executor_configuration_digest"
                ],
                "launch_configuration_digest": config_digest,
                "descriptor_closure": _DESCRIPTOR_CLOSURE,
                "memory_semantics": _MEMORY_SEMANTICS,
                "cpu_seconds": config["cpu_seconds"],
                "file_size_bytes": config["file_size_bytes"],
                "open_files": config["open_files"],
                "process_limit": 0,
                "wall_timeout_seconds": config["wall_timeout_seconds"],
            },
        )
        os.set_inheritable(status_fd, False)
        os.close(status_fd)
        status_fd = None
        command = tuple(config["command"])  # type: ignore[arg-type]
        os.execve(command[0], command, config["environment"])  # type: ignore[arg-type]
    except (OSError, SetupFailure, TypeError, ValueError) as exc:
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
            print(json.dumps(diagnostic, sort_keys=True, separators=(",", ":")), file=sys.stderr)
        except Exception:
            pass
        return 125
    raise AssertionError("execve unexpectedly returned")


if __name__ == "__main__":
    raise SystemExit(main())
