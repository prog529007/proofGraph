"""Self-contained resource-limit launcher for the Darwin shadow executor.

The trusted parent constructs the Seatbelt profile and command.  This helper
installs the small set of POSIX limits that Darwin can enforce before replacing
itself with ``sandbox-exec``.  It never interprets mathematical evidence and
has no journal or promotion authority.  Keep this file standard-library-only:
it executes before Seatbelt is installed and is launched by absolute path under
Python isolated mode.
"""

from __future__ import annotations

import json
import math
import os
import resource
import sys

_MAX_CONFIG_BYTES = 131_072


class _SetupError(ValueError):
    pass


def _positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _SetupError(f"{label} must be a positive integer")
    return value


def _positive_float(value: object, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or value <= 0
        or not math.isfinite(value)
    ):
        raise _SetupError(f"{label} must be finite and positive")
    return float(value)


def _read_config(fd: int) -> dict[str, object]:
    chunks: list[bytes] = []
    size = 0
    while True:
        chunk = os.read(fd, min(16_384, _MAX_CONFIG_BYTES + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > _MAX_CONFIG_BYTES:
            raise _SetupError("launcher configuration exceeds its byte cap")
    try:
        value = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise _SetupError("launcher configuration is not valid JSON") from exc
    if not isinstance(value, dict):
        raise _SetupError("launcher configuration must be an object")
    expected = {
        "command",
        "cpu_seconds",
        "cwd",
        "environment",
        "file_bytes",
        "open_files",
    }
    if set(value) != expected:
        raise _SetupError("launcher configuration fields differ")
    return value


def _apply_limits(*, cpu_seconds: float, open_files: int, file_bytes: int) -> None:
    # The parent separately enforces the precise monotonic wall timeout.
    seconds = max(1, math.ceil(cpu_seconds))
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    if open_files < 3:
        raise _SetupError("open_files must be at least 3")
    resource.setrlimit(resource.RLIMIT_NOFILE, (open_files, open_files))
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def main(arguments: list[str] | None = None) -> int:
    values = sys.argv[1:] if arguments is None else arguments
    if len(values) != 4 or values[0] != "--config-fd" or values[2] != "--status-fd":
        return 126
    try:
        config_fd = int(values[1])
        status_fd = int(values[3])
        if config_fd < 3 or status_fd < 3 or config_fd == status_fd:
            raise _SetupError("launcher file descriptors are invalid")
        config = _read_config(config_fd)
        os.close(config_fd)
        environment = config["environment"]
        if not isinstance(environment, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in environment.items()
        ):
            raise _SetupError("environment must be a string-to-string object")
        command = config["command"]
        if (
            not isinstance(command, list)
            or not command
            or any(not isinstance(part, str) or "\x00" in part for part in command)
        ):
            raise _SetupError("command must be a non-empty string array")
        cwd = config["cwd"]
        if not isinstance(cwd, str) or not cwd.startswith("/") or "\x00" in cwd:
            raise _SetupError("cwd must be an absolute path")
        _apply_limits(
            cpu_seconds=_positive_float(config["cpu_seconds"], "cpu_seconds"),
            open_files=_positive_int(config["open_files"], "open_files"),
            file_bytes=_positive_int(config["file_bytes"], "file_bytes"),
        )
        os.umask(0o077)
        os.chdir(cwd)
        # A successful exec closes the status descriptor.  Bytes on it can
        # therefore only have been written by this pre-sandbox setup path.
        os.set_inheritable(status_fd, False)
        os.execve(command[0], command, environment)
    except (OSError, TypeError, ValueError) as exc:
        diagnostic = {
            "schema_version": 1,
            "diagnostic_class": "darwin_sandbox_setup_failure",
            "message": str(exc),
        }
        try:
            payload = json.dumps(
                diagnostic, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            os.write(status_fd, payload[:8192])
        except (OSError, UnboundLocalError):
            pass
        return 126
    raise AssertionError("os.execve unexpectedly returned")


if __name__ == "__main__":
    raise SystemExit(main())
