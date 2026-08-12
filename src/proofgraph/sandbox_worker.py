"""Private exec wrapper that installs sandbox controls before user code."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from .errors import IsolationError
from .sandbox import (
    SandboxLimits,
    apply_landlock,
    apply_network_seccomp,
    apply_resource_limits,
)


def _optional_positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def _optional_positive_float(value: str) -> float:
    parsed = float(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--cwd", type=Path, required=True)
    parser.add_argument("--read-only", type=Path, action="append", default=[])
    parser.add_argument("--read-write", type=Path, action="append", default=[])
    parser.add_argument("--environment-json", required=True)
    parser.add_argument("--cpu-seconds", type=_optional_positive_float)
    parser.add_argument("--memory-bytes", type=_optional_positive_int)
    parser.add_argument("--file-size-bytes", type=_optional_positive_int)
    parser.add_argument("--open-files", type=_optional_positive_int, default=128)
    parser.add_argument("--process-limit", type=_optional_positive_int)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    return parser


def main(arguments: list[str] | None = None) -> int:
    args = _parser().parse_args(arguments)
    command = list(args.command)
    if command and command[0] == "--":
        command.pop(0)
    if not command:
        print("sandbox worker: missing command", file=sys.stderr)
        return 125
    try:
        environment = json.loads(args.environment_json)
        if not isinstance(environment, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in environment.items()
        ):
            raise IsolationError("environment must be a string-to-string object")
        limits = SandboxLimits(
            cpu_seconds=args.cpu_seconds,
            memory_bytes=args.memory_bytes,
            file_size_bytes=args.file_size_bytes,
            open_files=args.open_files,
            process_limit=args.process_limit,
        )
        apply_resource_limits(limits)
        os.chdir(args.cwd.resolve(strict=True))
        apply_landlock(
            read_only_paths=tuple(args.read_only),
            read_write_paths=tuple(args.read_write),
        )
        apply_network_seccomp(block_process_creation=args.process_limit == 1)
        os.execvpe(command[0], command, environment)
    except (IsolationError, OSError, ValueError) as exc:
        diagnostic = {
            "schema_version": 1,
            "diagnostic_class": "sandbox_setup_failure",
            "message": str(exc),
        }
        print(
            json.dumps(diagnostic, sort_keys=True, separators=(",", ":")),
            file=sys.stderr,
        )
        return 125
    raise AssertionError("os.execvpe unexpectedly returned")


if __name__ == "__main__":
    raise SystemExit(main())

