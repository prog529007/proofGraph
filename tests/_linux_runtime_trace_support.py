from __future__ import annotations

import ast
from pathlib import Path
import re
import shutil
import subprocess
import sys


_OPENAT_TRACE_PATH = re.compile(
    r'(?:openat|openat2)\(\s*([^,]+),\s*("(?:\\.|[^"\\])*")'
)
_OPEN_TRACE_PATH = re.compile(r'open\(\s*("(?:\\.|[^"\\])*")')
_STRACE_STRING_LIMIT = 65_535


def read_traced_runtime_files(
    trace_path: Path,
    excluded_root: Path,
    *,
    traced_cwd: Path = Path("/"),
) -> tuple[Path, ...]:
    """Read successful regular-file opens without silently losing a path."""

    observed: set[Path] = set()
    for line_number, line in enumerate(
        trace_path.read_text(encoding="utf-8", errors="strict").splitlines(),
        start=1,
    ):
        is_openat = "openat(" in line or "openat2(" in line
        is_open = not is_openat and "open(" in line
        if not is_openat and not is_open:
            continue
        match = (
            _OPENAT_TRACE_PATH.search(line)
            if is_openat
            else _OPEN_TRACE_PATH.search(line)
        )
        if match is None:
            raise AssertionError(
                f"unparseable open syscall at strace line {line_number}"
            )
        if line[match.end() :].lstrip().startswith("..."):
            raise AssertionError(
                f"truncated open pathname at strace line {line_number}"
            )
        try:
            raw_path = ast.literal_eval(match.group(2 if is_openat else 1))
        except (SyntaxError, ValueError) as exc:
            raise AssertionError(
                f"invalid open pathname at strace line {line_number}"
            ) from exc
        if type(raw_path) is not str:
            raise AssertionError(
                f"non-string open pathname at strace line {line_number}"
            )
        if " = -1 " in line:
            continue
        if raw_path.startswith("/"):
            selected_path = Path(raw_path)
        elif is_open or match.group(1).strip() == "AT_FDCWD":
            selected_path = traced_cwd / raw_path
        else:
            raise AssertionError(
                "successful relative open against an unresolved directory "
                f"descriptor at strace line {line_number}"
            )
        try:
            candidate = selected_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise AssertionError(
                "successful open pathname cannot be retained at "
                f"strace line {line_number}"
            ) from exc
        if candidate.is_file() and excluded_root not in candidate.parents:
            observed.add(candidate)
    if not observed:
        raise AssertionError("strace discovered no Python runtime files")
    return tuple(sorted(observed, key=lambda item: item.as_posix()))


def trace_python_runtime_files(
    root: Path,
    *,
    import_probe: str,
    required: bool,
) -> tuple[Path, ...] | None:
    """Trace one fixed Python import surface as liveness discovery only."""

    tracer = shutil.which("strace")
    if tracer is None:
        if required:
            raise AssertionError("live Linux V2 qualification requires strace")
        return None
    trace_path = root / "python-runtime-open.trace"
    executable = Path(sys.executable).resolve(strict=True)
    completed = subprocess.run(
        (
            tracer,
            "-f",
            "-qq",
            "-s",
            str(_STRACE_STRING_LIMIT),
            "-e",
            "trace=open,openat,openat2",
            "-o",
            trace_path.as_posix(),
            "--",
            executable.as_posix(),
            "-I",
            "-S",
            "-B",
            "-c",
            import_probe,
        ),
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
        timeout=20,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(
            "fixed Python runtime trace failed: "
            + completed.stderr.decode("utf-8", errors="replace")
        )
    return read_traced_runtime_files(trace_path, root)
