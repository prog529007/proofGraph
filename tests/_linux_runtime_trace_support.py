from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


_OPENAT_TRACE_PATH = re.compile(
    r'(?:openat|openat2)\(\s*([^,]+),\s*("(?:\\.|[^"\\])*")'
)
_OPEN_TRACE_PATH = re.compile(r'open\(\s*("(?:\\.|[^"\\])*")')
_PROCFS_ROOT = Path("/proc")
_STRACE_STRING_LIMIT = 65_535


def _read_traced_runtime_paths(
    trace_path: Path,
    excluded_root: Path,
    *,
    traced_cwd: Path = Path("/"),
    directories: bool = False,
) -> tuple[Path, ...]:
    """Read successful ordinary runtime opens without retaining procfs state.

    Files addressed through procfs describe a live process or kernel view; they
    are not immutable runtime dependencies and cannot be safely digest-bound.
    Ordinary dependencies remain fail-closed: if one is omitted, the later
    executor run cannot open it through its exact Landlock allowlist.
    """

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
        normalized_path = os.path.normpath(selected_path.as_posix())
        # POSIX normpath deliberately preserves exactly two leading slashes,
        # while Linux resolves them through the ordinary root.  Collapse that
        # spelling before classifying procfs without resolving ``/proc/self``
        # in this (different) parser process.
        if normalized_path.startswith("//"):
            normalized_path = "/" + normalized_path.lstrip("/")
        lexical_path = Path(normalized_path)
        if (
            lexical_path == _PROCFS_ROOT
            or _PROCFS_ROOT in lexical_path.parents
        ):
            continue
        try:
            candidate = selected_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise AssertionError(
                "successful open pathname cannot be retained at "
                f"strace line {line_number}"
            ) from exc
        if candidate == _PROCFS_ROOT or _PROCFS_ROOT in candidate.parents:
            continue
        selected_type = candidate.is_dir() if directories else candidate.is_file()
        if (
            selected_type
            and candidate != excluded_root
            and excluded_root not in candidate.parents
        ):
            observed.add(candidate)
    if not observed and not directories:
        raise AssertionError("strace discovered no Python runtime files")
    return tuple(sorted(observed, key=lambda item: item.as_posix()))


def read_traced_runtime_files(
    trace_path: Path, excluded_root: Path, *, traced_cwd: Path = Path("/")
) -> tuple[Path, ...]:
    return _read_traced_runtime_paths(trace_path, excluded_root, traced_cwd=traced_cwd)


def read_traced_runtime_directories(
    trace_path: Path,
    excluded_root: Path,
    runtime_files: tuple[Path, ...],
) -> tuple[Path, ...]:
    """Explicit enumeration grants for traced parents of retained files only.

    These do not grant file content access and are not closure-completeness
    evidence. Never convert a discovered directory into a recursive read tree.
    """
    return tuple(
        path for path in _read_traced_runtime_paths(
            trace_path, excluded_root, directories=True
        )
        if any(path in file.parents for file in runtime_files)
    )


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
