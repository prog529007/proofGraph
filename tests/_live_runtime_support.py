"""Small, content-bounded runtime closures for live-boundary tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys


_ABSOLUTE_LIBRARY = re.compile(r"(?:=>\s+)?(/[^\s(]+)")
_PYTHON_RUNTIME_TRACE = r"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys


hashlib.sha256(b"proofgraph deterministic fake runtime").hexdigest()
json.dumps({"path": Path("control/request.json").as_posix()}, sort_keys=True)
paths = sorted(
    {
        module_path
        for module in tuple(sys.modules.values())
        if (module_path := getattr(module, "__file__", None)) is not None
    }
)
sys.stdout.write(json.dumps(paths, separators=(",", ":")))
"""


def resolved_python_executable() -> Path:
    """Return the exact interpreter used in generated fake-Codex shebangs."""

    return Path(sys.executable).resolve(strict=True)


def _python_runtime_module_files() -> tuple[Path, ...]:
    """Trace the exact file-backed modules used by the deterministic fake."""

    completed = subprocess.run(
        (
            resolved_python_executable().as_posix(),
            "-I",
            "-S",
            "-c",
            _PYTHON_RUNTIME_TRACE,
        ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=10,
    )
    values = json.loads(completed.stdout.decode("utf-8", errors="strict"))
    if (
        type(values) is not list
        or not values
        or any(type(value) is not str for value in values)
        or values != sorted(set(values))
    ):
        raise RuntimeError("Python runtime trace returned a noncanonical inventory")
    resolved: list[Path] = []
    for value in values:
        path = Path(value)
        if not path.is_absolute():
            raise RuntimeError("Python runtime trace returned a nonabsolute path")
        canonical = path.resolve(strict=True)
        if not canonical.is_file():
            raise RuntimeError("Python runtime trace returned a non-file path")
        resolved.append(canonical)
    return tuple(sorted(set(resolved), key=lambda item: item.as_posix()))


def _shared_library_dependencies(binaries: tuple[Path, ...]) -> tuple[Path, ...]:
    """Return the resolved Linux shared-library closure for exact binaries."""

    dependencies: set[Path] = set()
    for binary in sorted(set(binaries), key=lambda item: item.as_posix()):
        completed = subprocess.run(
            ("ldd", binary.as_posix()),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=10,
        )
        output = completed.stdout.decode("utf-8", errors="strict")
        for match in _ABSOLUTE_LIBRARY.finditer(output):
            dependency = Path(os.path.normpath(match.group(1)))
            if dependency.exists():
                # Preserve the loader-visible alias reported by ldd.  Resolving
                # /lib through usr-merge would omit the ELF interpreter path
                # that the kernel itself opens inside the mount namespace.
                dependencies.add(dependency)
    return tuple(sorted(dependencies, key=lambda item: item.as_posix()))


def minimal_python_runtime_roots(fake_codex: Path) -> tuple[Path, ...]:
    """Return the bounded Python closure needed by the deterministic fake."""

    module_files = _python_runtime_module_files()
    interpreter = resolved_python_executable()
    inspected = (interpreter, *(path for path in module_files if path.suffix == ".so"))
    dependencies = _shared_library_dependencies(inspected)
    roots = {fake_codex, interpreter, *module_files, *dependencies}
    return tuple(sorted(roots, key=lambda item: item.as_posix()))
