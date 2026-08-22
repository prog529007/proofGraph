"""Small, content-bounded runtime closures for live-boundary tests."""

from __future__ import annotations

import _hashlib
import _json
from pathlib import Path
import re
import subprocess
import sys
import sysconfig


_ABSOLUTE_LIBRARY = re.compile(r"(?:=>\s+)?(/[^\s(]+)")


def resolved_python_executable() -> Path:
    """Return the exact interpreter used in generated fake-Codex shebangs."""

    return Path(sys.executable).resolve(strict=True)


def minimal_python_runtime_roots(fake_codex: Path) -> tuple[Path, ...]:
    """Return the bounded Python closure needed by the deterministic fake."""

    stdlib = Path(sysconfig.get_path("stdlib")).resolve(strict=True)
    inspected = {resolved_python_executable()}
    for module in (_hashlib, _json):
        module_path = getattr(module, "__file__", None)
        if module_path is not None:
            inspected.add(Path(module_path).resolve(strict=True))
    dependencies: set[Path] = set()
    for binary in sorted(inspected, key=lambda item: item.as_posix()):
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
            dependency = Path(match.group(1))
            if dependency.exists():
                dependencies.add(dependency)
    roots = {fake_codex, resolved_python_executable(), stdlib, *dependencies}
    return tuple(sorted(roots, key=lambda item: item.as_posix()))
