#!/usr/bin/env python3
"""Fail-closed preflight for authority-inert CI verification fixtures."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import stat
import sys
from typing import Any


PREFLIGHT_TYPE = "proofgraph.ci-verification-environment-preflight/1"
_MAX_PROC_MAP_BYTES = 8 * 1024 * 1024
_MAX_PROTECTED_RUNTIME_ENTRIES = 200_000


class CIEnvironmentPreflightError(RuntimeError):
    """The hosted runner does not provide the declared test boundary."""


def _canonical_directory(path: Path, *, label: str) -> Path:
    if not path.is_absolute():
        raise CIEnvironmentPreflightError(f"{label} must be absolute")
    try:
        resolved = path.resolve(strict=True)
        metadata = path.lstat()
    except (OSError, RuntimeError) as exc:
        raise CIEnvironmentPreflightError(f"{label} is unavailable") from exc
    if resolved != path or not stat.S_ISDIR(metadata.st_mode):
        raise CIEnvironmentPreflightError(
            f"{label} must be a canonical, symlink-free directory"
        )
    return resolved


def _trusted_directory_chain(
    path: Path,
    *,
    label: str,
    trusted_uids: frozenset[int] | None = None,
) -> list[dict[str, Any]]:
    selected = _canonical_directory(path, label=label)
    allowed_uids = (
        frozenset({0, os.geteuid()})
        if trusted_uids is None
        else trusted_uids
    )
    result: list[dict[str, Any]] = []
    current = Path("/")
    for component in selected.parts:
        if component == "/":
            current = Path("/")
        else:
            current = current / component
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise CIEnvironmentPreflightError(
                f"{label} parent chain is unavailable"
            ) from exc
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise CIEnvironmentPreflightError(
                f"{label} parent chain contains a non-directory or symlink"
            )
        if metadata.st_uid not in allowed_uids:
            raise CIEnvironmentPreflightError(
                f"{label} parent chain contains an untrusted owner"
            )
        if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise CIEnvironmentPreflightError(
                f"{label} parent chain contains a group/world-writable directory"
            )
        result.append(
            {
                "path": current.as_posix(),
                "device": metadata.st_dev,
                "inode": metadata.st_ino,
                "mode": f"{stat.S_IMODE(metadata.st_mode):04o}",
                "owner_uid": metadata.st_uid,
            }
        )
    return result


def _inspect_private_tmp() -> tuple[Path, list[dict[str, Any]]]:
    raw_tmp = os.environ.get("TMPDIR")
    declared_tmp = os.environ.get("PROOFGRAPH_CI_PRIVATE_TMPDIR")
    if not raw_tmp or not declared_tmp or raw_tmp != declared_tmp:
        raise CIEnvironmentPreflightError(
            "TMPDIR must equal the explicit PROOFGRAPH_CI_PRIVATE_TMPDIR"
        )
    root = Path(raw_tmp)
    chain = _trusted_directory_chain(root, label="private CI temporary root")
    metadata = root.lstat()
    if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise CIEnvironmentPreflightError(
            "private CI temporary root must be current-user-owned mode-0700"
        )
    if not os.access(root, os.R_OK | os.W_OK | os.X_OK):
        raise CIEnvironmentPreflightError(
            "private CI temporary root is not usable by the test process"
        )
    return root, chain


def _relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _loaded_libpython_paths() -> tuple[Path, ...]:
    maps = Path("/proc/self/maps")
    try:
        with maps.open("rb") as stream:
            raw_payload = stream.read(_MAX_PROC_MAP_BYTES + 1)
    except (OSError, UnicodeError) as exc:
        raise CIEnvironmentPreflightError(
            "loaded libpython identity is unavailable"
        ) from exc
    if len(raw_payload) > _MAX_PROC_MAP_BYTES:
        raise CIEnvironmentPreflightError("process map exceeds its preflight bound")
    try:
        payload = raw_payload.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise CIEnvironmentPreflightError(
            "loaded libpython identity is not UTF-8"
        ) from exc
    result: set[Path] = set()
    for line in payload.splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or not fields[5].startswith("/"):
            continue
        path = Path(fields[5])
        if path.name.startswith("libpython") and ".so" in path.name:
            result.add(path)
    if not result:
        raise CIEnvironmentPreflightError("no loaded shared libpython was observed")
    return tuple(sorted(result, key=lambda item: item.as_posix()))


def _inspect_protected_python(root: Path) -> tuple[Path, int, tuple[Path, ...]]:
    selected = _canonical_directory(root, label="protected CI Python root")
    if os.environ.get("PROOFGRAPH_CI_PROTECTED_PYTHON_ROOT") != selected.as_posix():
        raise CIEnvironmentPreflightError(
            "protected CI Python root differs from the declared environment"
        )
    _trusted_directory_chain(
        selected,
        label="protected CI Python root",
        trusted_uids=frozenset({0}),
    )
    if selected.lstat().st_uid != 0:
        raise CIEnvironmentPreflightError(
            "protected CI Python root must be root-owned"
        )
    if Path(sys.base_prefix).resolve(strict=True) != selected:
        raise CIEnvironmentPreflightError(
            "the active Python is not based in the protected CI runtime"
        )
    executable = Path(sys.executable).resolve(strict=True)
    declared_executable = os.environ.get("PROOFGRAPH_CI_PROTECTED_PYTHON")
    if not declared_executable or Path(declared_executable).resolve(strict=True) != executable:
        raise CIEnvironmentPreflightError(
            "active Python differs from the declared protected executable"
        )
    if not _relative_to(executable, selected):
        raise CIEnvironmentPreflightError(
            "the active Python executable is outside the protected CI runtime"
        )
    executable_metadata = executable.lstat()
    if (
        not stat.S_ISREG(executable_metadata.st_mode)
        or executable_metadata.st_uid != 0
        or executable_metadata.st_nlink != 1
        or executable_metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or os.access(executable, os.W_OK)
    ):
        raise CIEnvironmentPreflightError(
            "protected CI Python must be a root-owned, single-link, non-writable regular executable"
        )
    expected_library_path = (selected / "lib").as_posix()
    if os.environ.get("LD_LIBRARY_PATH") != expected_library_path:
        raise CIEnvironmentPreflightError(
            "LD_LIBRARY_PATH must name only the protected CI Python library root"
        )
    loaded_libpython = _loaded_libpython_paths()
    for library in loaded_libpython:
        try:
            resolved_library = library.resolve(strict=True)
            library_metadata = resolved_library.lstat()
        except (OSError, RuntimeError) as exc:
            raise CIEnvironmentPreflightError(
                "a loaded libpython identity is unavailable"
            ) from exc
        if (
            not _relative_to(resolved_library, selected)
            or not stat.S_ISREG(library_metadata.st_mode)
            or library_metadata.st_uid != 0
            or library_metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            or os.access(resolved_library, os.W_OK)
        ):
            raise CIEnvironmentPreflightError(
                "the active libpython is outside the protected CI runtime or writable"
            )

    entry_count = 0
    for directory, directory_names, file_names in os.walk(selected):
        for name in (*directory_names, *file_names):
            entry_count += 1
            if entry_count > _MAX_PROTECTED_RUNTIME_ENTRIES:
                raise CIEnvironmentPreflightError(
                    "protected CI Python exceeds its entry-count bound"
                )
            path = Path(directory) / name
            metadata = path.lstat()
            if metadata.st_uid != 0:
                raise CIEnvironmentPreflightError(
                    "protected CI Python contains a non-root-owned entry"
                )
            if stat.S_ISLNK(metadata.st_mode):
                try:
                    target = path.resolve(strict=True)
                except (OSError, RuntimeError) as exc:
                    raise CIEnvironmentPreflightError(
                        "protected CI Python contains an unresolved symlink"
                    ) from exc
                if not _relative_to(target, selected):
                    raise CIEnvironmentPreflightError(
                        "protected CI Python contains an external symlink"
                    )
                continue
            if metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise CIEnvironmentPreflightError(
                    "protected CI Python contains a group/world-writable entry"
                )
            if not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
                raise CIEnvironmentPreflightError(
                    "protected CI Python contains an unexpected filesystem object"
                )
    return executable, entry_count, loaded_libpython


def build_preflight_report(
    *,
    expected_system: str,
    expected_machine: str,
    protected_python_root: Path | None,
) -> dict[str, Any]:
    observed_system = platform.system()
    observed_machine = platform.machine()
    if observed_system != expected_system or observed_machine != expected_machine:
        raise CIEnvironmentPreflightError(
            "runner platform does not match the workflow declaration"
        )
    private_tmp, temp_chain = _inspect_private_tmp()
    executable = Path(sys.executable).resolve(strict=True)
    executable_metadata = executable.lstat()
    protected_entries = None
    loaded_libpython: tuple[Path, ...] = ()
    if protected_python_root is not None:
        executable, protected_entries, loaded_libpython = (
            _inspect_protected_python(protected_python_root)
        )
    return {
        "type": PREFLIGHT_TYPE,
        "purpose": "authority-inert-ci-regression",
        "authority_effect": "none",
        "system": observed_system,
        "machine": observed_machine,
        "python": {
            "executable": executable.as_posix(),
            "base_prefix": Path(sys.base_prefix).resolve(strict=True).as_posix(),
            "device": executable_metadata.st_dev,
            "inode": executable_metadata.st_ino,
            "mode": f"{stat.S_IMODE(executable_metadata.st_mode):04o}",
            "owner_uid": executable_metadata.st_uid,
            "link_count": executable_metadata.st_nlink,
            "protected_root": (
                None
                if protected_python_root is None
                else protected_python_root.resolve(strict=True).as_posix()
            ),
            "protected_entry_count": protected_entries,
            "loaded_libpython": [
                path.as_posix() for path in loaded_libpython
            ],
        },
        "temporary_root": {
            "path": private_tmp.as_posix(),
            "parent_chain": temp_chain,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-system", required=True)
    parser.add_argument("--expected-machine", required=True)
    parser.add_argument("--protected-python-root", type=Path)
    options = parser.parse_args(argv)
    try:
        report = build_preflight_report(
            expected_system=options.expected_system,
            expected_machine=options.expected_machine,
            protected_python_root=options.protected_python_root,
        )
    except CIEnvironmentPreflightError as exc:
        parser.error(str(exc))
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
