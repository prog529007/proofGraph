#!/usr/bin/env python3
"""Build every checked-in Lake project with the exact root toolchain."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys


def _fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 2


def _toolchain_bytes(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"toolchain declaration is not a regular file: {path}")
    payload = path.read_bytes()
    text = payload.decode("ascii", errors="strict")
    if not text.endswith("\n") or text.count("\n") != 1 or "/" not in text or ":" not in text:
        raise ValueError(f"toolchain declaration is not exact: {path}")
    return payload


def _lake_path(declaration: bytes) -> tuple[str, Path]:
    identifier = declaration.decode("ascii").strip()
    encoded = identifier.replace("/", "--").replace(":", "---")
    elan_root = Path(os.environ.get("ELAN_HOME", str(Path.home() / ".elan")))
    lake = elan_root / "toolchains" / encoded / "bin/lake"
    if not lake.is_file() or not os.access(lake, os.X_OK):
        raise ValueError(f"exact pinned Lake executable is unavailable for {identifier}")
    return identifier, lake


def _projects(root: Path) -> tuple[Path, ...]:
    return tuple(
        sorted(
            (
                item.parent
                for item in root.rglob("lakefile.toml")
                if not {".git", ".lake", "runtime"}.intersection(
                    item.relative_to(root).parts
                )
            ),
            key=lambda item: item.relative_to(root).as_posix(),
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--declarations-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve(strict=True)
        expected = _toolchain_bytes(root / "lean-toolchain")
        projects = _projects(root)
        if not projects:
            raise ValueError("no Lake projects found")
        for project in projects:
            declaration = _toolchain_bytes(project / "lean-toolchain")
            if declaration != expected:
                raise ValueError(
                    f"Lean toolchain drift in {project.relative_to(root).as_posix()}"
                )
        identifier = expected.decode("ascii").strip()
        if args.declarations_only:
            print(f"Lean declarations: {len(projects)} projects use {identifier}")
            return 0
        identifier, lake = _lake_path(expected)
    except (OSError, UnicodeError, ValueError) as exc:
        return _fail(str(exc))

    environment = dict(os.environ)
    environment["LEAN_TOOLCHAIN"] = identifier
    for project in projects:
        label = project.relative_to(root).as_posix() or "."
        print(f"lean build: {label}", flush=True)
        completed = subprocess.run(
            (str(lake), "build"),
            cwd=project,
            env=environment,
            check=False,
        )
        if completed.returncode != 0:
            return completed.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
