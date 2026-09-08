"""Rebase copied ELF runtime paths in authority-inert Linux CI fixtures."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess


def rebased_path(value: str, source: Path, target: Path) -> str:
    prefix = source.as_posix()
    if value == prefix or value.startswith(prefix + "/"):
        return target.as_posix() + value[len(prefix):]
    return value


def relocate(source: Path, target: Path, patchelf: Path) -> int:
    for path in (source, target):
        if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
            raise ValueError("runtime roots must be canonical absolute directories")
    if source == target or source in target.parents or target in source.parents:
        raise ValueError("source and copied runtime roots must be disjoint")
    changed = 0
    for directory, _directories, files in os.walk(target):
        for name in sorted(files):
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as stream:
                header = stream.read(20)
            if len(header) != 20 or header[:4] != b"\x7fELF":
                continue
            byte_order = "little" if header[5] == 1 else "big"
            if int.from_bytes(header[16:18], byte_order) not in (2, 3):
                continue  # Relocatable build objects have no dynamic section.

            def invoke(*arguments: str) -> str:
                return subprocess.run(
                    (str(patchelf), *arguments, str(path)), check=True,
                    stdout=subprocess.PIPE, text=True, timeout=30,
                ).stdout.strip()

            rpath = invoke("--print-rpath")
            replacement = ":".join(
                rebased_path(entry, source, target) for entry in rpath.split(":")
            )
            modified = replacement != rpath
            if modified:
                invoke("--set-rpath", replacement)
            for dependency in invoke("--print-needed").splitlines():
                relocated = rebased_path(dependency, source, target)
                if relocated != dependency:
                    invoke("--replace-needed", dependency, relocated)
                    modified = True
            changed += modified
    return changed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--patchelf", type=Path, required=True)
    args = parser.parse_args()
    print(f"Relocated ELF files: {relocate(args.source, args.target, args.patchelf)}")


if __name__ == "__main__":
    main()
