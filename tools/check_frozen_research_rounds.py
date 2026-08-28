#!/usr/bin/env python3
"""Verify that historical research-round materializers remain frozen."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys

if __package__ in (None, ""):
    _REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(_REPOSITORY_ROOT / "src"))

from proofgraph.canonical import canonical_json_bytes


PROFILE = "proofgraph.spiders.universal.frozen-round-scripts/1"
SCRIPT_FIELDS = frozenset({"byte_length", "path", "round", "sha256"})
EXPECTED_PATHS = (
    "tools/run_spider_universal_research.py",
    *(f"tools/run_spider_universal_research_round{number}.py" for number in range(2, 13)),
)


def _error(message: str) -> int:
    print(f"frozen research rounds: {message}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path("tools/frozen_research_rounds.json"),
    )
    args = parser.parse_args(argv)
    try:
        root = args.root.resolve(strict=True)
        manifest_path = args.manifest
        if not manifest_path.is_absolute():
            manifest_path = root / manifest_path
        if manifest_path.is_symlink() or not manifest_path.is_file():
            return _error("manifest is not a regular file")
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw.decode("utf-8", errors="strict"))
        canonical = canonical_json_bytes(manifest)
        if raw not in {canonical, canonical + b"\n"}:
            return _error("manifest is not canonical JSON")
        if (
            type(manifest) is not dict
            or manifest.get("schema_version") != 1
            or manifest.get("profile") != PROFILE
            or type(manifest.get("scripts")) is not list
        ):
            return _error("manifest schema changed")
        scripts = manifest["scripts"]
        if any(
            type(item) is not dict
            or set(item) != SCRIPT_FIELDS
            or type(item["round"]) is not int
            or type(item["byte_length"]) is not int
            or item["byte_length"] < 0
            or type(item["path"]) is not str
            or type(item["sha256"]) is not str
            or len(item["sha256"]) != 64
            or any(character not in "0123456789abcdef" for character in item["sha256"])
            for item in scripts
        ):
            return _error("manifest script entry schema changed")
        if tuple(item.get("round") for item in scripts) != tuple(range(1, 13)):
            return _error("manifest must cover rounds 1 through 12 exactly")
        if tuple(item.get("path") for item in scripts) != EXPECTED_PATHS:
            return _error("manifest script paths changed")
        for item in scripts:
            relative = item["path"]
            if PurePosixPath(relative).as_posix() != relative:
                return _error(f"noncanonical path: {relative}")
            selected = root / relative
            if selected.is_symlink() or not selected.is_file():
                return _error(f"script is not a regular file: {relative}")
            if selected.stat().st_nlink != 1:
                return _error(f"script must have one filesystem link: {relative}")
            payload = selected.read_bytes()
            if len(payload) != item.get("byte_length"):
                return _error(f"byte length drift: {relative}")
            if hashlib.sha256(payload).hexdigest() != item.get("sha256"):
                return _error(f"digest drift: {relative}")
    except (KeyError, OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
        return _error(str(exc))
    print("frozen research rounds: 12 scripts verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
