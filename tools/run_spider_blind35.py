#!/usr/bin/env python3
"""Run the exact, preregistered blind 35-edge spider experiment once."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import canonical_json_bytes  # noqa: E402
from proofgraph_spider_research.blind35 import (  # noqa: E402
    Blind35ExperimentError,
    build_blind35_report,
    run_blind35,
)


_NORMAL_OUTCOMES = frozenset({"exhausted", "found", "node_limit"})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run the fixed preregistered blind 35-edge spider experiment "
            "exactly once in a fresh dedicated runtime outside the repository. "
            "Never reuse that runtime after an attempt, including after an "
            "ambiguous crash."
        ),
        allow_abbrev=False,
    )
    parser.add_argument(
        "--runtime-root",
        type=Path,
        required=True,
        help=(
            "fresh, previously nonexistent directory outside the repository; "
            "never reuse it after an ambiguous crash"
        ),
    )
    args = parser.parse_args(argv)

    runtime_root = args.runtime_root
    if runtime_root.exists() or runtime_root.is_symlink():
        sys.stderr.write(
            "error: --runtime-root must be a fresh, previously nonexistent "
            "path outside the repository\n"
        )
        return 2

    try:
        run = run_blind35(runtime_root)
        report = build_blind35_report(run, runtime_root)
    except Blind35ExperimentError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    sys.stdout.buffer.write(canonical_json_bytes(report) + b"\n")
    return (
        0
        if report.get("protocol_completed") is True
        and report.get("outcome") in _NORMAL_OUTCOMES
        and report.get("worker_call_count") == 1
        else 2
    )


if __name__ == "__main__":
    raise SystemExit(main())
