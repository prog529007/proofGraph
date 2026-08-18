#!/usr/bin/env python3
"""Run the repository-withheld adaptive ``S(2^6)`` rediscovery POC."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import canonical_json_bytes  # noqa: E402
from proofgraph_spider_research.adaptive_rediscovery import (  # noqa: E402
    build_adaptive_rediscovery_report,
    run_adaptive_rediscovery,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run or resume the authority-inert, repository-withheld adaptive "
            "rediscovery calibration for the six-arm spider S(2^6)."
        )
    )
    parser.add_argument(
        "--runtime-root",
        type=Path,
        required=True,
        help=(
            "dedicated directory outside the repository for the research CAS, "
            "append-only ledger, and sandbox runs"
        ),
    )
    args = parser.parse_args(argv)
    run = run_adaptive_rediscovery(args.runtime_root)
    report = build_adaptive_rediscovery_report(run, args.runtime_root)
    sys.stdout.buffer.write(canonical_json_bytes(report) + b"\n")
    return 0 if report["adaptive_sequence_completed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
