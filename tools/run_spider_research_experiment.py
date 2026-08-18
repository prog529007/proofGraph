#!/usr/bin/env python3
"""Run the authority-inert exact-16 graceful-spider POC experiment."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import canonical_json_bytes  # noqa: E402
from proofgraph_spider_research.experiment import (  # noqa: E402
    build_exact16_experiment_report,
    run_exact16_experiment,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run or resume the in-process, authority-inert exact-16 "
            "six-arm-spider discovery POC."
        )
    )
    parser.add_argument(
        "--runtime-root",
        type=Path,
        required=True,
        help="dedicated directory for the research CAS and append-only ledger",
    )
    args = parser.parse_args(argv)
    result = run_exact16_experiment(args.runtime_root)
    report = build_exact16_experiment_report(result)
    sys.stdout.buffer.write(canonical_json_bytes(report) + b"\n")
    return 0 if report["all_instances_checked"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
