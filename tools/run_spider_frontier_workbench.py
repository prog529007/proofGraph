#!/usr/bin/env python3
"""Run or resume one canonical explicit spider-frontier workbench plan."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph_spider_research.frontier_workbench import (  # noqa: E402
    SpiderFrontierPlan,
    build_spider_frontier_workbench_report,
    render_spider_frontier_workbench_report,
    run_spider_frontier_workbench,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run or resume an authority-inert retained-DFS workbench over the "
            "exact targets in a canonical SpiderFrontierPlan."
        )
    )
    parser.add_argument(
        "--plan",
        type=Path,
        required=True,
        help="canonical SpiderFrontierPlan JSON bytes",
    )
    parser.add_argument(
        "--runtime-root",
        type=Path,
        required=True,
        help="dedicated directory for the research CAS and append-only ledger",
    )
    args = parser.parse_args(argv)
    plan_payload = args.plan.read_bytes()
    if plan_payload.endswith(b"\n"):
        if plan_payload.endswith(b"\n\n"):
            raise ValueError("frontier plan file has more than one final LF")
        plan_payload = plan_payload[:-1]
    plan = SpiderFrontierPlan.from_bytes(plan_payload)
    run = run_spider_frontier_workbench(args.runtime_root, plan)
    report = build_spider_frontier_workbench_report(run, args.runtime_root)
    sys.stdout.buffer.write(
        render_spider_frontier_workbench_report(run, args.runtime_root)
    )
    return 0 if report["protocol_completed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
