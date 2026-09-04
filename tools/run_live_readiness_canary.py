#!/usr/bin/env python3
"""Run the two-action live model/auth/network theorem-launch gate."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from proofgraph_research.live_readiness_canary import (
    run_concurrent_live_readiness_canary,
    write_live_readiness_report,
)
from proofgraph_spider_research.end_to_end_codex import CODEX_ROLE_CONSTRUCTOR
from proofgraph_spider_research.end_to_end_deployment import (
    build_spider_live_codex_boundary_config,
)


DEFAULT_NATIVE_CODEX = Path(
    "/usr/local/lib/node_modules/@openai/codex/node_modules/"
    "@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
)
DEFAULT_AUTH_HOME = Path(
    "/root/proofgraph-runs/codex-auth-only-20260828-v2"
)
DEFAULT_SCRATCH_ROOT = Path(
    "/root/proofgraph-runs/live-readiness-canary-scratch"
)


def _absolute(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("path must be absolute")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--native-codex", type=_absolute, default=DEFAULT_NATIVE_CODEX)
    parser.add_argument("--auth-home", type=_absolute, default=DEFAULT_AUTH_HOME)
    parser.add_argument("--scratch-root", type=_absolute, default=DEFAULT_SCRATCH_ROOT)
    parser.add_argument("--report", type=_absolute, required=True)
    arguments = parser.parse_args(argv)

    arguments.scratch_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    arguments.scratch_root.chmod(0o700)
    boundary = build_spider_live_codex_boundary_config(
        model=arguments.model,
        codex_executable=arguments.native_codex,
        codex_home=arguments.auth_home,
        scratch_root=arguments.scratch_root,
    )
    base = boundary.worker_config_for_role(CODEX_ROLE_CONSTRUCTOR)
    report = run_concurrent_live_readiness_canary(base)
    digest = write_live_readiness_report(report, arguments.report)
    sys.stdout.write(
        f"live readiness passed: {digest}; overlap={report.overlap_ms}ms; "
        f"model={report.model}\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
