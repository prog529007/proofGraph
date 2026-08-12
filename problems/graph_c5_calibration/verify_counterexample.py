"""Primary strict checker for the composite C5 calibration evidence."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from proofgraph.canonical import canonical_json_bytes
from proofgraph_graphs.c5 import verify_c5_counterexample_evidence
from proofgraph_graphs.errors import GraphPackError
from proofgraph_graphs.models import C5Counterexample
from proofgraph_graphs.wire import decode_canonical_object


def check(candidate: object) -> tuple[bool, str]:
    try:
        evidence = C5Counterexample.from_dict(candidate)  # type: ignore[arg-type]
    except (GraphPackError, KeyError, TypeError, ValueError) as exc:
        return False, f"invalid C5Counterexample schema: {exc}"

    if not verify_c5_counterexample_evidence(evidence):
        return False, "complete C5 counterexample evidence does not verify"
    return True, "all bound C5 counterexample components verify"


def _result(accepted: bool, reason: str) -> bytes:
    return canonical_json_bytes(
        {"accepted": accepted, "reason": reason, "schema_version": 1}
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(arguments)
    try:
        raw = decode_canonical_object(
            args.candidate.read_bytes(), label="C5Counterexample"
        )
    except (OSError, UnicodeError, GraphPackError, TypeError, ValueError) as exc:
        sys.stdout.buffer.write(_result(False, f"invalid candidate bytes: {exc}") + b"\n")
        return 2
    accepted, reason = check(raw)
    sys.stdout.buffer.write(_result(accepted, reason) + b"\n")
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
