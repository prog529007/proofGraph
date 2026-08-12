"""Deterministic, untrusted producer for the C5 calibration candidate."""

from __future__ import annotations

import os
from pathlib import Path

from proofgraph_graphs.c5 import c5_counterexample_evidence
from proofgraph_graphs.models import C5Counterexample


def generate_candidate() -> C5Counterexample:
    return c5_counterexample_evidence()


def emit_candidate(candidate: C5Counterexample) -> None:
    payload = candidate.to_bytes()
    output_root = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
    if output_root is None:
        import sys

        sys.stdout.buffer.write(payload)
        return
    (Path(output_root) / "candidate.json").write_bytes(payload)


def main() -> int:
    emit_candidate(generate_candidate())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
