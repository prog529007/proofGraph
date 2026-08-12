"""Untrusted exhaustive generator for a bounded-square certificate."""

from __future__ import annotations

import json
import os
from pathlib import Path


def emit_candidate(candidate: dict[str, int]) -> None:
    payload = json.dumps(candidate, sort_keys=True, separators=(",", ":")) + "\n"
    output_root = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
    if output_root is None:
        print(payload, end="")
        return
    (Path(output_root) / "candidate.json").write_text(payload, encoding="utf-8")


def main() -> int:
    for value in range(9):
        if value * value == 64:
            emit_candidate({"schema_version": 1, "value": value})
            return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
