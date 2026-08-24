#!/usr/bin/env python3
"""Materialize or verify a declarative research replay for round 13+."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

if __package__ in (None, ""):
    _REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(_REPOSITORY_ROOT / "src"))

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.future_round_replay import (
    FutureRoundReplayError,
    FutureRoundReplaySpec,
    MAX_REPLAY_DOCUMENT_BYTES,
    materialize_future_round_replay,
    verify_future_round_replay,
)


def _read_spec(path: Path) -> FutureRoundReplaySpec:
    try:
        if path.is_symlink() or not path.is_file():
            raise FutureRoundReplayError("spec is not a regular file")
        if path.stat().st_size > MAX_REPLAY_DOCUMENT_BYTES:
            raise FutureRoundReplayError("spec exceeds its byte cap")
        return FutureRoundReplaySpec.from_bytes(path.read_bytes())
    except OSError as exc:
        raise FutureRoundReplayError("spec cannot be read") from exc


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("materialize", "verify"))
    parser.add_argument("--spec", required=True, type=Path)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        spec = _read_spec(args.spec)
        if args.mode == "materialize":
            receipt = materialize_future_round_replay(
                spec,
                repository_root=args.root,
                workspace_root=args.workspace,
            )
        else:
            receipt = verify_future_round_replay(
                spec,
                workspace_root=args.workspace,
            )
    except FutureRoundReplayError as exc:
        print(f"future round replay: {exc}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(canonical_json_bytes(receipt))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
