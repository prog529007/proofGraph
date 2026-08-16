"""Package-local direct graph/refutation checker CLI."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from _self_contained import (
    EvidenceError,
    decode,
    detect_kind,
    direct_assignment_check,
    result,
    verify_refutation_direct,
)


sys.dont_write_bytecode = True


def check(value: object) -> tuple[bool, str]:
    kind = detect_kind(value)
    if kind == "assignment":
        accepted = direct_assignment_check(value)
        return accepted, "direct K5 coloring semantics" if accepted else "direct K5 semantics rejected"
    if kind == "refutation":
        accepted = verify_refutation_direct(value)
        return accepted, "direct K6 tree replay" if accepted else "direct K6 tree rejected"
    return False, "unrecognized exact evidence schema"


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args(arguments)
    try:
        value = decode(args.candidate.read_bytes())
        accepted, reason = check(value)
        code = 0 if accepted else 1
    except (OSError, UnicodeError, EvidenceError, TypeError, ValueError) as exc:
        accepted, reason, code = False, f"invalid evidence bytes: {exc}", 2
    sys.stdout.buffer.write(result(accepted, reason, "direct-v1") + b"\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
