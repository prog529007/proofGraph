"""Package-local exact-CNF checker CLI."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from _self_contained import (
    EvidenceError,
    cnf_assignment_check,
    decode,
    detect_kind,
    result,
    verify_refutation_cnf,
)


sys.dont_write_bytecode = True


def check(value: object) -> tuple[bool, str]:
    kind = detect_kind(value)
    if kind == "assignment":
        accepted = cnf_assignment_check(value)
        return accepted, "exact K5 CNF satisfied" if accepted else "exact K5 CNF rejected"
    if kind == "refutation":
        accepted = verify_refutation_cnf(value)
        return accepted, "exact K6 CNF refuted" if accepted else "exact K6 CNF refutation rejected"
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
    sys.stdout.buffer.write(result(accepted, reason, "cnf-v1") + b"\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
