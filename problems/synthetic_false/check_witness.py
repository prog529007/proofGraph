"""Independent source-compatible counterexample checker."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def check(raw: object) -> tuple[bool, str]:
    if not isinstance(raw, dict) or set(raw) != {"schema_version", "value"}:
        return False, "witness must contain exactly schema_version and value"
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
        return False, "unsupported schema_version"
    value = raw["value"]
    if type(value) is not int or value < 0:
        return False, "value must be a natural number"
    hypothesis = value <= 8
    conclusion = value * value < 64
    if not hypothesis:
        return False, "witness does not satisfy n <= 8"
    if conclusion:
        return False, "witness does not violate n * n < 64"
    return True, "witness satisfies every hypothesis and violates the conclusion"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("witness", type=Path)
    args = parser.parse_args()
    try:
        raw = json.loads(args.witness.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        result = {"schema_version": 1, "accepted": False, "reason": str(exc)}
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 2
    accepted, reason = check(raw)
    result = {"schema_version": 1, "accepted": accepted, "reason": reason}
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())

