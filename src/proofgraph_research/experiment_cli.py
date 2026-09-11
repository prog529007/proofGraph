"""CLI for comparative experiments, separate from campaign authority."""

from __future__ import annotations

import argparse
from pathlib import Path
import signal
import sys

from proofgraph.canonical import canonical_json_bytes

from .experiment_runner import replay, report, run
from .experiment_spec import freeze, read_json
from .experiment_library import export_library


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    freezer = commands.add_parser("freeze", help="snapshot inputs and pin a specification in a new directory")
    freezer.add_argument("spec", type=Path)
    freezer.add_argument("root", type=Path)
    for name in ("run", "report", "replay"):
        child = commands.add_parser(name)
        child.add_argument("root", type=Path)
        if name == "replay":
            child.add_argument("trial")
    library = commands.add_parser("export-library", help="recheck and export finite facts or Lean helper terms")
    library.add_argument("root", type=Path)
    library.add_argument("trial")
    library.add_argument("destination", type=Path)
    args = parser.parse_args(argv)
    previous = signal.getsignal(signal.SIGTERM)

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        if args.command == "freeze":
            result = freeze(read_json(args.spec), args.root)
        elif args.command == "run":
            result = run(args.root)
        elif args.command == "export-library":
            result = export_library(args.root, args.trial, args.destination)
        elif args.command == "report":
            result = report(args.root)
        else:
            result = replay(args.root, args.trial)
        print(canonical_json_bytes(result).decode())
        return 2 if args.command == "replay" and not result["agrees"] else 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted: started trials will not be rerun", file=sys.stderr)
        return 130
    finally:
        signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
