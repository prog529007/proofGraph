"""Installed CLI for the authority-inert native Darwin V2 operator."""

from __future__ import annotations

import argparse
import os
from pathlib import Path, PurePosixPath
import sys

from .canonical import canonical_json_bytes
from .errors import ProofGraphError
from .verification_native_darwin_operator_v2 import (
    create_native_darwin_qualification_request_v2,
    preflight_native_darwin_qualification_v2,
    read_native_darwin_qualification_request_v2,
    run_native_darwin_qualification_v2,
    verify_native_darwin_qualification_output_v2,
    write_native_darwin_qualification_request_v2,
)


class NativeDarwinQualificationCLIError(ProofGraphError):
    """A native Darwin qualification CLI input or result is unsafe."""


def _absolute_path(value: str) -> Path:
    candidate = PurePosixPath(value)
    if (
        not candidate.is_absolute()
        or candidate.as_posix() != value
        or value.startswith("//")
        or value == "/"
        or "\x00" in value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        raise argparse.ArgumentTypeError(
            "path must be a normalized absolute non-root POSIX path"
        )
    return Path(value)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description=(
            "Create, preflight, run, or independently replay an authority-inert "
            "native Darwin V2 verifier qualification publication."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser(
        "create-request",
        allow_abbrev=False,
        help=(
            "bind one committed candidate, independent runtime-closure review, "
            "and operational corpus"
        ),
    )
    create.add_argument("--candidate", required=True, type=_absolute_path)
    create.add_argument(
        "--runtime-closure-review",
        required=True,
        type=_absolute_path,
    )
    create.add_argument(
        "--corpus-input-archive",
        required=True,
        type=_absolute_path,
    )
    create.add_argument(
        "--qualification-root",
        required=True,
        type=_absolute_path,
    )
    create.add_argument(
        "--publication-directory",
        required=True,
        type=_absolute_path,
    )
    create.add_argument("--request-output", required=True, type=_absolute_path)
    preflight = commands.add_parser(
        "preflight",
        allow_abbrev=False,
        help="recapture and compare every live input without qualifying",
    )
    preflight.add_argument("request", type=_absolute_path)
    run = commands.add_parser(
        "run",
        allow_abbrev=False,
        help="qualify and publish the private manifest-last evidence directory",
    )
    run.add_argument("request", type=_absolute_path)
    verify = commands.add_parser(
        "verify-output",
        allow_abbrev=False,
        help="reopen and independently replay one completed publication",
    )
    verify.add_argument("publication_directory", type=_absolute_path)
    return parser


def _main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "create-request":
            record = create_native_darwin_qualification_request_v2(
                candidate_path=args.candidate,
                runtime_closure_review_path=args.runtime_closure_review,
                operational_corpus_input_archive_path=(
                    args.corpus_input_archive
                ),
                qualification_root=args.qualification_root,
                publication_directory=args.publication_directory,
            )
            write_native_darwin_qualification_request_v2(
                args.request_output,
                record,
            )
        elif args.command == "verify-output":
            record = verify_native_darwin_qualification_output_v2(
                args.publication_directory
            )
        else:
            request = read_native_darwin_qualification_request_v2(args.request)
            record = (
                preflight_native_darwin_qualification_v2(request)
                if args.command == "preflight"
                else run_native_darwin_qualification_v2(request)
            )
    except (ProofGraphError, OSError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(canonical_json_bytes(record.to_dict()) + b"\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the single-threaded CLI under an owner-private creation mask."""

    previous_umask = os.umask(0o077)
    try:
        return _main(argv)
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["NativeDarwinQualificationCLIError", "main"]
