"""Installed CLI for the authority-inert native Linux V2 operator."""

from __future__ import annotations

import argparse
import os
from pathlib import Path, PurePosixPath
import sys

from .canonical import canonical_json_bytes
from .errors import ProofGraphError
from .verification_native_linux_operator_v2 import (
    create_native_linux_qualification_request_v2,
    preflight_native_linux_qualification_v2,
    read_native_linux_qualification_request_v2,
    read_native_runtime_closure_review_v2,
    run_native_linux_qualification_v2,
    verify_native_linux_qualification_output_v2,
    write_native_linux_qualification_request_v2,
)
from .verification_operational_qualification_v2 import (
    read_operational_qualification_corpus_input_archive_v2,
)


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
            "Preflight, run, or independently reopen an authority-inert "
            "native Linux V2 verifier qualification evidence package."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser(
        "create-request",
        allow_abbrev=False,
        help="bind an existing external closure review and corpus input archive",
    )
    create.add_argument("--runtime-closure-review", required=True, type=_absolute_path)
    create.add_argument("--corpus-input-archive", required=True, type=_absolute_path)
    create.add_argument("--qualification-root", required=True, type=_absolute_path)
    create.add_argument(
        "--publication-directory", required=True, type=_absolute_path
    )
    create.add_argument("--request-output", required=True, type=_absolute_path)
    preflight = commands.add_parser(
        "preflight",
        allow_abbrev=False,
        help="recapture and compare every live input without running",
    )
    preflight.add_argument("request", type=_absolute_path)
    run = commands.add_parser(
        "run",
        allow_abbrev=False,
        help="run qualification and publish the manifest-last evidence directory",
    )
    run.add_argument("request", type=_absolute_path)
    verify = commands.add_parser(
        "verify-output",
        allow_abbrev=False,
        help="reopen and replay one completed evidence directory",
    )
    verify.add_argument("publication_directory", type=_absolute_path)
    return parser


def _main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "create-request":
            closure = read_native_runtime_closure_review_v2(
                args.runtime_closure_review
            )
            corpus = read_operational_qualification_corpus_input_archive_v2(
                args.corpus_input_archive
            )
            record = create_native_linux_qualification_request_v2(
                runtime_closure_review=closure,
                runtime_closure_review_path=args.runtime_closure_review,
                operational_corpus_input_archive=corpus,
                operational_corpus_input_archive_path=args.corpus_input_archive,
                qualification_root=args.qualification_root,
                publication_directory=args.publication_directory,
            )
            write_native_linux_qualification_request_v2(
                args.request_output,
                record,
            )
        elif args.command == "verify-output":
            record = verify_native_linux_qualification_output_v2(
                args.publication_directory
            )
        else:
            request = read_native_linux_qualification_request_v2(args.request)
            record = (
                preflight_native_linux_qualification_v2(request)
                if args.command == "preflight"
                else run_native_linux_qualification_v2(request)
            )
    except (ProofGraphError, OSError, ValueError) as exc:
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


__all__ = ["main"]
