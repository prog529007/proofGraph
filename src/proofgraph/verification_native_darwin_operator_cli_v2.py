"""Installed authority-inert qualification CLI for native Darwin V2.

This is deliberately a qualification-evidence producer and replayer.  It does
not construct an external deployment review, issue an approval, edit authority
state, or activate a verifier.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path, PurePosixPath
import stat
import sys

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from .canonical import SCHEMA_VERSION, canonical_json_bytes
from .errors import ProofGraphError
from .verification_native_darwin_deployment_v2 import (
    MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
    NativeDarwinVerifierCandidateV2,
    parse_native_darwin_verifier_candidate_v2,
    reconstruct_native_darwin_executor_v2,
)
from .verification_native_darwin_qualification_v2 import (
    review_native_darwin_qualification_bundle_v2,
    run_native_darwin_qualification_v2,
)
from .verification_operational_qualification_v2 import (
    import_operational_qualification_corpus_input_archive_v2,
    read_operational_qualification_corpus_input_archive_v2,
)
from .verification_qualification_archive_v2 import (
    export_qualification_bundle_archive_v2,
    import_native_darwin_qualification_bundle_archive_v2,
    read_qualification_bundle_archive_v2,
    write_qualification_bundle_archive_v2,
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
            "Run or independently replay an experimental, baseline-only, "
            "authority-inert native Darwin V2 qualification archive."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser(
        "run",
        allow_abbrev=False,
        help="run one exact candidate/corpus and exclusively publish its archive",
    )
    run.add_argument("--candidate", required=True, type=_absolute_path)
    run.add_argument(
        "--corpus-input-archive", required=True, type=_absolute_path
    )
    run.add_argument("--qualification-root", required=True, type=_absolute_path)
    run.add_argument("--archive-output", required=True, type=_absolute_path)
    verify = commands.add_parser(
        "verify-output",
        allow_abbrev=False,
        help="reopen and fully replay one native Darwin qualification archive",
    )
    verify.add_argument("archive", type=_absolute_path)
    return parser


def _stable_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _read_candidate(path: Path) -> NativeDarwinVerifierCandidateV2:
    """Read one immutable candidate through a stable descriptor-bound name."""

    try:
        if path.resolve(strict=True) != path:
            raise NativeDarwinQualificationCLIError(
                "candidate path contains a symlink or noncanonical component"
            )
        parent = path.parent
        parent_descriptor = os.open(
            parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
        )
    except NativeDarwinQualificationCLIError:
        raise
    except OSError as exc:
        raise NativeDarwinQualificationCLIError(
            "candidate path is unavailable"
        ) from exc
    descriptor: int | None = None
    try:
        parent_metadata = os.fstat(parent_descriptor)
        require_no_extended_darwin_acl_v2(
            parent_descriptor, label="native Darwin candidate parent"
        )
        if (
            not stat.S_ISDIR(parent_metadata.st_mode)
            or parent_metadata.st_uid not in {0, os.geteuid()}
            or stat.S_IMODE(parent_metadata.st_mode) & 0o022
        ):
            raise NativeDarwinQualificationCLIError(
                "candidate parent must be a trusted-owner non-shared-writable directory"
            )
        named = os.stat(path.name, dir_fd=parent_descriptor, follow_symlinks=False)
        if (
            not stat.S_ISREG(named.st_mode)
            or named.st_uid not in {0, os.geteuid()}
            or named.st_nlink != 1
            or stat.S_IMODE(named.st_mode) != 0o400
            or not 0 < named.st_size <= MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES
        ):
            raise NativeDarwinQualificationCLIError(
                "candidate must be one trusted-owner mode-0400 single-link regular file"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(path.name, flags, dir_fd=parent_descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor, label="native Darwin candidate"
        )
        before = os.fstat(descriptor)
        if (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino):
            raise NativeDarwinQualificationCLIError(
                "candidate path changed while opening"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise NativeDarwinQualificationCLIError(
                    "candidate file ended before its retained size"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise NativeDarwinQualificationCLIError(
                "candidate file grew while being read"
            )
        candidate = parse_native_darwin_verifier_candidate_v2(b"".join(chunks))
        after = os.fstat(descriptor)
        final_named = os.stat(
            path.name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if (
            _stable_identity(before) != _stable_identity(after)
            or _stable_identity(after) != _stable_identity(final_named)
        ):
            raise NativeDarwinQualificationCLIError(
                "candidate path changed while being parsed"
            )
        return candidate
    except NativeDarwinQualificationCLIError:
        raise
    except (OSError, ValueError) as exc:
        raise NativeDarwinQualificationCLIError(
            "candidate could not be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_descriptor)


def _summary(*, report: object, archive: object) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "record_type": "proofgraph.native-darwin-qualification-cli-result/2",
        "candidate_digest": report.candidate_digest,
        "qualification_report_digest": report.report_digest,
        "qualification_archive_digest": archive.archive_digest,
        "qualification_archive_manifest_digest": archive.manifest_digest,
        "qualification_archive_size_bytes": archive.size_bytes,
        "assurance_tier": "baseline",
        "authority_effect": "none",
        "deployment_review_created": False,
        "approval_created": False,
        "activation_created": False,
        "production_authority_created": False,
    }


def _main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "run":
            candidate = _read_candidate(args.candidate)
            corpus_archive = read_operational_qualification_corpus_input_archive_v2(
                args.corpus_input_archive
            )
            corpus_bundle = import_operational_qualification_corpus_input_archive_v2(
                corpus_archive
            )
            if corpus_bundle.corpus.corpus_digest != candidate.operational_corpus_digest:
                raise NativeDarwinQualificationCLIError(
                    "candidate and operational corpus identities differ"
                )
            executor = reconstruct_native_darwin_executor_v2(
                candidate.deployment_configuration
            )
            bundle = run_native_darwin_qualification_v2(
                candidate=candidate,
                corpus_bundle=corpus_bundle,
                executor=executor,
                qualification_root=args.qualification_root,
            )
            report = review_native_darwin_qualification_bundle_v2(bundle)
            archive = export_qualification_bundle_archive_v2(bundle)
            write_qualification_bundle_archive_v2(args.archive_output, archive)
            reopened = read_qualification_bundle_archive_v2(args.archive_output)
            replayed = import_native_darwin_qualification_bundle_archive_v2(reopened)
            replayed_report = review_native_darwin_qualification_bundle_v2(replayed)
            if replayed_report != report or reopened.archive_digest != archive.archive_digest:
                raise NativeDarwinQualificationCLIError(
                    "published qualification archive differs after independent replay"
                )
        else:
            archive = read_qualification_bundle_archive_v2(args.archive)
            bundle = import_native_darwin_qualification_bundle_archive_v2(archive)
            report = review_native_darwin_qualification_bundle_v2(bundle)
        result = _summary(report=report, archive=archive)
    except (ProofGraphError, OSError, TypeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(canonical_json_bytes(result) + b"\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run single-threaded with private defaults and no authority mutation."""

    previous_umask = os.umask(0o077)
    try:
        return _main(argv)
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["NativeDarwinQualificationCLIError", "main"]
