"""Installed CLI for explicit review of native Linux qualification output."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import stat
import sys

from .canonical import canonical_json_bytes
from .errors import ProofGraphError
from .verification_deployment_review_v2 import (
    DeploymentReviewConclusionV2,
    write_reviewed_verifier_deployment_to_pinned_parent_v3,
)
from .verification_native_linux_deployment_review_v2 import (
    review_native_linux_qualification_publication_v2,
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


def _reviewer_conclusion(value: str) -> DeploymentReviewConclusionV2:
    try:
        return DeploymentReviewConclusionV2(value)
    except ValueError as exc:
        allowed = ", ".join(item.value for item in DeploymentReviewConclusionV2)
        raise argparse.ArgumentTypeError(
            f"reviewer conclusion must be one of: {allowed}"
        ) from exc


@dataclass(frozen=True, slots=True)
class _ReviewOutputBoundaryV2:
    publication_directory: Path
    review_output: Path
    output_parent: Path
    output_name: str
    output_parent_descriptor: int
    output_parent_identity: tuple[int, int, int, int]


def _private_directory_identity(
    metadata: os.stat_result,
) -> tuple[int, int, int, int]:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise ValueError(
            "review-output parent must be a current-user-owned mode-0700 directory"
        )
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_uid,
        stat.S_IMODE(metadata.st_mode),
    )


def _prepare_review_output_boundary_v2(
    publication_directory: Path,
    review_output: Path,
) -> _ReviewOutputBoundaryV2:
    publication = publication_directory.resolve(strict=True)
    parent = review_output.parent.resolve(strict=True)
    output = parent / review_output.name
    if (
        output == publication
        or publication in output.parents
        or output in publication.parents
    ):
        raise ValueError(
            "review-output and qualification publication must be path-disjoint"
        )
    descriptor: int | None = None
    try:
        named_identity = _private_directory_identity(
            parent.stat(follow_symlinks=False)
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(parent, flags)
        observed_identity = _private_directory_identity(os.fstat(descriptor))
        if observed_identity != named_identity:
            raise ValueError("review-output parent changed while being pinned")
        try:
            os.stat(
                review_output.name,
                dir_fd=descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise ValueError("review-output target already exists")
        return _ReviewOutputBoundaryV2(
            publication_directory=publication,
            review_output=output,
            output_parent=parent,
            output_name=review_output.name,
            output_parent_descriptor=descriptor,
            output_parent_identity=observed_identity,
        )
    except BaseException:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise


def _require_review_output_boundary_stable_v2(
    boundary: _ReviewOutputBoundaryV2,
) -> None:
    try:
        named = _private_directory_identity(
            boundary.output_parent.stat(follow_symlinks=False)
        )
        observed = _private_directory_identity(
            os.fstat(boundary.output_parent_descriptor)
        )
    except OSError as exc:
        raise ValueError(
            "review-output parent became unavailable during deployment review"
        ) from exc
    try:
        os.stat(
            boundary.output_name,
            dir_fd=boundary.output_parent_descriptor,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        target_absent = True
    except OSError as exc:
        raise ValueError(
            "review-output target became unavailable during deployment review"
        ) from exc
    else:
        target_absent = False
    if (
        named != boundary.output_parent_identity
        or observed != boundary.output_parent_identity
        or not target_absent
    ):
        raise ValueError("review-output boundary changed during deployment review")


def _close_review_output_boundary_v2(
    boundary: _ReviewOutputBoundaryV2,
) -> None:
    """Release the read-only parent capability without changing the result.

    The reviewed record is already committed or its non-authorizing staging
    residue has been deliberately retained when this runs.  There is no
    buffered data on this directory descriptor, so a close failure is
    process-local cleanup only and process teardown remains the fallback.
    """

    try:
        os.close(boundary.output_parent_descriptor)
    except OSError:
        pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description=(
            "Record an explicit, authority-inert external review of one exact "
            "native Linux V2 qualification publication."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    review = commands.add_parser("review-output", allow_abbrev=False)
    review.add_argument("publication_directory", type=_absolute_path)
    review.add_argument(
        "--reviewer-conclusion",
        required=True,
        type=_reviewer_conclusion,
    )
    review.add_argument("--reviewed-by", required=True)
    review.add_argument("--reviewed-at", required=True)
    review.add_argument("--reviewer-statement", required=True)
    review.add_argument("--review-output", required=True, type=_absolute_path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    boundary: _ReviewOutputBoundaryV2 | None = None
    record = None
    failure: BaseException | None = None
    try:
        boundary = _prepare_review_output_boundary_v2(
            args.publication_directory,
            args.review_output,
        )
        record = review_native_linux_qualification_publication_v2(
            boundary.publication_directory,
            reviewer_conclusion=args.reviewer_conclusion,
            reviewed_by=args.reviewed_by,
            reviewed_at=args.reviewed_at,
            reviewer_statement=args.reviewer_statement,
        )
        _require_review_output_boundary_stable_v2(boundary)
        write_reviewed_verifier_deployment_to_pinned_parent_v3(
            parent=boundary.output_parent,
            parent_descriptor=boundary.output_parent_descriptor,
            name=boundary.output_name,
            review=record,
        )
    except BaseException as exc:
        failure = exc
    finally:
        if boundary is not None:
            _close_review_output_boundary_v2(boundary)
    if failure is not None:
        if isinstance(failure, (ProofGraphError, OSError, TypeError, ValueError)):
            print(f"ERROR: {failure}", file=sys.stderr)
            return 1
        raise failure
    assert record is not None
    sys.stdout.buffer.write(canonical_json_bytes(record.to_dict()) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["main"]
