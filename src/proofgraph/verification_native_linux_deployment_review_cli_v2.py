"""Installed CLI for authority-inert review of native Linux qualification output."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import stat
import sys

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from .canonical import canonical_json_bytes
from .errors import ProofGraphError
from .verification_deployment_review_v2 import (
    ReviewedVerifierDeploymentV4,
    write_reviewed_verifier_deployment_to_pinned_parent_v4,
)
from .verification_native_linux_deployment_review_v2 import (
    MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES,
    NativeLinuxDeploymentReviewInputV2,
    parse_native_linux_deployment_review_input_v2,
    review_native_linux_qualification_publication_from_input_v2,
)


_READ_CHUNK_BYTES = 1024 * 1024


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


def _private_directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise ValueError(
            "review input/output parent must be a current-user-owned "
            "mode-0700 directory"
        )
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _private_input_identity(metadata: os.stat_result) -> tuple[int, ...]:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or metadata.st_nlink != 1
        or not 0 < metadata.st_size
        <= MAX_NATIVE_LINUX_DEPLOYMENT_REVIEW_INPUT_V2_BYTES
    ):
        raise ValueError(
            "review input must be a current-user-owned, single-link, mode-0400 "
            "bounded regular file"
        )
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


def _read_exact_input(descriptor: int, size: int) -> bytes:
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            raise ValueError("review input ended before its declared size")
        chunks.append(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        raise ValueError("review input grew while being read")
    return b"".join(chunks)


def _paths_overlap(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


@dataclass(frozen=True, slots=True)
class _ReviewBoundaryV2:
    publication_directory: Path
    review_input_path: Path
    review_input_parent: Path
    review_input_name: str
    review_input_parent_descriptor: int
    review_input_parent_identity: tuple[int, ...]
    review_input_descriptor: int
    review_input_identity: tuple[int, ...]
    review_input_payload: bytes
    review_input: NativeLinuxDeploymentReviewInputV2
    review_output: Path
    output_parent: Path
    output_name: str
    output_parent_descriptor: int
    output_parent_identity: tuple[int, ...]


def _open_directory(path: Path) -> tuple[int, tuple[int, ...]]:
    named = _private_directory_identity(path.stat(follow_symlinks=False))
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="private native Linux deployment-review directory",
        )
        observed = _private_directory_identity(os.fstat(descriptor))
    except BaseException:
        os.close(descriptor)
        raise
    if observed != named:
        os.close(descriptor)
        raise ValueError("private review directory changed while being pinned")
    return descriptor, observed


def _prepare_review_boundary_v2(
    publication_directory: Path,
    review_input_path: Path,
    review_output: Path,
) -> _ReviewBoundaryV2:
    publication = publication_directory.resolve(strict=True)
    input_parent = review_input_path.parent.resolve(strict=True)
    input_path = input_parent / review_input_path.name
    output_parent = review_output.parent.resolve(strict=True)
    output = output_parent / review_output.name
    if any(
        _paths_overlap(left, right)
        for left, right in (
            (publication, input_path),
            (publication, output),
            (input_path, output),
        )
    ):
        raise ValueError(
            "qualification publication, review input, and review output must be "
            "path-disjoint"
        )
    input_parent_descriptor: int | None = None
    input_descriptor: int | None = None
    output_parent_descriptor: int | None = None
    try:
        input_parent_descriptor, input_parent_identity = _open_directory(
            input_parent
        )
        named_input = os.stat(
            review_input_path.name,
            dir_fd=input_parent_descriptor,
            follow_symlinks=False,
        )
        _private_input_identity(named_input)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        input_descriptor = os.open(
            review_input_path.name,
            flags,
            dir_fd=input_parent_descriptor,
        )
        require_no_extended_darwin_acl_v2(
            input_descriptor,
            label="native Linux deployment-review input",
        )
        input_identity = _private_input_identity(os.fstat(input_descriptor))
        if input_identity != _private_input_identity(named_input):
            raise ValueError("review input changed while being pinned")
        payload = _read_exact_input(input_descriptor, input_identity[6])
        if _private_input_identity(os.fstat(input_descriptor)) != input_identity:
            raise ValueError("review input changed while being read")
        require_no_extended_darwin_acl_v2(
            input_descriptor,
            label="native Linux deployment-review input",
        )
        final_named = os.stat(
            review_input_path.name,
            dir_fd=input_parent_descriptor,
            follow_symlinks=False,
        )
        if _private_input_identity(final_named) != input_identity:
            raise ValueError("review input path changed while being parsed")
        review_input = parse_native_linux_deployment_review_input_v2(payload)

        output_parent_descriptor, output_parent_identity = _open_directory(
            output_parent
        )
        try:
            os.stat(
                review_output.name,
                dir_fd=output_parent_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise ValueError("review output target already exists")
        return _ReviewBoundaryV2(
            publication_directory=publication,
            review_input_path=input_path,
            review_input_parent=input_parent,
            review_input_name=review_input_path.name,
            review_input_parent_descriptor=input_parent_descriptor,
            review_input_parent_identity=input_parent_identity,
            review_input_descriptor=input_descriptor,
            review_input_identity=input_identity,
            review_input_payload=payload,
            review_input=review_input,
            review_output=output,
            output_parent=output_parent,
            output_name=review_output.name,
            output_parent_descriptor=output_parent_descriptor,
            output_parent_identity=output_parent_identity,
        )
    except BaseException:
        for descriptor in (
            input_descriptor,
            input_parent_descriptor,
            output_parent_descriptor,
        ):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        raise


def _require_review_boundary_stable_v2(boundary: _ReviewBoundaryV2) -> None:
    try:
        require_no_extended_darwin_acl_v2(
            boundary.review_input_parent_descriptor,
            label="native Linux deployment-review input parent",
        )
        require_no_extended_darwin_acl_v2(
            boundary.output_parent_descriptor,
            label="native Linux deployment-review output parent",
        )
        require_no_extended_darwin_acl_v2(
            boundary.review_input_descriptor,
            label="native Linux deployment-review input",
        )
        if (
            _private_directory_identity(
                boundary.review_input_parent.stat(follow_symlinks=False)
            )
            != boundary.review_input_parent_identity
            or _private_directory_identity(
                os.fstat(boundary.review_input_parent_descriptor)
            )
            != boundary.review_input_parent_identity
            or _private_directory_identity(
                boundary.output_parent.stat(follow_symlinks=False)
            )
            != boundary.output_parent_identity
            or _private_directory_identity(
                os.fstat(boundary.output_parent_descriptor)
            )
            != boundary.output_parent_identity
        ):
            raise ValueError("review input/output parent boundary changed")
        if (
            _private_input_identity(os.fstat(boundary.review_input_descriptor))
            != boundary.review_input_identity
        ):
            raise ValueError("review input changed during deployment review")
        named_input = os.stat(
            boundary.review_input_name,
            dir_fd=boundary.review_input_parent_descriptor,
            follow_symlinks=False,
        )
        if _private_input_identity(named_input) != boundary.review_input_identity:
            raise ValueError("review input path changed during deployment review")
        if (
            _read_exact_input(
                boundary.review_input_descriptor,
                boundary.review_input_identity[6],
            )
            != boundary.review_input_payload
        ):
            raise ValueError("review input payload changed during deployment review")
        try:
            os.stat(
                boundary.output_name,
                dir_fd=boundary.output_parent_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise ValueError("review output target changed during deployment review")
    except OSError as exc:
        raise ValueError("review boundary became unavailable") from exc


def _close_review_boundary_v2(boundary: _ReviewBoundaryV2) -> None:
    for descriptor in (
        boundary.review_input_descriptor,
        boundary.review_input_parent_descriptor,
        boundary.output_parent_descriptor,
    ):
        try:
            os.close(descriptor)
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
    review.add_argument("--review-input", required=True, type=_absolute_path)
    review.add_argument("--review-output", required=True, type=_absolute_path)
    return parser


def _summary(record: ReviewedVerifierDeploymentV4) -> bytes:
    payload = canonical_json_bytes(
        {
            "activation_created": record.activation_created,
            "approval_created": record.approval_created,
            "authority_effect": record.authority_effect,
            "candidate_digest": record.candidate_digest,
            "deployment_review_digest": record.deployment_review_digest,
            "qualification_created": record.qualification_created,
            "qualification_output_manifest_digest": (
                record.native_qualification_output_manifest[
                    "output_manifest_digest"
                ]
            ),
            "trust_allowlist_modified": record.trust_allowlist_modified,
        }
    )
    if len(payload) > 4096:
        raise ValueError("native Linux deployment-review CLI summary is excessive")
    return payload


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    boundary: _ReviewBoundaryV2 | None = None
    record: ReviewedVerifierDeploymentV4 | None = None
    failure: BaseException | None = None
    try:
        boundary = _prepare_review_boundary_v2(
            args.publication_directory,
            args.review_input,
            args.review_output,
        )
        record = review_native_linux_qualification_publication_from_input_v2(
            boundary.publication_directory,
            boundary.review_input,
        )
        _require_review_boundary_stable_v2(boundary)
        write_reviewed_verifier_deployment_to_pinned_parent_v4(
            parent=boundary.output_parent,
            parent_descriptor=boundary.output_parent_descriptor,
            name=boundary.output_name,
            review=record,
        )
    except BaseException as exc:
        failure = exc
    finally:
        if boundary is not None:
            _close_review_boundary_v2(boundary)
    if failure is not None:
        if isinstance(failure, (ProofGraphError, OSError, TypeError, ValueError)):
            print(f"ERROR: {failure}", file=sys.stderr)
            return 1
        raise failure
    if record is None:
        raise RuntimeError("native Linux deployment review completed without a record")
    sys.stdout.buffer.write(_summary(record) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["main"]
