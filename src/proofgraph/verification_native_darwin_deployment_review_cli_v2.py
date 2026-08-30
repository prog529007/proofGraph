"""Installed CLI for authority-inert review of native Darwin qualification."""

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
from .verification_native_darwin_deployment_v2 import (
    MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_ARTIFACT_V2_BYTES,
    MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V2_BYTES,
    NativeDarwinDeploymentReviewConclusionV2,
    ReviewedNativeDarwinVerifierDeploymentV2,
    read_reviewed_native_darwin_verifier_deployment_v2,
    review_native_darwin_verifier_deployment_v2,
    write_reviewed_native_darwin_verifier_deployment_to_pinned_parent_v2,
)
from .verification_native_darwin_operator_v2 import (
    NativeDarwinQualificationPublicationV2,
    acquire_native_darwin_qualification_publication_v2,
)


_READ_CHUNK_BYTES = 1024 * 1024
_MAX_REVIEW_TEXT_BYTES = 4096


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


def _require_review_text(value: str, *, field: str) -> None:
    try:
        encoded = value.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError(f"{field} must contain valid UTF-8 text") from exc
    if (
        not value
        or value != value.strip()
        or len(encoded) > _MAX_REVIEW_TEXT_BYTES
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise ValueError(f"{field} must be bounded, nonempty, and trimmed")


def _private_directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise ValueError(
            "native Darwin review input/output parent must be a "
            "current-user-owned mode-0700 directory"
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


def _private_input_identity(
    metadata: os.stat_result,
    *,
    maximum_bytes: int,
) -> tuple[int, ...]:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or metadata.st_nlink != 1
        or not 0 < metadata.st_size <= maximum_bytes
    ):
        raise ValueError(
            "native Darwin review input must be a current-user-owned, "
            "single-link, mode-0400 bounded regular file"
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
            raise ValueError("native Darwin review input ended before its size")
        chunks.append(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        raise ValueError("native Darwin review input grew while being read")
    return b"".join(chunks)


def _require_exact_input_payload(
    descriptor: int,
    *,
    size: int,
    payload: bytes,
) -> None:
    if len(payload) != size:
        raise ValueError("native Darwin review input differs from its pinned size")
    os.lseek(descriptor, 0, os.SEEK_SET)
    expected = memoryview(payload)
    offset = 0
    while offset < size:
        chunk = os.read(descriptor, min(size - offset, _READ_CHUNK_BYTES))
        if not chunk:
            raise ValueError("native Darwin review input ended before its size")
        end = offset + len(chunk)
        if chunk != expected[offset:end]:
            raise ValueError("native Darwin review input payload changed")
        offset = end
    if os.read(descriptor, 1):
        raise ValueError("native Darwin review input grew while being checked")


def _paths_overlap(left: Path, right: Path) -> bool:
    return left == right or left in right.parents or right in left.parents


def _canonical_file_path(path: Path) -> tuple[Path, Path, str]:
    try:
        parent = path.parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError("native Darwin review parent cannot be resolved") from exc
    return parent / path.name, parent, path.name


@dataclass(frozen=True, slots=True)
class _PinnedInputV2:
    label: str
    path: Path
    parent: Path
    name: str
    parent_descriptor: int
    parent_identity: tuple[int, ...]
    descriptor: int
    identity: tuple[int, ...]
    payload: bytes
    maximum_bytes: int


@dataclass(frozen=True, slots=True)
class _ReviewBoundaryV2:
    publication_directory: Path
    publication: NativeDarwinQualificationPublicationV2
    evidence_inputs: tuple[_PinnedInputV2, ...]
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
            label="private native Darwin deployment-review directory",
        )
        observed = _private_directory_identity(os.fstat(descriptor))
    except BaseException:
        os.close(descriptor)
        raise
    if observed != named:
        os.close(descriptor)
        raise ValueError("private review directory changed while being pinned")
    return descriptor, observed


def _pin_input(
    path: Path,
    *,
    label: str,
    maximum_bytes: int,
    aggregate_remaining_bytes: int | None = None,
    capture_payload: bool = True,
) -> _PinnedInputV2:
    canonical, parent, name = _canonical_file_path(path)
    parent_descriptor: int | None = None
    descriptor: int | None = None
    try:
        parent_descriptor, parent_identity = _open_directory(parent)
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        named_identity = _private_input_identity(
            named,
            maximum_bytes=maximum_bytes,
        )
        if (
            aggregate_remaining_bytes is not None
            and named.st_size > aggregate_remaining_bytes
        ):
            raise ValueError(
                "native Darwin external evidence exceeds its aggregate byte boundary"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label=f"native Darwin deployment-review {label}",
        )
        identity = _private_input_identity(
            os.fstat(descriptor),
            maximum_bytes=maximum_bytes,
        )
        if identity != named_identity:
            raise ValueError(f"native Darwin {label} changed while being pinned")
        payload = (
            _read_exact_input(descriptor, identity[6])
            if capture_payload
            else b""
        )
        if (
            _private_input_identity(
                os.fstat(descriptor),
                maximum_bytes=maximum_bytes,
            )
            != identity
        ):
            raise ValueError(f"native Darwin {label} changed while being read")
        require_no_extended_darwin_acl_v2(
            descriptor,
            label=f"native Darwin deployment-review {label}",
        )
        final_named = os.stat(
            name,
            dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        if (
            _private_input_identity(final_named, maximum_bytes=maximum_bytes)
            != identity
        ):
            raise ValueError(f"native Darwin {label} path changed while being read")
        return _PinnedInputV2(
            label=label,
            path=canonical,
            parent=parent,
            name=name,
            parent_descriptor=parent_descriptor,
            parent_identity=parent_identity,
            descriptor=descriptor,
            identity=identity,
            payload=payload,
            maximum_bytes=maximum_bytes,
        )
    except BaseException:
        for opened in (descriptor, parent_descriptor):
            if opened is not None:
                try:
                    os.close(opened)
                except OSError:
                    pass
        raise


def _require_pinned_input_stable_v2(pinned: _PinnedInputV2) -> None:
    require_no_extended_darwin_acl_v2(
        pinned.parent_descriptor,
        label=f"native Darwin deployment-review {pinned.label} parent",
    )
    require_no_extended_darwin_acl_v2(
        pinned.descriptor,
        label=f"native Darwin deployment-review {pinned.label}",
    )
    if (
        _private_directory_identity(pinned.parent.stat(follow_symlinks=False))
        != pinned.parent_identity
        or _private_directory_identity(os.fstat(pinned.parent_descriptor))
        != pinned.parent_identity
    ):
        raise ValueError(f"native Darwin {pinned.label} parent boundary changed")
    if (
        _private_input_identity(
            os.fstat(pinned.descriptor),
            maximum_bytes=pinned.maximum_bytes,
        )
        != pinned.identity
    ):
        raise ValueError(f"native Darwin {pinned.label} changed during review")
    named = os.stat(
        pinned.name,
        dir_fd=pinned.parent_descriptor,
        follow_symlinks=False,
    )
    if (
        _private_input_identity(named, maximum_bytes=pinned.maximum_bytes)
        != pinned.identity
    ):
        raise ValueError(f"native Darwin {pinned.label} path changed during review")
    try:
        _require_exact_input_payload(
            pinned.descriptor,
            size=pinned.identity[6],
            payload=pinned.payload,
        )
    except ValueError as exc:
        raise ValueError(
            f"native Darwin {pinned.label} payload changed during review"
        ) from exc
    require_no_extended_darwin_acl_v2(
        pinned.descriptor,
        label=f"native Darwin deployment-review {pinned.label}",
    )
    if (
        _private_input_identity(
            os.fstat(pinned.descriptor),
            maximum_bytes=pinned.maximum_bytes,
        )
        != pinned.identity
    ):
        raise ValueError(f"native Darwin {pinned.label} changed during review")
    final_named = os.stat(
        pinned.name,
        dir_fd=pinned.parent_descriptor,
        follow_symlinks=False,
    )
    if (
        _private_input_identity(final_named, maximum_bytes=pinned.maximum_bytes)
        != pinned.identity
    ):
        raise ValueError(f"native Darwin {pinned.label} path changed during review")


def _prepare_review_boundary_v2(
    *,
    publication_directory: Path,
    environment_evidence_path: Path,
    toolchain_closure_evidence_path: Path,
    containment_evidence_path: Path,
    runner_signing_evidence_path: Path,
    seatbelt_policy_review_evidence_path: Path,
    operator_installation_execution_evidence_path: Path,
    evidence_storage_durability_custody_path: Path,
    lifecycle_cleanup_recovery_evidence_path: Path,
    operational_monitoring_plan_path: Path,
    review_output: Path,
) -> _ReviewBoundaryV2:
    evidence_specs = (
        ("environment evidence", environment_evidence_path),
        ("toolchain closure evidence", toolchain_closure_evidence_path),
        ("containment evidence", containment_evidence_path),
        ("runner signing evidence", runner_signing_evidence_path),
        ("Seatbelt policy review evidence", seatbelt_policy_review_evidence_path),
        (
            "operator installation and execution evidence",
            operator_installation_execution_evidence_path,
        ),
        (
            "evidence storage durability and custody evidence",
            evidence_storage_durability_custody_path,
        ),
        (
            "lifecycle cleanup and recovery evidence",
            lifecycle_cleanup_recovery_evidence_path,
        ),
        ("operational monitoring plan", operational_monitoring_plan_path),
    )
    named_paths = (
        *evidence_specs,
        ("review output", review_output),
    )
    canonical_paths = tuple(
        (label, _canonical_file_path(path)[0]) for label, path in named_paths
    )
    for index, (left_label, left) in enumerate(canonical_paths):
        for right_label, right in canonical_paths[index + 1 :]:
            if _paths_overlap(left, right):
                raise ValueError(
                    "native Darwin review paths must be pairwise disjoint "
                    f"({left_label}, {right_label})"
                )
    try:
        canonical_publication = publication_directory.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValueError(
            "native Darwin qualification publication cannot be resolved"
        ) from exc
    if (
        canonical_publication != publication_directory
        or not canonical_publication.is_dir()
    ):
        raise ValueError(
            "native Darwin qualification publication must be one canonical directory"
        )
    for label, path in canonical_paths:
        if _paths_overlap(canonical_publication, path):
            raise ValueError(
                "native Darwin review paths must be pairwise disjoint "
                f"(qualification publication, {label})"
            )

    pinned: list[_PinnedInputV2] = []
    output_parent_descriptor: int | None = None
    try:
        publication = acquire_native_darwin_qualification_publication_v2(
            canonical_publication
        )

        remaining_evidence_bytes = (
            MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V2_BYTES
        )
        evidence_inputs: list[_PinnedInputV2] = []
        for label, path in evidence_specs:
            item = _pin_input(
                path,
                label=label,
                maximum_bytes=(
                    MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_ARTIFACT_V2_BYTES
                ),
                aggregate_remaining_bytes=remaining_evidence_bytes,
            )
            pinned.append(item)
            evidence_inputs.append(item)
            remaining_evidence_bytes -= len(item.payload)

        output, output_parent, output_name = _canonical_file_path(review_output)
        output_parent_descriptor, output_parent_identity = _open_directory(
            output_parent
        )
        try:
            os.stat(
                output_name,
                dir_fd=output_parent_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise ValueError("native Darwin review output target already exists")
        return _ReviewBoundaryV2(
            publication_directory=canonical_publication,
            publication=publication,
            evidence_inputs=tuple(evidence_inputs),
            review_output=output,
            output_parent=output_parent,
            output_name=output_name,
            output_parent_descriptor=output_parent_descriptor,
            output_parent_identity=output_parent_identity,
        )
    except BaseException:
        for item in pinned:
            for descriptor in (item.descriptor, item.parent_descriptor):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
        if output_parent_descriptor is not None:
            try:
                os.close(output_parent_descriptor)
            except OSError:
                pass
        raise


def _require_review_boundary_stable_v2(boundary: _ReviewBoundaryV2) -> None:
    try:
        for item in boundary.evidence_inputs:
            _require_pinned_input_stable_v2(item)
        require_no_extended_darwin_acl_v2(
            boundary.output_parent_descriptor,
            label="native Darwin deployment-review output parent",
        )
        if (
            _private_directory_identity(
                boundary.output_parent.stat(follow_symlinks=False)
            )
            != boundary.output_parent_identity
            or _private_directory_identity(
                os.fstat(boundary.output_parent_descriptor)
            )
            != boundary.output_parent_identity
        ):
            raise ValueError("native Darwin review output parent boundary changed")
        try:
            os.stat(
                boundary.output_name,
                dir_fd=boundary.output_parent_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise ValueError("native Darwin review output target changed during review")
        if (
            acquire_native_darwin_qualification_publication_v2(
                boundary.publication_directory
            )
            != boundary.publication
        ):
            raise ValueError(
                "native Darwin qualification publication changed during review"
            )
    except OSError as exc:
        raise ValueError("native Darwin review boundary became unavailable") from exc


def _close_review_boundary_v2(boundary: _ReviewBoundaryV2) -> None:
    for item in boundary.evidence_inputs:
        for descriptor in (item.descriptor, item.parent_descriptor):
            try:
                os.close(descriptor)
            except OSError:
                pass
    try:
        os.close(boundary.output_parent_descriptor)
    except OSError:
        pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description=(
            "Record an explicit, authority-inert external review of one exact "
            "native Darwin V2 baseline qualification publication."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    review = commands.add_parser("review-output", allow_abbrev=False)
    review.add_argument("publication_directory", type=_absolute_path)
    review.add_argument(
        "--environment-evidence", required=True, type=_absolute_path
    )
    review.add_argument(
        "--toolchain-closure-evidence", required=True, type=_absolute_path
    )
    review.add_argument(
        "--containment-evidence", required=True, type=_absolute_path
    )
    review.add_argument(
        "--runner-signing-evidence", required=True, type=_absolute_path
    )
    review.add_argument(
        "--seatbelt-policy-review-evidence", required=True, type=_absolute_path
    )
    review.add_argument(
        "--operator-installation-execution-evidence",
        required=True,
        type=_absolute_path,
    )
    review.add_argument(
        "--evidence-storage-durability-custody",
        required=True,
        type=_absolute_path,
    )
    review.add_argument(
        "--lifecycle-cleanup-recovery-evidence",
        required=True,
        type=_absolute_path,
    )
    review.add_argument(
        "--operational-monitoring-plan",
        required=True,
        type=_absolute_path,
    )
    review.add_argument(
        "--reviewer-conclusion",
        choices=tuple(item.value for item in NativeDarwinDeploymentReviewConclusionV2),
        required=True,
    )
    review.add_argument("--reviewed-by", required=True)
    review.add_argument("--reviewed-at", required=True)
    review.add_argument("--reviewer-statement", required=True)
    review.add_argument("--review-output", required=True, type=_absolute_path)
    return parser


def _summary(record: ReviewedNativeDarwinVerifierDeploymentV2) -> bytes:
    payload = canonical_json_bytes(
        {
            "activation_created": record.activation_created,
            "approval_created": record.approval_created,
            "authority_effect": record.authority_effect,
            "candidate_digest": record.candidate_digest,
            "deployment_review_digest": record.deployment_review_digest,
            "external_evidence_artifact_count": len(
                record.retained_external_evidence_digests
            ),
            "qualification_archive_digest": record.qualification_archive_digest,
            "qualification_archive_manifest_digest": (
                record.qualification_archive_manifest_digest
            ),
            "qualification_output_manifest_digest": (
                record.qualification_output_manifest_digest
            ),
            "qualification_created": record.qualification_created,
            "trust_allowlist_modified": record.trust_allowlist_modified,
        }
    )
    if len(payload) > 4096:
        raise ValueError("native Darwin deployment-review CLI summary is excessive")
    return payload


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    boundary: _ReviewBoundaryV2 | None = None
    record: ReviewedNativeDarwinVerifierDeploymentV2 | None = None
    failure: BaseException | None = None
    try:
        _require_review_text(args.reviewed_by, field="reviewed_by")
        _require_review_text(args.reviewer_statement, field="reviewer_statement")
        boundary = _prepare_review_boundary_v2(
            publication_directory=args.publication_directory,
            environment_evidence_path=args.environment_evidence,
            toolchain_closure_evidence_path=args.toolchain_closure_evidence,
            containment_evidence_path=args.containment_evidence,
            runner_signing_evidence_path=args.runner_signing_evidence,
            seatbelt_policy_review_evidence_path=(
                args.seatbelt_policy_review_evidence
            ),
            operator_installation_execution_evidence_path=(
                args.operator_installation_execution_evidence
            ),
            evidence_storage_durability_custody_path=(
                args.evidence_storage_durability_custody
            ),
            lifecycle_cleanup_recovery_evidence_path=(
                args.lifecycle_cleanup_recovery_evidence
            ),
            operational_monitoring_plan_path=args.operational_monitoring_plan,
            review_output=args.review_output,
        )
        evidence_payloads = tuple(item.payload for item in boundary.evidence_inputs)
        record = review_native_darwin_verifier_deployment_v2(
            candidate=boundary.publication.candidate,
            qualification_archive=boundary.publication.qualification_archive,
            qualification_output_manifest=boundary.publication.manifest,
            environment_evidence=evidence_payloads[0],
            toolchain_closure_evidence=evidence_payloads[1],
            containment_evidence=evidence_payloads[2],
            runner_signing_evidence=evidence_payloads[3],
            seatbelt_policy_review_evidence=evidence_payloads[4],
            operator_installation_execution_evidence=evidence_payloads[5],
            evidence_storage_durability_custody=evidence_payloads[6],
            lifecycle_cleanup_recovery_evidence=evidence_payloads[7],
            operational_monitoring_plan=evidence_payloads[8],
            runtime_closure_review=boundary.publication.runtime_closure_review,
            reviewer_conclusion=NativeDarwinDeploymentReviewConclusionV2(
                args.reviewer_conclusion
            ),
            reviewed_by=args.reviewed_by,
            reviewed_at=args.reviewed_at,
            reviewer_statement=args.reviewer_statement,
        )
        _require_review_boundary_stable_v2(boundary)
        write_reviewed_native_darwin_verifier_deployment_to_pinned_parent_v2(
            parent=boundary.output_parent,
            parent_descriptor=boundary.output_parent_descriptor,
            name=boundary.output_name,
            review=record,
        )
        reopened = read_reviewed_native_darwin_verifier_deployment_v2(
            boundary.review_output
        )
        if reopened != record:
            raise ValueError("native Darwin reviewed deployment failed exact reopen")
        record = reopened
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
        raise RuntimeError("native Darwin deployment review completed without a record")
    sys.stdout.buffer.write(_summary(record) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["main"]
