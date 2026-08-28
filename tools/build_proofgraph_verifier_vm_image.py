#!/usr/bin/env python3
"""Authority-inert utility for verifier VM enrollment and image building.

Build commands never download inputs or run the external root-filesystem
packager.  ``plan-root`` persists the exact command record and sort-file bytes
for an independently enforced networkless Linux build sandbox.  The explicitly
named ``run-candidate`` command is the sole live execution command: it invokes
the exact bound Swift runner for one provisional, non-authorizing enrollment
boot.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, replace
import hashlib
import os
from pathlib import Path, PurePosixPath
import secrets
import stat
import sys

from proofgraph.canonical import (
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.errors import ProofGraphError
from proofgraph.verifier_vm import LinuxVerifierVMImageManifest
from proofgraph.verifier_vm_image_build_v2 import (
    MAX_BUILD_SPEC_BYTES,
    MAX_CANDIDATE_OBSERVATION_BYTES,
    MAX_CANDIDATE_RUN_RECEIPT_BYTES,
    LinuxVerifierVMArtifactVerificationV2,
    LinuxVerifierVMCandidateEnrollmentV2,
    LinuxVerifierVMCandidateLaunchPlanV2,
    LinuxVerifierVMCandidateObservationV2,
    LinuxVerifierVMCandidateRunReceiptV2,
    LinuxVerifierVMFinalBuildBindingV2,
    LinuxVerifierVMImageBuildSpecV2,
    LinuxVerifierVMInitCompilePlanV2,
    LinuxVerifierVMRootAssemblyPlanV2,
    VerifierVMImageBuildV2Error,
    build_initramfs_v2,
    candidate_enrollment_request_v2,
    create_build_review_bundle_v2,
    create_candidate_enrollment_v2,
    create_candidate_launch_plan_v2,
    create_final_build_binding_v2,
    create_image_manifest_v2,
    finalize_observed_image_build_spec_v2,
    init_compile_plan_v2,
    preflight_image_build_v2,
    record_candidate_observation_v2,
    root_filesystem_assembly_plan_v2,
    verify_image_artifacts_v2,
    verify_image_artifacts_record_v2,
)
from proofgraph.verifier_vm_enrollment_v2 import LinuxVerifierVMCandidateRequestV2
from proofgraph.verifier_vm_runner import (
    candidate_host_adapter_implementation_digest_v2,
    run_candidate_enrollment_v2,
)


def _absolute_path(value: str) -> Path:
    path = Path(value)
    candidate = PurePosixPath(value)
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise argparse.ArgumentTypeError("path must be ASCII") from exc
    if (
        not path.is_absolute()
        or value == "/"
        or "\x00" in value
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        raise argparse.ArgumentTypeError(
            "path must be a normalized, absolute, non-root POSIX path"
        )
    return path


def _read_bounded_regular(path: Path, *, maximum_bytes: int, label: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMImageBuildV2Error(f"cannot open {label} safely") from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size < 1
            or before.st_size > maximum_bytes
        ):
            raise VerifierVMImageBuildV2Error(f"{label} is not a bounded regular file")
        payload = bytearray()
        while len(payload) < before.st_size:
            chunk = os.read(descriptor, min(1024 * 1024, before.st_size - len(payload)))
            if not chunk:
                raise VerifierVMImageBuildV2Error(f"{label} was truncated")
            payload.extend(chunk)
        if os.read(descriptor, 1):
            raise VerifierVMImageBuildV2Error(f"{label} grew while being read")
        after = os.fstat(descriptor)
        stable = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_gid",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, name) != getattr(after, name) for name in stable):
            raise VerifierVMImageBuildV2Error(f"{label} drifted while being read")
        return bytes(payload)
    finally:
        os.close(descriptor)


def _load_spec(path: Path) -> LinuxVerifierVMImageBuildSpecV2:
    return LinuxVerifierVMImageBuildSpecV2.from_bytes(
        _read_bounded_regular(path, maximum_bytes=MAX_BUILD_SPEC_BYTES, label="build spec")
    )


def _load_record(path: Path, cls, *, label: str, maximum_bytes: int = MAX_BUILD_SPEC_BYTES):
    payload = _read_bounded_regular(path, maximum_bytes=maximum_bytes, label=label)
    return cls.from_bytes(payload)


def _stable_file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _stable_directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
    # Directory link counts are not portable: APFS changes st_nlink when a
    # regular child is added, while Linux generally reserves it for subdirs.
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


@dataclass(frozen=True, slots=True)
class _PinnedPrivateParent:
    requested_path: Path
    resolved_path: Path
    descriptor: int
    rollback_descriptor: int
    identity: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class _CreatedPrivateOutput:
    path: Path
    parent: _PinnedPrivateParent
    descriptor: int
    identity: tuple[int, int]
    payload: bytes
    current_name: str
    published: bool


def _open_pinned_private_parent(path: Path) -> _PinnedPrivateParent:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error("output parent is unavailable") from exc
    parent_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    parent_flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    rollback_descriptor = -1
    try:
        descriptor = os.open(resolved, parent_flags)
        rollback_descriptor = os.dup(descriptor)
        parent_metadata = os.fstat(descriptor)
        rollback_metadata = os.fstat(rollback_descriptor)
        named_parent_metadata = resolved.stat(follow_symlinks=False)
        if (
            not stat.S_ISDIR(parent_metadata.st_mode)
            or _stable_directory_identity(parent_metadata)
            != _stable_directory_identity(rollback_metadata)
            or _stable_directory_identity(parent_metadata)
            != _stable_directory_identity(named_parent_metadata)
            or parent_metadata.st_uid != os.geteuid()
            or parent_metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise VerifierVMImageBuildV2Error(
                "output parent must be current-user-owned, stable, and private"
            )
        return _PinnedPrivateParent(
            requested_path=path,
            resolved_path=resolved,
            descriptor=descriptor,
            rollback_descriptor=rollback_descriptor,
            identity=_stable_directory_identity(parent_metadata),
        )
    except BaseException:
        if rollback_descriptor >= 0:
            try:
                os.close(rollback_descriptor)
            except OSError:
                pass
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise


def _require_pinned_private_parent_stable(parent: _PinnedPrivateParent) -> None:
    try:
        resolved = parent.requested_path.resolve(strict=True)
        named = parent.resolved_path.stat(follow_symlinks=False)
        descriptor = os.fstat(parent.descriptor)
        rollback = os.fstat(parent.rollback_descriptor)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error(
            "output parent changed during durable publication"
        ) from exc
    if (
        resolved != parent.resolved_path
        or _stable_directory_identity(named) != parent.identity
        or _stable_directory_identity(descriptor) != parent.identity
        or _stable_directory_identity(rollback) != parent.identity
        or descriptor.st_uid != os.geteuid()
        or descriptor.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise VerifierVMImageBuildV2Error(
            "output parent changed during durable publication"
        )


def _create_private_output(
    path: Path,
    payload: bytes,
    parent: _PinnedPrivateParent,
    *,
    stage_before_publish: bool = False,
) -> _CreatedPrivateOutput:
    _require_pinned_private_parent_stable(parent)
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    current_name = path.name
    output: _CreatedPrivateOutput | None = None
    try:
        if stage_before_publish:
            try:
                os.stat(path.name, dir_fd=parent.descriptor, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise FileExistsError(path.name)
            for _attempt in range(32):
                current_name = (
                    ".proofgraph-vm-output-" + secrets.token_hex(16) + ".tmp"
                )
                if current_name == path.name:
                    continue
                try:
                    descriptor = os.open(
                        current_name,
                        flags,
                        0o600,
                        dir_fd=parent.descriptor,
                    )
                except FileExistsError:
                    continue
                break
            if descriptor < 0:
                raise VerifierVMImageBuildV2Error(
                    "cannot allocate a private completion staging name"
                )
        else:
            descriptor = os.open(
                current_name,
                flags,
                0o600,
                dir_fd=parent.descriptor,
            )
        initial = os.fstat(descriptor)
        if (
            not stat.S_ISREG(initial.st_mode)
            or initial.st_uid != os.geteuid()
            or initial.st_nlink != 1
            or initial.st_size != 0
        ):
            raise VerifierVMImageBuildV2Error(
                "new output has an unsafe filesystem identity"
            )
        identity = (initial.st_dev, initial.st_ino)
        output = _CreatedPrivateOutput(
            path=path,
            parent=parent,
            descriptor=descriptor,
            identity=identity,
            payload=payload,
            current_name=current_name,
            published=not stage_before_publish,
        )
        os.fchmod(descriptor, 0o400)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise VerifierVMImageBuildV2Error("short write while creating output")
            view = view[written:]
        os.fsync(descriptor)
        _require_created_private_output_stable(output)
        os.fsync(parent.descriptor)
        return output
    except BaseException as exc:
        cleanup_complete = descriptor < 0
        if descriptor >= 0:
            if output is None:
                # If the initial fstat itself failed, make one bounded attempt
                # to recover the opened inode identity.  Without that identity
                # it is unsafe to delete whatever now occupies the staging
                # pathname.
                try:
                    opened = os.fstat(descriptor)
                    output = _CreatedPrivateOutput(
                        path=path,
                        parent=parent,
                        descriptor=descriptor,
                        identity=(opened.st_dev, opened.st_ino),
                        payload=payload,
                        current_name=current_name,
                        published=not stage_before_publish,
                    )
                except OSError:
                    output = None
            if output is not None:
                cleanup_complete = _retract_created_private_outputs(
                    [output],
                    use_rollback_descriptors=False,
                )
                if not cleanup_complete:
                    cleanup_complete = _retract_created_private_outputs(
                        [output],
                        use_rollback_descriptors=True,
                    )
                if not cleanup_complete:
                    cleanup_complete = _retract_created_private_outputs(
                        [output],
                        use_rollback_descriptors=True,
                    )
            try:
                os.close(descriptor)
            except OSError:
                pass
        if not cleanup_complete:
            raise VerifierVMImageBuildV2Error(
                "failed staged output could not be retracted safely"
            ) from exc
        raise


def _require_created_private_output_stable(output: _CreatedPrivateOutput) -> None:
    _require_pinned_private_parent_stable(output.parent)
    try:
        before = os.fstat(output.descriptor)
        named = os.stat(
            output.current_name,
            dir_fd=output.parent.descriptor,
            follow_symlinks=False,
        )
    except OSError as exc:
        raise VerifierVMImageBuildV2Error(
            "written output pathname changed during durable publication"
        ) from exc
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.geteuid()
        or before.st_nlink != 1
        or before.st_size != len(output.payload)
        or stat.S_IMODE(before.st_mode) != 0o400
        or (before.st_dev, before.st_ino) != output.identity
        or _stable_file_identity(named) != _stable_file_identity(before)
    ):
        raise VerifierVMImageBuildV2Error(
            "written output has an unsafe filesystem identity"
        )
    os.lseek(output.descriptor, 0, os.SEEK_SET)
    remaining = len(output.payload)
    digest = hashlib.sha256()
    while remaining:
        chunk = os.read(output.descriptor, min(remaining, 1024 * 1024))
        if not chunk:
            raise VerifierVMImageBuildV2Error("output readback ended early")
        digest.update(chunk)
        remaining -= len(chunk)
    if os.read(output.descriptor, 1):
        raise VerifierVMImageBuildV2Error("output grew during readback")
    after = os.fstat(output.descriptor)
    final_named = os.stat(
        output.current_name,
        dir_fd=output.parent.descriptor,
        follow_symlinks=False,
    )
    if (
        _stable_file_identity(before) != _stable_file_identity(after)
        or _stable_file_identity(final_named) != _stable_file_identity(after)
        or f"sha256:{digest.hexdigest()}" != sha256_digest(output.payload)
    ):
        raise VerifierVMImageBuildV2Error("output changed during readback")
    _require_pinned_private_parent_stable(output.parent)


def _publish_staged_private_output(
    output: _CreatedPrivateOutput,
) -> _CreatedPrivateOutput:
    """Atomically expose one fully durable staged output."""

    if output.published or output.current_name == output.path.name:
        raise VerifierVMImageBuildV2Error(
            "output was not held under a staging name"
        )
    _require_created_private_output_stable(output)
    parent = output.parent
    try:
        os.link(
            output.current_name,
            output.path.name,
            src_dir_fd=parent.descriptor,
            dst_dir_fd=parent.descriptor,
            follow_symlinks=False,
        )
        descriptor_metadata = os.fstat(output.descriptor)
        staged = os.stat(
            output.current_name,
            dir_fd=parent.descriptor,
            follow_symlinks=False,
        )
        published = os.stat(
            output.path.name,
            dir_fd=parent.descriptor,
            follow_symlinks=False,
        )
        if (
            descriptor_metadata.st_nlink != 2
            or _stable_file_identity(staged)
            != _stable_file_identity(descriptor_metadata)
            or _stable_file_identity(published)
            != _stable_file_identity(descriptor_metadata)
        ):
            raise VerifierVMImageBuildV2Error(
                "output link did not preserve its exact staged inode"
            )
        os.unlink(output.current_name, dir_fd=parent.descriptor)
        os.fsync(parent.descriptor)
        result = replace(
            output,
            current_name=output.path.name,
            published=True,
        )
        _require_created_private_output_stable(result)
        return result
    except FileExistsError as exc:
        raise VerifierVMImageBuildV2Error(
            "output target already exists"
        ) from exc
    except VerifierVMImageBuildV2Error:
        raise
    except OSError as exc:
        raise VerifierVMImageBuildV2Error(
            "output could not be published atomically"
        ) from exc


def _retract_created_private_outputs(
    created: list[_CreatedPrivateOutput],
    *,
    use_rollback_descriptors: bool,
) -> bool:
    """Retract in reverse order, so the completion record disappears first."""

    complete = True
    for output in reversed(created):
        parent_descriptor = (
            output.parent.rollback_descriptor
            if use_rollback_descriptors
            else output.parent.descriptor
        )
        names = [output.path.name]
        if output.current_name != output.path.name:
            names.append(output.current_name)
        for name in names:
            try:
                observed = os.stat(
                    name,
                    dir_fd=parent_descriptor,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                try:
                    os.fsync(parent_descriptor)
                except OSError:
                    complete = False
                continue
            except OSError:
                complete = False
                continue
            if (
                not stat.S_ISREG(observed.st_mode)
                or (observed.st_dev, observed.st_ino) != output.identity
            ):
                # Never delete a pathname that no longer names our inode.
                complete = False
                continue
            try:
                os.unlink(name, dir_fd=parent_descriptor)
                os.fsync(parent_descriptor)
            except OSError:
                complete = False
                continue
            try:
                remaining = os.stat(
                    name,
                    dir_fd=parent_descriptor,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                continue
            except OSError:
                complete = False
                continue
            # A same-user process may install a substitute immediately after
            # our unlink.  Preserve it, but never claim that rollback restored
            # an absent completion namespace.
            complete = False
    return complete


def _write_new_private(
    path: Path,
    payload: bytes,
) -> tuple[Path, str, tuple[int, int]]:
    return _write_new_private_set(((path, payload),))[0]


def _require_disjoint_paths(*paths: Path) -> None:
    try:
        parts = tuple(
            (path, PurePosixPath(path.resolve(strict=False).as_posix()).parts)
            for path in paths
        )
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error("cannot resolve operator output path") from exc
    for index, (left, left_parts) in enumerate(parts):
        for right, right_parts in parts[index + 1 :]:
            if (
                left_parts[: len(right_parts)] == right_parts
                or right_parts[: len(left_parts)] == left_parts
            ):
                raise VerifierVMImageBuildV2Error(
                    f"output paths must be disjoint: {left} and {right}"
                )


def _require_outputs_outside_directory(directory: Path, *paths: Path) -> None:
    try:
        root = directory.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error("source directory is unavailable") from exc
    root_parts = PurePosixPath(root.as_posix()).parts
    for path in paths:
        try:
            parent = path.parent.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise VerifierVMImageBuildV2Error("output parent is unavailable") from exc
        destination_parts = PurePosixPath((parent / path.name).as_posix()).parts
        if destination_parts[: len(root_parts)] == root_parts:
            raise VerifierVMImageBuildV2Error(
                "operator outputs must be outside the staged input directory"
            )


def _write_new_private_set(
    outputs: tuple[tuple[Path, bytes], ...],
) -> tuple[tuple[Path, str, tuple[int, int]], ...]:
    """Publish an evidence set with its final member as the completion record.

    Every parent and created inode remains pinned until every member is durable
    and the complete named set has passed a final readback.  Any publication or
    publication-critical close failure retracts the final member first.
    """

    if not outputs:
        raise VerifierVMImageBuildV2Error("publication set must not be empty")
    _require_disjoint_paths(*(path for path, _payload in outputs))
    parents: list[_PinnedPrivateParent] = []
    created: list[_CreatedPrivateOutput] = []
    failure: BaseException | None = None
    close_cause: OSError | None = None
    retracted = False
    try:
        for path, _payload in outputs:
            parents.append(_open_pinned_private_parent(path.parent))
        for (path, payload), parent in zip(outputs, parents, strict=True):
            created.append(
                _create_private_output(
                    path,
                    payload,
                    parent,
                    stage_before_publish=True,
                )
            )

        # Every support member and the full staged completion bytes must be
        # durable and stable before the completion pathname becomes visible.
        for output in created:
            _require_created_private_output_stable(output)
        for parent in parents:
            _require_pinned_private_parent_stable(parent)
        for index in range(len(created) - 1):
            created[index] = _publish_staged_private_output(created[index])
        created[-1] = _publish_staged_private_output(created[-1])

        # The atomic link above publishes the completion-record name only
        # after all bytes are durable.  Validate the complete named set again.
        for parent in parents:
            os.fsync(parent.descriptor)
        for output in created:
            _require_created_private_output_stable(output)
        for parent in parents:
            _require_pinned_private_parent_stable(parent)
    except BaseException as exc:
        failure = exc

    if failure is not None:
        retracted = _retract_created_private_outputs(
            created,
            use_rollback_descriptors=False,
        )

    # Member close failures are publication failures.  Parent descriptors are
    # deliberately still live here, so the named set can still be retracted.
    for output in reversed(created):
        try:
            os.close(output.descriptor)
        except OSError as exc:
            if close_cause is None:
                close_cause = exc
    if failure is None and close_cause is not None:
        retracted = _retract_created_private_outputs(
            created,
            use_rollback_descriptors=False,
        )
        failure = VerifierVMImageBuildV2Error(
            "output member could not be closed after durable publication"
        )

    # Each primary parent descriptor is paired with an already-open rollback
    # descriptor.  Thus a primary parent-close failure cannot leave a record
    # that the command reports as unsuccessfully published.
    parent_close_cause: OSError | None = None
    for parent in reversed(parents):
        try:
            os.close(parent.descriptor)
        except OSError as exc:
            if parent_close_cause is None:
                parent_close_cause = exc
    if failure is None and parent_close_cause is not None:
        retracted = _retract_created_private_outputs(
            created,
            use_rollback_descriptors=True,
        )
        failure = VerifierVMImageBuildV2Error(
            "output parent could not be closed after durable publication"
        )
        close_cause = parent_close_cause
    elif failure is not None and not retracted:
        retracted = _retract_created_private_outputs(
            created,
            use_rollback_descriptors=True,
        )

    # A transient unlink/fsync failure must not suppress the rollback-descriptor
    # retry and leave a completion record behind after this API reports failure.
    if failure is not None and not retracted:
        retracted = _retract_created_private_outputs(
            created,
            use_rollback_descriptors=True,
        )

    if failure is not None and not retracted:
        failure = VerifierVMImageBuildV2Error(
            "output publication failed and rollback could not be completed safely"
        )

    # These descriptors exist only to make rollback possible after the primary
    # close.  Their close status cannot change already-completed fsyncs, and a
    # failure here cannot turn an unsuccessful publication into a success.
    for parent in reversed(parents):
        try:
            os.close(parent.rollback_descriptor)
        except OSError:
            pass

    if failure is not None:
        if close_cause is not None:
            raise failure from close_cause
        raise failure
    return tuple(
        (output.parent.resolved_path, output.path.name, output.identity)
        for output in created
    )


def _print_json(value: object) -> None:
    sys.stdout.buffer.write(canonical_json_bytes(value) + b"\n")


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spec", required=True, type=_absolute_path)
    parser.add_argument("--source-directory", required=True, type=_absolute_path)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ProofGraph authority-inert verifier VM enrollment/build boundary"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    preflight = commands.add_parser("preflight")
    _common(preflight)

    initramfs = commands.add_parser("write-initramfs")
    _common(initramfs)
    initramfs.add_argument("--output", required=True, type=_absolute_path)

    init_plan = commands.add_parser("plan-init")
    _common(init_plan)
    init_plan.add_argument("--output", required=True, type=_absolute_path)
    init_plan.add_argument("--work-directory", required=True, type=_absolute_path)
    init_plan.add_argument("--record-output", required=True, type=_absolute_path)

    plan = commands.add_parser("plan-root")
    _common(plan)
    plan.add_argument("--output", required=True, type=_absolute_path)
    plan.add_argument("--sort-file", required=True, type=_absolute_path)
    plan.add_argument("--record-output", required=True, type=_absolute_path)

    verify = commands.add_parser("verify")
    _common(verify)
    verify.add_argument("--kernel", required=True, type=_absolute_path)
    verify.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    verify.add_argument("--root-filesystem", required=True, type=_absolute_path)
    verify.add_argument("--record-output", type=_absolute_path)

    enroll = commands.add_parser("enroll-candidate")
    _common(enroll)
    enroll.add_argument("--nonce", required=True)
    enroll.add_argument("--kernel", required=True, type=_absolute_path)
    enroll.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    enroll.add_argument("--root-filesystem", required=True, type=_absolute_path)
    enroll.add_argument(
        "--artifact-verification-output", required=True, type=_absolute_path
    )
    enroll.add_argument("--enrollment-output", required=True, type=_absolute_path)
    enroll.add_argument("--request-output", required=True, type=_absolute_path)

    observe = commands.add_parser("record-observation")
    _common(observe)
    observe.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    observe.add_argument("--enrollment", required=True, type=_absolute_path)
    observe.add_argument("--launch-plan", required=True, type=_absolute_path)
    observe.add_argument("--run-receipt", required=True, type=_absolute_path)
    observe.add_argument("--output", required=True, type=_absolute_path)

    launch = commands.add_parser("plan-candidate-launch")
    _common(launch)
    launch.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    launch.add_argument("--enrollment", required=True, type=_absolute_path)
    launch.add_argument("--runner", required=True, type=_absolute_path)
    launch.add_argument("--runner-implementation-digest", required=True)
    launch.add_argument("--runner-executable-digest", required=True)
    launch.add_argument("--kernel", required=True, type=_absolute_path)
    launch.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    launch.add_argument("--root-filesystem", required=True, type=_absolute_path)
    launch.add_argument("--virtual-cpus", required=True, type=int)
    launch.add_argument("--memory-bytes", required=True, type=int)
    launch.add_argument("--scratch-bytes", required=True, type=int)
    launch.add_argument("--timeout-seconds", required=True, type=int)
    launch.add_argument("--output", required=True, type=_absolute_path)

    run = commands.add_parser("run-candidate")
    run.add_argument("--launch-plan", required=True, type=_absolute_path)
    run.add_argument("--request", required=True, type=_absolute_path)
    run.add_argument("--receipt-output", required=True, type=_absolute_path)
    run.add_argument("--temporary-parent", type=_absolute_path)

    finalize = commands.add_parser("finalize")
    _common(finalize)
    finalize.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    finalize.add_argument("--enrollment", required=True, type=_absolute_path)
    finalize.add_argument("--observation", required=True, type=_absolute_path)
    finalize.add_argument("--launch-plan", required=True, type=_absolute_path)
    finalize.add_argument("--final-spec-output", required=True, type=_absolute_path)
    finalize.add_argument("--final-initramfs-output", required=True, type=_absolute_path)
    finalize.add_argument("--final-binding-output", required=True, type=_absolute_path)

    manifest = commands.add_parser("manifest")
    _common(manifest)
    manifest.add_argument("--runner-implementation-digest", required=True)
    manifest.add_argument("--runner-executable-digest", required=True)
    manifest.add_argument("--virtual-cpus", required=True, type=int)
    manifest.add_argument("--memory-bytes", required=True, type=int)
    manifest.add_argument("--scratch-bytes", required=True, type=int)
    manifest.add_argument("--kernel", required=True, type=_absolute_path)
    manifest.add_argument("--initial-ramdisk", required=True, type=_absolute_path)
    manifest.add_argument("--root-filesystem", required=True, type=_absolute_path)
    manifest.add_argument("--artifact-verification", required=True, type=_absolute_path)
    manifest.add_argument("--final-build-binding", required=True, type=_absolute_path)
    manifest.add_argument("--output", type=_absolute_path)

    review = commands.add_parser("build-review")
    review.add_argument("--provisional-spec", required=True, type=_absolute_path)
    review.add_argument("--candidate-artifacts", required=True, type=_absolute_path)
    review.add_argument("--enrollment", required=True, type=_absolute_path)
    review.add_argument("--launch-plan", required=True, type=_absolute_path)
    review.add_argument("--run-receipt", required=True, type=_absolute_path)
    review.add_argument("--observation", required=True, type=_absolute_path)
    review.add_argument("--final-spec", required=True, type=_absolute_path)
    review.add_argument("--final-binding", required=True, type=_absolute_path)
    review.add_argument("--init-compile-plan", required=True, type=_absolute_path)
    review.add_argument("--root-assembly-plan", required=True, type=_absolute_path)
    review.add_argument("--final-artifacts", required=True, type=_absolute_path)
    review.add_argument("--image-manifest", required=True, type=_absolute_path)
    review.add_argument("--output", required=True, type=_absolute_path)
    return parser


def main(argv: tuple[str, ...] | None = None) -> int:
    arguments = _parser().parse_args(None if argv is None else list(argv))
    spec = (
        None
        if arguments.command == "build-review"
        else _load_spec(arguments.spec)
    )
    if arguments.command == "preflight":
        checked = preflight_image_build_v2(
            spec, source_directory=arguments.source_directory
        )
        _print_json(
            {
                "authority_effect": "none",
                "build_phase": checked.build_phase,
                "live_boot_observation_completed": (
                    checked.live_boot_observation_completed
                ),
                "network_policy": "disabled",
                "profile": "proofgraph.verifier-vm-image-build-preflight/2",
                "recipe_digest": checked.recipe_digest,
                "status": "offline-inputs-valid",
            }
        )
        return 0
    if arguments.command == "write-initramfs":
        payload = build_initramfs_v2(
            spec, source_directory=arguments.source_directory
        )
        _write_new_private(arguments.output, payload)
        _print_json(
            {
                "authority_effect": "none",
                "digest": sha256_digest(payload),
                "path": arguments.output.as_posix(),
                "profile": "proofgraph.verifier-vm-initramfs-output/2",
                "size_bytes": len(payload),
            }
        )
        return 0
    if arguments.command == "plan-init":
        _require_disjoint_paths(
            arguments.output,
            arguments.work_directory,
            arguments.record_output,
        )
        _require_outputs_outside_directory(
            arguments.source_directory,
            arguments.record_output,
        )
        plan = init_compile_plan_v2(
            spec,
            source_directory=arguments.source_directory,
            output_path=arguments.output,
            work_directory=arguments.work_directory,
        )
        _write_new_private(arguments.record_output, plan.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "execution_performed": False,
                "expected_output_digest": plan.expected_output_digest,
                "plan_digest": plan.plan_digest,
                "profile": "proofgraph.verifier-vm-init-compile-plan-output/2",
                "record_path": arguments.record_output.as_posix(),
            }
        )
        return 0
    if arguments.command == "plan-root":
        _require_disjoint_paths(
            arguments.output,
            arguments.sort_file,
            arguments.record_output,
        )
        _require_outputs_outside_directory(
            arguments.source_directory,
            arguments.sort_file,
            arguments.record_output,
        )
        plan = root_filesystem_assembly_plan_v2(
            spec,
            source_directory=arguments.source_directory,
            output_path=arguments.output,
            sort_file_path=arguments.sort_file,
        )
        sort_payload = base64.b64decode(
            plan.sort_file_base64.encode("ascii"), validate=True
        )
        _write_new_private_set(
            (
                (arguments.sort_file, sort_payload),
                (arguments.record_output, plan.to_bytes()),
            )
        )
        _print_json(
            {
                "authority_effect": "none",
                "execution_performed": False,
                "expected_output_digest": plan.expected_output_digest,
                "plan_digest": plan.plan_digest,
                "profile": "proofgraph.verifier-vm-root-assembly-plan-output/2",
                "record_path": arguments.record_output.as_posix(),
                "sort_file_digest": plan.sort_file_digest,
                "sort_file_materialized": True,
                "sort_file_path": arguments.sort_file.as_posix(),
            }
        )
        return 0
    if arguments.command == "verify":
        verification = verify_image_artifacts_record_v2(
            spec,
            source_directory=arguments.source_directory,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
        )
        if arguments.record_output is not None:
            _write_new_private(arguments.record_output, verification.to_bytes())
        _print_json(
            {
                "artifact_identities": dict(verification.artifact_identities),
                "artifact_verification_digest": (
                    verification.artifact_verification_digest
                ),
                "authority_effect": "none",
                "profile": "proofgraph.verifier-vm-image-artifact-verification/2",
                "recipe_digest": spec.recipe_digest,
            }
        )
        return 0
    if arguments.command == "enroll-candidate":
        verification = verify_image_artifacts_record_v2(
            spec,
            source_directory=arguments.source_directory,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
        )
        enrollment = create_candidate_enrollment_v2(
            spec,
            artifacts=verification,
            nonce=arguments.nonce,
        )
        request = candidate_enrollment_request_v2(
            enrollment,
            provisional_spec=spec,
            candidate_artifacts=verification,
        )
        _write_new_private_set(
            (
                (
                    arguments.artifact_verification_output,
                    verification.to_bytes(),
                ),
                (arguments.enrollment_output, enrollment.to_bytes()),
                # The request binds both support records and is the completion
                # record for this three-member candidate-enrollment set.
                (arguments.request_output, request.to_bytes()),
            )
        )
        _print_json(
            {
                "artifact_verification": verification.to_dict(),
                "artifact_verification_path": (
                    arguments.artifact_verification_output.as_posix()
                ),
                "authority_effect": "none",
                "candidate_only": True,
                "enrollment_digest": enrollment.enrollment_digest,
                "enrollment_path": arguments.enrollment_output.as_posix(),
                "profile": "proofgraph.verifier-vm-candidate-enrollment-output/2",
                "request_digest": request.request_digest,
                "request_path": arguments.request_output.as_posix(),
            }
        )
        return 0
    if arguments.command == "record-observation":
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        run_receipt = _load_record(
            arguments.run_receipt,
            LinuxVerifierVMCandidateRunReceiptV2,
            label="candidate run receipt",
            maximum_bytes=32 * 1024 * 1024,
        )
        observation = record_candidate_observation_v2(
            enrollment,
            provisional_spec=spec,
            candidate_artifacts=candidate_artifacts,
            launch_plan=launch_plan,
            run_receipt=run_receipt,
        )
        _write_new_private(arguments.output, observation.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "candidate_only": True,
                "observation_digest": observation.observation_digest,
                "output_path": arguments.output.as_posix(),
                "profile": "proofgraph.verifier-vm-candidate-observation-output/2",
            }
        )
        return 0
    if arguments.command == "plan-candidate-launch":
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        launch_plan = create_candidate_launch_plan_v2(
            enrollment,
            provisional_spec=spec,
            candidate_artifacts=candidate_artifacts,
            runner_path=arguments.runner,
            host_adapter_implementation_digest=(
                candidate_host_adapter_implementation_digest_v2()
            ),
            runner_implementation_digest=arguments.runner_implementation_digest,
            runner_executable_digest=arguments.runner_executable_digest,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
            virtual_cpu_count=arguments.virtual_cpus,
            vm_memory_bytes=arguments.memory_bytes,
            scratch_disk_bytes=arguments.scratch_bytes,
            timeout_seconds=arguments.timeout_seconds,
        )
        _write_new_private(arguments.output, launch_plan.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "candidate_only": True,
                "host_adapter_implementation_digest": (
                    launch_plan.host_adapter_implementation_digest
                ),
                "output_path": arguments.output.as_posix(),
                "plan_digest": launch_plan.plan_digest,
                "profile": "proofgraph.verifier-vm-candidate-launch-plan-output/2",
            }
        )
        return 0
    if arguments.command == "run-candidate":
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        request = _load_record(
            arguments.request,
            LinuxVerifierVMCandidateRequestV2,
            label="candidate request",
            maximum_bytes=64 * 1024,
        )
        receipt = run_candidate_enrollment_v2(
            launch_plan,
            request,
            temporary_parent=arguments.temporary_parent,
        )
        _write_new_private(arguments.receipt_output, receipt.to_bytes())
        _print_json(
            {
                "authority_effect": "none",
                "candidate_only": True,
                "receipt_digest": receipt.receipt_digest,
                "receipt_path": arguments.receipt_output.as_posix(),
                "response_digest": receipt.response_digest,
                "transport_authenticated": False,
                "profile": "proofgraph.verifier-vm-candidate-run-output/2",
            }
        )
        return 0
    if arguments.command == "finalize":
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        observation = _load_record(
            arguments.observation,
            LinuxVerifierVMCandidateObservationV2,
            label="candidate observation",
            maximum_bytes=16 * 1024 * 1024,
        )
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        final_spec = finalize_observed_image_build_spec_v2(
            spec,
            source_directory=arguments.source_directory,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            launch_plan=launch_plan,
            observation=observation,
        )
        final_initramfs = build_initramfs_v2(
            final_spec,
            source_directory=arguments.source_directory,
        )
        final_binding = create_final_build_binding_v2(
            spec,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            launch_plan=launch_plan,
            observation=observation,
            final_spec=final_spec,
        )
        _write_new_private_set(
            (
                (arguments.final_spec_output, final_spec.to_bytes()),
                (arguments.final_initramfs_output, final_initramfs),
                # The binding closes over the final recipe and is published
                # last as this three-member finalization set's completion record.
                (arguments.final_binding_output, final_binding.to_bytes()),
            )
        )
        _print_json(
            {
                "authority_effect": "none",
                "candidate_observation_digest": observation.observation_digest,
                "final_initramfs_digest": sha256_digest(final_initramfs),
                "final_initramfs_path": arguments.final_initramfs_output.as_posix(),
                "final_build_binding_digest": final_binding.binding_digest,
                "final_build_binding_path": arguments.final_binding_output.as_posix(),
                "final_recipe_digest": final_spec.recipe_digest,
                "final_spec_path": arguments.final_spec_output.as_posix(),
                "profile": "proofgraph.verifier-vm-final-observed-build-output/2",
            }
        )
        return 0
    if arguments.command == "manifest":
        retained_artifacts = _load_record(
            arguments.artifact_verification,
            LinuxVerifierVMArtifactVerificationV2,
            label="final artifact verification",
        )
        observed_artifacts = verify_image_artifacts_record_v2(
            spec,
            source_directory=arguments.source_directory,
            kernel_path=arguments.kernel,
            initial_ramdisk_path=arguments.initial_ramdisk,
            root_filesystem_path=arguments.root_filesystem,
        )
        if retained_artifacts != observed_artifacts:
            raise VerifierVMImageBuildV2Error(
                "retained final artifact verification differs from current bytes"
            )
        final_binding = _load_record(
            arguments.final_build_binding,
            LinuxVerifierVMFinalBuildBindingV2,
            label="final build binding",
        )
        image = create_image_manifest_v2(
            spec,
            artifact_verification=retained_artifacts,
            final_build_binding=final_binding,
            vm_runner_implementation_digest=arguments.runner_implementation_digest,
            vm_runner_executable_digest=arguments.runner_executable_digest,
            virtual_cpu_count=arguments.virtual_cpus,
            memory_bytes=arguments.memory_bytes,
            scratch_disk_bytes=arguments.scratch_bytes,
        )
        if arguments.output is not None:
            _write_new_private(arguments.output, image.to_bytes())
        _print_json(image.to_dict())
        return 0
    if arguments.command == "build-review":
        provisional_spec = _load_record(
            arguments.provisional_spec,
            LinuxVerifierVMImageBuildSpecV2,
            label="provisional build spec",
        )
        candidate_artifacts = _load_record(
            arguments.candidate_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="candidate artifact verification",
        )
        enrollment = _load_record(
            arguments.enrollment,
            LinuxVerifierVMCandidateEnrollmentV2,
            label="candidate enrollment",
        )
        launch_plan = _load_record(
            arguments.launch_plan,
            LinuxVerifierVMCandidateLaunchPlanV2,
            label="candidate launch plan",
        )
        run_receipt = _load_record(
            arguments.run_receipt,
            LinuxVerifierVMCandidateRunReceiptV2,
            label="candidate run receipt",
            maximum_bytes=MAX_CANDIDATE_RUN_RECEIPT_BYTES,
        )
        observation = _load_record(
            arguments.observation,
            LinuxVerifierVMCandidateObservationV2,
            label="candidate observation",
            maximum_bytes=MAX_CANDIDATE_OBSERVATION_BYTES,
        )
        final_spec = _load_record(
            arguments.final_spec,
            LinuxVerifierVMImageBuildSpecV2,
            label="final build spec",
        )
        final_binding = _load_record(
            arguments.final_binding,
            LinuxVerifierVMFinalBuildBindingV2,
            label="final build binding",
        )
        init_plan = _load_record(
            arguments.init_compile_plan,
            LinuxVerifierVMInitCompilePlanV2,
            label="init compile plan",
        )
        root_plan = _load_record(
            arguments.root_assembly_plan,
            LinuxVerifierVMRootAssemblyPlanV2,
            label="root assembly plan",
        )
        final_artifacts = _load_record(
            arguments.final_artifacts,
            LinuxVerifierVMArtifactVerificationV2,
            label="final artifact verification",
        )
        image_manifest = _load_record(
            arguments.image_manifest,
            LinuxVerifierVMImageManifest,
            label="image manifest",
        )
        bundle = create_build_review_bundle_v2(
            provisional_spec=provisional_spec,
            candidate_artifacts=candidate_artifacts,
            enrollment=enrollment,
            candidate_launch_plan=launch_plan,
            candidate_run_receipt=run_receipt,
            observation=observation,
            final_spec=final_spec,
            final_build_binding=final_binding,
            init_compile_plan=init_plan,
            root_assembly_plan=root_plan,
            final_artifacts=final_artifacts,
            image_manifest=image_manifest,
        )
        _write_new_private(arguments.output, bundle.to_bytes())
        _print_json(
            {
                "approval_created": False,
                "activation_created": False,
                "authority_effect": "none",
                "bundle_digest": bundle.bundle_digest,
                "external_review_required": True,
                "image_manifest_digest": bundle.image_manifest_digest,
                "output_path": arguments.output.as_posix(),
                "profile": "proofgraph.verifier-vm-build-review-output/2",
            }
        )
        return 0
    raise AssertionError("argparse accepted an unknown command")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ProofGraphError, VerifierVMImageBuildV2Error) as exc:
        print(f"build_proofgraph_verifier_vm_image: {exc}", file=sys.stderr)
        raise SystemExit(1)
