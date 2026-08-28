"""Non-destructive single-file publication for verifier control records.

The final pathname itself is reserved with ``O_EXCL`` at mode 0600.  Readers
therefore reject it while it is being built.  After two descriptor-bound
readbacks and after the writable descriptor has been relinquished, an
``fchmod`` on the independently opened read descriptor transitions the inode
to mode 0400.  That mode transition is the commit point.

No failure path unlinks a pathname.  A pre-commit failure intentionally leaves
an invalid mode-0600 residue; a failure at or after ``fchmod`` is explicitly an
ambiguous commit that must be independently inspected.  This avoids the
unavoidable stat/unlink replacement race in portable POSIX APIs.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
import stat
from typing import Callable, Final

from ._verification_filesystem_safety_v2 import (
    durable_sync_v2,
    require_no_extended_darwin_acl_v2,
)


_READ_CHUNK_BYTES: Final = 1024 * 1024
class ModeGatedPublicationV2Error(RuntimeError):
    """Publication failed without deleting or overwriting any pathname."""

    def __init__(
        self,
        message: str,
        *,
        target_created: bool,
        commit_may_be_visible: bool,
    ) -> None:
        super().__init__(message)
        self.target_created = target_created
        self.commit_may_be_visible = commit_may_be_visible


@dataclass(frozen=True, slots=True)
class ModeGatedPublicationV2Result:
    """Exact identity of one successfully committed single-link target."""

    identity: tuple[int, ...]


def _identity(metadata: os.stat_result) -> tuple[int, ...]:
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


def _core_identity(metadata: os.stat_result) -> tuple[int, int]:
    return metadata.st_dev, metadata.st_ino


def _require_exact_file(
    parent_descriptor: int,
    name: str,
    descriptor: int,
    payload: bytes,
    *,
    mode: int,
    label: str,
) -> os.stat_result:
    require_no_extended_darwin_acl_v2(descriptor, label=label)
    before = os.fstat(descriptor)
    named_before = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.geteuid()
        or before.st_nlink != 1
        or before.st_size != len(payload)
        or stat.S_IMODE(before.st_mode) != mode
        or _core_identity(named_before) != _core_identity(before)
        or _identity(named_before) != _identity(before)
    ):
        raise OSError(f"{label} has an unsafe mode-gated identity")

    os.lseek(descriptor, 0, os.SEEK_SET)
    offset = 0
    while offset < len(payload):
        chunk = os.read(
            descriptor,
            min(len(payload) - offset, _READ_CHUNK_BYTES),
        )
        if not chunk or chunk != payload[offset : offset + len(chunk)]:
            raise OSError(f"{label} payload readback differs from input")
        offset += len(chunk)
    if os.read(descriptor, 1):
        raise OSError(f"{label} payload grew during readback")

    after = os.fstat(descriptor)
    require_no_extended_darwin_acl_v2(descriptor, label=label)
    named_after = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if _identity(after) != _identity(before) or _identity(named_after) != _identity(after):
        raise OSError(f"{label} changed during descriptor-bound readback")
    return after


def publish_mode_gated_file_v2(
    *,
    parent_descriptor: int,
    name: str,
    payload: bytes,
    maximum_bytes: int,
    label: str,
    require_parent_stable: Callable[[], None] | None = None,
    precommit_check: Callable[[], None] | None = None,
    on_commit: Callable[[tuple[int, ...]], None] | None = None,
) -> ModeGatedPublicationV2Result:
    """Publish one mode-0400 file without ever unlinking a pathname on failure."""

    if (
        type(parent_descriptor) is not int
        or parent_descriptor < 0
        or type(name) is not str
        or not name
        or "/" in name
        or name in {".", ".."}
        or type(payload) is not bytes
        or not payload
        or type(maximum_bytes) is not int
        or maximum_bytes <= 0
        or len(payload) > maximum_bytes
        or type(label) is not str
        or not label
    ):
        raise ValueError("mode-gated publication arguments are invalid")

    writable_descriptor: int | None = None
    read_descriptor: int | None = None
    target_created = False
    commit_started = False
    committed_identity: tuple[int, ...] | None = None
    primary: BaseException | None = None
    try:
        if require_parent_stable is not None:
            require_parent_stable()
        require_no_extended_darwin_acl_v2(
            parent_descriptor,
            label=f"{label} parent",
        )
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        writable_descriptor = os.open(
            name,
            flags,
            0o600,
            dir_fd=parent_descriptor,
        )
        target_created = True
        # os.open's creation mode is filtered by the process umask. Restore the
        # exact staging mode through the pinned inode before writing payload.
        os.fchmod(writable_descriptor, 0o600)
        require_no_extended_darwin_acl_v2(
            writable_descriptor,
            label=label,
        )
        initial = os.fstat(writable_descriptor)
        if (
            not stat.S_ISREG(initial.st_mode)
            or initial.st_uid != os.geteuid()
            or initial.st_nlink != 1
            or initial.st_size != 0
            or stat.S_IMODE(initial.st_mode) != 0o600
        ):
            raise OSError(f"new {label} has an unsafe identity")

        view = memoryview(payload)
        offset = 0
        while offset < len(view):
            written = os.write(writable_descriptor, view[offset:])
            if written <= 0:
                raise OSError(f"{label} write made no progress")
            offset += written
        durable_sync_v2(writable_descriptor)
        _require_exact_file(
            parent_descriptor,
            name,
            writable_descriptor,
            payload,
            mode=0o600,
            label=label,
        )

        read_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        read_flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(
            os,
            "O_NONBLOCK",
            0,
        )
        read_descriptor = os.open(
            name,
            read_flags,
            dir_fd=parent_descriptor,
        )
        _require_exact_file(
            parent_descriptor,
            name,
            read_descriptor,
            payload,
            mode=0o600,
            label=label,
        )

        closing_writable = writable_descriptor
        writable_descriptor = None
        os.close(closing_writable)

        _require_exact_file(
            parent_descriptor,
            name,
            read_descriptor,
            payload,
            mode=0o600,
            label=label,
        )
        if require_parent_stable is not None:
            require_parent_stable()
        if precommit_check is not None:
            precommit_check()
        _require_exact_file(
            parent_descriptor,
            name,
            read_descriptor,
            payload,
            mode=0o600,
            label=label,
        )

        # Make the name and complete mode-0600 inode durable before changing
        # the mode that readers treat as the commit gate.
        require_no_extended_darwin_acl_v2(
            parent_descriptor,
            label=f"{label} parent",
        )
        durable_sync_v2(parent_descriptor)

        # This is the one-way commit.  No error path removes this pathname.
        commit_started = True
        os.fchmod(read_descriptor, 0o400)
        durable_sync_v2(read_descriptor)
        durable_sync_v2(parent_descriptor)
        final = _require_exact_file(
            parent_descriptor,
            name,
            read_descriptor,
            payload,
            mode=0o400,
            label=label,
        )
        if require_parent_stable is not None:
            require_parent_stable()
        committed_identity = _identity(final)
        if on_commit is not None:
            # Transfer committed state before crossing the function-return
            # boundary so an asynchronous interruption cannot hide visibility.
            on_commit(committed_identity)
    except BaseException as exc:
        primary = exc

    if writable_descriptor is not None:
        closing_writable = writable_descriptor
        writable_descriptor = None
        try:
            os.close(closing_writable)
        except BaseException as exc:
            if primary is None:
                primary = exc
    if read_descriptor is not None:
        closing_reader = read_descriptor
        read_descriptor = None
        try:
            os.close(closing_reader)
        except BaseException as exc:
            # Translate even a post-close asynchronous interruption as an
            # explicit ambiguous commit instead of losing publication state.
            if primary is None:
                primary = exc

    if primary is not None:
        if isinstance(primary, FileExistsError):
            message = f"{label} target already exists"
        elif commit_started:
            message = (
                f"{label} commit outcome is ambiguous; the final target was "
                "not retracted and requires independent verification"
            )
        elif target_created:
            message = (
                f"{label} failed before commit; its incomplete target was "
                "intentionally retained"
            )
        else:
            message = f"{label} target could not be reserved safely"
        error = ModeGatedPublicationV2Error(
            message,
            target_created=target_created,
            commit_may_be_visible=commit_started,
        )
        raise error from primary
    if committed_identity is None:
        raise ModeGatedPublicationV2Error(
            f"{label} completed without a committed identity",
            target_created=target_created,
            commit_may_be_visible=commit_started,
        )
    return ModeGatedPublicationV2Result(identity=committed_identity)


__all__ = [
    "ModeGatedPublicationV2Error",
    "ModeGatedPublicationV2Result",
    "publish_mode_gated_file_v2",
]
