"""Coordinator-owned persistence for live production execution evidence.

Runtime issuances and execution archives deliberately carry process-local
seals.  This module supplies the narrow production composition that must run
before those seals disappear:

1. build one exact authority-inert execution-evidence archive;
2. durably publish its bytes to a new mode-0400 file in a caller-pinned private
   directory; and
3. append the still-live archive identity to the authenticated, single-writer
   execution-evidence journal.

The order is intentional.  A failure before step three can leave an inert,
untrusted archive file.  A failure during step three can leave an authenticated
journal extension whose checkpoint handoff was interrupted; the existing
explicit journal forward-recovery operation is required in that case.  No
failure path removes or overwrites either artifact.

This module does not issue verifier authority, append to the research journal,
or retain either authentication keys or runtime issuances.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import os
from pathlib import Path
import stat
from typing import Final

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .errors import IntegrityError
from .reproduction_v3 import ReproductionIssuanceV3
from .verification_execution_archive_v2 import (
    ExecutionEvidenceArchiveV2,
    build_execution_evidence_archive_v2,
    require_live_exported_execution_evidence_archive_v2,
)
from .verification_execution_v2 import (
    AuditExecutionIssuanceV2,
    ValidationExecutionIssuanceV2,
)
from .verification_execution_journal_v2 import (
    ExecutionEvidenceJournalCheckpointV2,
    append_execution_evidence_archive_to_journal_v2,
    serialize_execution_evidence_journal_checkpoint_v2,
)


_MAX_ARCHIVE_FILENAME_BYTES: Final = 255


class VerificationProductionCoordinatorV2Error(IntegrityError):
    """Production evidence persistence failed without retracting artifacts."""

    def __init__(
        self,
        message: str,
        *,
        archive_target_created: bool,
        archive_commit_may_be_visible: bool,
        journal_commit_may_be_visible: bool,
    ) -> None:
        super().__init__(message)
        self.archive_target_created = archive_target_created
        self.archive_commit_may_be_visible = archive_commit_may_be_visible
        self.journal_commit_may_be_visible = journal_commit_may_be_visible


@dataclass(frozen=True, slots=True)
class ProductionExecutionEvidencePublicationV2:
    """A durable archive plus its newest authenticated journal checkpoint."""

    archive: ExecutionEvidenceArchiveV2
    archive_path: Path
    journal_checkpoint: ExecutionEvidenceJournalCheckpointV2
    journal_checkpoint_bytes: bytes


def _file_identity(metadata: os.stat_result) -> tuple[int, ...]:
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


def _private_parent_identity(metadata: os.stat_result) -> tuple[int, ...]:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise VerificationProductionCoordinatorV2Error(
            "archive parent must be a current-user-owned mode-0700 directory",
            archive_target_created=False,
            archive_commit_may_be_visible=False,
            journal_commit_may_be_visible=False,
        )
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _validate_archive_boundary(
    parent: object,
    parent_descriptor: object,
    name: object,
) -> tuple[Path, int, str, tuple[int, ...]]:
    path_type = type(Path())
    if (
        type(parent) is not path_type
        or not parent.is_absolute()  # type: ignore[union-attr]
        or parent.as_posix().startswith("//")  # type: ignore[union-attr]
        or type(parent_descriptor) is not int
        or parent_descriptor < 0
        or type(name) is not str
        or not name
        or name in {".", ".."}
        or "/" in name
        or "\x00" in name
        or len(os.fsencode(name)) > _MAX_ARCHIVE_FILENAME_BYTES
    ):
        raise VerificationProductionCoordinatorV2Error(
            "pinned execution-archive output boundary is inexact",
            archive_target_created=False,
            archive_commit_may_be_visible=False,
            journal_commit_may_be_visible=False,
        )
    try:
        expected = _private_parent_identity(os.fstat(parent_descriptor))
        require_no_extended_darwin_acl_v2(
            parent_descriptor,
            label="execution-evidence archive parent",
        )
    except VerificationProductionCoordinatorV2Error:
        raise
    except OSError as exc:
        raise VerificationProductionCoordinatorV2Error(
            "pinned execution-archive parent is unavailable",
            archive_target_created=False,
            archive_commit_may_be_visible=False,
            journal_commit_may_be_visible=False,
        ) from exc
    return parent, parent_descriptor, name, expected  # type: ignore[return-value]


def _require_parent_stable(
    parent: Path,
    parent_descriptor: int,
    expected: tuple[int, ...],
) -> None:
    try:
        named = _private_parent_identity(parent.stat(follow_symlinks=False))
        opened = _private_parent_identity(os.fstat(parent_descriptor))
        require_no_extended_darwin_acl_v2(
            parent_descriptor,
            label="execution-evidence archive parent",
        )
    except VerificationProductionCoordinatorV2Error:
        raise
    except OSError as exc:
        raise VerificationProductionCoordinatorV2Error(
            "pinned execution-archive parent became unavailable",
            archive_target_created=True,
            archive_commit_may_be_visible=True,
            journal_commit_may_be_visible=False,
        ) from exc
    if named != expected or opened != expected:
        raise VerificationProductionCoordinatorV2Error(
            "pinned execution-archive parent was substituted",
            archive_target_created=True,
            archive_commit_may_be_visible=True,
            journal_commit_may_be_visible=False,
        )


def _require_published_archive_identity(
    *,
    parent_descriptor: int,
    name: str,
    expected_identity: tuple[int, ...],
    expected_size: int,
) -> int:
    descriptor: int | None = None
    try:
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        opened = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="execution-evidence archive",
        )
        if (
            _file_identity(named) != expected_identity
            or _file_identity(opened) != expected_identity
            or not stat.S_ISREG(opened.st_mode)
            or opened.st_uid != os.geteuid()
            or opened.st_nlink != 1
            or opened.st_size != expected_size
            or stat.S_IMODE(opened.st_mode) != 0o400
        ):
            raise OSError("published archive identity is unsafe")
        return descriptor
    except OSError as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise VerificationProductionCoordinatorV2Error(
            "durable execution-evidence archive changed before journal commit",
            archive_target_created=True,
            archive_commit_may_be_visible=True,
            journal_commit_may_be_visible=False,
        ) from exc


def _recheck_published_archive_identity(
    *,
    descriptor: int,
    parent_descriptor: int,
    name: str,
    expected_identity: tuple[int, ...],
) -> None:
    try:
        opened = os.fstat(descriptor)
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="execution-evidence archive",
        )
    except OSError as exc:
        raise VerificationProductionCoordinatorV2Error(
            "journal may contain an archive whose durable pathname changed",
            archive_target_created=True,
            archive_commit_may_be_visible=True,
            journal_commit_may_be_visible=True,
        ) from exc
    if (
        _file_identity(opened) != expected_identity
        or _file_identity(named) != expected_identity
    ):
        raise VerificationProductionCoordinatorV2Error(
            "journal may contain an archive whose durable pathname changed",
            archive_target_created=True,
            archive_commit_may_be_visible=True,
            journal_commit_may_be_visible=True,
        )


def persist_and_journal_execution_evidence_v2(
    *,
    archive_parent: Path,
    archive_parent_descriptor: int,
    archive_name: str,
    journal_path: Path,
    journal_authentication_key: bytes,
    expected_journal_checkpoint: ExecutionEvidenceJournalCheckpointV2,
    validation_issuances: Iterable[ValidationExecutionIssuanceV2] = (),
    audit_issuances: Iterable[AuditExecutionIssuanceV2] = (),
    reproduction_issuances: Iterable[ReproductionIssuanceV3] = (),
) -> ProductionExecutionEvidencePublicationV2:
    """Durably publish and journal exact evidence while live seals still exist.

    The returned checkpoint bytes must be handed off to storage outside the
    journal's rollback domain before callers treat the append as their newest
    trusted journal head.  Authentication key bytes are used only by the
    append operation and are not retained in the result.
    """

    parent, parent_descriptor, name, parent_identity = _validate_archive_boundary(
        archive_parent,
        archive_parent_descriptor,
        archive_name,
    )
    archive = build_execution_evidence_archive_v2(
        validation_issuances=validation_issuances,
        audit_issuances=audit_issuances,
        reproduction_issuances=reproduction_issuances,
    )

    def require_parent_stable() -> None:
        _require_parent_stable(parent, parent_descriptor, parent_identity)

    try:
        publication = publish_mode_gated_file_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=archive.archive_bytes,
            maximum_bytes=len(archive.archive_bytes),
            label="execution-evidence archive",
            require_parent_stable=require_parent_stable,
            precommit_check=lambda: (
                require_live_exported_execution_evidence_archive_v2(archive)
            ),
        )
    except ModeGatedPublicationV2Error as exc:
        raise VerificationProductionCoordinatorV2Error(
            str(exc),
            archive_target_created=exc.target_created,
            archive_commit_may_be_visible=exc.commit_may_be_visible,
            journal_commit_may_be_visible=False,
        ) from exc

    archive_descriptor = _require_published_archive_identity(
        parent_descriptor=parent_descriptor,
        name=name,
        expected_identity=publication.identity,
        expected_size=len(archive.archive_bytes),
    )
    try:
        try:
            require_parent_stable()
            require_live_exported_execution_evidence_archive_v2(archive)
        except BaseException as exc:
            raise VerificationProductionCoordinatorV2Error(
                "execution-evidence archive failed its final pre-journal "
                "validation after durable publication; preserve the archive",
                archive_target_created=True,
                archive_commit_may_be_visible=True,
                journal_commit_may_be_visible=False,
            ) from exc
        try:
            checkpoint = append_execution_evidence_archive_to_journal_v2(
                journal_path,
                archive,
                authentication_key=journal_authentication_key,
                expected_checkpoint=expected_journal_checkpoint,
            )
        except BaseException as exc:
            raise VerificationProductionCoordinatorV2Error(
                "execution-evidence journal append failed after durable archive "
                "publication; preserve the archive and perform explicit journal "
                "inspection/recovery",
                archive_target_created=True,
                archive_commit_may_be_visible=True,
                journal_commit_may_be_visible=True,
            ) from exc
        try:
            _recheck_published_archive_identity(
                descriptor=archive_descriptor,
                parent_descriptor=parent_descriptor,
                name=name,
                expected_identity=publication.identity,
            )
            require_parent_stable()
            checkpoint_bytes = serialize_execution_evidence_journal_checkpoint_v2(
                checkpoint,
                authentication_key=journal_authentication_key,
            )
        except BaseException as exc:
            raise VerificationProductionCoordinatorV2Error(
                "execution-evidence journal append completed but archive "
                "revalidation or checkpoint serialization failed; preserve "
                "both artifacts and perform explicit journal recovery",
                archive_target_created=True,
                archive_commit_may_be_visible=True,
                journal_commit_may_be_visible=True,
            ) from exc
    finally:
        try:
            os.close(archive_descriptor)
        except OSError:
            pass

    return ProductionExecutionEvidencePublicationV2(
        archive=archive,
        archive_path=parent / name,
        journal_checkpoint=checkpoint,
        journal_checkpoint_bytes=checkpoint_bytes,
    )


__all__ = [
    "ProductionExecutionEvidencePublicationV2",
    "VerificationProductionCoordinatorV2Error",
    "persist_and_journal_execution_evidence_v2",
]
