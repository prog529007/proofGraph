"""Authority-inert streaming storage for large SAT proof inputs.

The existing SAT/LRAT conformance parsers intentionally accept only small
in-memory byte strings.  This module supplies the narrower prerequisite for a
future large-proof validator: copy one regular file into a descriptor-pinned
local CAS while hashing it, then reopen and rehash the same immutable-looking
CAS entry through a retained file descriptor.

Storage is not validation.  A :class:`StreamingBlobIdentity` and a successful
CAS read grant no SAT, UNSAT, artifact, policy, or claim authority. ``put_file``
identifies the byte stream it actually observes; it cannot prove that a
concurrently writable source represented one stable point-in-time snapshot.
Evidence ingestion must use ``put_expected_file`` with an independently bound
digest and size. A future validator must consume the returned descriptor under
its own resource limits and issue an independently bound execution receipt.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, BinaryIO, ClassVar

from .errors import SATSafetyLimitError, SATSchemaError
from .wire import (
    SCHEMA_VERSION,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
    sha256_digest,
)


STREAMING_STORAGE_PROFILE = "regular-file-sha256-cas-v1"
MAX_STREAMING_BLOB_BYTES = 8 * 1024 * 1024 * 1024
MAX_STREAMING_CHUNK_BYTES = 4 * 1024 * 1024
DEFAULT_STREAMING_CHUNK_BYTES = 1024 * 1024

_MEDIA_TYPE_RE = re.compile(
    r"\A[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}\Z"
)
_CONTENT_PROFILE_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._/@+-]{0,127}\Z")
_PLATFORM_PATH_TYPE = type(Path("/"))


@dataclass(frozen=True, slots=True)
class StreamingLimits:
    """Caller-tightenable absolute limits for one streaming copy/read."""

    max_bytes: int = MAX_STREAMING_BLOB_BYTES
    chunk_bytes: int = DEFAULT_STREAMING_CHUNK_BYTES

    def __post_init__(self) -> None:
        _require_streaming_limits(self)


def _require_streaming_limits(limits: StreamingLimits) -> StreamingLimits:
    if type(limits) is not StreamingLimits:
        raise SATSafetyLimitError("streaming limits must be exactly StreamingLimits")
    if (
        type(limits.max_bytes) is not int
        or limits.max_bytes <= 0
        or limits.max_bytes > MAX_STREAMING_BLOB_BYTES
    ):
        raise SATSafetyLimitError("StreamingLimits.max_bytes is invalid")
    if (
        type(limits.chunk_bytes) is not int
        or limits.chunk_bytes <= 0
        or limits.chunk_bytes > MAX_STREAMING_CHUNK_BYTES
        or limits.chunk_bytes > limits.max_bytes
    ):
        raise SATSafetyLimitError("StreamingLimits.chunk_bytes is invalid")
    return limits


@dataclass(frozen=True, slots=True)
class StreamingBlobIdentity:
    """Canonical identity for opaque bytes staged through the streaming CAS."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "byte_count",
            "content_profile",
            "media_type",
            "payload_digest",
            "schema_version",
            "storage_profile",
        }
    )

    payload_digest: str
    byte_count: int
    media_type: str
    content_profile: str
    storage_profile: str = STREAMING_STORAGE_PROFILE
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_schema_version(
            self.schema_version, label="StreamingBlobIdentity.schema_version"
        )
        require_digest(
            self.payload_digest, label="StreamingBlobIdentity.payload_digest"
        )
        require_exact_int(
            self.byte_count,
            label="StreamingBlobIdentity.byte_count",
            minimum=0,
            maximum=MAX_STREAMING_BLOB_BYTES,
        )
        if (
            type(self.storage_profile) is not str
            or self.storage_profile != STREAMING_STORAGE_PROFILE
        ):
            raise SATSchemaError("StreamingBlobIdentity.storage_profile is unsupported")
        if (
            type(self.media_type) is not str
            or _MEDIA_TYPE_RE.fullmatch(self.media_type) is None
        ):
            raise SATSchemaError("StreamingBlobIdentity.media_type is invalid")
        if (
            type(self.content_profile) is not str
            or _CONTENT_PROFILE_RE.fullmatch(self.content_profile) is None
        ):
            raise SATSchemaError("StreamingBlobIdentity.content_profile is invalid")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "StreamingBlobIdentity":
        require_exact_keys(value, cls._FIELDS, label="StreamingBlobIdentity")
        return cls(
            payload_digest=require_digest(
                value["payload_digest"],
                label="StreamingBlobIdentity.payload_digest",
            ),
            byte_count=require_exact_int(
                value["byte_count"],
                label="StreamingBlobIdentity.byte_count",
                minimum=0,
                maximum=MAX_STREAMING_BLOB_BYTES,
            ),
            media_type=value["media_type"],
            content_profile=value["content_profile"],
            storage_profile=value["storage_profile"],
            schema_version=require_schema_version(
                value["schema_version"],
                label="StreamingBlobIdentity.schema_version",
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "StreamingBlobIdentity":
        if type(payload) is not bytes:
            raise SATSchemaError("StreamingBlobIdentity payload must be exactly bytes")
        return cls.from_dict(
            decode_canonical_object(payload, label="StreamingBlobIdentity")
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "byte_count": self.byte_count,
            "content_profile": self.content_profile,
            "media_type": self.media_type,
            "payload_digest": self.payload_digest,
            "schema_version": self.schema_version,
            "storage_profile": self.storage_profile,
        }

    def to_bytes(self) -> bytes:
        return encode_canonical_object(
            self.to_dict(), label="StreamingBlobIdentity"
        )

    @property
    def identity_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _absolute_components(path: Path, *, label: str) -> tuple[str, ...]:
    if type(path) is not _PLATFORM_PATH_TYPE:
        raise SATSchemaError(f"{label} must be an exact platform pathlib.Path")
    if not path.is_absolute():
        raise SATSchemaError(f"{label} must be absolute")
    components = path.parts[1:]
    separators = {os.sep}
    if os.altsep is not None:
        separators.add(os.altsep)
    if (
        not components
        or any(
            type(part) is not str
            or part in {"", ".", ".."}
            or any(separator in part for separator in separators)
            for part in components
        )
    ):
        raise SATSchemaError(f"{label} has an unsafe path shape")
    return components


def _open_path_without_symlinks(
    path: Path, *, directory: bool, label: str
) -> int:
    """Open every path component with ``O_NOFOLLOW`` and retain the final fd."""

    components = _absolute_components(path, label=label)
    directory_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        current = os.open("/", directory_flags)
    except (OSError, ValueError) as exc:
        raise SATSchemaError(f"{label} root cannot be opened safely") from exc
    for component in components[:-1]:
        try:
            next_fd = os.open(component, directory_flags, dir_fd=current)
        except (OSError, ValueError) as exc:
            try:
                os.close(current)
            except OSError:
                pass
            raise SATSchemaError(f"{label} cannot be opened symlink-safely") from exc
        try:
            os.close(current)
        except OSError as exc:
            try:
                os.close(next_fd)
            except OSError:
                pass
            raise SATSchemaError(f"{label} path descriptor cannot be closed") from exc
        current = next_fd
    final_flags = directory_flags if directory else (
        os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    )
    try:
        result = os.open(components[-1], final_flags, dir_fd=current)
    except (OSError, ValueError) as exc:
        try:
            os.close(current)
        except OSError:
            pass
        raise SATSchemaError(f"{label} cannot be opened symlink-safely") from exc
    try:
        os.close(current)
    except OSError as exc:
        try:
            os.close(result)
        except OSError:
            pass
        raise SATSchemaError(f"{label} path descriptor cannot be closed") from exc
    return result


def _regular_stat(fd: int, *, label: str) -> os.stat_result:
    try:
        value = os.fstat(fd)
    except OSError as exc:
        raise SATSchemaError(f"{label} cannot be inspected") from exc
    if not stat.S_ISREG(value.st_mode):
        raise SATSchemaError(f"{label} must be a regular file")
    return value


def _stable_stat_key(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _copy_and_hash(
    source_fd: int,
    sink_fd: int | None,
    *,
    limits: StreamingLimits,
    label: str,
) -> tuple[str, int]:
    hasher = hashlib.sha256()
    count = 0
    while True:
        try:
            block = os.read(source_fd, limits.chunk_bytes)
        except OSError as exc:
            raise SATSchemaError(f"{label} read failed") from exc
        if not block:
            break
        if count > limits.max_bytes - len(block):
            raise SATSafetyLimitError(f"{label} exceeds its streaming byte cap")
        count += len(block)
        hasher.update(block)
        if sink_fd is not None:
            view = memoryview(block)
            while view:
                try:
                    written = os.write(sink_fd, view)
                except OSError as exc:
                    raise SATSchemaError("streaming CAS write failed") from exc
                if written <= 0:
                    raise SATSchemaError("streaming CAS performed a short write")
                view = view[written:]
    return "sha256:" + hasher.hexdigest(), count


class LocalFileCAS:
    """Descriptor-pinned, flat local CAS for opaque regular-file inputs.

    The root must already exist.  It is opened component-by-component without
    following symbolic links and retained by descriptor, so later path-name
    replacement cannot redirect this object to a different directory.
    """

    def __init__(
        self,
        root: Path,
        *,
        limits: StreamingLimits = StreamingLimits(),
    ) -> None:
        checked_limits = _require_streaming_limits(limits)
        # Never retain the caller's object: frozen dataclasses can still be
        # corrupted through object.__setattr__ after construction.
        self._limits = StreamingLimits(
            max_bytes=checked_limits.max_bytes,
            chunk_bytes=checked_limits.chunk_bytes,
        )
        self._root_fd = _open_path_without_symlinks(
            root, directory=True, label="streaming CAS root"
        )
        try:
            try:
                root_stat = os.fstat(self._root_fd)
            except OSError as exc:
                raise SATSchemaError("streaming CAS root cannot be inspected") from exc
            if root_stat.st_uid != os.geteuid() or root_stat.st_mode & 0o022:
                raise SATSchemaError(
                    "streaming CAS root must be owned by this user and not group/world writable"
                )
        except Exception:
            try:
                os.close(self._root_fd)
            except OSError:
                pass
            raise
        self._closed = False

    def __enter__(self) -> "LocalFileCAS":
        self._require_open()
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        try:
            self.close()
        except SATSchemaError:
            if _type is None:
                raise

    def close(self) -> None:
        if not self._closed:
            try:
                os.close(self._root_fd)
            except OSError as exc:
                raise SATSchemaError("streaming CAS root descriptor cannot be closed") from exc
            finally:
                self._closed = True

    def _require_open(self) -> None:
        if self._closed:
            raise SATSchemaError("streaming CAS is closed")

    @staticmethod
    def _blob_name(payload_digest: str) -> str:
        digest = require_digest(payload_digest, label="streaming blob digest")
        return "sha256-" + digest.removeprefix("sha256:")

    def _open_blob_fd(self, identity: StreamingBlobIdentity) -> int:
        identity.__post_init__()
        self._require_open()
        try:
            fd = os.open(
                self._blob_name(identity.payload_digest),
                os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=self._root_fd,
            )
        except (OSError, ValueError) as exc:
            raise SATSchemaError("streaming CAS blob is missing or unsafe") from exc
        try:
            value = _regular_stat(fd, label="streaming CAS blob")
            if value.st_mode & 0o222 or value.st_nlink != 1:
                raise SATSchemaError(
                    "streaming CAS blob must be read-only with exactly one link"
                )
            if value.st_size != identity.byte_count:
                raise SATSchemaError("streaming CAS blob size differs from identity")
            return fd
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    @staticmethod
    def _sealed_snapshot_fd(source_fd: int, *, limits: StreamingLimits) -> tuple[int, str, int]:
        """Copy to a private sealed memfd and return its exact identity.

        A validator must never observe the live CAS inode: a process retaining
        a writable descriptor can change and restore that inode between stat
        samples. Linux seals make the private snapshot immutable even to a
        consumer that extracts the yielded descriptor number.
        """

        if not hasattr(os, "memfd_create") or not hasattr(os, "MFD_ALLOW_SEALING"):
            raise SATSchemaError("sealed streaming snapshots are unavailable")
        try:
            snapshot_fd = os.memfd_create(
                "proofgraph-sat-verified",
                flags=os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
            )
        except (AttributeError, OSError) as exc:
            raise SATSchemaError("sealed streaming snapshot cannot be created") from exc
        try:
            digest, byte_count = _copy_and_hash(
                source_fd,
                snapshot_fd,
                limits=limits,
                label="streaming CAS blob",
            )
            try:
                os.fsync(snapshot_fd)
                seals = (
                    fcntl.F_SEAL_WRITE
                    | fcntl.F_SEAL_GROW
                    | fcntl.F_SEAL_SHRINK
                    | fcntl.F_SEAL_SEAL
                )
                fcntl.fcntl(snapshot_fd, fcntl.F_ADD_SEALS, seals)
                installed = fcntl.fcntl(snapshot_fd, fcntl.F_GET_SEALS)
                if installed & seals != seals:
                    raise SATSchemaError("streaming snapshot seals are incomplete")
                os.lseek(snapshot_fd, 0, os.SEEK_SET)
            except SATSchemaError:
                raise
            except (OSError, ValueError) as exc:
                raise SATSchemaError("streaming snapshot cannot be sealed") from exc
            return snapshot_fd, digest, byte_count
        except Exception:
            try:
                os.close(snapshot_fd)
            except OSError:
                pass
            raise

    def _put_file(
        self,
        source: Path,
        *,
        media_type: str,
        content_profile: str,
        expected_identity: StreamingBlobIdentity | None,
    ) -> StreamingBlobIdentity:
        """Internal staging implementation with an optional expected identity.

        A directory-fsync failure is reported without returning an identity.
        The already linked content-addressed entry may still exist; a later
        call must reverify it before deduplication can return any identity.
        """

        self._require_open()
        _require_streaming_limits(self._limits)
        # Validate non-byte metadata before any file-system mutation.
        provisional = StreamingBlobIdentity(
            payload_digest="sha256:" + "0" * 64,
            byte_count=0,
            media_type=media_type,
            content_profile=content_profile,
        )
        provisional.__post_init__()
        source_fd = _open_path_without_symlinks(
            source, directory=False, label="streaming source"
        )
        staging_name = ".stage-" + secrets.token_hex(16)
        staging_fd: int | None = None
        try:
            before = _regular_stat(source_fd, label="streaming source")
            if before.st_size > self._limits.max_bytes:
                raise SATSafetyLimitError("streaming source exceeds its byte cap")
            try:
                staging_fd = os.open(
                    staging_name,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_CLOEXEC
                    | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=self._root_fd,
                )
            except (OSError, ValueError) as exc:
                raise SATSchemaError("streaming CAS staging file cannot be created") from exc
            digest, byte_count = _copy_and_hash(
                source_fd,
                staging_fd,
                limits=self._limits,
                label="streaming source",
            )
            after = _regular_stat(source_fd, label="streaming source")
            if _stable_stat_key(before) != _stable_stat_key(after):
                raise SATSchemaError("streaming source changed while it was copied")
            if byte_count != before.st_size:
                raise SATSchemaError("streaming source size changed while it was copied")
            try:
                os.fsync(staging_fd)
                os.fchmod(staging_fd, 0o444)
                os.fsync(staging_fd)
            except OSError as exc:
                raise SATSchemaError("streaming CAS staging file cannot be sealed") from exc
            try:
                os.close(staging_fd)
            except OSError as exc:
                raise SATSchemaError("streaming CAS staging descriptor cannot be closed") from exc
            staging_fd = None

            identity = StreamingBlobIdentity(
                payload_digest=digest,
                byte_count=byte_count,
                media_type=media_type,
                content_profile=content_profile,
            )
            if expected_identity is not None and identity != expected_identity:
                raise SATSchemaError(
                    "streaming source bytes differ from the expected identity"
                )
            final_name = self._blob_name(digest)
            try:
                os.link(
                    staging_name,
                    final_name,
                    src_dir_fd=self._root_fd,
                    dst_dir_fd=self._root_fd,
                    follow_symlinks=False,
                )
            except FileExistsError:
                # Deduplication is safe only if the pre-existing bytes reverify.
                with self.open_verified(identity):
                    pass
            except (OSError, ValueError) as exc:
                raise SATSchemaError("streaming CAS blob cannot be committed") from exc
            try:
                os.fsync(self._root_fd)
            except OSError as exc:
                raise SATSchemaError(
                    "streaming CAS directory durability sync failed"
                ) from exc
            return identity
        finally:
            try:
                os.close(source_fd)
            except OSError:
                pass
            if staging_fd is not None:
                try:
                    os.close(staging_fd)
                except OSError:
                    pass
            try:
                os.unlink(staging_name, dir_fd=self._root_fd)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise SATSchemaError("streaming CAS staging cleanup failed") from exc

    def put_file(
        self,
        source: Path,
        *,
        media_type: str,
        content_profile: str,
    ) -> StreamingBlobIdentity:
        """Capture and identify the exact byte stream observed from ``source``.

        Before/after metadata detects ordinary concurrent changes, but a
        retained writer can change and restore bytes within one timestamp
        quantum. Therefore this method makes no stable-source claim. Use
        :meth:`put_expected_file` at evidence boundaries.
        """

        return self._put_file(
            source,
            media_type=media_type,
            content_profile=content_profile,
            expected_identity=None,
        )

    def put_expected_file(
        self,
        source: Path,
        expected_identity: StreamingBlobIdentity,
    ) -> StreamingBlobIdentity:
        """Stage only if observed bytes match an independently bound identity."""

        if type(expected_identity) is not StreamingBlobIdentity:
            raise SATSchemaError(
                "expected identity must be exactly StreamingBlobIdentity"
            )
        expected_identity.__post_init__()
        _require_streaming_limits(self._limits)
        if expected_identity.byte_count > self._limits.max_bytes:
            raise SATSafetyLimitError("expected streaming blob exceeds active cap")
        return self._put_file(
            source,
            media_type=expected_identity.media_type,
            content_profile=expected_identity.content_profile,
            expected_identity=expected_identity,
        )

    @contextmanager
    def open_verified(
        self, identity: StreamingBlobIdentity
    ) -> Iterator[BinaryIO]:
        """Rehash one entry, then yield the same open descriptor at offset zero."""

        if type(identity) is not StreamingBlobIdentity:
            raise SATSchemaError("identity must be exactly StreamingBlobIdentity")
        identity.__post_init__()
        _require_streaming_limits(self._limits)
        if identity.byte_count > self._limits.max_bytes:
            raise SATSafetyLimitError("streaming blob exceeds the active byte cap")
        fd = self._open_blob_fd(identity)
        snapshot_fd: int | None = None
        wrapped: BinaryIO | None = None
        try:
            before = _regular_stat(fd, label="streaming CAS blob")
            snapshot_fd, digest, byte_count = self._sealed_snapshot_fd(
                fd, limits=self._limits
            )
            after_copy = _regular_stat(fd, label="streaming CAS blob")
            if digest != identity.payload_digest or byte_count != identity.byte_count:
                raise SATSchemaError("streaming CAS blob differs from its identity")
            if _stable_stat_key(before) != _stable_stat_key(after_copy):
                raise SATSchemaError("streaming CAS blob changed while snapshotted")
            duplicate_fd: int | None = None
            try:
                duplicate_fd = os.dup(snapshot_fd)
                wrapped = os.fdopen(duplicate_fd, "rb", closefd=True)
                duplicate_fd = None
            except (OSError, ValueError) as exc:
                if duplicate_fd is not None:
                    try:
                        os.close(duplicate_fd)
                    except OSError:
                        pass
                raise SATSchemaError("sealed streaming snapshot cannot be opened") from exc
            yield wrapped
            try:
                wrapped.close()
            except OSError as exc:
                raise SATSchemaError("sealed streaming snapshot cannot be closed") from exc
            wrapped = None
            try:
                os.lseek(snapshot_fd, 0, os.SEEK_SET)
            except OSError as exc:
                raise SATSchemaError("sealed streaming snapshot cannot be rewound") from exc
            final_digest, final_count = _copy_and_hash(
                snapshot_fd,
                None,
                limits=self._limits,
                label="sealed streaming snapshot",
            )
            if (
                final_digest != identity.payload_digest
                or final_count != identity.byte_count
            ):
                raise SATSchemaError(
                    "sealed streaming snapshot differs after validator use"
                )
        finally:
            if wrapped is not None:
                try:
                    wrapped.close()
                except OSError:
                    pass
            if snapshot_fd is not None:
                try:
                    os.close(snapshot_fd)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass


__all__ = [
    "DEFAULT_STREAMING_CHUNK_BYTES",
    "LocalFileCAS",
    "MAX_STREAMING_BLOB_BYTES",
    "MAX_STREAMING_CHUNK_BYTES",
    "STREAMING_STORAGE_PROFILE",
    "StreamingBlobIdentity",
    "StreamingLimits",
]
