"""Immutable, content-addressed blob storage.

The store deliberately hashes the exact byte string supplied by the caller.  It
does not attempt to canonicalize JSON (or any other format); canonicalization is
the responsibility of the layer producing the bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
import tempfile
from typing import ClassVar, Protocol, runtime_checkable

from .canonical import DigestValidationError, sha256_digest, validate_digest
from .errors import ConflictError, DigestError, IntegrityError, ProofGraphError


STORAGE_PROTOCOL_VERSION = 1
STORAGE_INTERFACE_VERSION = "1"


class StorageError(ProofGraphError):
    """Base class for content-store failures."""


class InvalidContentId(StorageError, DigestError):
    """Raised when a content ID is not in the canonical form."""


class BlobNotFound(StorageError, FileNotFoundError):
    """Raised when a requested blob is absent from its namespace."""


class BlobIntegrityError(StorageError, IntegrityError):
    """Raised when bytes on disk do not match their content ID."""


class BlobConflictError(StorageError, ConflictError):
    """Raised rather than replacing bytes already stored at a content ID."""


def content_id_for_bytes(data: bytes | bytearray | memoryview) -> str:
    """Return the canonical SHA-256 ID for *data*, without transforming it."""

    exact = _coerce_bytes(data)
    return sha256_digest(exact)


def validate_content_id(content_id: str) -> str:
    """Validate and return a canonical content ID.

    IDs are intentionally strict: only ``sha256:`` followed by 64 lowercase
    hexadecimal characters is accepted.  In particular, paths, uppercase
    digests, bare hexadecimal strings, and alternate algorithms are rejected.
    """

    try:
        return validate_digest(content_id)
    except (DigestValidationError, TypeError) as exc:
        raise InvalidContentId(
            "content ID must be 'sha256:' followed by 64 lowercase hex characters"
        ) from exc


def _coerce_bytes(data: bytes | bytearray | memoryview) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError("blob data must be bytes-like")


@runtime_checkable
class ContentAddressedStore(Protocol):
    """Versioned interface implemented by immutable blob stores."""

    protocol_version: ClassVar[int]
    interface_version: ClassVar[str]

    def put(
        self,
        data: bytes | bytearray | memoryview,
        *,
        expected_id: str | None = None,
    ) -> str:
        """Store ordinary bytes and return their canonical content ID."""

        ...

    def get(self, content_id: str) -> bytes:
        """Read and revalidate ordinary bytes."""

        ...

    def contains(self, content_id: str) -> bool:
        """Return whether an ordinary blob exists."""

        ...

    def put_quarantined(
        self,
        data: bytes | bytearray | memoryview,
        *,
        expected_id: str | None = None,
    ) -> str:
        """Store bytes in the isolated quarantine namespace."""

        ...

    def get_quarantined(self, content_id: str) -> bytes:
        """Read and revalidate quarantined bytes."""

        ...

    def put_bytes(self, payload: bytes) -> str:
        """Compatibility spelling used by the core Storage interface."""

        ...

    def get_bytes(self, digest: str) -> bytes:
        """Compatibility spelling used by the core Storage interface."""

        ...

    def quarantine_bytes(self, payload: bytes, *, reason: str) -> str:
        """Quarantine bytes with a caller-recorded reason."""

        ...


@dataclass(frozen=True, slots=True)
class StoreLayout:
    """Resolved directories used by a filesystem store."""

    root: Path
    objects: Path
    quarantine: Path


class FilesystemContentAddressedStore:
    """A durable filesystem implementation of :class:`ContentAddressedStore`.

    Publication uses a same-directory temporary file followed by a hard-link.
    A hard-link is an atomic, no-replace operation on supported local
    filesystems, so concurrent writers cannot overwrite an existing object.
    """

    protocol_version: ClassVar[int] = STORAGE_PROTOCOL_VERSION
    interface_version: ClassVar[str] = STORAGE_INTERFACE_VERSION

    def __init__(self, root: str | os.PathLike[str]) -> None:
        configured_root = Path(root)
        configured_root.mkdir(parents=True, exist_ok=True)
        resolved_root = configured_root.resolve(strict=True)
        if not resolved_root.is_dir():
            raise StorageError(f"store root is not a directory: {resolved_root}")

        version_root = resolved_root / f"v{self.protocol_version}"
        objects = version_root / "objects" / "sha256"
        quarantine = version_root / "quarantine" / "sha256"
        objects.mkdir(parents=True, exist_ok=True)
        quarantine.mkdir(parents=True, exist_ok=True)

        self._layout = StoreLayout(
            root=resolved_root,
            objects=self._checked_directory(objects, resolved_root),
            quarantine=self._checked_directory(quarantine, resolved_root),
        )

    @property
    def layout(self) -> StoreLayout:
        return self._layout

    def put(
        self,
        data: bytes | bytearray | memoryview,
        *,
        expected_id: str | None = None,
    ) -> str:
        return self._put(data, expected_id=expected_id, quarantined=False)

    def get(self, content_id: str) -> bytes:
        return self._get(content_id, quarantined=False)

    def contains(self, content_id: str) -> bool:
        return self._contains(content_id, quarantined=False)

    def put_quarantined(
        self,
        data: bytes | bytearray | memoryview,
        *,
        expected_id: str | None = None,
    ) -> str:
        return self._put(data, expected_id=expected_id, quarantined=True)

    def get_quarantined(self, content_id: str) -> bytes:
        return self._get(content_id, quarantined=True)

    def contains_quarantined(self, content_id: str) -> bool:
        return self._contains(content_id, quarantined=True)

    def put_bytes(self, payload: bytes) -> str:
        return self.put(payload)

    def get_bytes(self, digest: str) -> bytes:
        return self.get(digest)

    def quarantine_bytes(self, payload: bytes, *, reason: str) -> str:
        # The immutable reason/provenance record belongs in the ledger; this
        # layer enforces only that callers do not silently omit it.
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("quarantine reason must be a non-empty string")
        return self.put_quarantined(payload)

    def _namespace(self, quarantined: bool) -> Path:
        return self._layout.quarantine if quarantined else self._layout.objects

    def _blob_path(self, content_id: str, *, quarantined: bool) -> Path:
        canonical_id = validate_content_id(content_id)
        digest = canonical_id.removeprefix("sha256:")
        namespace = self._namespace(quarantined)
        candidate = namespace / digest[:2] / digest[2:]
        self._assert_contained(candidate, namespace)
        return candidate

    def _put(
        self,
        data: bytes | bytearray | memoryview,
        *,
        expected_id: str | None,
        quarantined: bool,
    ) -> str:
        exact = _coerce_bytes(data)
        actual_id = content_id_for_bytes(exact)
        if expected_id is not None:
            validated_expected = validate_content_id(expected_id)
            if validated_expected != actual_id:
                raise BlobIntegrityError(
                    f"expected {validated_expected}, but bytes hash to {actual_id}"
                )

        destination = self._blob_path(actual_id, quarantined=quarantined)
        namespace = self._namespace(quarantined)
        parent = destination.parent
        self._assert_contained(parent, namespace)
        parent.mkdir(parents=True, exist_ok=True)
        self._assert_contained(parent, namespace, require_exists=True)

        if destination.exists() or destination.is_symlink():
            self._verify_existing(destination, actual_id, exact, namespace)
            return actual_id

        descriptor, temporary_name = tempfile.mkstemp(prefix=".pending-", dir=parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(exact)
                stream.flush()
                os.fsync(stream.fileno())

            try:
                os.link(temporary, destination)
            except FileExistsError:
                # A concurrent writer won publication.  It is idempotent only
                # if the winner installed exactly the same bytes.
                self._verify_existing(destination, actual_id, exact, namespace)
            else:
                self._fsync_directory(parent)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

        # Re-read after publication.  Besides checking durability assumptions,
        # this ensures all successful puts have the same validation semantics as
        # gets and idempotent puts.
        self._verify_existing(destination, actual_id, exact, namespace)
        return actual_id

    def _get(self, content_id: str, *, quarantined: bool) -> bytes:
        canonical_id = validate_content_id(content_id)
        path = self._blob_path(canonical_id, quarantined=quarantined)
        namespace = self._namespace(quarantined)
        return self._read_validated(path, canonical_id, namespace)

    def _contains(self, content_id: str, *, quarantined: bool) -> bool:
        path = self._blob_path(content_id, quarantined=quarantined)
        if path.is_symlink():
            return True
        return path.exists()

    def _verify_existing(
        self,
        path: Path,
        expected_id: str,
        expected_bytes: bytes,
        namespace: Path,
    ) -> None:
        existing = self._read_validated(path, expected_id, namespace)
        if existing != expected_bytes:
            # This is theoretically a SHA-256 collision.  More commonly it
            # indicates out-of-band corruption between validation steps.
            raise BlobConflictError(f"different bytes already exist for {expected_id}")

    def _read_validated(self, path: Path, expected_id: str, namespace: Path) -> bytes:
        self._assert_contained(path, namespace)
        try:
            metadata = path.lstat()
        except FileNotFoundError as exc:
            raise BlobNotFound(expected_id) from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise BlobIntegrityError(f"refusing symlink for {expected_id}")
        if not stat.S_ISREG(metadata.st_mode):
            raise BlobIntegrityError(f"blob path is not a regular file: {expected_id}")

        self._assert_contained(path, namespace, require_exists=True)
        try:
            data = path.read_bytes()
        except FileNotFoundError as exc:
            raise BlobNotFound(expected_id) from exc
        actual_id = content_id_for_bytes(data)
        if actual_id != expected_id:
            raise BlobIntegrityError(
                f"stored bytes for {expected_id} hash to {actual_id}"
            )
        return data

    @staticmethod
    def _checked_directory(path: Path, root: Path) -> Path:
        resolved = path.resolve(strict=True)
        FilesystemContentAddressedStore._assert_contained(resolved, root)
        if not resolved.is_dir():
            raise StorageError(f"store namespace is not a directory: {resolved}")
        return resolved

    @staticmethod
    def _assert_contained(
        path: Path,
        namespace: Path,
        *,
        require_exists: bool = False,
    ) -> None:
        try:
            resolved = path.resolve(strict=require_exists)
            resolved.relative_to(namespace.resolve(strict=True))
        except (FileNotFoundError, RuntimeError, ValueError) as exc:
            raise StorageError(f"blob path escapes its namespace: {path}") from exc

    @staticmethod
    def _fsync_directory(directory: Path) -> None:
        flags = os.O_RDONLY
        if hasattr(os, "O_DIRECTORY"):
            flags |= os.O_DIRECTORY
        descriptor = os.open(directory, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


# Short aliases are useful at call sites while retaining descriptive class names
# in generated documentation.
BlobStore = ContentAddressedStore
FilesystemStore = FilesystemContentAddressedStore
FilesystemStorage = FilesystemContentAddressedStore


__all__ = [
    "BlobConflictError",
    "BlobIntegrityError",
    "BlobNotFound",
    "BlobStore",
    "ContentAddressedStore",
    "FilesystemContentAddressedStore",
    "FilesystemStore",
    "FilesystemStorage",
    "InvalidContentId",
    "STORAGE_INTERFACE_VERSION",
    "STORAGE_PROTOCOL_VERSION",
    "StorageError",
    "StoreLayout",
    "content_id_for_bytes",
    "validate_content_id",
]
