"""Immutable, content-addressed blob storage.

The store deliberately hashes the exact byte string supplied by the caller.  It
does not attempt to canonicalize JSON (or any other format); canonicalization is
the responsibility of the layer producing the bytes.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import tempfile
from typing import ClassVar, Protocol, runtime_checkable

from .canonical import (
    DigestValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import ConflictError, DigestError, IntegrityError, ProofGraphError


STORAGE_PROTOCOL_VERSION = 1
STORAGE_INTERFACE_VERSION = "1"
S3_CONTENT_ADDRESSED_STORE_PROFILE = (
    "proofgraph.storage.s3-content-addressed-store/1"
)
DEFAULT_S3_MAX_OBJECT_BYTES = 1024 * 1024 * 1024
MAX_S3_OBJECT_BYTES = 5 * 1024 * 1024 * 1024
DEFAULT_S3_ORDINARY_PREFIX = "v1/objects/sha256"
DEFAULT_S3_QUARANTINE_PREFIX = "v1/quarantine/sha256"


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


@runtime_checkable
class S3ObjectClient(Protocol):
    """Dependency-free, boto-style client seam used by the S3 store.

    ``boto3`` clients and small S3-compatible adapters satisfy this protocol
    without the core package importing either an SDK or credential provider.
    """

    def put_object(self, **kwargs: object) -> object:
        ...

    def get_object(self, **kwargs: object) -> Mapping[str, object]:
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


class S3ContentAddressedStore:
    """Immutable content storage over a boto-style S3 object client.

    The caller injects the client, so ProofGraph neither imports an object
    storage SDK nor participates in credential discovery.  Publication uses
    ``IfNoneMatch="*"`` and every successful write is read back.  A
    precondition failure is idempotent only when the existing object can be
    read, bounded, hashed, and compared byte-for-byte.

    ``service_identity_digest`` must identify public deployment configuration
    (for example provider, endpoint CA, and region), never credentials.  The
    derived backend identity additionally commits to the bucket, namespaces,
    protocol versions, and read bound while retaining neither endpoint text
    nor secrets from the injected client.
    """

    protocol_version: ClassVar[int] = STORAGE_PROTOCOL_VERSION
    interface_version: ClassVar[str] = STORAGE_INTERFACE_VERSION
    profile: ClassVar[str] = S3_CONTENT_ADDRESSED_STORE_PROFILE

    def __init__(
        self,
        object_client: S3ObjectClient,
        *,
        bucket: str,
        service_identity_digest: str,
        ordinary_prefix: str = DEFAULT_S3_ORDINARY_PREFIX,
        quarantine_prefix: str = DEFAULT_S3_QUARANTINE_PREFIX,
        max_object_bytes: int = DEFAULT_S3_MAX_OBJECT_BYTES,
        is_not_found: Callable[[Exception], bool] | None = None,
        is_precondition_failed: Callable[[Exception], bool] | None = None,
    ) -> None:
        if not callable(getattr(object_client, "put_object", None)) or not callable(
            getattr(object_client, "get_object", None)
        ):
            raise TypeError("object_client must expose put_object() and get_object()")
        self._bucket = self._validate_bucket(bucket)
        self._ordinary_prefix = self._validate_prefix(
            ordinary_prefix,
            field="ordinary_prefix",
        )
        self._quarantine_prefix = self._validate_prefix(
            quarantine_prefix,
            field="quarantine_prefix",
        )
        self._require_separate_namespaces(
            self._ordinary_prefix,
            self._quarantine_prefix,
        )
        try:
            self._service_identity_digest = validate_digest(service_identity_digest)
        except (DigestValidationError, TypeError) as exc:
            raise ValueError(
                "service_identity_digest must be a canonical SHA-256 digest"
            ) from exc
        if (
            type(max_object_bytes) is not int
            or not 1 <= max_object_bytes <= MAX_S3_OBJECT_BYTES
        ):
            raise ValueError(
                "max_object_bytes must be an integer between 1 and the S3 object limit"
            )
        if is_not_found is not None and not callable(is_not_found):
            raise TypeError("is_not_found must be callable")
        if is_precondition_failed is not None and not callable(
            is_precondition_failed
        ):
            raise TypeError("is_precondition_failed must be callable")

        self._client = object_client
        self._max_object_bytes = max_object_bytes
        self._is_not_found = is_not_found
        self._is_precondition_failed = is_precondition_failed
        self._backend_identity_digest = sha256_digest(
            canonical_json_bytes(self.backend_identity_fields)
        )

    @property
    def bucket(self) -> str:
        return self._bucket

    @property
    def ordinary_prefix(self) -> str:
        return self._ordinary_prefix

    @property
    def quarantine_prefix(self) -> str:
        return self._quarantine_prefix

    @property
    def max_object_bytes(self) -> int:
        return self._max_object_bytes

    @property
    def service_identity_digest(self) -> str:
        return self._service_identity_digest

    @property
    def backend_identity_fields(self) -> dict[str, object]:
        """Return the canonical, credential-free backend identity material."""

        return {
            "bucket": self._bucket,
            "interface_version": self.interface_version,
            "max_object_bytes": self._max_object_bytes,
            "ordinary_prefix": self._ordinary_prefix,
            "profile": self.profile,
            "protocol_version": self.protocol_version,
            "quarantine_prefix": self._quarantine_prefix,
            "schema_version": 1,
            "service_identity_digest": self._service_identity_digest,
        }

    @property
    def backend_identity_digest(self) -> str:
        return self._backend_identity_digest

    @property
    def object_service_identity_digest(self) -> str:
        """Compatibility spelling used by distributed topology records."""

        return self._backend_identity_digest

    def key_for(self, content_id: str, *, quarantined: bool = False) -> str:
        """Return the deterministic S3 key for one validated content ID."""

        canonical_id = validate_content_id(content_id)
        digest = canonical_id.removeprefix("sha256:")
        prefix = (
            self._quarantine_prefix if quarantined else self._ordinary_prefix
        )
        return f"{prefix}/{digest[:2]}/{digest[2:]}"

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
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("quarantine reason must be a non-empty string")
        return self.put_quarantined(payload)

    def _put(
        self,
        data: bytes | bytearray | memoryview,
        *,
        expected_id: str | None,
        quarantined: bool,
    ) -> str:
        exact = _coerce_bytes(data)
        if len(exact) > self._max_object_bytes:
            raise StorageError(
                f"blob exceeds configured maximum of {self._max_object_bytes} bytes"
            )
        actual_id = content_id_for_bytes(exact)
        if expected_id is not None:
            validated_expected = validate_content_id(expected_id)
            if validated_expected != actual_id:
                raise BlobIntegrityError(
                    f"expected {validated_expected}, but bytes hash to {actual_id}"
                )

        key = self.key_for(actual_id, quarantined=quarantined)
        namespace = "quarantine" if quarantined else "ordinary"
        try:
            self._client.put_object(
                Bucket=self._bucket,
                Key=key,
                Body=exact,
                ContentLength=len(exact),
                ContentType="application/octet-stream",
                IfNoneMatch="*",
                Metadata={
                    "proofgraph-content-id": actual_id,
                    "proofgraph-namespace": namespace,
                    "proofgraph-storage-protocol": str(self.protocol_version),
                },
            )
        except Exception as exc:
            if not self._matches_precondition_failed(exc):
                raise StorageError(
                    f"conditional object publication failed for {actual_id}"
                ) from exc
            try:
                self._verify_existing(
                    actual_id,
                    exact,
                    quarantined=quarantined,
                )
            except BlobNotFound as missing:
                raise BlobConflictError(
                    f"conditional publication conflicted but no object could be "
                    f"validated for {actual_id}"
                ) from missing
            return actual_id

        try:
            self._verify_existing(
                actual_id,
                exact,
                quarantined=quarantined,
            )
        except BlobNotFound as exc:
            raise StorageError(
                f"published object is not readable for {actual_id}"
            ) from exc
        return actual_id

    def _get(self, content_id: str, *, quarantined: bool) -> bytes:
        canonical_id = validate_content_id(content_id)
        key = self.key_for(canonical_id, quarantined=quarantined)
        try:
            response = self._client.get_object(Bucket=self._bucket, Key=key)
        except Exception as exc:
            if self._matches_not_found(exc):
                raise BlobNotFound(canonical_id) from exc
            raise StorageError(f"object read failed for {canonical_id}") from exc
        data = self._validated_response_bytes(response, canonical_id)
        actual_id = content_id_for_bytes(data)
        if actual_id != canonical_id:
            raise BlobIntegrityError(
                f"stored bytes for {canonical_id} hash to {actual_id}"
            )
        return data

    def _contains(self, content_id: str, *, quarantined: bool) -> bool:
        try:
            self._get(content_id, quarantined=quarantined)
        except BlobNotFound:
            return False
        return True

    def _verify_existing(
        self,
        content_id: str,
        expected_bytes: bytes,
        *,
        quarantined: bool,
    ) -> None:
        existing = self._get(content_id, quarantined=quarantined)
        if existing != expected_bytes:
            raise BlobConflictError(f"different bytes already exist for {content_id}")

    def _validated_response_bytes(
        self,
        response: object,
        expected_id: str,
    ) -> bytes:
        if not isinstance(response, Mapping):
            raise BlobIntegrityError(
                f"object response has the wrong shape for {expected_id}"
            )
        missing = object()
        body = response.get("Body", missing)
        if body is missing:
            raise BlobIntegrityError(f"object response has no body for {expected_id}")
        try:
            declared_length = response.get("ContentLength")
            if type(declared_length) is not int or declared_length < 0:
                raise BlobIntegrityError(
                    f"object response has no exact length for {expected_id}"
                )
            if declared_length > self._max_object_bytes:
                raise BlobIntegrityError(
                    f"object exceeds configured read bound for {expected_id}"
                )
            data = self._read_bounded_body(body, declared_length, expected_id)
            if len(data) != declared_length:
                raise BlobIntegrityError(
                    f"object length differs from declared length for {expected_id}"
                )
            return data
        finally:
            close = getattr(body, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    # Closing cannot make unvalidated bytes trustworthy, and a
                    # close error must not replace the primary validation error.
                    pass

    @staticmethod
    def _read_bounded_body(
        body: object,
        declared_length: int,
        expected_id: str,
    ) -> bytes:
        if isinstance(body, (bytes, bytearray, memoryview)):
            return _coerce_bytes(body)
        read = getattr(body, "read", None)
        if not callable(read):
            raise BlobIntegrityError(
                f"object response body is not readable for {expected_id}"
            )

        chunks: list[bytes] = []
        total = 0
        try:
            while total <= declared_length:
                allowance = declared_length + 1 - total
                chunk = read(allowance)
                if not isinstance(chunk, (bytes, bytearray, memoryview)):
                    raise BlobIntegrityError(
                        f"object response body returned non-bytes for {expected_id}"
                    )
                exact_chunk = _coerce_bytes(chunk)
                if len(exact_chunk) > allowance:
                    raise BlobIntegrityError(
                        f"object response body exceeded its read bound for {expected_id}"
                    )
                if not exact_chunk:
                    break
                chunks.append(exact_chunk)
                total += len(exact_chunk)
                if total > declared_length:
                    break
        except BlobIntegrityError:
            raise
        except Exception as exc:
            raise StorageError(f"object body read failed for {expected_id}") from exc
        return b"".join(chunks)

    def _matches_not_found(self, exc: Exception) -> bool:
        if self._is_not_found is not None:
            try:
                if self._is_not_found(exc):
                    return True
            except Exception:
                return False
        code, status = self._client_error_details(exc)
        return code in {"404", "NoSuchKey", "NotFound"} or status == 404

    def _matches_precondition_failed(self, exc: Exception) -> bool:
        if self._is_precondition_failed is not None:
            try:
                if self._is_precondition_failed(exc):
                    return True
            except Exception:
                return False
        code, status = self._client_error_details(exc)
        return code in {
            "409",
            "412",
            "ConditionalRequestConflict",
            "PreconditionFailed",
        } or status in {409, 412}

    @staticmethod
    def _client_error_details(exc: Exception) -> tuple[str | None, int | None]:
        code: str | None = None
        status: int | None = None
        response = getattr(exc, "response", None)
        if isinstance(response, Mapping):
            error = response.get("Error")
            if isinstance(error, Mapping):
                raw_code = error.get("Code")
                if isinstance(raw_code, (str, int)) and not isinstance(raw_code, bool):
                    code = str(raw_code)
            metadata = response.get("ResponseMetadata")
            if isinstance(metadata, Mapping):
                raw_status = metadata.get("HTTPStatusCode")
                if type(raw_status) is int:
                    status = raw_status
        if status is None:
            for attribute in ("status_code", "status"):
                raw_status = getattr(exc, attribute, None)
                if type(raw_status) is int:
                    status = raw_status
                    break
        return code, status

    @staticmethod
    def _validate_bucket(value: str) -> str:
        if (
            not isinstance(value, str)
            or not value
            or value.strip() != value
            or len(value.encode("utf-8")) > 1024
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            raise ValueError("bucket must be a non-empty, bounded S3 bucket identifier")
        return value

    @staticmethod
    def _validate_prefix(value: str, *, field: str) -> str:
        if (
            not isinstance(value, str)
            or not value
            or value.strip() != value
            or value.startswith("/")
            or value.endswith("/")
            or "\\" in value
            or len(value.encode("utf-8")) > 900
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            raise ValueError(f"{field} is not a canonical S3 key prefix")
        segments = value.split("/")
        if any(segment in {"", ".", ".."} for segment in segments):
            raise ValueError(f"{field} is not a canonical S3 key prefix")
        return value

    @staticmethod
    def _require_separate_namespaces(ordinary: str, quarantine: str) -> None:
        if (
            ordinary == quarantine
            or ordinary.startswith(f"{quarantine}/")
            or quarantine.startswith(f"{ordinary}/")
        ):
            raise ValueError(
                "ordinary and quarantine prefixes must be disjoint namespaces"
            )


# Short aliases are useful at call sites while retaining descriptive class names
# in generated documentation.
BlobStore = ContentAddressedStore
FilesystemStore = FilesystemContentAddressedStore
FilesystemStorage = FilesystemContentAddressedStore
S3Store = S3ContentAddressedStore
S3Storage = S3ContentAddressedStore


__all__ = [
    "BlobConflictError",
    "BlobIntegrityError",
    "BlobNotFound",
    "BlobStore",
    "ContentAddressedStore",
    "DEFAULT_S3_MAX_OBJECT_BYTES",
    "DEFAULT_S3_ORDINARY_PREFIX",
    "DEFAULT_S3_QUARANTINE_PREFIX",
    "FilesystemContentAddressedStore",
    "FilesystemStore",
    "FilesystemStorage",
    "InvalidContentId",
    "MAX_S3_OBJECT_BYTES",
    "S3_CONTENT_ADDRESSED_STORE_PROFILE",
    "S3ContentAddressedStore",
    "S3ObjectClient",
    "S3Storage",
    "S3Store",
    "STORAGE_INTERFACE_VERSION",
    "STORAGE_PROTOCOL_VERSION",
    "StorageError",
    "StoreLayout",
    "content_id_for_bytes",
    "validate_content_id",
]
