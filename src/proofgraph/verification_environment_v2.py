"""Exact deployment and critical-toolchain identities for V2 verifiers.

The two identities in this module deliberately answer different questions.
``toolchain_manifest_digest`` is path-independent: it commits to each unique
critical role's exact bytes, size, and executable semantics.  The enclosing
``environment_manifest_digest`` is deployment-specific and additionally
commits to Linux, architecture, kernel, executor/runtime identities, absolute
paths, and exact filesystem metadata.

The capability name ``toolchain.critical-closure-exact`` means that every file
*listed by this manifest* is re-read in full and matches exactly.  This module
cannot prove that the inventory is complete.  Completeness of the declared
critical closure remains a qualification-suite and independent-review claim;
an omitted dependency is not made safe merely by producing a valid manifest.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import ClassVar, Final

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import StrictModel


CRITICAL_TOOLCHAIN_FILE_V2_RECORD_TYPE = (
    "proofgraph.critical-toolchain-file/2"
)
CRITICAL_TOOLCHAIN_CONTENT_V2_PROFILE = (
    "proofgraph.critical-toolchain-content/2"
)
VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE = (
    "proofgraph.verification-environment/2"
)
CRITICAL_CLOSURE_EXACT_CAPABILITY = "toolchain.critical-closure-exact"

MAX_CRITICAL_FILES: Final = 4096
MAX_CRITICAL_FILE_BYTES: Final = 1024 * 1024 * 1024
MAX_AGGREGATE_CRITICAL_BYTES: Final = 8 * 1024 * 1024 * 1024
_READ_CHUNK_BYTES: Final = 1024 * 1024
_ROLE_RE = re.compile(r"\A[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*\Z")
_IDENTITY_RE = re.compile(r"\A[a-z0-9][a-z0-9._+/-]{0,255}\Z")
_SUPPORTED_ARCHITECTURES = frozenset({"aarch64", "x86_64"})


class VerificationEnvironmentV2Error(IntegrityError):
    """An exact verifier deployment environment cannot be established."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_identity_text(value: object, *, field: str) -> None:
    if type(value) is not str or _IDENTITY_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a bounded canonical identity")


def _require_absolute_path(value: object, *, field: str) -> None:
    if (
        type(value) is not str
        or not value
        or value == "/"
        or "\x00" in value
        or "\n" in value
        or "\r" in value
        or not value.startswith("/")
    ):
        raise _schema_error(field, "must be a canonical absolute POSIX path")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must be valid UTF-8") from exc
    candidate = PurePosixPath(value)
    if (
        len(encoded) > 64 * 1024
        or not candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in ("", ".", "..") for part in candidate.parts[1:])
    ):
        raise _schema_error(field, "must be a canonical absolute POSIX path")


@dataclass(frozen=True, slots=True, kw_only=True)
class CriticalToolchainFileV2(StrictModel):
    """Exact bytes and deployment metadata for one critical regular file."""

    schema_version: int = SCHEMA_VERSION
    record_type: str = CRITICAL_TOOLCHAIN_FILE_V2_RECORD_TYPE
    role: str
    absolute_path: str
    content_digest: str
    size_bytes: int
    mode: int
    owner_uid: int
    owner_gid: int
    device: int
    inode: int
    link_count: int
    mtime_ns: int
    ctime_ns: int
    executable: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != CRITICAL_TOOLCHAIN_FILE_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                f"must be exactly {CRITICAL_TOOLCHAIN_FILE_V2_RECORD_TYPE!r}",
            )
        if type(self.role) is not str or _ROLE_RE.fullmatch(self.role) is None:
            raise _schema_error(f"{name}.role", "must be a canonical unique role")
        _require_absolute_path(self.absolute_path, field=f"{name}.absolute_path")
        _require_digest(self.content_digest, field=f"{name}.content_digest")
        for field in (
            "size_bytes",
            "mode",
            "owner_uid",
            "owner_gid",
            "device",
            "inode",
            "link_count",
            "mtime_ns",
            "ctime_ns",
        ):
            value = getattr(self, field)
            if type(value) is not int or value < 0:
                raise _schema_error(f"{name}.{field}", "must be a nonnegative integer")
        if self.size_bytes > MAX_CRITICAL_FILE_BYTES:
            raise _schema_error(f"{name}.size_bytes", "exceeds the hard byte cap")
        if self.mode > 0o7777:
            raise _schema_error(f"{name}.mode", "is outside the POSIX permission range")
        if self.mode & 0o022:
            raise _schema_error(f"{name}.mode", "must not be group/world writable")
        if self.inode == 0:
            raise _schema_error(f"{name}.inode", "must be nonzero")
        if self.link_count != 1:
            raise _schema_error(f"{name}.link_count", "must be exactly one")
        if type(self.executable) is not bool:
            raise _schema_error(f"{name}.executable", "must be an exact boolean")
        if self.executable != bool(self.mode & 0o111):
            raise _schema_error(
                f"{name}.executable", "must agree with the captured permission mode"
            )

    def content_identity_object(self) -> dict[str, object]:
        """Return the path/host-independent identity used by profile policy."""

        return {
            "role": self.role,
            "content_digest": self.content_digest,
            "size_bytes": self.size_bytes,
            "executable": self.executable,
        }


def critical_toolchain_manifest_digest(
    critical_files: tuple[CriticalToolchainFileV2, ...],
) -> str:
    """Digest the exact critical contents without deployment paths/metadata."""

    if type(critical_files) is not tuple or not critical_files:
        raise VerificationEnvironmentV2Error(
            "critical toolchain inventory must be a nonempty exact tuple"
        )
    if any(type(item) is not CriticalToolchainFileV2 for item in critical_files):
        raise VerificationEnvironmentV2Error(
            "critical toolchain inventory contains an inexact file record"
        )
    ordered = tuple(sorted(critical_files, key=lambda item: item.role))
    if critical_files != ordered:
        raise VerificationEnvironmentV2Error(
            "critical toolchain inventory must be sorted by role"
        )
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": CRITICAL_TOOLCHAIN_CONTENT_V2_PROFILE,
                "critical_files": [
                    item.content_identity_object() for item in critical_files
                ],
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationEnvironmentManifestV2(StrictModel):
    """Deployment-specific exact environment with a portable content identity."""

    IDENTITY_FIELD: ClassVar[str] = "environment_manifest_digest"

    schema_version: int = SCHEMA_VERSION
    environment_manifest_digest: str = ""
    record_type: str = VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE
    operating_system: str
    architecture: str
    kernel_release: str
    isolation_backend: str
    executor_interface_digest: str
    executor_implementation_digest: str
    executor_configuration_digest: str
    coordinator_runtime_implementation_digest: str
    toolchain_manifest_digest: str
    critical_files: tuple[CriticalToolchainFileV2, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                f"must be exactly {VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE!r}",
            )
        _require_digest(
            self.environment_manifest_digest,
            field=f"{name}.environment_manifest_digest",
            draft=True,
        )
        if self.operating_system != "linux":
            raise _schema_error(f"{name}.operating_system", "must be exactly 'linux'")
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error(
                f"{name}.architecture", "must be exactly 'x86_64' or 'aarch64'"
            )
        _require_identity_text(self.kernel_release, field=f"{name}.kernel_release")
        _require_identity_text(self.isolation_backend, field=f"{name}.isolation_backend")
        for field in (
            "executor_interface_digest",
            "executor_implementation_digest",
            "executor_configuration_digest",
            "coordinator_runtime_implementation_digest",
            "toolchain_manifest_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        if type(self.critical_files) is not tuple or not self.critical_files:
            raise _schema_error(f"{name}.critical_files", "must be a nonempty tuple")
        if len(self.critical_files) > MAX_CRITICAL_FILES:
            raise _schema_error(f"{name}.critical_files", "exceeds the entry cap")
        if any(type(item) is not CriticalToolchainFileV2 for item in self.critical_files):
            raise _schema_error(f"{name}.critical_files", "contains an inexact record")
        expected_order = tuple(
            sorted(self.critical_files, key=lambda item: (item.role, item.absolute_path))
        )
        if self.critical_files != expected_order:
            raise _schema_error(
                f"{name}.critical_files", "must be sorted by role and absolute path"
            )
        roles = tuple(item.role for item in self.critical_files)
        paths = tuple(item.absolute_path for item in self.critical_files)
        inodes = tuple((item.device, item.inode) for item in self.critical_files)
        if len(set(roles)) != len(roles):
            raise _schema_error(f"{name}.critical_files", "contains a duplicate role")
        if len(set(paths)) != len(paths):
            raise _schema_error(f"{name}.critical_files", "contains a duplicate path")
        if len(set(inodes)) != len(inodes):
            raise _schema_error(f"{name}.critical_files", "contains a duplicate inode")
        if sum(item.size_bytes for item in self.critical_files) > (
            MAX_AGGREGATE_CRITICAL_BYTES
        ):
            raise _schema_error(
                f"{name}.critical_files", "exceeds the aggregate byte cap"
            )
        expected_toolchain = critical_toolchain_manifest_digest(self.critical_files)
        if self.toolchain_manifest_digest != expected_toolchain:
            raise _schema_error(
                f"{name}.toolchain_manifest_digest",
                "does not match the path-independent critical contents",
            )


def _native_linux_identity() -> tuple[str, str, str]:
    """Return an exact native Linux identity or fail closed."""

    if sys.platform != "linux" or os.name != "posix":
        raise VerificationEnvironmentV2Error(
            "verification environment capture requires a native Linux process"
        )
    try:
        identity = os.uname()
    except OSError as exc:
        raise VerificationEnvironmentV2Error(
            "native Linux identity is unavailable"
        ) from exc
    if identity.sysname != "Linux" or identity.machine not in _SUPPORTED_ARCHITECTURES:
        raise VerificationEnvironmentV2Error(
            "verification environment requires native Linux x86_64 or aarch64"
        )
    _require_identity_text(identity.release, field="native kernel release")
    return "linux", identity.machine, identity.release


def _path_from_exact_absolute(raw: object) -> Path:
    if type(raw) is not type(Path()):
        raise VerificationEnvironmentV2Error(
            "critical file path must be an exact pathlib.Path"
        )
    path = raw
    _require_absolute_path(path.as_posix(), field="critical file path")
    return path


def _require_no_symlink_components(path: Path) -> os.stat_result:
    """lstat every component; callers must still open the leaf with O_NOFOLLOW."""

    components = path.parts
    cursor = Path(components[0])
    for component in components[1:]:
        cursor = cursor / component
        try:
            metadata = cursor.lstat()
        except OSError as exc:
            raise VerificationEnvironmentV2Error(
                f"critical path is unavailable: {path}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise VerificationEnvironmentV2Error(
                f"critical path contains a symbolic link: {path}"
            )
    return metadata


def _metadata_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _capture_critical_file(role: str, path: Path) -> CriticalToolchainFileV2:
    if type(role) is not str or _ROLE_RE.fullmatch(role) is None:
        raise VerificationEnvironmentV2Error("critical file role is not canonical")
    selected = _path_from_exact_absolute(path)
    before_path = _require_no_symlink_components(selected)
    if not stat.S_ISREG(before_path.st_mode):
        raise VerificationEnvironmentV2Error("critical path is not a regular file")
    if before_path.st_mode & 0o022:
        raise VerificationEnvironmentV2Error(
            "critical file must not be group/world writable"
        )
    if before_path.st_nlink != 1:
        raise VerificationEnvironmentV2Error(
            "critical file must have exactly one hard link"
        )
    if before_path.st_size > MAX_CRITICAL_FILE_BYTES:
        raise VerificationEnvironmentV2Error("critical file exceeds the byte cap")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(selected, flags)
    except OSError as exc:
        raise VerificationEnvironmentV2Error(
            f"cannot safely open critical file: {selected}"
        ) from exc
    try:
        before_descriptor = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before_descriptor.st_mode)
            or _metadata_identity(before_descriptor) != _metadata_identity(before_path)
        ):
            raise VerificationEnvironmentV2Error(
                "critical file identity changed while opening"
            )
        hasher = hashlib.sha256()
        remaining = before_descriptor.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise VerificationEnvironmentV2Error(
                    "critical file was truncated while hashing"
                )
            hasher.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerificationEnvironmentV2Error(
                "critical file grew while hashing"
            )
        after_descriptor = os.fstat(descriptor)
        if _metadata_identity(after_descriptor) != _metadata_identity(before_descriptor):
            raise VerificationEnvironmentV2Error(
                "critical file metadata changed while hashing"
            )
    finally:
        os.close(descriptor)

    after_path = _require_no_symlink_components(selected)
    if _metadata_identity(after_path) != _metadata_identity(before_descriptor):
        raise VerificationEnvironmentV2Error(
            "critical file path identity changed while hashing"
        )
    return CriticalToolchainFileV2(
        role=role,
        absolute_path=selected.as_posix(),
        content_digest=f"sha256:{hasher.hexdigest()}",
        size_bytes=before_descriptor.st_size,
        mode=stat.S_IMODE(before_descriptor.st_mode),
        owner_uid=before_descriptor.st_uid,
        owner_gid=before_descriptor.st_gid,
        device=before_descriptor.st_dev,
        inode=before_descriptor.st_ino,
        link_count=before_descriptor.st_nlink,
        mtime_ns=before_descriptor.st_mtime_ns,
        ctime_ns=before_descriptor.st_ctime_ns,
        executable=bool(before_descriptor.st_mode & 0o111),
    )


def capture_verification_environment_v2(
    *,
    critical_files: tuple[tuple[str, Path], ...],
    isolation_backend: str,
    executor_interface_digest: str,
    executor_implementation_digest: str,
    executor_configuration_digest: str,
    coordinator_runtime_implementation_digest: str,
) -> VerificationEnvironmentManifestV2:
    """Capture one native Linux deployment and hash every declared file."""

    if type(critical_files) is not tuple or not critical_files:
        raise VerificationEnvironmentV2Error(
            "critical_files must be a nonempty exact tuple"
        )
    if len(critical_files) > MAX_CRITICAL_FILES:
        raise VerificationEnvironmentV2Error("critical_files exceeds the entry cap")
    for label, value in (
        ("executor_interface_digest", executor_interface_digest),
        ("executor_implementation_digest", executor_implementation_digest),
        ("executor_configuration_digest", executor_configuration_digest),
        (
            "coordinator_runtime_implementation_digest",
            coordinator_runtime_implementation_digest,
        ),
    ):
        try:
            validate_digest(value)
        except (TypeError, ValueError) as exc:
            raise VerificationEnvironmentV2Error(
                f"{label} must be a canonical SHA-256 digest"
            ) from exc
    try:
        _require_identity_text(isolation_backend, field="isolation_backend")
    except SchemaValidationError as exc:
        raise VerificationEnvironmentV2Error(str(exc)) from exc
    # Reject a non-native/wrong-platform caller before touching any declared
    # toolchain path.
    operating_system, architecture, kernel_release = _native_linux_identity()

    captured: list[CriticalToolchainFileV2] = []
    for index, source in enumerate(critical_files):
        if type(source) is not tuple or len(source) != 2:
            raise VerificationEnvironmentV2Error(
                f"critical_files[{index}] must be an exact (role, Path) tuple"
            )
        role, path = source
        captured.append(_capture_critical_file(role, path))
    captured.sort(key=lambda item: (item.role, item.absolute_path))
    inventory = tuple(captured)
    if sum(item.size_bytes for item in inventory) > MAX_AGGREGATE_CRITICAL_BYTES:
        raise VerificationEnvironmentV2Error(
            "critical file inventory exceeds the aggregate byte cap"
        )
    toolchain_digest = critical_toolchain_manifest_digest(inventory)
    return VerificationEnvironmentManifestV2(
        operating_system=operating_system,
        architecture=architecture,
        kernel_release=kernel_release,
        isolation_backend=isolation_backend,
        executor_interface_digest=executor_interface_digest,
        executor_implementation_digest=executor_implementation_digest,
        executor_configuration_digest=executor_configuration_digest,
        coordinator_runtime_implementation_digest=(
            coordinator_runtime_implementation_digest
        ),
        toolchain_manifest_digest=toolchain_digest,
        critical_files=inventory,
    ).with_digest()


def require_current_verification_environment_v2(
    manifest: object,
) -> VerificationEnvironmentManifestV2:
    """Re-read the full declared closure and require exact current identity."""

    if type(manifest) is not VerificationEnvironmentManifestV2:
        raise VerificationEnvironmentV2Error(
            "environment manifest must be an exact VerificationEnvironmentManifestV2"
        )
    try:
        manifest.require_valid_digest()
    except (TypeError, ValueError) as exc:
        raise VerificationEnvironmentV2Error(
            "environment manifest digest does not match its content"
        ) from exc
    current_platform = _native_linux_identity()
    declared_platform = (
        manifest.operating_system,
        manifest.architecture,
        manifest.kernel_release,
    )
    if current_platform != declared_platform:
        raise VerificationEnvironmentV2Error(
            "native Linux OS, architecture, or kernel differs from the manifest"
        )
    observed = tuple(
        _capture_critical_file(item.role, Path(item.absolute_path))
        for item in manifest.critical_files
    )
    if observed != manifest.critical_files:
        raise VerificationEnvironmentV2Error(
            "critical toolchain bytes or deployment metadata drifted"
        )
    if critical_toolchain_manifest_digest(observed) != (
        manifest.toolchain_manifest_digest
    ):
        raise VerificationEnvironmentV2Error(
            "critical toolchain content identity drifted"
        )
    return manifest


__all__ = [
    "CRITICAL_CLOSURE_EXACT_CAPABILITY",
    "CRITICAL_TOOLCHAIN_CONTENT_V2_PROFILE",
    "CRITICAL_TOOLCHAIN_FILE_V2_RECORD_TYPE",
    "CriticalToolchainFileV2",
    "MAX_AGGREGATE_CRITICAL_BYTES",
    "MAX_CRITICAL_FILE_BYTES",
    "MAX_CRITICAL_FILES",
    "VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE",
    "VerificationEnvironmentManifestV2",
    "VerificationEnvironmentV2Error",
    "capture_verification_environment_v2",
    "critical_toolchain_manifest_digest",
    "require_current_verification_environment_v2",
]
