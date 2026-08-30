"""Exact deployment and critical-toolchain identity for native Darwin V2.

This is a generation-separated sibling of ``verification_environment_v2``.
The Linux record remains Linux-only and byte-for-byte stable; a native Darwin
deployment binds its own kernel, macOS product/build, executor/runtime
identities, and exact critical-file inventory.

The manifest is evidence, not authority.  Capturing or parsing one never
approves a verifier or changes authority state.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import ClassVar, Final

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import StrictModel
from .verification_environment_v2 import (
    MAX_AGGREGATE_CRITICAL_BYTES,
    MAX_CRITICAL_FILES,
    CriticalToolchainFileV2,
    VerificationEnvironmentV2Error,
    _capture_critical_file,
    critical_toolchain_manifest_digest,
)


NATIVE_DARWIN_VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-verification-environment/2"
)
NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2: Final = (
    "coordinator.runner-executable"
)
NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2: Final = (
    "coordinator.runtime."
)
_SUPPORTED_ARCHITECTURES: Final = frozenset({"arm64", "x86_64"})
_IDENTITY_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9._+/-]{0,255}\Z")


class NativeDarwinVerificationEnvironmentV2Error(IntegrityError):
    """An exact native-Darwin deployment environment is unavailable."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _critical_file_metadata_identity(metadata: os.stat_result) -> tuple[int, ...]:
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


def _capture_native_darwin_critical_file_v2(
    role: str,
    path: Path,
) -> CriticalToolchainFileV2:
    """Capture one critical file while holding its ACL-checked descriptor."""

    if sys.platform != "darwin":
        return _capture_critical_file(role, path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "native Darwin critical file cannot be opened for ACL custody"
        ) from exc
    try:
        try:
            require_no_extended_darwin_acl_v2(
                descriptor,
                label="native Darwin critical file",
            )
            before = os.fstat(descriptor)
            captured = _capture_critical_file(role, path)
            require_no_extended_darwin_acl_v2(
                descriptor,
                label="native Darwin critical file",
            )
            after = os.fstat(descriptor)
        except OSError as exc:
            raise NativeDarwinVerificationEnvironmentV2Error(
                "native Darwin critical file has unsafe or unprovable "
                "extended-ACL custody"
            ) from exc
        if _critical_file_metadata_identity(before) != (
            _critical_file_metadata_identity(after)
        ):
            raise NativeDarwinVerificationEnvironmentV2Error(
                "native Darwin critical file changed during ACL-checked capture"
            )
        retained_identity = (
            captured.mode,
            captured.owner_uid,
            captured.owner_gid,
            captured.device,
            captured.inode,
            captured.link_count,
            captured.size_bytes,
            captured.mtime_ns,
            captured.ctime_ns,
        )
        observed_identity = (
            stat.S_IMODE(after.st_mode),
            after.st_uid,
            after.st_gid,
            after.st_dev,
            after.st_ino,
            after.st_nlink,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if retained_identity != observed_identity:
            raise NativeDarwinVerificationEnvironmentV2Error(
                "native Darwin critical-file manifest and ACL descriptor differ"
            )
        return captured
    finally:
        os.close(descriptor)


def _require_identity(value: object, *, field: str) -> str:
    if type(value) is not str or _IDENTITY_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a bounded canonical identity")
    return value


def _sw_vers_value(option: str) -> str:
    if option not in {"-productVersion", "-buildVersion"}:
        raise AssertionError("internal sw_vers option drift")
    try:
        completed = subprocess.run(
            ("/usr/bin/sw_vers", option),
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
        value = completed.stdout.decode("ascii").strip()
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError) as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "exact macOS product/build identity is unavailable"
        ) from exc
    try:
        return _require_identity(value, field=f"sw_vers {option}")
    except SchemaValidationError as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(str(exc)) from exc


def native_darwin_platform_identity_v2() -> tuple[str, str, str, str, str]:
    """Return exact native Darwin identity or fail closed.

    The architecture check rejects translated or foreign callers at the
    platform boundary.  Rosetta policy is additionally probed by the executor
    capability report, where a run-bound failure can prevent execution.
    """

    if sys.platform != "darwin" or os.name != "posix":
        raise NativeDarwinVerificationEnvironmentV2Error(
            "native Darwin environment capture requires a Darwin process"
        )
    try:
        identity = os.uname()
    except OSError as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "native Darwin kernel identity is unavailable"
        ) from exc
    if identity.sysname != "Darwin" or identity.machine not in _SUPPORTED_ARCHITECTURES:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "native Darwin verification requires arm64 or x86_64"
        )
    try:
        kernel_release = _require_identity(
            identity.release,
            field="native Darwin kernel release",
        )
    except SchemaValidationError as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(str(exc)) from exc
    return (
        "darwin",
        identity.machine,
        kernel_release,
        _sw_vers_value("-productVersion"),
        _sw_vers_value("-buildVersion"),
    )


def observed_native_darwin_coordinator_runtime_files_v2(
) -> tuple[tuple[str, Path], ...]:
    """Return a bounded observed coordinator-Python runtime inventory.

    This is a convenience producer, not a proof of closure completeness.  It
    includes the canonical current interpreter, the framework binary when
    present, and every currently loaded regular module file below the exact
    Python base prefix.  Candidate construction still requires the caller to
    pass its declared coordinator inventory explicitly, and the external
    deployment review remains responsible for judging that declaration
    complete for the intended lifecycle.
    """

    native_darwin_platform_identity_v2()
    try:
        executable = Path(sys.executable).resolve(strict=True)
        base_prefix = Path(sys.base_prefix).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "coordinator Python identity is unavailable"
        ) from exc
    if not executable.is_file():
        raise NativeDarwinVerificationEnvironmentV2Error(
            "coordinator Python executable is not a regular file"
        )

    paths: set[Path] = {executable}
    framework_binary = base_prefix / "Python"
    if framework_binary.is_file() and not framework_binary.is_symlink():
        paths.add(framework_binary)
    for module in tuple(sys.modules.values()):
        raw = getattr(module, "__file__", None)
        if type(raw) is not str or not raw:
            continue
        try:
            path = Path(raw).resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if (
            path.is_file()
            and not path.is_symlink()
            and (path == base_prefix or base_prefix in path.parents)
        ):
            paths.add(path)
    runtime_paths = tuple(sorted(paths - {executable}, key=lambda item: item.as_posix()))
    if not runtime_paths or len(runtime_paths) + 1 > MAX_CRITICAL_FILES:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "observed coordinator runtime inventory is absent or excessive"
        )
    return (
        (NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2, executable),
        *tuple(
            (
                f"{NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2}{index:04d}",
                path,
            )
            for index, path in enumerate(runtime_paths, start=1)
        ),
    )


def capture_native_darwin_coordinator_executable_v2() -> CriticalToolchainFileV2:
    """Capture the exact interpreter executing the Darwin coordinator."""

    native_darwin_platform_identity_v2()
    try:
        executable = Path(sys.executable).resolve(strict=True)
        return _capture_critical_file(
            NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2,
            executable,
        )
    except VerificationEnvironmentV2Error as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(str(exc)) from exc
    except (OSError, RuntimeError) as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "coordinator Python executable cannot be captured exactly"
        ) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinVerificationEnvironmentManifestV2(StrictModel):
    """Exact, deployment-specific native Darwin environment identity."""

    IDENTITY_FIELD: ClassVar[str] = "environment_manifest_digest"

    schema_version: int = SCHEMA_VERSION
    environment_manifest_digest: str = ""
    record_type: str = NATIVE_DARWIN_VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE
    operating_system: str
    architecture: str
    kernel_release: str
    macos_product_version: str
    macos_build_version: str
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
        if self.record_type != NATIVE_DARWIN_VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact Darwin V2 type")
        _require_digest(
            self.environment_manifest_digest,
            field=f"{name}.environment_manifest_digest",
            draft=True,
        )
        if self.operating_system != "darwin":
            raise _schema_error(f"{name}.operating_system", "must be exactly 'darwin'")
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error(
                f"{name}.architecture", "must be exactly 'arm64' or 'x86_64'"
            )
        for field in (
            "kernel_release",
            "macos_product_version",
            "macos_build_version",
            "isolation_backend",
        ):
            _require_identity(getattr(self, field), field=f"{name}.{field}")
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
        expected = tuple(
            sorted(self.critical_files, key=lambda item: (item.role, item.absolute_path))
        )
        if self.critical_files != expected:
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
        if roles.count(NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2) != 1:
            raise _schema_error(
                f"{name}.critical_files",
                "must contain exactly one coordinator runner executable",
            )
        runtime_roles = tuple(
            role
            for role in roles
            if role.startswith(NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2)
        )
        expected_runtime_roles = tuple(
            f"{NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2}{index:04d}"
            for index in range(1, len(runtime_roles) + 1)
        )
        if not runtime_roles or runtime_roles != expected_runtime_roles:
            raise _schema_error(
                f"{name}.critical_files",
                "must contain a sequential nonempty coordinator runtime inventory",
            )
        if sum(item.size_bytes for item in self.critical_files) > (
            MAX_AGGREGATE_CRITICAL_BYTES
        ):
            raise _schema_error(
                f"{name}.critical_files", "exceeds the aggregate byte cap"
            )
        if self.toolchain_manifest_digest != critical_toolchain_manifest_digest(
            self.critical_files
        ):
            raise _schema_error(
                f"{name}.toolchain_manifest_digest",
                "does not match the path-independent critical contents",
            )


def capture_native_darwin_verification_environment_v2(
    *,
    critical_files: tuple[tuple[str, Path], ...],
    isolation_backend: str,
    executor_interface_digest: str,
    executor_implementation_digest: str,
    executor_configuration_digest: str,
    coordinator_runtime_implementation_digest: str,
) -> NativeDarwinVerificationEnvironmentManifestV2:
    """Capture one native Darwin deployment and hash every declared file."""

    if type(critical_files) is not tuple or not critical_files:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "critical_files must be a nonempty exact tuple"
        )
    if len(critical_files) > MAX_CRITICAL_FILES:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "critical_files exceeds the entry cap"
        )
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
            raise NativeDarwinVerificationEnvironmentV2Error(
                f"{label} must be a canonical SHA-256 digest"
            ) from exc
    try:
        _require_identity(isolation_backend, field="isolation_backend")
    except SchemaValidationError as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(str(exc)) from exc
    platform_identity = native_darwin_platform_identity_v2()

    captured: list[CriticalToolchainFileV2] = []
    for index, source in enumerate(critical_files):
        if type(source) is not tuple or len(source) != 2:
            raise NativeDarwinVerificationEnvironmentV2Error(
                f"critical_files[{index}] must be an exact (role, Path) tuple"
            )
        role, path = source
        try:
            captured.append(_capture_native_darwin_critical_file_v2(role, path))
        except VerificationEnvironmentV2Error as exc:
            raise NativeDarwinVerificationEnvironmentV2Error(str(exc)) from exc
    captured.sort(key=lambda item: (item.role, item.absolute_path))
    inventory = tuple(captured)
    if sum(item.size_bytes for item in inventory) > MAX_AGGREGATE_CRITICAL_BYTES:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "critical file inventory exceeds the aggregate byte cap"
        )
    toolchain_digest = critical_toolchain_manifest_digest(inventory)
    operating_system, architecture, kernel_release, product, build = platform_identity
    return NativeDarwinVerificationEnvironmentManifestV2(
        operating_system=operating_system,
        architecture=architecture,
        kernel_release=kernel_release,
        macos_product_version=product,
        macos_build_version=build,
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


def require_current_native_darwin_verification_environment_v2(
    manifest: object,
) -> NativeDarwinVerificationEnvironmentManifestV2:
    """Re-read the complete declared Darwin closure and require exact identity."""

    if type(manifest) is not NativeDarwinVerificationEnvironmentManifestV2:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "environment manifest must be an exact native Darwin V2 manifest"
        )
    try:
        manifest.require_valid_digest()
    except (TypeError, ValueError) as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "environment manifest digest does not match its content"
        ) from exc
    current_platform = native_darwin_platform_identity_v2()
    declared_platform = (
        manifest.operating_system,
        manifest.architecture,
        manifest.kernel_release,
        manifest.macos_product_version,
        manifest.macos_build_version,
    )
    if current_platform != declared_platform:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "native Darwin OS, build, architecture, or kernel differs from the manifest"
        )
    coordinator = tuple(
        item
        for item in manifest.critical_files
        if item.role == NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2
    )
    if len(coordinator) != 1:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "native Darwin manifest lacks one exact coordinator executable"
        )
    try:
        current_executable = Path(sys.executable).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "current coordinator Python executable is unavailable"
        ) from exc
    if coordinator[0].absolute_path != current_executable.as_posix():
        raise NativeDarwinVerificationEnvironmentV2Error(
            "current coordinator Python differs from the retained manifest"
        )
    try:
        current_coordinator = _capture_native_darwin_critical_file_v2(
            NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2,
            current_executable,
        )
    except VerificationEnvironmentV2Error as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(str(exc)) from exc
    if current_coordinator != coordinator[0]:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "current coordinator Python identity drifted"
        )
    try:
        observed = tuple(
            _capture_native_darwin_critical_file_v2(
                item.role,
                Path(item.absolute_path),
            )
            for item in manifest.critical_files
        )
    except VerificationEnvironmentV2Error as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(str(exc)) from exc
    if observed != manifest.critical_files:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "critical toolchain bytes or deployment metadata drifted"
        )
    if critical_toolchain_manifest_digest(observed) != manifest.toolchain_manifest_digest:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "critical toolchain content identity drifted"
        )
    return manifest


def native_darwin_verification_environment_v2_bytes(
    manifest: NativeDarwinVerificationEnvironmentManifestV2,
) -> bytes:
    if type(manifest) is not NativeDarwinVerificationEnvironmentManifestV2:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "serialization requires an exact native Darwin V2 manifest"
        )
    try:
        manifest.require_valid_digest()
        rebuilt = NativeDarwinVerificationEnvironmentManifestV2.from_dict(
            manifest.to_dict()
        )
    except (TypeError, ValueError, SchemaValidationError) as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "environment manifest is malformed or misbound"
        ) from exc
    if rebuilt != manifest:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "environment manifest is not one exact canonical record"
        )
    return canonical_json_bytes(manifest.to_dict())


def parse_native_darwin_verification_environment_v2(
    payload: bytes,
) -> NativeDarwinVerificationEnvironmentManifestV2:
    """Strictly parse retained bytes without asserting current-host identity."""

    if type(payload) is not bytes or len(payload) > 64 * 1024 * 1024:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "environment record bytes are invalid or excessive"
        )
    import json

    try:
        raw = json.loads(payload.decode("utf-8"))
        record = NativeDarwinVerificationEnvironmentManifestV2.from_dict(raw)
        record.require_valid_digest()
    except (UnicodeDecodeError, ValueError, TypeError, SchemaValidationError) as exc:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "environment record is malformed or noncanonical"
        ) from exc
    if canonical_json_bytes(record.to_dict()) != payload:
        raise NativeDarwinVerificationEnvironmentV2Error(
            "environment record is not canonical JSON"
        )
    return record


__all__ = [
    "NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2",
    "NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2",
    "NATIVE_DARWIN_VERIFICATION_ENVIRONMENT_V2_RECORD_TYPE",
    "NativeDarwinVerificationEnvironmentManifestV2",
    "NativeDarwinVerificationEnvironmentV2Error",
    "capture_native_darwin_coordinator_executable_v2",
    "capture_native_darwin_verification_environment_v2",
    "native_darwin_platform_identity_v2",
    "native_darwin_verification_environment_v2_bytes",
    "observed_native_darwin_coordinator_runtime_files_v2",
    "parse_native_darwin_verification_environment_v2",
    "require_current_native_darwin_verification_environment_v2",
]
