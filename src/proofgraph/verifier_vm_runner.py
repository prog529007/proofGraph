"""Fail-closed host adapter for the macOS Linux-verifier VM runner.

This module is deliberately below the ProofGraph authority boundary.  It
turns one digest-bound :class:`LinuxVerifierVMRunRequest` into the exact launch
manifest consumed by the Swift runner and returns only the guest's raw,
canonical response bytes.  It does not interpret those bytes as execution
evidence and cannot create a receipt, qualification, approval, activation, or
claim-status transition.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import platform
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Final

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from .verifier_vm import (
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMRunRequest,
    MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
    MAX_VM_PROTOCOL_REQUEST_BYTES,
    MAX_VM_PROTOCOL_RESPONSE_BYTES,
    _decode_bounded_canonical_json_object,
)


MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE: Final = (
    "proofgraph.macos-linux-verifier-vm-runner/1"
)
MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE: Final = (
    "proofgraph.macos-linux-verifier-vm-host-configuration/1"
)
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_REQUEST_BYTES = MAX_VM_PROTOCOL_REQUEST_BYTES
_MAX_RESPONSE_BYTES = MAX_VM_PROTOCOL_RESPONSE_BYTES
_MAX_CAPTURE_BYTES = 64 * 1024
_MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024 * 1024
_MAX_SCRATCH_BYTES_SWIFT = 512 * 1024 * 1024 * 1024
_READ_CHUNK_BYTES = 1024 * 1024
# Swift applies cold-boot/connect, target+transport, and VM-stop deadlines as
# distinct monotonic phases. The Python supervisor covers their sum; the extra
# two seconds in the cleanup grace cover runner exit and pipe drainage.


class VerifierVMRunnerError(RuntimeError):
    """The authority-inert VM host adapter failed closed."""


class VerifierVMRunnerTimeout(VerifierVMRunnerError):
    """The exact runner exceeded the request's host-side wall deadline."""


class VerifierVMArtifactDrift(VerifierVMRunnerError):
    """A digest-bound runner or VM artifact changed after it was bound."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMHostPaths:
    """Absolute host paths corresponding to one image manifest's digests."""

    runner: Path
    kernel: Path
    initial_ramdisk: Path
    root_filesystem: Path


@dataclass(frozen=True, slots=True)
class _FileIdentity:
    path: Path
    digest: str
    device: int
    inode: int
    mode: int
    owner: int
    link_count: int
    size: int
    mtime_ns: int
    ctime_ns: int

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "digest": self.digest,
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "owner": self.owner,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
        }


@dataclass(frozen=True, slots=True)
class _DirectoryIdentity:
    path: Path
    device: int
    inode: int
    mode: int
    owner: int

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "owner": self.owner,
        }


@dataclass(frozen=True, slots=True)
class _DarwinHostIdentity:
    kernel_release: str
    product_version: str
    build_version: str
    architecture: str

    def identity_object(self) -> dict[str, str]:
        return {
            "operating_system": "darwin",
            "kernel_release": self.kernel_release,
            "product_version": self.product_version,
            "build_version": self.build_version,
            "architecture": self.architecture,
        }


def _observe_darwin_host_identity() -> _DarwinHostIdentity:
    """Observe the actual Darwin deployment rather than trusting image labels."""

    if sys.platform != "darwin" or platform.system() != "Darwin":
        raise VerifierVMRunnerError("VM host adapter requires a native Darwin host")
    architecture = platform.machine()
    if architecture not in {"arm64", "x86_64"}:
        raise VerifierVMRunnerError("VM host adapter architecture is unsupported")
    kernel_release = platform.release()
    values: list[str] = []
    for flag in ("-productVersion", "-buildVersion"):
        try:
            observed = subprocess.run(
                ["/usr/bin/sw_vers", flag],
                cwd="/",
                env={"LANG": "C", "LC_ALL": "C", "PATH": "", "TZ": "UTC"},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=2.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise VerifierVMRunnerError("cannot observe the exact macOS host version") from exc
        try:
            value = observed.stdout.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise VerifierVMRunnerError("macOS host version is not ASCII") from exc
        if observed.returncode != 0 or not value:
            raise VerifierVMRunnerError("cannot observe the exact macOS host version")
        values.append(value)
    for label, value in (
        ("Darwin kernel release", kernel_release),
        ("macOS product version", values[0]),
        ("macOS build version", values[1]),
    ):
        if (
            len(value.encode("ascii", errors="ignore")) != len(value)
            or len(value) > 128
            or any(character.isspace() or ord(character) < 33 for character in value)
        ):
            raise VerifierVMRunnerError(f"{label} is not a bounded canonical identity")
    return _DarwinHostIdentity(
        kernel_release=kernel_release,
        product_version=values[0],
        build_version=values[1],
        architecture=architecture,
    )


def _validate_absolute_ascii_path(path: Path, *, label: str) -> Path:
    if not isinstance(path, Path):
        raise VerifierVMRunnerError(f"{label} must be a pathlib.Path")
    raw = os.fspath(path)
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise VerifierVMRunnerError(f"{label} must be an ASCII path") from exc
    if not raw or "\0" in raw or not path.is_absolute():
        raise VerifierVMRunnerError(
            f"{label} must be an absolute, NUL-free path"
        )
    return path


def _hash_descriptor(descriptor: int, *, maximum_bytes: int, label: str) -> str:
    digest = hashlib.sha256()
    total = 0
    os.lseek(descriptor, 0, os.SEEK_SET)
    while True:
        chunk = os.read(descriptor, _READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > maximum_bytes:
            raise VerifierVMRunnerError(f"{label} exceeds its identity byte cap")
        digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _file_identity(
    path: Path,
    *,
    expected_digest: str | None,
    label: str,
    executable: bool = False,
) -> _FileIdentity:
    path = _validate_absolute_ascii_path(path, label=label)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMRunnerError(f"{label} cannot be opened safely") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise VerifierVMRunnerError(f"{label} must be a regular file")
        if before.st_uid not in {0, os.geteuid()}:
            raise VerifierVMRunnerError(f"{label} has an untrusted owner")
        if before.st_nlink != 1:
            raise VerifierVMRunnerError(
                f"{label} must have exactly one filesystem link"
            )
        if before.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise VerifierVMRunnerError(
                f"{label} must not be group/world writable"
            )
        if executable and before.st_mode & 0o111 == 0:
            raise VerifierVMRunnerError(f"{label} is not executable")
        if before.st_size < 0 or before.st_size > _MAX_ARTIFACT_BYTES:
            raise VerifierVMRunnerError(f"{label} exceeds its identity byte cap")
        observed_digest = _hash_descriptor(
            descriptor,
            maximum_bytes=_MAX_ARTIFACT_BYTES,
            label=label,
        )
        after = os.fstat(descriptor)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, name) != getattr(after, name) for name in stable_fields):
            raise VerifierVMArtifactDrift(f"{label} changed while being hashed")
        try:
            named = os.lstat(path)
        except OSError as exc:
            raise VerifierVMArtifactDrift(f"{label} disappeared while being hashed") from exc
        if any(getattr(named, name) != getattr(after, name) for name in stable_fields):
            raise VerifierVMArtifactDrift(
                f"{label} path identity changed while being hashed"
            )
        if expected_digest is not None and observed_digest != expected_digest:
            raise VerifierVMArtifactDrift(
                f"{label} differs from its declared digest"
            )
        return _FileIdentity(
            path=path,
            digest=observed_digest,
            device=after.st_dev,
            inode=after.st_ino,
            mode=after.st_mode,
            owner=after.st_uid,
            link_count=after.st_nlink,
            size=after.st_size,
            mtime_ns=after.st_mtime_ns,
            ctime_ns=after.st_ctime_ns,
        )
    finally:
        os.close(descriptor)


def _directory_identity(path: Path, *, label: str) -> _DirectoryIdentity:
    path = _validate_absolute_ascii_path(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMRunnerError(f"{label} cannot be opened safely") from exc
    try:
        observed = os.fstat(descriptor)
        if not stat.S_ISDIR(observed.st_mode):
            raise VerifierVMRunnerError(f"{label} must be a directory")
        if observed.st_uid not in {0, os.geteuid()}:
            raise VerifierVMRunnerError(f"{label} has an untrusted owner")
        writable_by_others = observed.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        if writable_by_others and observed.st_mode & stat.S_ISVTX == 0:
            raise VerifierVMRunnerError(
                f"{label} must be private or a sticky trusted temporary directory"
            )
        named = os.lstat(path)
        stable_fields = ("st_dev", "st_ino", "st_mode", "st_uid")
        if any(getattr(observed, name) != getattr(named, name) for name in stable_fields):
            raise VerifierVMArtifactDrift(f"{label} path identity drifted")
        return _DirectoryIdentity(
            path=path,
            device=observed.st_dev,
            inode=observed.st_ino,
            mode=observed.st_mode,
            owner=observed.st_uid,
        )
    finally:
        os.close(descriptor)


def _same_identity(expected: _FileIdentity, observed: _FileIdentity) -> bool:
    return expected == observed


def _write_new_private(path: Path, payload: bytes, *, label: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError as exc:
        raise VerifierVMRunnerError(f"cannot create private {label}") from exc
    try:
        os.fchmod(descriptor, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise VerifierVMRunnerError(f"cannot write private {label}")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _stage_exact_runner(source: _FileIdentity, destination: Path) -> _FileIdentity:
    """Copy the already-bound executable into the private per-run directory.

    macOS does not expose ``fexecve`` through Python.  Executing the configured
    pathname after hashing it would leave a path-swap window, so the adapter
    streams the exact bytes from a no-follow descriptor into an exclusive
    private file and executes that copy instead.
    """

    source_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    destination_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        source_descriptor = os.open(source.path, source_flags)
    except OSError as exc:
        raise VerifierVMArtifactDrift(
            "VM runner cannot be reopened for exact staging"
        ) from exc
    destination_descriptor = -1
    try:
        before = os.fstat(source_descriptor)
        source_fields = {
            "device": before.st_dev,
            "inode": before.st_ino,
            "mode": before.st_mode,
            "owner": before.st_uid,
            "size": before.st_size,
            "mtime_ns": before.st_mtime_ns,
            "ctime_ns": before.st_ctime_ns,
        }
        if any(getattr(source, name) != value for name, value in source_fields.items()):
            raise VerifierVMArtifactDrift(
                "VM runner identity drifted before exact staging"
            )
        try:
            destination_descriptor = os.open(
                destination,
                destination_flags,
                0o500,
            )
        except OSError as exc:
            raise VerifierVMRunnerError(
                "cannot create the private staged VM runner"
            ) from exc
        os.fchmod(destination_descriptor, 0o500)
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(source_descriptor, _READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_ARTIFACT_BYTES:
                raise VerifierVMRunnerError("VM runner exceeds its byte cap")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(destination_descriptor, view)
                if written <= 0:
                    raise VerifierVMRunnerError(
                        "cannot write the private staged VM runner"
                    )
                view = view[written:]
        os.fsync(destination_descriptor)
        after = os.fstat(source_descriptor)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, name) != getattr(after, name) for name in stable_fields):
            raise VerifierVMArtifactDrift("VM runner changed during exact staging")
        observed_digest = f"sha256:{digest.hexdigest()}"
        if total != source.size or observed_digest != source.digest:
            raise VerifierVMArtifactDrift(
                "staged VM runner differs from its bound executable"
            )
    finally:
        os.close(source_descriptor)
        if destination_descriptor >= 0:
            os.close(destination_descriptor)
    return _file_identity(
        destination,
        expected_digest=source.digest,
        label="private staged VM runner",
        executable=True,
    )


def _require_absent(path: Path, *, label: str) -> None:
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise VerifierVMRunnerError(f"cannot inspect {label}") from exc
    raise VerifierVMRunnerError(f"{label} must not preexist")


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        if process.poll() is None:
            process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _require_process_group_absent(process: subprocess.Popen[bytes]) -> None:
    """Require the runner's new process group to contain no residual member."""

    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return
    except PermissionError as exc:
        raise VerifierVMRunnerError(
            "cannot prove the VM runner process group was removed"
        ) from exc
    except OSError as exc:
        raise VerifierVMRunnerError(
            "cannot inspect the VM runner process group"
        ) from exc
    _kill_process_group(process)
    raise VerifierVMRunnerError("VM runner left a residual process-group member")


def _bounded_capture(
    process: subprocess.Popen[bytes],
    *,
    timeout_seconds: int,
) -> tuple[bytes, bytes]:
    if process.stdout is None or process.stderr is None:
        raise AssertionError("runner pipes were not created")
    streams = {process.stdout.fileno(): bytearray(), process.stderr.fileno(): bytearray()}
    selector = selectors.DefaultSelector()
    try:
        for stream in (process.stdout, process.stderr):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout_seconds
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_process_group(process)
                raise VerifierVMRunnerTimeout(
                    "VM runner exceeded the request wall timeout"
                )
            events = selector.select(remaining)
            if not events:
                continue
            for key, _ in events:
                descriptor = key.fileobj.fileno()
                try:
                    chunk = os.read(descriptor, _MAX_CAPTURE_BYTES + 1)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                streams[descriptor].extend(chunk)
                if len(streams[descriptor]) > _MAX_CAPTURE_BYTES:
                    _kill_process_group(process)
                    raise VerifierVMRunnerError(
                        "VM runner diagnostics exceed their byte cap"
                    )
        remaining = deadline - time.monotonic()
        if remaining <= 0 and process.poll() is None:
            _kill_process_group(process)
            raise VerifierVMRunnerTimeout(
                "VM runner exceeded the request wall timeout"
            )
        try:
            process.wait(timeout=max(remaining, 0.001))
        except subprocess.TimeoutExpired as exc:
            _kill_process_group(process)
            raise VerifierVMRunnerTimeout(
                "VM runner exceeded the request wall timeout"
            ) from exc
        return (
            bytes(streams[process.stdout.fileno()]),
            bytes(streams[process.stderr.fileno()]),
        )
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()


def _read_new_canonical_response(path: Path, *, maximum_bytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMRunnerError(
            "VM response is missing, a symlink, or cannot be opened safely"
        ) from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise VerifierVMRunnerError("VM response must be a regular file")
        if before.st_uid != os.geteuid():
            raise VerifierVMRunnerError("VM response has an unexpected owner")
        if before.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise VerifierVMRunnerError("VM response must be private")
        if before.st_size < 1 or before.st_size > maximum_bytes:
            raise VerifierVMRunnerError("VM response exceeds its byte cap")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, min(_READ_CHUNK_BYTES, maximum_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > maximum_bytes:
                raise VerifierVMRunnerError("VM response exceeds its byte cap")
        after = os.fstat(descriptor)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_uid",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, name) != getattr(after, name) for name in stable_fields):
            raise VerifierVMRunnerError("VM response changed while being read")
    finally:
        os.close(descriptor)
    payload = b"".join(chunks)
    try:
        _decode_bounded_canonical_json_object(
            payload,
            label="VM response",
            maximum_bytes=maximum_bytes,
            maximum_items=250_000,
            allow_finite_floats=True,
        )
    except SchemaValidationError as exc:
        # This adapter boundary exposes only its own domain errors.  The
        # shared decoder has already bounded parsing and reports schema errors;
        # no untrusted parser implementation detail escapes to callers.
        raise VerifierVMRunnerError("VM response is not canonical JSON") from exc
    return payload


class MacOSLinuxVerifierVMHostAdapter:
    """Bind and launch one exact Swift runner without conferring authority."""

    authority_effect = "none"
    qualification_created = False
    closure_created = False
    authoritative_status_created = False

    def __init__(
        self,
        image_manifest: LinuxVerifierVMImageManifest,
        *,
        paths: LinuxVerifierVMHostPaths,
        maximum_response_bytes: int = _MAX_RESPONSE_BYTES,
        temporary_parent: Path | None = None,
    ) -> None:
        if type(image_manifest) is not LinuxVerifierVMImageManifest:
            raise VerifierVMRunnerError("host adapter requires an exact image manifest")
        image_manifest.require_valid_digest()
        if type(paths) is not LinuxVerifierVMHostPaths:
            raise VerifierVMRunnerError("host adapter requires exact host paths")
        if (
            type(maximum_response_bytes) is not int
            or not 1 <= maximum_response_bytes <= _MAX_RESPONSE_BYTES
        ):
            raise VerifierVMRunnerError("maximum response bytes is outside its cap")
        if image_manifest.scratch_disk_bytes > _MAX_SCRATCH_BYTES_SWIFT:
            raise VerifierVMRunnerError(
                "image scratch size exceeds the Swift runner's supported maximum"
            )
        if image_manifest.memory_bytes % (1024 * 1024):
            raise VerifierVMRunnerError(
                "image memory must satisfy the Swift runner's MiB alignment"
            )

        if temporary_parent is None:
            parent_candidate = Path(tempfile.gettempdir())
        elif isinstance(temporary_parent, Path):
            parent_candidate = temporary_parent
        else:
            raise VerifierVMRunnerError("temporary parent must be a pathlib.Path")
        # Resolve the parent once, then bind its directory identity.  A private
        # owner-controlled parent is preferred; a root/current-user-owned
        # sticky temporary directory is also safe for an unpredictable,
        # atomically-created 0700 child.  The identity is checked around every
        # run and included in the deployment configuration digest.
        try:
            bound_temporary_parent = parent_candidate.resolve(strict=True)
        except OSError as exc:
            raise VerifierVMRunnerError("temporary parent cannot be resolved") from exc
        temporary_parent_identity = _directory_identity(
            bound_temporary_parent,
            label="temporary parent",
        )

        self.image_manifest = image_manifest
        self.paths = paths
        self.guest_port = image_manifest.guest_port
        self.kernel_command_line = image_manifest.kernel_command_line
        self.maximum_response_bytes = maximum_response_bytes
        self.temporary_parent = bound_temporary_parent
        self._temporary_parent_identity = temporary_parent_identity
        self._host_identity = _observe_darwin_host_identity()
        if self._host_identity.architecture != image_manifest.host_architecture:
            raise VerifierVMRunnerError(
                "observed Darwin architecture differs from the VM image manifest"
            )
        module_path = Path(__file__).absolute()
        self._adapter_identity = _file_identity(
            module_path,
            expected_digest=None,
            label="VM host adapter implementation",
        )
        self.adapter_implementation_digest = self._adapter_identity.digest
        self._identities = self._observe_bound_files()
        self.configuration_bytes = canonical_json_bytes(
            self._configuration_object()
        )
        self.configuration_digest = sha256_digest(self.configuration_bytes)

    def _configuration_object(self) -> dict[str, object]:
        runner, kernel, ramdisk, root_filesystem = self._identities
        return {
            "schema_version": SCHEMA_VERSION,
            "profile": MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE,
            "authority_effect": "none",
            "qualification_created": False,
            "closure_created": False,
            "authoritative_status_created": False,
            "image_manifest_digest": self.image_manifest.manifest_digest,
            "environment_manifest_digest": (
                self.image_manifest.environment_manifest_digest
            ),
            "toolchain_manifest_digest": self.image_manifest.toolchain_manifest_digest,
            "darwin_host_identity": self._host_identity.identity_object(),
            "adapter_implementation": self._adapter_identity.identity_object(),
            "runner": runner.identity_object(),
            "kernel": kernel.identity_object(),
            "initial_ramdisk": ramdisk.identity_object(),
            "root_filesystem": root_filesystem.identity_object(),
            "temporary_parent": self._temporary_parent_identity.identity_object(),
            "guest_port": self.guest_port,
            "kernel_command_line": self.kernel_command_line,
            "vm_memory_bytes": self.image_manifest.memory_bytes,
            "maximum_response_bytes": self.maximum_response_bytes,
            "runner_startup_timeout_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
            ),
            "runner_response_grace_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
            ),
            "runner_cleanup_grace_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
            ),
            "runner_profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
        }

    def _observe_bound_files(self) -> tuple[_FileIdentity, ...]:
        manifest = self.image_manifest
        return (
            _file_identity(
                self.paths.runner,
                expected_digest=manifest.vm_runner_executable_digest,
                label="VM runner executable",
                executable=True,
            ),
            _file_identity(
                self.paths.kernel,
                expected_digest=manifest.kernel_image_digest,
                label="VM kernel",
            ),
            _file_identity(
                self.paths.initial_ramdisk,
                expected_digest=manifest.initial_ramdisk_digest,
                label="VM initial ramdisk",
            ),
            _file_identity(
                self.paths.root_filesystem,
                expected_digest=manifest.root_filesystem_digest,
                label="VM root filesystem",
            ),
        )

    def _require_stable_bound_files(self) -> None:
        try:
            observed = self._observe_bound_files()
        except VerifierVMRunnerError as exc:
            raise VerifierVMArtifactDrift(
                "bound VM artifact identity drifted"
            ) from exc
        labels = (
            "VM runner executable",
            "VM kernel",
            "VM initial ramdisk",
            "VM root filesystem",
        )
        for label, expected, current in zip(labels, self._identities, observed, strict=True):
            if not _same_identity(expected, current):
                raise VerifierVMArtifactDrift(f"{label} identity drifted")

    def _require_stable_configuration(self) -> None:
        current_host = _observe_darwin_host_identity()
        if current_host != self._host_identity:
            raise VerifierVMArtifactDrift("Darwin host identity drifted")
        adapter = _file_identity(
            self._adapter_identity.path,
            expected_digest=self._adapter_identity.digest,
            label="VM host adapter implementation",
        )
        if adapter != self._adapter_identity:
            raise VerifierVMArtifactDrift(
                "VM host adapter implementation identity drifted"
            )
        temporary_parent = _directory_identity(
            self._temporary_parent_identity.path,
            label="temporary parent",
        )
        if temporary_parent != self._temporary_parent_identity:
            raise VerifierVMArtifactDrift("temporary parent identity drifted")
        self._require_stable_bound_files()
        current_bytes = canonical_json_bytes(self._configuration_object())
        if (
            current_bytes != self.configuration_bytes
            or sha256_digest(current_bytes) != self.configuration_digest
        ):
            raise VerifierVMArtifactDrift("VM host configuration identity drifted")

    def _launch_manifest_bytes(
        self,
        request: LinuxVerifierVMRunRequest,
        *,
        request_path: Path,
        response_path: Path,
        scratch_path: Path,
    ) -> bytes:
        # Keep Darwin's ``arm64`` and Linux's ``aarch64`` spellings separate;
        # the Swift runner independently validates the exact native pair.
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
            "host_architecture": self.image_manifest.host_architecture,
            "guest_architecture": self.image_manifest.architecture,
            "kernel": {
                "path": self.paths.kernel.as_posix(),
                "digest": self.image_manifest.kernel_image_digest,
            },
            "initial_ramdisk": {
                "path": self.paths.initial_ramdisk.as_posix(),
                "digest": self.image_manifest.initial_ramdisk_digest,
            },
            "root_disk": {
                "path": self.paths.root_filesystem.as_posix(),
                "digest": self.image_manifest.root_filesystem_digest,
            },
            "scratch_path": scratch_path.as_posix(),
            "scratch_bytes": self.image_manifest.scratch_disk_bytes,
            "cpu_count": self.image_manifest.virtual_cpu_count,
            # The VM needs room for both the target's executor-enforced
            # ``memory_bytes`` and the separately policy-bound guest protocol
            # working set.  Supplying the target limit here would make the
            # coordinator OOM before it could return a maximum-size response.
            "memory_bytes": self.image_manifest.memory_bytes,
            "guest_port": self.guest_port,
            "kernel_command_line": self.kernel_command_line,
            "request_path": request_path.as_posix(),
            "response_path": response_path.as_posix(),
            "startup_timeout_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
            ),
            "timeout_seconds": request.timeout_seconds,
            "response_grace_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
            ),
            "maximum_response_bytes": self.maximum_response_bytes,
        }
        payload = canonical_json_bytes(manifest)
        if len(payload) > _MAX_MANIFEST_BYTES:
            raise VerifierVMRunnerError("Swift launch manifest exceeds its byte cap")
        return payload

    def _invoke(
        self,
        executable_path: Path,
        manifest_path: Path,
        workspace: Path,
        timeout_seconds: int,
    ) -> tuple[bytes, bytes, int]:
        runner = executable_path.as_posix()
        try:
            process = subprocess.Popen(
                [runner, "run", manifest_path.as_posix()],
                executable=runner,
                cwd=workspace,
                env={
                    "HOME": workspace.as_posix(),
                    "LANG": "C",
                    "LC_ALL": "C",
                    "PATH": "",
                    "TMPDIR": workspace.as_posix(),
                    "TZ": "UTC",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
                umask=0o077,
            )
        except OSError as exc:
            raise VerifierVMRunnerError("cannot launch the exact VM runner") from exc
        try:
            stdout, stderr = _bounded_capture(
                process,
                timeout_seconds=(
                    timeout_seconds
                    + MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
                    + MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
                    + MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
                ),
            )
        except BaseException:
            _kill_process_group(process)
            raise
        _require_process_group_absent(process)
        return stdout, stderr, process.returncode

    def _run_payload(
        self,
        request: LinuxVerifierVMRunRequest,
        request_bytes: bytes,
    ) -> bytes:
        """Run one already-validated request and its exact transport bytes."""

        if type(request) is not LinuxVerifierVMRunRequest:
            raise VerifierVMRunnerError("host adapter requires an exact VM run request")
        request.require_for_image(self.image_manifest)
        if type(request_bytes) is not bytes or not request_bytes:
            raise VerifierVMRunnerError("VM transport payload must be nonempty exact bytes")
        if len(request_bytes) > _MAX_REQUEST_BYTES:
            raise VerifierVMRunnerError("VM request exceeds the Swift runner byte cap")
        if request.memory_bytes % (1024 * 1024):
            raise VerifierVMRunnerError(
                "request memory must satisfy the Swift runner's MiB alignment"
            )

        self._require_stable_configuration()
        workspace_raw = tempfile.mkdtemp(
            prefix="proofgraph-verifier-vm-",
            dir=self.temporary_parent.as_posix(),
        )
        workspace = Path(workspace_raw)
        try:
            os.chmod(workspace, 0o700)
            request_path = workspace / "request.json"
            launch_path = workspace / "launch.json"
            response_path = workspace / "response.json"
            scratch_path = workspace / "scratch.raw"
            staged_runner_path = workspace / "runner"
            _write_new_private(request_path, request_bytes, label="VM request")
            launch_bytes = self._launch_manifest_bytes(
                request,
                request_path=request_path,
                response_path=response_path,
                scratch_path=scratch_path,
            )
            _write_new_private(launch_path, launch_bytes, label="launch manifest")
            _require_absent(response_path, label="VM response")
            _require_absent(scratch_path, label="VM scratch image")
            self._require_stable_configuration()
            staged_runner = _stage_exact_runner(
                self._identities[0],
                staged_runner_path,
            )
            self._require_stable_configuration()

            invocation_error: BaseException | None = None
            result: tuple[bytes, bytes, int] | None = None
            try:
                result = self._invoke(
                    staged_runner.path,
                    launch_path,
                    workspace,
                    request.timeout_seconds,
                )
            except BaseException as exc:
                invocation_error = exc

            # Drift wins over an ordinary runner failure: no output from a run
            # whose supposedly immutable boundary changed may be consumed.
            self._require_stable_configuration()
            observed_staged_runner = _file_identity(
                staged_runner.path,
                expected_digest=staged_runner.digest,
                label="private staged VM runner",
                executable=True,
            )
            if observed_staged_runner != staged_runner:
                raise VerifierVMArtifactDrift(
                    "private staged VM runner identity drifted"
                )
            if invocation_error is not None:
                raise invocation_error
            if result is None:
                raise AssertionError("runner invocation produced no result")
            _require_absent(scratch_path, label="VM scratch image after runner exit")
            stdout, stderr, returncode = result
            if returncode != 0:
                raise VerifierVMRunnerError(
                    f"VM runner exited nonzero ({returncode}); "
                    "stderr was bounded but is not trusted"
                )
            if stderr:
                raise VerifierVMRunnerError("VM runner emitted unexpected stderr")

            response = _read_new_canonical_response(
                response_path,
                maximum_bytes=self.maximum_response_bytes,
            )
            expected_status = canonical_json_bytes(
                {
                    "profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
                    "response_digest": sha256_digest(response),
                }
            ) + b"\n"
            if stdout != expected_status:
                raise VerifierVMRunnerError(
                    "VM runner status does not bind the exact response bytes"
                )
            return response
        finally:
            try:
                shutil.rmtree(workspace)
            except OSError as exc:
                raise VerifierVMRunnerError(
                    "cannot remove the private VM run workspace"
                ) from exc
            _require_absent(workspace, label="private VM run workspace after cleanup")
            self._require_stable_configuration()

    def run(self, request: LinuxVerifierVMRunRequest) -> bytes:
        """Run the legacy digest-only request transport.

        This method remains authority-inert and exists for the first VM runner
        contract.  Production-style callers should use :meth:`run_envelope`,
        which actually transports and binds every input byte.
        """

        if type(request) is not LinuxVerifierVMRunRequest:
            raise VerifierVMRunnerError("host adapter requires an exact VM run request")
        return self._run_payload(request, request.to_bytes())

    def run_envelope(self, envelope: object) -> bytes:
        """Transport one exact byte-carrying VM request envelope.

        The import is intentionally local so the base digest-only VM contract
        remains independent of the additive guest-protocol module.
        """

        from .verifier_vm_protocol import LinuxVerifierVMRequestEnvelope

        if type(envelope) is not LinuxVerifierVMRequestEnvelope:
            raise VerifierVMRunnerError(
                "host adapter requires an exact VM request envelope"
            )
        envelope.require_valid_digest()
        if envelope.image_manifest_digest != self.image_manifest.manifest_digest:
            raise VerifierVMRunnerError("VM envelope names a different image manifest")
        request = envelope.run_request
        request.require_for_image(self.image_manifest)
        return self._run_payload(request, envelope.to_bytes())


def candidate_host_adapter_implementation_digest_v2() -> str:
    """Bind the exact source closure of the provisional candidate launcher."""

    module_root = Path(__file__).resolve().parent
    sources = {
        name: sha256_digest((module_root / name).read_bytes())
        for name in (
            "canonical.py",
            "models.py",
            "verifier_vm.py",
            "verifier_vm_enrollment_v2.py",
            "verifier_vm_image_build_v2.py",
            "verifier_vm_protocol.py",
            "verifier_vm_runner.py",
        )
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.macos-linux-vm-candidate-host-adapter/2",
                "source_digests": sources,
            }
        )
    )


def run_candidate_enrollment_v2(
    launch_plan: object,
    request: object,
    *,
    temporary_parent: Path | None = None,
):
    """Invoke the exact Swift runner for one authority-inert candidate boot."""

    from .verifier_vm_enrollment_v2 import (
        LinuxVerifierVMCandidateRequestV2,
        LinuxVerifierVMCandidateResponseV2,
    )
    from .verifier_vm_image_build_v2 import (
        LinuxVerifierVMCandidateLaunchPlanV2,
        LinuxVerifierVMCandidateRunReceiptV2,
    )

    if type(launch_plan) is not LinuxVerifierVMCandidateLaunchPlanV2:
        raise VerifierVMRunnerError("candidate launch requires an exact launch plan")
    if type(request) is not LinuxVerifierVMCandidateRequestV2:
        raise VerifierVMRunnerError("candidate launch requires an exact request")
    launch_plan.require_valid_digest()
    request.require_valid_digest()
    if launch_plan.request_digest != request.request_digest:
        raise VerifierVMRunnerError("candidate launch plan names another request")
    if launch_plan.host_adapter_implementation_digest != (
        candidate_host_adapter_implementation_digest_v2()
    ):
        raise VerifierVMRunnerError("candidate host adapter implementation drifted")
    request_bytes = request.to_bytes()
    if len(request_bytes) > _MAX_REQUEST_BYTES:
        raise VerifierVMRunnerError("candidate request exceeds the Swift runner cap")
    if temporary_parent is None:
        parent_candidate = Path(tempfile.gettempdir())
    elif type(temporary_parent) is type(Path()):
        parent_candidate = temporary_parent
    else:
        raise VerifierVMRunnerError("candidate temporary parent must be an exact Path")
    try:
        parent = parent_candidate.resolve(strict=True)
    except OSError as exc:
        raise VerifierVMRunnerError("candidate temporary parent is unavailable") from exc
    parent_identity = _directory_identity(parent, label="candidate temporary parent")
    host_identity = _observe_darwin_host_identity()
    if host_identity.architecture != launch_plan.host_architecture:
        raise VerifierVMRunnerError("candidate Darwin host architecture differs")

    def observe_files() -> tuple[_FileIdentity, ...]:
        return (
            _file_identity(
                Path(launch_plan.runner_path),
                expected_digest=launch_plan.runner_executable_digest,
                label="candidate VM runner",
                executable=True,
            ),
            _file_identity(
                Path(launch_plan.kernel_path),
                expected_digest=launch_plan.kernel_image_digest,
                label="candidate kernel",
            ),
            _file_identity(
                Path(launch_plan.initial_ramdisk_path),
                expected_digest=launch_plan.candidate_initial_ramdisk_digest,
                label="candidate initial ramdisk",
            ),
            _file_identity(
                Path(launch_plan.root_filesystem_path),
                expected_digest=launch_plan.candidate_root_filesystem_digest,
                label="candidate root filesystem",
            ),
        )

    identities = observe_files()

    def require_stable() -> None:
        if _observe_darwin_host_identity() != host_identity:
            raise VerifierVMArtifactDrift("candidate Darwin host identity drifted")
        if _directory_identity(parent, label="candidate temporary parent") != parent_identity:
            raise VerifierVMArtifactDrift("candidate temporary parent drifted")
        if observe_files() != identities:
            raise VerifierVMArtifactDrift("candidate runner/artifact identity drifted")
        if candidate_host_adapter_implementation_digest_v2() != (
            launch_plan.host_adapter_implementation_digest
        ):
            raise VerifierVMArtifactDrift("candidate host adapter source drifted")

    require_stable()
    workspace_raw = tempfile.mkdtemp(prefix="proofgraph-vm-enrollment-", dir=parent)
    workspace = Path(workspace_raw)
    try:
        os.chmod(workspace, 0o700)
        request_path = workspace / "request.json"
        response_path = workspace / "response.json"
        scratch_path = workspace / "scratch.raw"
        manifest_path = workspace / "launch.json"
        staged_runner_path = workspace / "runner"
        _write_new_private(request_path, request_bytes, label="candidate request")
        launch_manifest = canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": launch_plan.runner_profile,
                "host_architecture": launch_plan.host_architecture,
                "guest_architecture": launch_plan.architecture,
                "kernel": {
                    "path": launch_plan.kernel_path,
                    "digest": launch_plan.kernel_image_digest,
                },
                "initial_ramdisk": {
                    "path": launch_plan.initial_ramdisk_path,
                    "digest": launch_plan.candidate_initial_ramdisk_digest,
                },
                "root_disk": {
                    "path": launch_plan.root_filesystem_path,
                    "digest": launch_plan.candidate_root_filesystem_digest,
                },
                "scratch_path": scratch_path.as_posix(),
                "scratch_bytes": launch_plan.scratch_disk_bytes,
                "cpu_count": launch_plan.virtual_cpu_count,
                "memory_bytes": launch_plan.vm_memory_bytes,
                "guest_port": launch_plan.guest_port,
                "kernel_command_line": launch_plan.kernel_command_line,
                "request_path": request_path.as_posix(),
                "response_path": response_path.as_posix(),
                "startup_timeout_seconds": launch_plan.runner_startup_timeout_seconds,
                "timeout_seconds": launch_plan.timeout_seconds,
                "response_grace_seconds": launch_plan.runner_response_grace_seconds,
                "maximum_response_bytes": launch_plan.maximum_response_bytes,
            }
        )
        if len(launch_manifest) > _MAX_MANIFEST_BYTES:
            raise VerifierVMRunnerError("candidate launch manifest exceeds its cap")
        _write_new_private(manifest_path, launch_manifest, label="candidate launch manifest")
        _require_absent(response_path, label="candidate response")
        _require_absent(scratch_path, label="candidate scratch image")
        require_stable()
        staged_runner = _stage_exact_runner(identities[0], staged_runner_path)
        require_stable()
        runner = staged_runner.path.as_posix()
        try:
            process = subprocess.Popen(
                [runner, "run", manifest_path.as_posix()],
                executable=runner,
                cwd=workspace,
                env={
                    "HOME": workspace.as_posix(),
                    "LANG": "C",
                    "LC_ALL": "C",
                    "PATH": "",
                    "TMPDIR": workspace.as_posix(),
                    "TZ": "UTC",
                },
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
                umask=0o077,
            )
        except OSError as exc:
            raise VerifierVMRunnerError("cannot launch candidate Swift runner") from exc
        try:
            stdout, stderr = _bounded_capture(
                process,
                timeout_seconds=(
                    launch_plan.timeout_seconds
                    + launch_plan.runner_startup_timeout_seconds
                    + launch_plan.runner_response_grace_seconds
                    + launch_plan.runner_cleanup_grace_seconds
                ),
            )
        except BaseException:
            _kill_process_group(process)
            raise
        _require_process_group_absent(process)
        require_stable()
        if _file_identity(
            staged_runner.path,
            expected_digest=staged_runner.digest,
            label="candidate staged runner",
            executable=True,
        ) != staged_runner:
            raise VerifierVMArtifactDrift("candidate staged runner drifted")
        _require_absent(
            scratch_path,
            label="candidate scratch image after runner exit",
        )
        if process.returncode != 0:
            raise VerifierVMRunnerError(
                f"candidate Swift runner exited nonzero ({process.returncode})"
            )
        if stderr:
            raise VerifierVMRunnerError("candidate Swift runner emitted stderr")
        response = _read_new_canonical_response(
            response_path,
            maximum_bytes=launch_plan.maximum_response_bytes,
        )
        LinuxVerifierVMCandidateResponseV2.from_bytes(response)
        expected_status = canonical_json_bytes(
            {
                "profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
                "response_digest": sha256_digest(response),
            }
        ) + b"\n"
        if stdout != expected_status:
            raise VerifierVMRunnerError(
                "candidate Swift status does not bind exact response bytes"
            )
        receipt = LinuxVerifierVMCandidateRunReceiptV2(
            launch_plan_digest=launch_plan.plan_digest,
            request_digest=request.request_digest,
            launch_manifest_base64=base64.b64encode(launch_manifest).decode("ascii"),
            launch_manifest_digest=sha256_digest(launch_manifest),
            launch_manifest_size=len(launch_manifest),
            runner_status_base64=base64.b64encode(stdout).decode("ascii"),
            runner_status_digest=sha256_digest(stdout),
            runner_status_size=len(stdout),
            response_base64=base64.b64encode(response).decode("ascii"),
            response_digest=sha256_digest(response),
            response_size=len(response),
        ).with_digest()
        receipt.require_for(launch_plan, request)
        return receipt
    finally:
        try:
            shutil.rmtree(workspace)
        except OSError as exc:
            raise VerifierVMRunnerError(
                "cannot remove candidate VM run workspace"
            ) from exc
        _require_absent(
            workspace,
            label="candidate VM run workspace after cleanup",
        )
        require_stable()


__all__ = [
    "LinuxVerifierVMHostPaths",
    "MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS",
    "MacOSLinuxVerifierVMHostAdapter",
    "candidate_host_adapter_implementation_digest_v2",
    "run_candidate_enrollment_v2",
    "VerifierVMArtifactDrift",
    "VerifierVMRunnerError",
    "VerifierVMRunnerTimeout",
]
