"""Fail-closed host adapter for the macOS Linux-verifier VM runner.

This module is deliberately below the ProofGraph authority boundary.  It
turns one digest-bound :class:`LinuxVerifierVMRunRequest` into the exact launch
manifest consumed by the Swift runner and returns only the guest's raw,
canonical response bytes.  It does not interpret those bytes as execution
evidence and cannot create a receipt, deployment review, approval,
authority-state transition, or claim-status transition.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import platform
import resource
import secrets
import selectors
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Final

from ._verification_filesystem_safety_v2 import (
    durable_sync_v2,
    require_no_extended_darwin_acl_v2 as _require_no_extended_darwin_acl_fd_v2,
)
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
    "proofgraph.macos-linux-verifier-vm-host-configuration/2"
)
MACOS_LINUX_VERIFIER_VM_RUNNER_PROCESS_CONTAINMENT: Final = (
    "hard-rlimit-nproc-zero-and-same-uid-process-exclusion"
)
MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE: Final = (
    "proofgraph.macos-linux-verifier-vm-host-containment/1"
)
MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE: Final = (
    "descriptor-statvfs-f-fsid"
)
MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY: Final = (
    "explicit-current-euid-owned-mode-0700-symlink-and-extended-acl-free-chain"
)
MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY: Final = (
    "vm-launch-artifact-symlink-and-extended-acl-free-root-or-current-euid-owned-"
    "no-group-world-write"
)
MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY: Final = (
    "immediate-prelaunch-self-ancestry-and-observer-only"
)
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_REQUEST_BYTES = MAX_VM_PROTOCOL_REQUEST_BYTES
_MAX_RESPONSE_BYTES = MAX_VM_PROTOCOL_RESPONSE_BYTES


def _require_no_extended_darwin_acl(descriptor: int, *, label: str) -> None:
    try:
        _require_no_extended_darwin_acl_fd_v2(descriptor, label=label)
    except OSError as exc:
        raise VerifierVMRunnerError(
            f"{label} has unsafe or unprovable extended-ACL custody"
        ) from exc
_MAX_CAPTURE_BYTES = 64 * 1024
_MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024 * 1024
_MAX_SCRATCH_BYTES_SWIFT = 512 * 1024 * 1024 * 1024
_READ_CHUNK_BYTES = 1024 * 1024
_MAX_PRIVATE_WORKSPACE_ENTRIES = 16
_MAX_PARENT_CHAIN_COMPONENTS = 256
_MAX_DARWIN_PROCESS_OBSERVATION_BYTES = 8 * 1024 * 1024
_MAX_DARWIN_PROCESS_OBSERVATIONS = 131_072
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
    group: int
    link_count: int
    size: int
    mtime_ns: int
    ctime_ns: int
    filesystem_id: int
    parent_chain: tuple[_DirectoryIdentity, ...]

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "digest": self.digest,
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "owner": self.owner,
            "group": self.group,
            "link_count": self.link_count,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
            "filesystem_id": self.filesystem_id,
            "parent_chain": [item.identity_object() for item in self.parent_chain],
        }


@dataclass(frozen=True, slots=True)
class _DirectoryIdentity:
    path: Path
    device: int
    inode: int
    mode: int
    owner: int
    group: int
    filesystem_id: int

    def identity_object(self) -> dict[str, object]:
        return {
            "path": self.path.as_posix(),
            "device": self.device,
            "inode": self.inode,
            "mode": self.mode,
            "owner": self.owner,
            "group": self.group,
            "filesystem_id": self.filesystem_id,
        }


@dataclass(frozen=True, slots=True)
class _DirectoryBinding:
    directory: _DirectoryIdentity
    parent_chain: tuple[_DirectoryIdentity, ...]

    def identity_object(self) -> dict[str, object]:
        return {
            **self.directory.identity_object(),
            "parent_chain": [item.identity_object() for item in self.parent_chain],
        }


@dataclass(frozen=True, slots=True)
class _HostCredentialIdentity:
    real_uid: int
    effective_uid: int
    real_gid: int
    effective_gid: int

    def identity_object(self) -> dict[str, int]:
        return {
            "real_uid": self.real_uid,
            "effective_uid": self.effective_uid,
            "real_gid": self.real_gid,
            "effective_gid": self.effective_gid,
        }


@dataclass(frozen=True, slots=True)
class _DarwinProcessIdentity:
    process_id: int
    parent_process_id: int
    real_uid: int
    effective_uid: int
    real_gid: int
    effective_gid: int


@dataclass(slots=True)
class _PrivateWorkspace:
    path: Path
    name: str
    parent_descriptor: int
    directory_descriptor: int
    parent_identity: _DirectoryIdentity
    directory_identity: _DirectoryIdentity
    closed: bool = False


@dataclass(slots=True)
class _ProcessGroupLifecycle:
    """Track whether one contained runner can still reach its workspace.

    A process-group observation covers the contained runner process only after
    the child has inherited the hard no-fork limit; it does not cover the
    launchd-managed Virtualization.framework XPC service. ``launch_attempted``
    deliberately becomes true before ``Popen``: an asynchronous exception can
    otherwise lose the only child identity while cleanup removes a workspace
    that the untracked child may still be using.
    """

    launch_attempted: bool = False
    started: bool = False
    descendant_creation_denied: bool = False
    forced_termination_attempted: bool = False
    runner_group_absence_proven: bool = True
    successful_protocol_validated: bool = False

    def mark_launch_attempted(self) -> None:
        if self.launch_attempted:
            raise AssertionError("runner launch was attempted more than once")
        self.launch_attempted = True
        self.runner_group_absence_proven = False

    def mark_started(self, *, descendant_creation_denied: bool) -> None:
        if not self.launch_attempted:
            raise AssertionError("runner started before its launch attempt was marked")
        if type(descendant_creation_denied) is not bool:
            raise AssertionError("runner containment observation must be exact")
        if self.started:
            if self.descendant_creation_denied != descendant_creation_denied:
                raise AssertionError("runner containment observation changed")
            return
        self.started = True
        self.descendant_creation_denied = descendant_creation_denied

    def mark_forced_termination(self) -> None:
        if not self.launch_attempted:
            raise AssertionError("runner termination preceded its launch attempt")
        self.forced_termination_attempted = True

    def mark_absent(self) -> None:
        if not self.started:
            raise VerifierVMRunnerError(
                "cannot prove absence for a runner whose identity was not captured"
            )
        if not self.descendant_creation_denied:
            raise VerifierVMRunnerError(
                "cannot prove runner-group absence without inherited "
                "descendant-creation denial"
            )
        self.runner_group_absence_proven = True

    def mark_successful_protocol(self, *, returncode: int) -> None:
        if (
            not self.started
            or not self.descendant_creation_denied
            or self.forced_termination_attempted
            or not self.runner_group_absence_proven
            or type(returncode) is not int
            or returncode != 0
        ):
            raise VerifierVMRunnerError(
                "cannot authorize cleanup without a normal contained runner exit"
            )
        self.successful_protocol_validated = True

    @property
    def cleanup_safe(self) -> bool:
        return not self.launch_attempted or (
            self.runner_group_absence_proven
            and self.successful_protocol_validated
        )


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
    if (
        not raw
        or "\0" in raw
        or not path.is_absolute()
        or raw.startswith("//")
        or any(part in {".", ".."} for part in path.parts[1:])
    ):
        raise VerifierVMRunnerError(
            f"{label} must be an absolute, NUL-free path"
        )
    return path


def _observe_host_credential_identity() -> _HostCredentialIdentity:
    identity = _HostCredentialIdentity(
        real_uid=os.getuid(),
        effective_uid=os.geteuid(),
        real_gid=os.getgid(),
        effective_gid=os.getegid(),
    )
    for value in (
        identity.real_uid,
        identity.effective_uid,
        identity.real_gid,
        identity.effective_gid,
    ):
        if type(value) is not int or not 0 <= value <= 0xFFFFFFFE:
            raise VerifierVMRunnerError("host credential identity is invalid")
    return identity


def _require_darwin_verifier_credential(
    identity: _HostCredentialIdentity,
) -> None:
    if type(identity) is not _HostCredentialIdentity:
        raise VerifierVMRunnerError("Darwin verifier credential identity is inexact")
    if (
        identity.real_uid == 0
        or identity.effective_uid == 0
        or identity.real_uid != identity.effective_uid
    ):
        raise VerifierVMRunnerError(
            "the Darwin VM runner requires one dedicated non-root verifier "
            "credential with matching real and effective UIDs"
        )
    if identity.real_gid != identity.effective_gid:
        raise VerifierVMRunnerError(
            "the Darwin VM runner requires matching real and effective GIDs"
        )


def _descriptor_filesystem_id(descriptor: int, *, label: str) -> int:
    try:
        filesystem_id = os.fstatvfs(descriptor).f_fsid
    except (AttributeError, OSError) as exc:
        raise VerifierVMRunnerError(
            f"{label} filesystem identity is unavailable"
        ) from exc
    if (
        type(filesystem_id) is not int
        or not 0 <= filesystem_id <= 0xFFFFFFFFFFFFFFFF
    ):
        raise VerifierVMRunnerError(f"{label} filesystem identity is invalid")
    return filesystem_id


def _opened_directory_identity(
    path: Path,
    descriptor: int,
    *,
    label: str,
    require_acl_free: bool = True,
) -> _DirectoryIdentity:
    if require_acl_free:
        _require_no_extended_darwin_acl(descriptor, label=label)
    observed = os.fstat(descriptor)
    if not stat.S_ISDIR(observed.st_mode):
        raise VerifierVMRunnerError(f"{label} must be a directory")
    return _DirectoryIdentity(
        path=path,
        device=observed.st_dev,
        inode=observed.st_ino,
        mode=observed.st_mode,
        owner=observed.st_uid,
        group=observed.st_gid,
        filesystem_id=_descriptor_filesystem_id(descriptor, label=label),
    )


def _require_trusted_parent_component(
    identity: _DirectoryIdentity,
    *,
    trusted_uid: int,
    label: str,
) -> None:
    if identity.owner not in {0, trusted_uid}:
        raise VerifierVMRunnerError(
            f"{label} parent chain contains a directory with an untrusted owner"
        )
    if identity.mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise VerifierVMRunnerError(
            f"{label} parent chain contains a group/world-writable directory"
        )


def _trusted_parent_chain_identity(
    path: Path,
    *,
    trusted_uid: int,
    label: str,
    require_acl_free: bool,
) -> tuple[_DirectoryIdentity, ...]:
    """Open every parent without following links and bind exact custody."""

    path = _validate_absolute_ascii_path(path, label=label)
    parent = path.parent
    components = parent.parts
    if (
        not components
        or components[0] != os.sep
        or len(components) > _MAX_PARENT_CHAIN_COMPONENTS
    ):
        raise VerifierVMRunnerError(f"{label} parent chain is invalid or too deep")
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    if not getattr(os, "O_DIRECTORY", 0) or not getattr(os, "O_NOFOLLOW", 0):
        raise VerifierVMRunnerError(
            f"{label} symlink-free parent-chain observation is unavailable"
        )
    try:
        current_descriptor = os.open(os.sep, directory_flags)
    except OSError as exc:
        raise VerifierVMRunnerError(f"{label} root parent cannot be opened") from exc
    identities: list[_DirectoryIdentity] = []
    current_path = Path(os.sep)
    try:
        root = _opened_directory_identity(
            current_path,
            current_descriptor,
            label=f"{label} parent /",
            require_acl_free=require_acl_free,
        )
        _require_trusted_parent_component(
            root,
            trusted_uid=trusted_uid,
            label=label,
        )
        identities.append(root)
        for component in components[1:]:
            if component in {"", ".", ".."}:
                raise VerifierVMRunnerError(f"{label} parent chain is noncanonical")
            try:
                named = os.stat(
                    component,
                    dir_fd=current_descriptor,
                    follow_symlinks=False,
                )
                next_descriptor = os.open(
                    component,
                    directory_flags,
                    dir_fd=current_descriptor,
                )
            except OSError as exc:
                raise VerifierVMRunnerError(
                    f"{label} parent chain is unavailable or contains a symlink"
                ) from exc
            next_path = current_path / component
            try:
                opened = _opened_directory_identity(
                    next_path,
                    next_descriptor,
                    label=f"{label} parent {next_path.as_posix()}",
                    require_acl_free=require_acl_free,
                )
                if (
                    named.st_dev,
                    named.st_ino,
                    named.st_mode,
                    named.st_uid,
                    named.st_gid,
                ) != (
                    opened.device,
                    opened.inode,
                    opened.mode,
                    opened.owner,
                    opened.group,
                ):
                    raise VerifierVMArtifactDrift(
                        f"{label} parent chain changed while being opened"
                    )
                _require_trusted_parent_component(
                    opened,
                    trusted_uid=trusted_uid,
                    label=label,
                )
            except BaseException:
                os.close(next_descriptor)
                raise
            os.close(current_descriptor)
            current_descriptor = next_descriptor
            current_path = next_path
            identities.append(opened)
    finally:
        os.close(current_descriptor)
    return tuple(identities)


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
    require_parent_acl_free: bool = True,
) -> _FileIdentity:
    path = _validate_absolute_ascii_path(path, label=label)
    trusted_uid = os.geteuid()
    parent_chain = _trusted_parent_chain_identity(
        path,
        trusted_uid=trusted_uid,
        label=label,
        require_acl_free=require_parent_acl_free,
    )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMRunnerError(f"{label} cannot be opened safely") from exc
    try:
        _require_no_extended_darwin_acl(descriptor, label=label)
        before = os.fstat(descriptor)
        before_filesystem_id = _descriptor_filesystem_id(descriptor, label=label)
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
        _require_no_extended_darwin_acl(descriptor, label=label)
        stable_fields = (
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
        if any(getattr(before, name) != getattr(after, name) for name in stable_fields):
            raise VerifierVMArtifactDrift(f"{label} changed while being hashed")
        after_filesystem_id = _descriptor_filesystem_id(descriptor, label=label)
        if after_filesystem_id != before_filesystem_id:
            raise VerifierVMArtifactDrift(
                f"{label} filesystem identity changed while being hashed"
            )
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
        observed_parent_chain = _trusted_parent_chain_identity(
            path,
            trusted_uid=trusted_uid,
            label=label,
            require_acl_free=require_parent_acl_free,
        )
        if observed_parent_chain != parent_chain:
            raise VerifierVMArtifactDrift(
                f"{label} parent-chain custody changed while being hashed"
            )
        return _FileIdentity(
            path=path,
            digest=observed_digest,
            device=after.st_dev,
            inode=after.st_ino,
            mode=after.st_mode,
            owner=after.st_uid,
            group=after.st_gid,
            link_count=after.st_nlink,
            size=after.st_size,
            mtime_ns=after.st_mtime_ns,
            ctime_ns=after.st_ctime_ns,
            filesystem_id=after_filesystem_id,
            parent_chain=parent_chain,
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
        identity = _opened_directory_identity(path, descriptor, label=label)
        if identity.owner not in {0, os.geteuid()}:
            raise VerifierVMRunnerError(f"{label} has an untrusted owner")
        writable_by_others = identity.mode & (stat.S_IWGRP | stat.S_IWOTH)
        if writable_by_others and identity.mode & stat.S_ISVTX == 0:
            raise VerifierVMRunnerError(
                f"{label} must be private or a sticky trusted temporary directory"
            )
        named = os.lstat(path)
        if (
            named.st_dev,
            named.st_ino,
            named.st_mode,
            named.st_uid,
            named.st_gid,
        ) != (
            identity.device,
            identity.inode,
            identity.mode,
            identity.owner,
            identity.group,
        ):
            raise VerifierVMArtifactDrift(f"{label} path identity drifted")
        return identity
    finally:
        os.close(descriptor)


def _private_temporary_parent_binding(
    path: Path,
    *,
    credential: _HostCredentialIdentity,
    label: str,
) -> _DirectoryBinding:
    path = _validate_absolute_ascii_path(path, label=label)
    parent_chain = _trusted_parent_chain_identity(
        path,
        trusted_uid=credential.effective_uid,
        label=label,
        require_acl_free=True,
    )
    directory = _directory_identity(path, label=label)
    if directory.owner != credential.effective_uid:
        raise VerifierVMRunnerError(
            f"{label} must be owned by the current effective UID"
        )
    if stat.S_IMODE(directory.mode) != 0o700:
        raise VerifierVMRunnerError(f"{label} must have mode exactly 0700")
    observed_parent_chain = _trusted_parent_chain_identity(
        path,
        trusted_uid=credential.effective_uid,
        label=label,
        require_acl_free=True,
    )
    if observed_parent_chain != parent_chain:
        raise VerifierVMArtifactDrift(
            f"{label} parent-chain custody changed while being bound"
        )
    return _DirectoryBinding(
        directory=directory,
        parent_chain=parent_chain,
    )


def _matches_directory_identity(
    metadata: os.stat_result,
    identity: _DirectoryIdentity,
) -> bool:
    return (
        stat.S_ISDIR(metadata.st_mode)
        and metadata.st_dev == identity.device
        and metadata.st_ino == identity.inode
        and metadata.st_mode == identity.mode
        and metadata.st_uid == identity.owner
        and metadata.st_gid == identity.group
    )


def _require_private_workspace_stable(
    workspace: _PrivateWorkspace,
    *,
    label: str,
) -> None:
    if workspace.closed:
        raise VerifierVMRunnerError(f"{label} is already closed")
    try:
        if _directory_identity(
            workspace.parent_identity.path,
            label=f"{label} parent",
        ) != workspace.parent_identity:
            raise VerifierVMArtifactDrift(f"{label} parent path drifted")
        parent_opened = os.fstat(workspace.parent_descriptor)
        child_named = os.stat(
            workspace.name,
            dir_fd=workspace.parent_descriptor,
            follow_symlinks=False,
        )
        child_path = workspace.path.lstat()
        child_opened = os.fstat(workspace.directory_descriptor)
        _require_no_extended_darwin_acl(
            workspace.parent_descriptor,
            label=f"{label} parent",
        )
        _require_no_extended_darwin_acl(
            workspace.directory_descriptor,
            label=label,
        )
    except VerifierVMRunnerError:
        raise
    except OSError as exc:
        raise VerifierVMArtifactDrift(f"{label} identity became unavailable") from exc
    if not _matches_directory_identity(parent_opened, workspace.parent_identity):
        raise VerifierVMArtifactDrift(f"{label} parent capability drifted")
    for observed in (child_named, child_path, child_opened):
        if not _matches_directory_identity(observed, workspace.directory_identity):
            raise VerifierVMArtifactDrift(f"{label} path or capability drifted")


def _create_private_workspace(
    parent_identity: _DirectoryIdentity,
    *,
    prefix: str,
    label: str,
) -> _PrivateWorkspace:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        parent_descriptor = os.open(parent_identity.path, flags)
    except OSError as exc:
        raise VerifierVMRunnerError(f"{label} parent cannot be pinned") from exc
    directory_descriptor: int | None = None
    created_name: str | None = None
    try:
        _require_no_extended_darwin_acl(
            parent_descriptor,
            label=f"{label} parent",
        )
        if not _matches_directory_identity(
            os.fstat(parent_descriptor),
            parent_identity,
        ):
            raise VerifierVMArtifactDrift(f"{label} parent changed while opening")
        if _directory_identity(
            parent_identity.path,
            label=f"{label} parent",
        ) != parent_identity:
            raise VerifierVMArtifactDrift(f"{label} parent path changed")
        for _ in range(128):
            candidate = f"{prefix}{secrets.token_hex(16)}"
            try:
                os.mkdir(candidate, 0o700, dir_fd=parent_descriptor)
            except FileExistsError:
                continue
            created_name = candidate
            break
        if created_name is None:
            raise VerifierVMRunnerError(f"cannot reserve a unique {label}")
        # mkdir modes are filtered by the inherited process umask. This
        # non-destructive chmod names only the just-created unpredictable child;
        # the inode is then pinned and matched before any payload is written.
        os.chmod(
            created_name,
            0o700,
            dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        named = os.stat(
            created_name,
            dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        if (
            not stat.S_ISDIR(named.st_mode)
            or named.st_uid != os.geteuid()
            or stat.S_IMODE(named.st_mode) != 0o700
        ):
            raise VerifierVMRunnerError(f"new {label} has an unsafe identity")
        directory_descriptor = os.open(
            created_name,
            flags,
            dir_fd=parent_descriptor,
        )
        _require_no_extended_darwin_acl(directory_descriptor, label=label)
        opened = os.fstat(directory_descriptor)
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise VerifierVMArtifactDrift(f"{label} changed while being pinned")
        workspace_path = parent_identity.path / created_name
        directory_identity = _DirectoryIdentity(
            path=workspace_path,
            device=opened.st_dev,
            inode=opened.st_ino,
            mode=opened.st_mode,
            owner=opened.st_uid,
            group=opened.st_gid,
            filesystem_id=_descriptor_filesystem_id(
                directory_descriptor,
                label=label,
            ),
        )
        workspace = _PrivateWorkspace(
            path=workspace_path,
            name=created_name,
            parent_descriptor=parent_descriptor,
            directory_descriptor=directory_descriptor,
            parent_identity=parent_identity,
            directory_identity=directory_identity,
        )
        _require_private_workspace_stable(workspace, label=label)
        with os.scandir(directory_descriptor) as entries:
            if next(entries, None) is not None:
                raise VerifierVMRunnerError(f"new {label} is not empty")
        durable_sync_v2(directory_descriptor)
        durable_sync_v2(parent_descriptor)
        _require_private_workspace_stable(workspace, label=label)
        return workspace
    except BaseException:
        if directory_descriptor is not None:
            try:
                os.close(directory_descriptor)
            except OSError:
                pass
        try:
            os.close(parent_descriptor)
        except OSError:
            pass
        raise


def _private_workspace_member_identity(
    metadata: os.stat_result,
    *,
    label: str,
) -> tuple[int, ...]:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_nlink != 1
        or bool(metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH))
    ):
        raise VerifierVMRunnerError(f"{label} has an unsafe cleanup identity")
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


def _cleanup_private_workspace(
    workspace: _PrivateWorkspace,
    *,
    allowed_names: frozenset[str],
    label: str,
) -> None:
    """Remove only a bounded exact inventory through pinned capabilities."""

    if (
        type(allowed_names) is not frozenset
        or not allowed_names
        or len(allowed_names) > _MAX_PRIVATE_WORKSPACE_ENTRIES
        or any(
            type(name) is not str
            or not name
            or "/" in name
            or name in {".", ".."}
            for name in allowed_names
        )
    ):
        raise VerifierVMRunnerError("private workspace cleanup policy is invalid")
    primary: BaseException | None = None
    try:
        _require_private_workspace_stable(workspace, label=label)
        names: list[str] = []
        with os.scandir(workspace.directory_descriptor) as entries:
            for entry in entries:
                if len(names) >= _MAX_PRIVATE_WORKSPACE_ENTRIES:
                    raise VerifierVMRunnerError(
                        f"{label} inventory exceeds its cleanup bound"
                    )
                if entry.name not in allowed_names:
                    raise VerifierVMRunnerError(
                        f"{label} contains an unexpected entry; residue preserved"
                    )
                names.append(entry.name)
        identities: dict[str, tuple[int, ...]] = {}
        for name in sorted(names):
            named = os.stat(
                name,
                dir_fd=workspace.directory_descriptor,
                follow_symlinks=False,
            )
            expected = _private_workspace_member_identity(
                named,
                label=f"{label} member {name}",
            )
            member_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            member_flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(
                os,
                "O_NONBLOCK",
                0,
            )
            descriptor = os.open(
                name,
                member_flags,
                dir_fd=workspace.directory_descriptor,
            )
            try:
                _require_no_extended_darwin_acl(
                    descriptor,
                    label=f"{label} member {name}",
                )
                if _private_workspace_member_identity(
                    os.fstat(descriptor),
                    label=f"{label} member {name}",
                ) != expected:
                    raise VerifierVMArtifactDrift(
                        f"{label} member {name} changed while being pinned"
                    )
            finally:
                os.close(descriptor)
            identities[name] = expected
        _require_private_workspace_stable(workspace, label=label)
        for name in sorted(identities):
            current = os.stat(
                name,
                dir_fd=workspace.directory_descriptor,
                follow_symlinks=False,
            )
            if _private_workspace_member_identity(
                current,
                label=f"{label} member {name}",
            ) != identities[name]:
                raise VerifierVMArtifactDrift(
                    f"{label} member {name} changed before cleanup"
                )
            os.unlink(name, dir_fd=workspace.directory_descriptor)
        with os.scandir(workspace.directory_descriptor) as entries:
            if next(entries, None) is not None:
                raise VerifierVMRunnerError(
                    f"{label} is not empty after bounded cleanup"
                )
        durable_sync_v2(workspace.directory_descriptor)
        _require_private_workspace_stable(workspace, label=label)
        named = os.stat(
            workspace.name,
            dir_fd=workspace.parent_descriptor,
            follow_symlinks=False,
        )
        if not _matches_directory_identity(named, workspace.directory_identity):
            raise VerifierVMArtifactDrift(f"{label} changed before removal")
        os.rmdir(workspace.name, dir_fd=workspace.parent_descriptor)
        durable_sync_v2(workspace.parent_descriptor)
        try:
            os.stat(
                workspace.name,
                dir_fd=workspace.parent_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise VerifierVMRunnerError(f"{label} remained after bounded cleanup")
        if _directory_identity(
            workspace.parent_identity.path,
            label=f"{label} parent",
        ) != workspace.parent_identity:
            raise VerifierVMArtifactDrift(f"{label} parent drifted during cleanup")
    except BaseException as exc:
        primary = exc
    try:
        _close_private_workspace_capabilities(workspace, label=label)
    except BaseException as exc:
        if primary is None:
            primary = exc
    if primary is not None:
        raise VerifierVMRunnerError(
            f"cannot safely complete cleanup of the private {label}; no "
            "recursive or path-based retry was attempted"
        ) from primary


def _close_private_workspace_capabilities(
    workspace: _PrivateWorkspace,
    *,
    label: str,
) -> None:
    """Close pinned workspace capabilities without deleting any pathname."""

    if workspace.closed:
        raise VerifierVMRunnerError(f"{label} is already closed")
    primary: BaseException | None = None
    workspace.closed = True
    for descriptor in (
        workspace.directory_descriptor,
        workspace.parent_descriptor,
    ):
        try:
            os.close(descriptor)
        except BaseException as exc:
            if primary is None:
                primary = exc
    if primary is not None:
        raise VerifierVMRunnerError(
            f"cannot close the private {label} capabilities safely"
        ) from primary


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
        _require_no_extended_darwin_acl(descriptor, label=label)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise VerifierVMRunnerError(f"cannot write private {label}")
            view = view[written:]
        durable_sync_v2(descriptor)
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
        _require_no_extended_darwin_acl(
            source_descriptor,
            label="VM runner executable",
        )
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
        _require_no_extended_darwin_acl(
            destination_descriptor,
            label="private staged VM runner",
        )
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
        durable_sync_v2(destination_descriptor)
        after = os.fstat(source_descriptor)
        _require_no_extended_darwin_acl(
            source_descriptor,
            label="VM runner executable",
        )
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


def _observe_darwin_processes(
) -> tuple[tuple[_DarwinProcessIdentity, ...], int]:
    """Take one bounded kernel-backed process snapshot through Darwin ps."""

    if sys.platform != "darwin":
        raise VerifierVMRunnerError("Darwin process observation requires Darwin")
    try:
        observer = subprocess.Popen(
            [
                "/bin/ps",
                "-axo",
                "pid=,ppid=,ruid=,uid=,rgid=,gid=",
            ],
            cwd="/",
            env={"LANG": "C", "LC_ALL": "C", "PATH": "", "TZ": "UTC"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise VerifierVMRunnerError("cannot start Darwin process observation") from exc
    observer_pid = observer.pid
    try:
        payload, _ = observer.communicate(timeout=2.0)
    except subprocess.TimeoutExpired as exc:
        observer.kill()
        observer.wait()
        raise VerifierVMRunnerError("Darwin process observation timed out") from exc
    if (
        observer.returncode != 0
        or type(payload) is not bytes
        or not payload
        or len(payload) > _MAX_DARWIN_PROCESS_OBSERVATION_BYTES
    ):
        raise VerifierVMRunnerError("Darwin process observation failed closed")
    try:
        lines = payload.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise VerifierVMRunnerError("Darwin process observation is not ASCII") from exc
    if not lines or len(lines) > _MAX_DARWIN_PROCESS_OBSERVATIONS:
        raise VerifierVMRunnerError("Darwin process observation is unbounded")
    processes: list[_DarwinProcessIdentity] = []
    seen: set[int] = set()
    for line in lines:
        fields = line.split()
        if len(fields) != 6:
            raise VerifierVMRunnerError("Darwin process observation is malformed")
        try:
            values = tuple(int(field, 10) for field in fields)
        except ValueError as exc:
            raise VerifierVMRunnerError(
                "Darwin process observation is malformed"
            ) from exc
        process = _DarwinProcessIdentity(*values)
        if (
            not 1 <= process.process_id <= 0x7FFFFFFF
            or not 0 <= process.parent_process_id <= 0x7FFFFFFF
            or process.process_id in seen
            or any(
                type(value) is not int or not 0 <= value <= 0xFFFFFFFE
                for value in (
                    process.real_uid,
                    process.effective_uid,
                    process.real_gid,
                    process.effective_gid,
                )
            )
        ):
            raise VerifierVMRunnerError("Darwin process observation is invalid")
        seen.add(process.process_id)
        processes.append(process)
    return tuple(sorted(processes, key=lambda item: item.process_id)), observer_pid


def _require_related_same_uid_process_snapshot(
    processes: tuple[_DarwinProcessIdentity, ...],
    *,
    observer_pid: int,
    current_pid: int,
    credential: _HostCredentialIdentity,
) -> None:
    if (
        type(processes) is not tuple
        or not processes
        or any(type(item) is not _DarwinProcessIdentity for item in processes)
        or type(observer_pid) is not int
        or type(current_pid) is not int
    ):
        raise VerifierVMRunnerError("Darwin process observation is inexact")
    by_pid = {item.process_id: item for item in processes}
    if len(by_pid) != len(processes):
        raise VerifierVMRunnerError("Darwin process observation has duplicate PIDs")
    current = by_pid.get(current_pid)
    observer = by_pid.get(observer_pid)
    expected_credential = (
        credential.real_uid,
        credential.effective_uid,
        credential.real_gid,
        credential.effective_gid,
    )
    if current is None or (
        current.real_uid,
        current.effective_uid,
        current.real_gid,
        current.effective_gid,
    ) != expected_credential:
        raise VerifierVMRunnerError(
            "current process differs from the bound verifier credential"
        )
    # Darwin's root-owned /bin/ps is setuid and may report effective UID 0
    # while retaining the invoking verifier's real UID/GID. It is allowed only
    # as the exact child PID returned by this observation launch and has exited
    # before this snapshot is evaluated.
    if (
        observer is None
        or observer.parent_process_id != current_pid
        or observer.real_uid != credential.real_uid
        or observer.effective_uid not in {credential.effective_uid, 0}
        or observer.real_gid != credential.real_gid
        or observer.effective_gid not in {credential.effective_gid, 0}
    ):
        raise VerifierVMRunnerError(
            "Darwin process observer identity is absent or unrelated"
        )

    allowed = {observer_pid}
    ancestor_pid = current_pid
    while ancestor_pid:
        if ancestor_pid in allowed:
            raise VerifierVMRunnerError("Darwin process ancestry contains a cycle")
        allowed.add(ancestor_pid)
        ancestor = by_pid.get(ancestor_pid)
        if ancestor is None:
            raise VerifierVMRunnerError("Darwin process ancestry is incomplete")
        ancestor_pid = ancestor.parent_process_id

    target_uid = credential.effective_uid
    unrelated = tuple(
        item.process_id
        for item in processes
        if (
            item.real_uid == target_uid or item.effective_uid == target_uid
        )
        and item.process_id not in allowed
    )
    if unrelated:
        raise VerifierVMRunnerError(
            "the Darwin verifier credential has unrelated same-UID processes"
        )


def _require_no_unrelated_same_uid_processes(
    credential: _HostCredentialIdentity,
) -> None:
    processes, observer_pid = _observe_darwin_processes()
    _require_related_same_uid_process_snapshot(
        processes,
        observer_pid=observer_pid,
        current_pid=os.getpid(),
        credential=credential,
    )


def _require_runner_process_containment_preflight(
    *,
    expected_credential: _HostCredentialIdentity,
) -> None:
    """Require the narrow host contract needed by the child pre-exec hook.

    CPython documents ``preexec_fn`` as unsafe when another Python thread can
    hold a lock across ``fork``.  Production operation already requires one
    dedicated verifier account and one single-threaded operator.  Enforce the
    observable parts of that contract here, and reject root on Darwin because
    ``RLIMIT_NPROC`` does not constrain a privileged child reliably.

    Portable tests exercise the adapter behind a mocked Darwin host observer,
    so the Darwin account/thread checks intentionally apply only on Darwin.
    The resource-limit primitive itself remains mandatory on every platform.
    """

    if not hasattr(resource, "RLIMIT_NPROC"):
        raise VerifierVMRunnerError(
            "runner descendant-creation denial is unavailable"
        )
    if sys.platform != "darwin":
        return
    observed_credential = _observe_host_credential_identity()
    if observed_credential != expected_credential:
        raise VerifierVMRunnerError("Darwin verifier credential identity drifted")
    _require_darwin_verifier_credential(observed_credential)
    if (
        threading.current_thread() is not threading.main_thread()
        or threading.active_count() != 1
        or len(sys._current_frames()) != 1
    ):
        raise VerifierVMRunnerError(
            "the Darwin VM runner requires a single-threaded operator launch"
        )
    _require_no_unrelated_same_uid_processes(observed_credential)


def _deny_runner_descendant_creation() -> None:
    """Install the inherited, irreversible runner no-fork boundary.

    This function runs in the child between ``fork`` and ``exec``.  A hard
    process limit of zero means the already-created runner may exec and use
    threads, but its non-root credential cannot create another host process
    that escapes the runner's process group with ``setsid`` or ``setpgid``.
    """

    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    if resource.getrlimit(resource.RLIMIT_NPROC) != (0, 0):
        raise OSError("runner process limit did not become hard zero")


def _launch_contained_runner(
    runner: str,
    manifest_path: Path,
    workspace: Path,
    lifecycle: _ProcessGroupLifecycle,
    *,
    expected_credential: _HostCredentialIdentity,
    failure_message: str,
) -> subprocess.Popen[bytes]:
    """Launch one runner with no host-descendant escape path.

    The launch attempt is recorded before entering ``Popen``.  If an
    asynchronous exception lands after the OS may have created a child but
    before Python captures its identity, callers retain the private workspace
    rather than deleting data from beneath an untracked process.
    """

    _require_runner_process_containment_preflight(
        expected_credential=expected_credential,
    )
    lifecycle.mark_launch_attempted()
    process: subprocess.Popen[bytes] | None = None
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
            preexec_fn=_deny_runner_descendant_creation,
        )
        # Popen returns only after the pre-exec hook and exec have succeeded.
        lifecycle.mark_started(descendant_creation_denied=True)
    except (OSError, subprocess.SubprocessError) as exc:
        # Popen normally reaps a child whose pre-exec/exec failed, but cleanup
        # remains conservative because no stable process identity was returned.
        raise VerifierVMRunnerError(failure_message) from exc
    except BaseException as launch_failure:
        # If assignment completed before the interruption, the identity is
        # available and bounded teardown can still establish absence.  If it
        # did not, launch_attempted keeps pathname cleanup disabled.
        if process is not None:
            try:
                lifecycle.mark_started(descendant_creation_denied=True)
                _kill_process_group(process, lifecycle=lifecycle)
            except BaseException as teardown_failure:
                launch_failure.add_note(
                    "process-group termination/revalidation after interrupted "
                    f"launch also failed: {teardown_failure!r}"
                )
        raise
    return process


def _kill_process_group(
    process: subprocess.Popen[bytes],
    *,
    lifecycle: _ProcessGroupLifecycle | None = None,
) -> None:
    """Kill/reap the leader and prove the complete process group is absent."""

    if lifecycle is not None:
        lifecycle.mark_forced_termination()
    termination_error: BaseException | None = None
    leader_reap_error: BaseException | None = None
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        termination_error = exc
        if process.poll() is None:
            try:
                process.kill()
            except OSError as fallback:
                termination_error = fallback
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired as exc:
        leader_reap_error = exc
        try:
            process.kill()
            process.wait(timeout=5)
            leader_reap_error = None
        except (OSError, subprocess.TimeoutExpired) as fallback:
            leader_reap_error = fallback
    except OSError as exc:
        leader_reap_error = exc

    deadline = time.monotonic() + 5.0
    while True:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            if lifecycle is not None:
                lifecycle.mark_absent()
            if leader_reap_error is not None:
                raise VerifierVMRunnerError(
                    "VM runner leader could not be reaped cleanly"
                ) from leader_reap_error
            return
        except PermissionError as exc:
            raise VerifierVMRunnerError(
                "cannot prove the VM runner process group was removed"
            ) from exc
        except OSError as exc:
            raise VerifierVMRunnerError(
                "cannot inspect the VM runner process group after termination"
            ) from exc
        if time.monotonic() >= deadline:
            raise VerifierVMRunnerError(
                "VM runner process group remained after bounded termination"
            ) from termination_error
        time.sleep(0.01)


def _require_process_group_absent(
    process: subprocess.Popen[bytes],
    *,
    lifecycle: _ProcessGroupLifecycle | None = None,
) -> None:
    """Require the runner's new process group to contain no residual member."""

    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        if lifecycle is not None:
            lifecycle.mark_absent()
        return
    except PermissionError as exc:
        raise VerifierVMRunnerError(
            "cannot prove the VM runner process group was removed"
        ) from exc
    except OSError as exc:
        raise VerifierVMRunnerError(
            "cannot inspect the VM runner process group"
        ) from exc
    failure = VerifierVMRunnerError(
        "VM runner left a residual process-group member"
    )
    try:
        _kill_process_group(process, lifecycle=lifecycle)
    except BaseException as teardown_failure:
        failure.add_note(
            "residual process-group termination/revalidation also failed: "
            f"{teardown_failure!r}"
        )
    raise failure


def _bounded_capture(
    process: subprocess.Popen[bytes],
    *,
    timeout_seconds: int,
    lifecycle: _ProcessGroupLifecycle | None = None,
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
                failure = VerifierVMRunnerTimeout(
                    "VM runner exceeded the request wall timeout"
                )
                try:
                    _kill_process_group(process, lifecycle=lifecycle)
                except BaseException as teardown_failure:
                    failure.add_note(
                        "process-group termination/revalidation also failed: "
                        f"{teardown_failure!r}"
                    )
                raise failure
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
                    failure = VerifierVMRunnerError(
                        "VM runner diagnostics exceed their byte cap"
                    )
                    try:
                        _kill_process_group(process, lifecycle=lifecycle)
                    except BaseException as teardown_failure:
                        failure.add_note(
                            "process-group termination/revalidation also failed: "
                            f"{teardown_failure!r}"
                        )
                    raise failure
        remaining = deadline - time.monotonic()
        if remaining <= 0 and process.poll() is None:
            failure = VerifierVMRunnerTimeout(
                "VM runner exceeded the request wall timeout"
            )
            try:
                _kill_process_group(process, lifecycle=lifecycle)
            except BaseException as teardown_failure:
                failure.add_note(
                    "process-group termination/revalidation also failed: "
                    f"{teardown_failure!r}"
                )
            raise failure
        try:
            process.wait(timeout=max(remaining, 0.001))
        except subprocess.TimeoutExpired as exc:
            failure = VerifierVMRunnerTimeout(
                "VM runner exceeded the request wall timeout"
            )
            try:
                _kill_process_group(process, lifecycle=lifecycle)
            except BaseException as teardown_failure:
                failure.add_note(
                    "process-group termination/revalidation also failed: "
                    f"{teardown_failure!r}"
                )
            raise failure from exc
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
        _require_no_extended_darwin_acl(descriptor, label="VM response")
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
        _require_no_extended_darwin_acl(descriptor, label="VM response")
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
        temporary_parent: Path,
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

        if not isinstance(temporary_parent, Path):
            raise VerifierVMRunnerError(
                "an explicit temporary parent pathlib.Path is required"
            )
        credential_identity = _observe_host_credential_identity()
        _require_darwin_verifier_credential(credential_identity)
        bound_temporary_parent = _validate_absolute_ascii_path(
            temporary_parent,
            label="temporary parent",
        )
        temporary_parent_binding = _private_temporary_parent_binding(
            bound_temporary_parent,
            credential=credential_identity,
            label="temporary parent",
        )

        self.image_manifest = image_manifest
        self.paths = paths
        self.guest_port = image_manifest.guest_port
        self.kernel_command_line = image_manifest.kernel_command_line
        self.maximum_response_bytes = maximum_response_bytes
        self.temporary_parent = bound_temporary_parent
        self._temporary_parent_binding = temporary_parent_binding
        self._temporary_parent_identity = temporary_parent_binding.directory
        self._credential_identity = credential_identity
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
            # A standard macOS home commonly has the restrictive
            # ``everyone deny delete`` ACL.  The already-loaded adapter source
            # is still descriptor/digest/direct-ACL bound; production package
            # installation custody is retained as separate review evidence.
            # Launch artifacts and the temporary parent do not receive this
            # exception.
            require_parent_acl_free=False,
        )
        # Preserve the existing serialized contract: this public field is the
        # exact adapter-file digest retained in the V1 host configuration.
        # Track the wider source closure independently for live drift checks
        # and candidate launch-plan binding.
        self.adapter_implementation_digest = self._adapter_identity.digest
        self._adapter_source_closure_digest = (
            candidate_host_adapter_implementation_digest_v2()
        )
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
            "host_containment": {
                "profile": MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE,
                "credential_identity": self._credential_identity.identity_object(),
                "filesystem_identity_source": (
                    MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE
                ),
                "temporary_parent_policy": (
                    MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY
                ),
                "artifact_custody_policy": (
                    MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY
                ),
                "same_uid_process_policy": (
                    MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY
                ),
                "dedicated_account_credential_custody": (
                    "external-evidence-required"
                ),
                "adapter_package_custody": "external-evidence-required",
            },
            "adapter_implementation": self._adapter_identity.identity_object(),
            "runner": runner.identity_object(),
            "kernel": kernel.identity_object(),
            "initial_ramdisk": ramdisk.identity_object(),
            "root_filesystem": root_filesystem.identity_object(),
            "temporary_parent": self._temporary_parent_binding.identity_object(),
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
            "runner_process_containment": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_PROCESS_CONTAINMENT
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
        current_credential = _observe_host_credential_identity()
        if current_credential != self._credential_identity:
            raise VerifierVMArtifactDrift("Darwin verifier credential identity drifted")
        _require_darwin_verifier_credential(current_credential)
        current_host = _observe_darwin_host_identity()
        if current_host != self._host_identity:
            raise VerifierVMArtifactDrift("Darwin host identity drifted")
        adapter = _file_identity(
            self._adapter_identity.path,
            expected_digest=self._adapter_identity.digest,
            label="VM host adapter implementation",
            require_parent_acl_free=False,
        )
        if adapter != self._adapter_identity:
            raise VerifierVMArtifactDrift(
                "VM host adapter implementation identity drifted"
            )
        if (
            candidate_host_adapter_implementation_digest_v2()
            != self._adapter_source_closure_digest
        ):
            raise VerifierVMArtifactDrift(
                "VM host adapter source closure drifted"
            )
        try:
            temporary_parent = _private_temporary_parent_binding(
                self._temporary_parent_identity.path,
                credential=self._credential_identity,
                label="temporary parent",
            )
        except VerifierVMRunnerError as exc:
            raise VerifierVMArtifactDrift("temporary parent identity drifted") from exc
        if temporary_parent != self._temporary_parent_binding:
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
        lifecycle: _ProcessGroupLifecycle,
    ) -> tuple[bytes, bytes, int]:
        runner = executable_path.as_posix()
        process = _launch_contained_runner(
            runner,
            manifest_path,
            workspace,
            lifecycle,
            expected_credential=self._credential_identity,
            failure_message="cannot launch the exact VM runner",
        )
        try:
            stdout, stderr = _bounded_capture(
                process,
                timeout_seconds=(
                    timeout_seconds
                    + MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
                    + MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
                    + MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
                ),
                lifecycle=lifecycle,
            )
        except BaseException as invocation_failure:
            try:
                _kill_process_group(process, lifecycle=lifecycle)
            except BaseException as teardown_failure:
                invocation_failure.add_note(
                    "process-group termination/revalidation also failed: "
                    f"{teardown_failure!r}"
                )
            raise
        _require_process_group_absent(process, lifecycle=lifecycle)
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
        workspace_handle = _create_private_workspace(
            self._temporary_parent_identity,
            prefix="proofgraph-verifier-vm-",
            label="VM run workspace",
        )
        process_lifecycle = _ProcessGroupLifecycle()
        workspace = workspace_handle.path
        try:
            request_path = workspace / "request.json"
            launch_path = workspace / "launch.json"
            response_path = workspace / "response.json"
            scratch_path = workspace / "scratch.raw"
            staged_runner_path = workspace / "runner"
            _write_new_private(request_path, request_bytes, label="VM request")
            _require_private_workspace_stable(
                workspace_handle,
                label="VM run workspace",
            )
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
            _require_private_workspace_stable(
                workspace_handle,
                label="VM run workspace",
            )
            staged_runner = _stage_exact_runner(
                self._identities[0],
                staged_runner_path,
            )
            self._require_stable_configuration()
            _require_private_workspace_stable(
                workspace_handle,
                label="VM run workspace",
            )

            invocation_error: BaseException | None = None
            result: tuple[bytes, bytes, int] | None = None
            try:
                result = self._invoke(
                    staged_runner.path,
                    launch_path,
                    workspace,
                    request.timeout_seconds,
                    process_lifecycle,
                )
            except BaseException as exc:
                invocation_error = exc

            # Drift wins over an ordinary runner failure: no output from a run
            # whose supposedly immutable boundary changed may be consumed.
            self._require_stable_configuration()
            _require_private_workspace_stable(
                workspace_handle,
                label="VM run workspace",
            )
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
            process_lifecycle.mark_successful_protocol(returncode=returncode)
            return response
        finally:
            active_failure = sys.exception()
            try:
                if not process_lifecycle.cleanup_safe:
                    _close_private_workspace_capabilities(
                        workspace_handle,
                        label="VM run workspace",
                    )
                    raise VerifierVMRunnerError(
                        "VM run workspace residue was preserved because the clean "
                        "VM lifecycle protocol was not established"
                    )
                else:
                    _cleanup_private_workspace(
                        workspace_handle,
                        allowed_names=frozenset(
                            {
                                "request.json",
                                "launch.json",
                                "response.json",
                                "scratch.raw",
                                "runner",
                            }
                        ),
                        label="VM run workspace",
                    )
                    self._require_stable_configuration()
            except BaseException as cleanup_failure:
                if active_failure is None:
                    raise
                active_failure.add_note(
                    "private VM workspace cleanup/revalidation also failed; "
                    "no recursive retry was attempted: "
                    f"{cleanup_failure!r}"
                )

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
            "_verification_filesystem_safety_v2.py",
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
    temporary_parent: Path,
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
    if type(temporary_parent) is not type(Path()):
        raise VerifierVMRunnerError(
            "an explicit candidate temporary parent exact Path is required"
        )
    credential_identity = _observe_host_credential_identity()
    _require_darwin_verifier_credential(credential_identity)
    parent = _validate_absolute_ascii_path(
        temporary_parent,
        label="candidate temporary parent",
    )
    parent_binding = _private_temporary_parent_binding(
        parent,
        credential=credential_identity,
        label="candidate temporary parent",
    )
    parent_identity = parent_binding.directory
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
        if _observe_host_credential_identity() != credential_identity:
            raise VerifierVMArtifactDrift("candidate host credential drifted")
        if _observe_darwin_host_identity() != host_identity:
            raise VerifierVMArtifactDrift("candidate Darwin host identity drifted")
        if _private_temporary_parent_binding(
            parent,
            credential=credential_identity,
            label="candidate temporary parent",
        ) != parent_binding:
            raise VerifierVMArtifactDrift("candidate temporary parent drifted")
        if observe_files() != identities:
            raise VerifierVMArtifactDrift("candidate runner/artifact identity drifted")
        if candidate_host_adapter_implementation_digest_v2() != (
            launch_plan.host_adapter_implementation_digest
        ):
            raise VerifierVMArtifactDrift("candidate host adapter source drifted")

    require_stable()
    workspace_handle = _create_private_workspace(
        parent_identity,
        prefix="proofgraph-vm-enrollment-",
        label="candidate VM run workspace",
    )
    process_lifecycle = _ProcessGroupLifecycle()
    workspace = workspace_handle.path
    try:
        request_path = workspace / "request.json"
        response_path = workspace / "response.json"
        scratch_path = workspace / "scratch.raw"
        manifest_path = workspace / "launch.json"
        staged_runner_path = workspace / "runner"
        _write_new_private(request_path, request_bytes, label="candidate request")
        _require_private_workspace_stable(
            workspace_handle,
            label="candidate VM run workspace",
        )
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
        _require_private_workspace_stable(
            workspace_handle,
            label="candidate VM run workspace",
        )
        staged_runner = _stage_exact_runner(identities[0], staged_runner_path)
        require_stable()
        _require_private_workspace_stable(
            workspace_handle,
            label="candidate VM run workspace",
        )
        runner = staged_runner.path.as_posix()
        process = _launch_contained_runner(
            runner,
            manifest_path,
            workspace,
            process_lifecycle,
            expected_credential=credential_identity,
            failure_message="cannot launch candidate Swift runner",
        )
        try:
            stdout, stderr = _bounded_capture(
                process,
                timeout_seconds=(
                    launch_plan.timeout_seconds
                    + launch_plan.runner_startup_timeout_seconds
                    + launch_plan.runner_response_grace_seconds
                    + launch_plan.runner_cleanup_grace_seconds
                ),
                lifecycle=process_lifecycle,
            )
        except BaseException as invocation_failure:
            try:
                _kill_process_group(process, lifecycle=process_lifecycle)
            except BaseException as teardown_failure:
                invocation_failure.add_note(
                    "process-group termination/revalidation also failed: "
                    f"{teardown_failure!r}"
                )
            raise
        _require_process_group_absent(process, lifecycle=process_lifecycle)
        require_stable()
        _require_private_workspace_stable(
            workspace_handle,
            label="candidate VM run workspace",
        )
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
        process_lifecycle.mark_successful_protocol(returncode=process.returncode)
        return receipt
    finally:
        active_failure = sys.exception()
        try:
            if not process_lifecycle.cleanup_safe:
                _close_private_workspace_capabilities(
                    workspace_handle,
                    label="candidate VM run workspace",
                )
                raise VerifierVMRunnerError(
                    "candidate VM run workspace residue was preserved because "
                    "the clean VM lifecycle protocol was not established"
                )
            else:
                _cleanup_private_workspace(
                    workspace_handle,
                    allowed_names=frozenset(
                        {
                            "request.json",
                            "launch.json",
                            "response.json",
                            "scratch.raw",
                            "runner",
                        }
                    ),
                    label="candidate VM run workspace",
                )
                require_stable()
        except BaseException as cleanup_failure:
            if active_failure is None:
                raise
            active_failure.add_note(
                "candidate VM workspace cleanup/revalidation also failed; "
                "no recursive retry was attempted: "
                f"{cleanup_failure!r}"
            )


__all__ = [
    "LinuxVerifierVMHostPaths",
    "MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY",
    "MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE",
    "MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE",
    "MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_PROCESS_CONTAINMENT",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS",
    "MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY",
    "MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY",
    "MacOSLinuxVerifierVMHostAdapter",
    "candidate_host_adapter_implementation_digest_v2",
    "run_candidate_enrollment_v2",
    "VerifierVMArtifactDrift",
    "VerifierVMRunnerError",
    "VerifierVMRunnerTimeout",
]
