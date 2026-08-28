"""Offline, content-addressed construction boundary for verifier VM images.

This module is deliberately authority-inert.  It can inventory a pre-staged
root tree, bind exact kernel/init/packager bytes, build a deterministic
uncompressed ``newc`` initramfs, emit an exact networkless SquashFS command
plan, and verify the resulting image artifacts.  It cannot qualify a boot,
approve a verifier, or turn build output into verification authority.

The final guest bootstrap is an input, not something inferred by this layer.
That distinction matters: ``VerificationEnvironmentManifestV2`` and the V2
executor configuration bind deployment metadata (including filesystem device
and inode identities).  A candidate root image therefore has to be observed
in the exact guest device layout before those records can be sealed into the
final initramfs.  Offline construction validates every content/mode relation
that it can, but does not pretend that this replaces the live observation.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, replace
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import ClassVar, Final, Mapping

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .executor_v2 import LocalExecutorV2, LocalExecutorV2Arm64, LocalExecutorV2Policy
from .models import StrictModel
from .verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES,
    VIRTIO_SOCKET_TRANSPORT,
    LinuxVerifierVMImageManifest,
    _decode_bounded_canonical_json_object,
)
from .verifier_vm_protocol import (
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMExecutableBootstrap,
    LinuxVerifierVMGuestBootstrap,
    guest_agent_implementation_digest,
)
from .verifier_vm_enrollment_v2 import (
    LinuxVerifierVMCandidateBootstrapV2,
    LinuxVerifierVMCandidateCriticalPathV2,
    LinuxVerifierVMCandidateRequestV2,
    LinuxVerifierVMCandidateResponseV2,
    candidate_observer_implementation_digest,
    candidate_request_for_enrollment_v2,
)


NO_AUTHORITY: Final = "none"
VM_IMAGE_BUILD_BLOB_PROFILE: Final = "proofgraph.verifier-vm-build-blob/2"
VM_ROOT_TREE_ENTRY_PROFILE: Final = "proofgraph.verifier-vm-root-tree-entry/2"
VM_ROOT_TREE_PROFILE: Final = "proofgraph.verifier-vm-root-tree/2"
VM_INIT_LIFECYCLE_PROFILE: Final = "proofgraph.verifier-vm-init-lifecycle/2"
VM_INIT_BUILD_CONTRACT_PROFILE: Final = (
    "proofgraph.verifier-vm-init-build-contract/2"
)
VM_INIT_COMPILE_PLAN_PROFILE: Final = "proofgraph.verifier-vm-init-compile-plan/2"
VM_INITRAMFS_MANIFEST_PROFILE: Final = (
    "proofgraph.verifier-vm-initramfs-manifest/2"
)
VM_CANDIDATE_INITRAMFS_MANIFEST_PROFILE: Final = (
    "proofgraph.verifier-vm-candidate-initramfs-manifest/2"
)
VM_IMAGE_BUILD_SPEC_PROFILE: Final = "proofgraph.verifier-vm-image-build-spec/2"
VM_ROOT_ASSEMBLY_PLAN_PROFILE: Final = (
    "proofgraph.verifier-vm-root-assembly-plan/2"
)
VM_ARTIFACT_VERIFICATION_PROFILE: Final = (
    "proofgraph.verifier-vm-artifact-verification/2"
)
VM_CANDIDATE_ENROLLMENT_PROFILE: Final = (
    "proofgraph.verifier-vm-candidate-enrollment/2"
)
VM_CANDIDATE_OBSERVATION_PROFILE: Final = (
    "proofgraph.verifier-vm-candidate-observation/2"
)
VM_CANDIDATE_LAUNCH_PLAN_PROFILE: Final = (
    "proofgraph.verifier-vm-candidate-launch-plan/2"
)
VM_CANDIDATE_RUN_RECEIPT_PROFILE: Final = (
    "proofgraph.verifier-vm-candidate-run-receipt/2"
)
VM_FINAL_BUILD_BINDING_PROFILE: Final = (
    "proofgraph.verifier-vm-final-build-binding/2"
)
VM_BUILD_REVIEW_BLOB_PROFILE: Final = (
    "proofgraph.verifier-vm-build-review-blob/2"
)
VM_BUILD_REVIEW_BUNDLE_PROFILE: Final = (
    "proofgraph.verifier-vm-build-review-bundle/2"
)

PROVISIONAL_CANDIDATE_BUILD_PHASE: Final = "provisional-candidate"
FINAL_OBSERVED_BUILD_PHASE: Final = "final-observed"

ROOT_FILESYSTEM_FORMAT: Final = "squashfs-v4"
ROOT_MOUNT_FILESYSTEM_TYPE: Final = "squashfs"
INITRAMFS_FORMAT: Final = "cpio-newc-uncompressed"
SCRATCH_FILESYSTEM_FORMAT: Final = "ext4"
BUILD_NETWORK_POLICY: Final = "disabled"
NORMALIZED_BUILD_EPOCH: Final = 0
INIT_COMPILER_PROFILE: Final = "zig-cc-linux-musl-static/1"
REVIEWED_INIT_SOURCE_DIGEST: Final = (
    "sha256:e08429ae91421dbe18a0094780dbe21317fc250f2c089e3bfa11829cb29d1ef4"
)
REVIEWED_INIT_SOURCE_NAME: Final = "proofgraph_verifier_vm_init.c"

MAX_BUILD_SPEC_BYTES: Final = 64 * 1024 * 1024
MAX_BUILD_BLOB_BYTES: Final = 4 * 1024 * 1024 * 1024
MAX_ROOT_TREE_ENTRIES: Final = 200_000
MAX_ROOT_TREE_FILE_BYTES: Final = 1024 * 1024 * 1024
MAX_ROOT_TREE_BYTES: Final = 16 * 1024 * 1024 * 1024
MAX_INITRAMFS_BYTES: Final = 128 * 1024 * 1024
MAX_INIT_SOURCE_BYTES: Final = 1024 * 1024
MAX_CANDIDATE_OBSERVATION_BYTES: Final = 16 * 1024 * 1024
MAX_CANDIDATE_RUN_RECEIPT_BYTES: Final = 32 * 1024 * 1024
MAX_BUILD_REVIEW_BLOB_BYTES: Final = 64 * 1024 * 1024
MAX_BUILD_REVIEW_BUNDLE_BYTES: Final = 256 * 1024 * 1024
MAX_BUILD_REVIEW_PAYLOAD_BYTES: Final = 160 * 1024 * 1024
# A sort file is base64-embedded in a build-spec-sized canonical record.  Leave
# a full MiB for the record fields after the 4/3 expansion; ``to_bytes`` still
# enforces the exact final boundary.
MAX_ROOT_SORT_FILE_BYTES: Final = (MAX_BUILD_SPEC_BYTES * 3 // 4) - 1024 * 1024
_MAX_BUILD_JSON_ITEMS: Final = 8_000_000
_READ_CHUNK_BYTES: Final = 1024 * 1024
_SUPPORTED_ARCHITECTURES = frozenset({"x86_64", "aarch64"})
_NATIVE_PAIRS = frozenset({("arm64", "aarch64"), ("x86_64", "x86_64")})
_SAFE_SEGMENT_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-"
)
_BLOB_ROLES = frozenset({"kernel", "static-init", "root-packager"})
_BLOB_ROLE_BYTE_CAPS = {
    "kernel": 1024 * 1024 * 1024,
    "static-init": 64 * 1024 * 1024,
    "root-packager": 256 * 1024 * 1024,
}
_BLOB_FORMATS = frozenset({"opaque", "static-elf64"})
_TREE_KINDS = frozenset({"directory", "regular-file"})
_BUILD_PHASES = frozenset(
    {PROVISIONAL_CANDIDATE_BUILD_PHASE, FINAL_OBSERVED_BUILD_PHASE}
)
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_BOOT_ID = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
_BUILD_REVIEW_ROLES = (
    "candidate-artifact-verification",
    "candidate-enrollment",
    "candidate-launch-plan",
    "candidate-observation",
    "candidate-run-receipt",
    "final-artifact-verification",
    "final-build-binding",
    "final-build-spec",
    "image-manifest",
    "init-build-contract",
    "init-compile-plan",
    "lifecycle",
    "provisional-build-spec",
    "root-assembly-plan",
)
_ZERO_DIGEST = sha256_digest(b"")
_INIT_TARGET_TRIPLES = {
    "x86_64": "x86_64-linux-musl",
    "aarch64": "aarch64-linux-musl",
}
_INIT_COMPILE_ARGUMENTS = (
    "-std=c11",
    "-D_GNU_SOURCE=1",
    "-Os",
    "-static",
    "-fno-ident",
    "-fno-stack-protector",
    "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables",
    "-ffunction-sections",
    "-fdata-sections",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wl,--build-id=none",
    "-Wl,--gc-sections",
    "-Wl,-z,noexecstack",
    "-Wl,-z,relro",
    "-Wl,-z,now",
)


class VerifierVMImageBuildV2Error(RuntimeError):
    """An offline verifier-image build input or output failed closed."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _safe_relative_path(value: object, *, field: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise _schema_error(field, "must be a safe POSIX relative path")
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must be ASCII") from exc
    candidate = PurePosixPath(value)
    if (
        len(encoded) > 4096
        or candidate.is_absolute()
        or candidate.as_posix() != value
        or not candidate.parts
        or any(
            part in {"", ".", ".."}
            or len(part) > 255
            or any(character not in _SAFE_SEGMENT_CHARS for character in part)
            for part in candidate.parts
        )
    ):
        raise _schema_error(field, "must be a normalized portable relative path")
    return value


def _safe_absolute_path(value: object, *, field: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise _schema_error(field, "must be a safe absolute POSIX path")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must be ASCII") from exc
    candidate = PurePosixPath(value)
    if (
        not candidate.is_absolute()
        or candidate.as_posix() != value
        or value == "/"
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        raise _schema_error(field, "must be a normalized non-root absolute path")
    return value


def _require_inert(record: StrictModel, *, profile: str) -> None:
    if getattr(record, "profile", None) != profile:
        raise SchemaValidationError(f"{type(record).__name__}.profile is invalid")
    if getattr(record, "authority_effect", None) != NO_AUTHORITY:
        raise SchemaValidationError(f"{type(record).__name__} cannot create authority")
    for name in (
        "qualification_created",
        "closure_created",
        "authoritative_status_created",
    ):
        if getattr(record, name, None) is not False:
            raise SchemaValidationError(f"{type(record).__name__}.{name} must be false")


def _canonical_record_bytes(record: StrictModel) -> bytes:
    record.require_valid_digest()
    return canonical_json_bytes(record.to_dict())


def _from_canonical_bytes(cls, payload: bytes, *, maximum_bytes: int):
    decoded = _decode_bounded_canonical_json_object(
        payload,
        label=cls.__name__,
        maximum_bytes=maximum_bytes,
        maximum_items=_MAX_BUILD_JSON_ITEMS,
    )
    result = cls.from_dict(decoded)
    if type(result) is not cls:
        raise AssertionError("strict parser returned an inexact build record")
    return result


def _require_mode(value: object, *, field: str, directory: bool) -> int:
    if type(value) is not int or not 0 <= value <= 0o777:
        raise _schema_error(field, "must be a plain POSIX permission mode")
    if value & 0o022:
        raise _schema_error(field, "must not be group/world writable")
    if directory and value & 0o100 == 0:
        raise _schema_error(field, "must be owner-searchable")
    return value


def _path_under(source_directory: Path, relative_path: str, *, label: str) -> Path:
    if type(source_directory) is not type(Path()) or not source_directory.is_absolute():
        raise VerifierVMImageBuildV2Error(
            "source_directory must be an exact absolute pathlib.Path"
        )
    _safe_relative_path(relative_path, field=label)
    try:
        root = source_directory.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error("source directory is unavailable") from exc
    try:
        root_meta = root.stat(follow_symlinks=False)
    except OSError as exc:
        raise VerifierVMImageBuildV2Error("source directory cannot be inspected") from exc
    if (
        not stat.S_ISDIR(root_meta.st_mode)
        or root_meta.st_uid not in {0, os.geteuid()}
        or root_meta.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise VerifierVMImageBuildV2Error(
            "source directory must be a private non-symlink directory"
        )
    candidate = root.joinpath(*PurePosixPath(relative_path).parts)
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise VerifierVMImageBuildV2Error(f"{label} escapes the source directory") from exc
    return candidate


def _metadata_key(metadata: os.stat_result) -> tuple[int, ...]:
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


def _read_stable_regular_file(
    path: Path,
    *,
    maximum_bytes: int,
    label: str,
    retain_payload: bool = True,
) -> tuple[bytes | None, str, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMImageBuildV2Error(
            f"{label} is missing, a symlink, or cannot be opened safely"
        ) from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid not in {0, os.geteuid()}
            or before.st_nlink != 1
            or before.st_size < 0
            or before.st_size > maximum_bytes
            or before.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise VerifierVMImageBuildV2Error(
                f"{label} is not a bounded, private, single-link regular file"
            )
        chunks: list[bytes] | None = [] if retain_payload else None
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise VerifierVMImageBuildV2Error(f"{label} was truncated")
            digest.update(chunk)
            if chunks is not None:
                chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerifierVMImageBuildV2Error(f"{label} grew while being read")
        after = os.fstat(descriptor)
        if _metadata_key(before) != _metadata_key(after):
            raise VerifierVMImageBuildV2Error(f"{label} drifted while being read")
        try:
            named = path.stat(follow_symlinks=False)
        except OSError as exc:
            raise VerifierVMImageBuildV2Error(f"{label} disappeared") from exc
        if _metadata_key(named) != _metadata_key(after):
            raise VerifierVMImageBuildV2Error(f"{label} path identity drifted")
        try:
            if os.listxattr(path, follow_symlinks=False):
                raise VerifierVMImageBuildV2Error(
                    f"{label} has unmodelled extended attributes"
                )
        except (AttributeError, NotImplementedError):
            pass
        except OSError as exc:
            raise VerifierVMImageBuildV2Error(
                f"{label} extended attributes cannot be inspected"
            ) from exc
        payload = None if chunks is None else b"".join(chunks)
        return payload, f"sha256:{digest.hexdigest()}", after
    finally:
        os.close(descriptor)


def _require_static_elf64(payload: bytes, *, architecture: str, label: str) -> None:
    machine = {"x86_64": 62, "aarch64": 183}.get(architecture)
    if machine is None:
        raise VerifierVMImageBuildV2Error(f"{label} architecture is unsupported")
    if (
        len(payload) < 64
        or payload[:4] != b"\x7fELF"
        or payload[4] != 2
        or payload[5] != 1
        or int.from_bytes(payload[18:20], "little") != machine
    ):
        raise VerifierVMImageBuildV2Error(
            f"{label} must be a native little-endian ELF64 executable"
        )
    program_offset = int.from_bytes(payload[32:40], "little")
    entry_size = int.from_bytes(payload[54:56], "little")
    entry_count = int.from_bytes(payload[56:58], "little")
    if (
        entry_count < 1
        or entry_count > 1024
        or entry_size < 56
        or program_offset > len(payload)
        or entry_size * entry_count > len(payload) - program_offset
    ):
        raise VerifierVMImageBuildV2Error(f"{label} has an invalid program-header table")
    has_load = False
    for index in range(entry_count):
        offset = program_offset + index * entry_size
        header = payload[offset : offset + 56]
        kind = int.from_bytes(header[0:4], "little")
        if kind == 1:
            has_load = True
        elif kind == 3:
            raise VerifierVMImageBuildV2Error(
                f"{label} must be static and contain no PT_INTERP dependency"
            )
    if not has_load:
        raise VerifierVMImageBuildV2Error(f"{label} contains no loadable segment")


def _require_linux_kernel_image(payload: bytes, *, architecture: str) -> None:
    """Reject a kernel blob whose native machine cannot be established."""

    if architecture == "aarch64":
        if len(payload) < 64 or payload[56:60] != b"ARM\x64":
            raise VerifierVMImageBuildV2Error(
                "kernel is not a canonical Linux arm64 Image"
            )
        return
    if architecture != "x86_64":
        raise VerifierVMImageBuildV2Error("kernel architecture is unsupported")
    is_elf = (
        len(payload) >= 20
        and payload[:4] == b"\x7fELF"
        and payload[4] == 2
        and payload[5] == 1
        and int.from_bytes(payload[18:20], "little") == 62
    )
    is_bzimage = (
        len(payload) >= 0x238
        and payload[0x202:0x206] == b"HdrS"
        and int.from_bytes(payload[0x236:0x238], "little") & 1 == 1
    )
    if not is_elf and not is_bzimage:
        raise VerifierVMImageBuildV2Error(
            "kernel is not a Linux x86_64 ELF or 64-bit bzImage"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMBuildBlobV2(StrictModel):
    """One exact, pre-staged build blob under a caller-selected source root."""

    schema_version: int = SCHEMA_VERSION
    role: str
    source_path: str
    content_digest: str
    size_bytes: int
    mode: int
    blob_format: str
    architecture: str
    profile: str = VM_IMAGE_BUILD_BLOB_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.role not in _BLOB_ROLES:
            raise _schema_error("build blob role", "is outside the closed role set")
        _safe_relative_path(self.source_path, field="build blob source_path")
        _require_digest(self.content_digest, field="build blob content_digest")
        if type(self.size_bytes) is not int or not 1 <= self.size_bytes <= MAX_BUILD_BLOB_BYTES:
            raise _schema_error("build blob size_bytes", "is outside its byte cap")
        if self.size_bytes > _BLOB_ROLE_BYTE_CAPS[self.role]:
            raise _schema_error("build blob size_bytes", "exceeds its role-specific cap")
        _require_mode(self.mode, field="build blob mode", directory=False)
        if self.blob_format not in _BLOB_FORMATS:
            raise _schema_error("build blob format", "is unsupported")
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("build blob architecture", "is unsupported")
        required = {
            "kernel": "opaque",
            "static-init": "static-elf64",
            "root-packager": "static-elf64",
        }[self.role]
        if self.blob_format != required:
            raise _schema_error("build blob format", f"must be exactly {required!r}")
        if self.role != "kernel" and self.mode & 0o111 == 0:
            raise _schema_error("build blob mode", "must be executable")
        _require_inert(self, profile=VM_IMAGE_BUILD_BLOB_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMRootTreeEntryV2(StrictModel):
    """One installed root-tree entry; links and special files are forbidden."""

    schema_version: int = SCHEMA_VERSION
    relative_path: str
    kind: str
    content_digest: str
    size_bytes: int
    mode: int
    owner_uid: int
    owner_gid: int
    profile: str = VM_ROOT_TREE_ENTRY_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _safe_relative_path(self.relative_path, field="root-tree relative_path")
        if self.kind not in _TREE_KINDS:
            raise _schema_error("root-tree kind", "is unsupported")
        _require_digest(self.content_digest, field="root-tree content_digest")
        if type(self.size_bytes) is not int or not 0 <= self.size_bytes <= MAX_ROOT_TREE_FILE_BYTES:
            raise _schema_error("root-tree size_bytes", "is outside its byte cap")
        _require_mode(
            self.mode,
            field="root-tree mode",
            directory=self.kind == "directory",
        )
        for name in ("owner_uid", "owner_gid"):
            value = getattr(self, name)
            if type(value) is not int or not 0 <= value <= (1 << 31) - 1:
                raise _schema_error(f"root-tree {name}", "is outside its range")
        if self.kind == "directory":
            if self.size_bytes != 0 or self.content_digest != _ZERO_DIGEST:
                raise _schema_error(
                    "root-tree directory",
                    "must use zero size and the empty-payload digest",
                )
        _require_inert(self, profile=VM_ROOT_TREE_ENTRY_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMRootTreeV2(StrictModel):
    """Complete deterministic inventory of a pre-staged read-only root tree."""

    IDENTITY_FIELD: ClassVar[str] = "tree_digest"

    schema_version: int = SCHEMA_VERSION
    tree_digest: str = ""
    source_path: str
    root_mode: int
    output_owner_uid: int
    output_owner_gid: int
    normalized_mtime: int
    entries: tuple[LinuxVerifierVMRootTreeEntryV2, ...]
    profile: str = VM_ROOT_TREE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.tree_digest, field="root-tree digest", draft=True)
        _safe_relative_path(self.source_path, field="root-tree source_path")
        _require_mode(self.root_mode, field="root-tree root_mode", directory=True)
        if self.output_owner_uid != 0 or self.output_owner_gid != 0:
            raise _schema_error("root-tree owner", "must be exactly root:root")
        if self.normalized_mtime != NORMALIZED_BUILD_EPOCH:
            raise _schema_error("root-tree normalized_mtime", "must be exactly zero")
        if (
            type(self.entries) is not tuple
            or not self.entries
            or len(self.entries) > MAX_ROOT_TREE_ENTRIES
            or any(type(item) is not LinuxVerifierVMRootTreeEntryV2 for item in self.entries)
        ):
            raise _schema_error("root-tree entries", "must be a bounded exact tuple")
        paths = tuple(item.relative_path for item in self.entries)
        if paths != tuple(sorted(set(paths))):
            raise _schema_error("root-tree entries", "must be path-sorted and unique")
        if sum(item.size_bytes for item in self.entries) > MAX_ROOT_TREE_BYTES:
            raise _schema_error("root-tree entries", "exceed the aggregate byte cap")
        by_path = {item.relative_path: item for item in self.entries}
        for item in self.entries:
            parts = PurePosixPath(item.relative_path).parts
            for depth in range(1, len(parts)):
                parent = PurePosixPath(*parts[:depth]).as_posix()
                parent_entry = by_path.get(parent)
                if parent_entry is None or parent_entry.kind != "directory":
                    raise _schema_error(
                        "root-tree entries",
                        f"omit required parent directory {parent!r}",
                    )
            if item.kind == "regular-file":
                prefix = item.relative_path + "/"
                if any(path.startswith(prefix) for path in paths):
                    raise _schema_error(
                        "root-tree entries", "contain a file/directory prefix collision"
                    )
        _require_inert(self, profile=VM_ROOT_TREE_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMInitLifecycleV2(StrictModel):
    """Exact reviewed semantics required from the static PID-1 input."""

    IDENTITY_FIELD: ClassVar[str] = "lifecycle_digest"

    schema_version: int = SCHEMA_VERSION
    lifecycle_digest: str = ""
    architecture: str
    init_path: str = "/init"
    root_block_device: str = "/dev/vda"
    root_filesystem_type: str = ROOT_MOUNT_FILESYSTEM_TYPE
    new_root: str = "/newroot"
    scratch_block_device: str = "/dev/vdb"
    scratch_filesystem_type: str = SCRATCH_FILESYSTEM_FORMAT
    scratch_format_tool: str = "/sbin/mkfs.ext4"
    scratch_format_arguments: tuple[str, ...] = (
        "-F",
        "-q",
        "-U",
        "00000000-0000-0000-0000-000000000000",
        "-E",
        "lazy_itable_init=0,lazy_journal_init=0",
        "-m",
        "0",
        "/dev/vdb",
    )
    scratch_mount: str = "/run/proofgraph-scratch"
    scratch_root: str = "/run/proofgraph-scratch/jobs"
    bootstrap_source: str = "/proofgraph/bootstrap.json"
    bootstrap_runtime_path: str = "/run/proofgraph-scratch/bootstrap.json"
    guest_python_path: str = "/usr/bin/python3"
    guest_agent_path: str = "/usr/lib/proofgraph/proofgraph_verifier_vm_guest.py"
    management_transport: str = VIRTIO_SOCKET_TRANSPORT
    accepted_vsock_connections: int = 1
    verifier_uid: int = 65532
    verifier_gid: int = 65532
    scratch_root_mode: int = 0o700
    scratch_mount_options: tuple[str, ...] = ("nodev", "noexec", "nosuid")
    root_mounted_read_only: bool = True
    scratch_requires_blank_device: bool = True
    scratch_reformatted_every_boot: bool = True
    scratch_private_to_verifier: bool = True
    supplementary_groups_empty: bool = True
    capability_sets_empty: bool = True
    capability_bounding_set_empty: bool = True
    no_new_privileges: bool = True
    guest_agent_one_shot: bool = True
    shutdown_after_guest_exit: bool = True
    network_device_present: bool = False
    directory_sharing_device_present: bool = False
    rosetta_enabled: bool = False
    snapshot_resume_enabled: bool = False
    profile: str = VM_INIT_LIFECYCLE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.lifecycle_digest, field="init lifecycle digest", draft=True)
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("init lifecycle architecture", "is unsupported")
        exact_paths = {
            "init_path": "/init",
            "root_block_device": "/dev/vda",
            "new_root": "/newroot",
            "scratch_block_device": "/dev/vdb",
            "scratch_format_tool": "/sbin/mkfs.ext4",
            "scratch_mount": "/run/proofgraph-scratch",
            "scratch_root": "/run/proofgraph-scratch/jobs",
            "bootstrap_source": "/proofgraph/bootstrap.json",
            "bootstrap_runtime_path": "/run/proofgraph-scratch/bootstrap.json",
            "guest_python_path": "/usr/bin/python3",
            "guest_agent_path": "/usr/lib/proofgraph/proofgraph_verifier_vm_guest.py",
        }
        for name, expected in exact_paths.items():
            _safe_absolute_path(getattr(self, name), field=f"init lifecycle {name}")
            if getattr(self, name) != expected:
                raise _schema_error(
                    f"init lifecycle {name}", f"must be exactly {expected!r}"
                )
        if self.root_filesystem_type != ROOT_MOUNT_FILESYSTEM_TYPE:
            raise _schema_error("root filesystem type", "must be SquashFS v4")
        if self.scratch_filesystem_type != SCRATCH_FILESYSTEM_FORMAT:
            raise _schema_error("scratch filesystem type", "must be ext4")
        if self.verifier_uid != 65532 or self.verifier_gid != 65532:
            raise _schema_error("verifier identity", "must be stable uid/gid 65532")
        if self.scratch_root_mode != 0o700:
            raise _schema_error("scratch root mode", "must be exactly 0700")
        if self.scratch_mount_options != ("nodev", "noexec", "nosuid"):
            raise _schema_error(
                "scratch mount options", "must be exactly nodev,noexec,nosuid"
            )
        if self.scratch_format_arguments != (
            "-F",
            "-q",
            "-U",
            "00000000-0000-0000-0000-000000000000",
            "-E",
            "lazy_itable_init=0,lazy_journal_init=0",
            "-m",
            "0",
            "/dev/vdb",
        ):
            raise _schema_error(
                "scratch format arguments", "must be the exact deterministic ext4 setup"
            )
        if self.management_transport != VIRTIO_SOCKET_TRANSPORT:
            raise _schema_error("management transport", "must be virtio-socket/1")
        if self.accepted_vsock_connections != 1:
            raise _schema_error("accepted vsock connections", "must be exactly one")
        for name in (
            "root_mounted_read_only",
            "scratch_requires_blank_device",
            "scratch_reformatted_every_boot",
            "scratch_private_to_verifier",
            "supplementary_groups_empty",
            "capability_sets_empty",
            "capability_bounding_set_empty",
            "no_new_privileges",
            "guest_agent_one_shot",
            "shutdown_after_guest_exit",
        ):
            if getattr(self, name) is not True:
                raise _schema_error(f"init lifecycle {name}", "must be true")
        for name in (
            "network_device_present",
            "directory_sharing_device_present",
            "rosetta_enabled",
            "snapshot_resume_enabled",
        ):
            if getattr(self, name) is not False:
                raise _schema_error(f"init lifecycle {name}", "must be false")
        _require_inert(self, profile=VM_INIT_LIFECYCLE_PROFILE)

    @property
    def kernel_command_line(self) -> str:
        return "console=hvc0 panic=-1 ro rdinit=/init"


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMInitBuildContractV2(StrictModel):
    """Path-independent provenance for the reviewed static PID-1 binary.

    The contract binds the reviewed C source, a complete no-link Zig toolchain
    tree, the compiler entry point, exact target/flags, and the expected static
    output.  It is only a recipe: compilation still has to run in an external
    networkless/filesystem-isolated Linux builder and the output must be
    rehashed before use.
    """

    IDENTITY_FIELD: ClassVar[str] = "contract_digest"

    schema_version: int = SCHEMA_VERSION
    contract_digest: str = ""
    architecture: str
    builder_architecture: str
    source_path: str
    source_digest: str
    source_size: int
    source_mode: int
    toolchain: LinuxVerifierVMRootTreeV2
    compiler_relative_path: str = "bin/zig"
    compiler_digest: str
    compiler_size: int
    compiler_mode: int
    target_triple: str
    compile_arguments: tuple[str, ...] = _INIT_COMPILE_ARGUMENTS
    expected_output_digest: str
    expected_output_size: int
    compiler_profile: str = INIT_COMPILER_PROFILE
    build_network_policy: str = BUILD_NETWORK_POLICY
    source_date_epoch: int = NORMALIZED_BUILD_EPOCH
    profile: str = VM_INIT_BUILD_CONTRACT_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.contract_digest, field="init build contract digest", draft=True)
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("init build architecture", "is unsupported")
        if self.builder_architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("init builder architecture", "is unsupported")
        _safe_relative_path(self.source_path, field="init source path")
        if PurePosixPath(self.source_path).name != REVIEWED_INIT_SOURCE_NAME:
            raise _schema_error(
                "init source path", f"must name {REVIEWED_INIT_SOURCE_NAME!r}"
            )
        _require_digest(self.source_digest, field="init source digest")
        if self.source_digest != REVIEWED_INIT_SOURCE_DIGEST:
            raise _schema_error("init source digest", "is not the reviewed PID-1 source")
        if type(self.source_size) is not int or not 1 <= self.source_size <= MAX_INIT_SOURCE_BYTES:
            raise _schema_error("init source size", "is outside its byte cap")
        if self.source_mode != 0o444:
            raise _schema_error("init source mode", "must be exactly 0444")
        if type(self.toolchain) is not LinuxVerifierVMRootTreeV2:
            raise _schema_error("init toolchain", "must be an exact sealed tree")
        self.toolchain.require_valid_digest()
        source_parts = PurePosixPath(self.source_path).parts
        toolchain_parts = PurePosixPath(self.toolchain.source_path).parts
        if (
            source_parts[: len(toolchain_parts)] == toolchain_parts
            or toolchain_parts[: len(source_parts)] == source_parts
        ):
            raise _schema_error(
                "init build inputs", "source and toolchain paths must be disjoint"
            )
        _safe_relative_path(
            self.compiler_relative_path, field="init compiler relative path"
        )
        if self.compiler_relative_path != "bin/zig":
            raise _schema_error("init compiler path", "must be exactly 'bin/zig'")
        _require_digest(self.compiler_digest, field="init compiler digest")
        if type(self.compiler_size) is not int or not 1 <= self.compiler_size <= MAX_BUILD_BLOB_BYTES:
            raise _schema_error("init compiler size", "is outside its byte cap")
        _require_mode(self.compiler_mode, field="init compiler mode", directory=False)
        if self.compiler_mode & 0o111 == 0:
            raise _schema_error("init compiler mode", "must be executable")
        compiler_entry = {
            entry.relative_path: entry for entry in self.toolchain.entries
        }.get(self.compiler_relative_path)
        if (
            compiler_entry is None
            or compiler_entry.kind != "regular-file"
            or compiler_entry.content_digest != self.compiler_digest
            or compiler_entry.size_bytes != self.compiler_size
            or compiler_entry.mode != self.compiler_mode
        ):
            raise _schema_error(
                "init compiler", "differs from the complete toolchain inventory"
            )
        if self.target_triple != _INIT_TARGET_TRIPLES[self.architecture]:
            raise _schema_error("init target triple", "differs from the guest architecture")
        if self.compile_arguments != _INIT_COMPILE_ARGUMENTS:
            raise _schema_error("init compile arguments", "are not the exact reviewed flags")
        _require_digest(self.expected_output_digest, field="init expected output digest")
        if (
            type(self.expected_output_size) is not int
            or not 1 <= self.expected_output_size <= _BLOB_ROLE_BYTE_CAPS["static-init"]
        ):
            raise _schema_error("init expected output size", "is outside its byte cap")
        if self.compiler_profile != INIT_COMPILER_PROFILE:
            raise _schema_error("init compiler profile", "is unsupported")
        if self.build_network_policy != BUILD_NETWORK_POLICY:
            raise _schema_error("init build network policy", "must be disabled")
        if self.source_date_epoch != NORMALIZED_BUILD_EPOCH:
            raise _schema_error("init source_date_epoch", "must be exactly zero")
        _require_inert(self, profile=VM_INIT_BUILD_CONTRACT_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMInitramfsManifestV2(StrictModel):
    """Exact files packed by the deterministic initramfs assembler."""

    IDENTITY_FIELD: ClassVar[str] = "manifest_digest"

    schema_version: int = SCHEMA_VERSION
    manifest_digest: str = ""
    architecture: str
    init_program_digest: str
    lifecycle_digest: str
    bootstrap_digest: str
    environment_manifest_digest: str
    command_registry_digest: str
    format: str = INITRAMFS_FORMAT
    normalized_mtime: int = NORMALIZED_BUILD_EPOCH
    profile: str = VM_INITRAMFS_MANIFEST_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.manifest_digest, field="initramfs manifest digest", draft=True)
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("initramfs architecture", "is unsupported")
        for name in (
            "init_program_digest",
            "lifecycle_digest",
            "bootstrap_digest",
            "environment_manifest_digest",
            "command_registry_digest",
        ):
            _require_digest(getattr(self, name), field=f"initramfs {name}")
        if self.format != INITRAMFS_FORMAT or self.normalized_mtime != 0:
            raise _schema_error("initramfs format", "is not the deterministic profile")
        _require_inert(self, profile=VM_INITRAMFS_MANIFEST_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateInitramfsManifestV2(StrictModel):
    """Exact candidate-only initramfs contents used for live enrollment."""

    IDENTITY_FIELD: ClassVar[str] = "manifest_digest"

    schema_version: int = SCHEMA_VERSION
    manifest_digest: str = ""
    architecture: str
    init_program_digest: str
    lifecycle_digest: str
    candidate_bootstrap_digest: str
    observer_implementation_digest: str
    format: str = INITRAMFS_FORMAT
    normalized_mtime: int = NORMALIZED_BUILD_EPOCH
    candidate_only: bool = True
    final_environment_present: bool = False
    profile: str = VM_CANDIDATE_INITRAMFS_MANIFEST_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.manifest_digest, field="candidate initramfs digest", draft=True)
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("candidate initramfs architecture", "is unsupported")
        for name in (
            "init_program_digest",
            "lifecycle_digest",
            "candidate_bootstrap_digest",
            "observer_implementation_digest",
        ):
            _require_digest(getattr(self, name), field=f"candidate initramfs {name}")
        if self.format != INITRAMFS_FORMAT or self.normalized_mtime != 0:
            raise _schema_error("candidate initramfs format", "is not deterministic")
        if self.candidate_only is not True or self.final_environment_present is not False:
            raise _schema_error("candidate initramfs phase", "must remain provisional")
        _require_inert(self, profile=VM_CANDIDATE_INITRAMFS_MANIFEST_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMImageBuildSpecV2(StrictModel):
    """Complete offline recipe for one Mac-hosted native Linux image."""

    IDENTITY_FIELD: ClassVar[str] = "recipe_digest"

    schema_version: int = SCHEMA_VERSION
    recipe_digest: str = ""
    host_architecture: str
    architecture: str
    builder_architecture: str
    linux_distribution: str
    linux_release: str
    kernel_release: str
    kernel: LinuxVerifierVMBuildBlobV2
    static_init: LinuxVerifierVMBuildBlobV2
    root_packager: LinuxVerifierVMBuildBlobV2
    root_tree: LinuxVerifierVMRootTreeV2
    lifecycle: LinuxVerifierVMInitLifecycleV2
    init_build_contract: LinuxVerifierVMInitBuildContractV2
    bootstrap: LinuxVerifierVMCandidateBootstrapV2 | LinuxVerifierVMGuestBootstrap
    guest_agent_implementation_digest: str
    expected_initial_ramdisk_digest: str
    expected_initial_ramdisk_size: int
    expected_root_filesystem_digest: str
    expected_root_filesystem_size: int
    root_filesystem_format: str = ROOT_FILESYSTEM_FORMAT
    initramfs_format: str = INITRAMFS_FORMAT
    build_network_policy: str = BUILD_NETWORK_POLICY
    source_date_epoch: int = NORMALIZED_BUILD_EPOCH
    build_phase: str = PROVISIONAL_CANDIDATE_BUILD_PHASE
    candidate_observation_digest: str = ""
    production_authority_created: bool = False
    live_boot_observation_completed: bool = False
    profile: str = VM_IMAGE_BUILD_SPEC_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.recipe_digest, field="image recipe digest", draft=True)
        if (self.host_architecture, self.architecture) not in _NATIVE_PAIRS:
            raise _schema_error(
                "image architecture", "must be a native Darwin/Linux pair"
            )
        if self.builder_architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("builder architecture", "is unsupported")
        for name in ("linux_distribution", "linux_release", "kernel_release"):
            value = getattr(self, name)
            if (
                type(value) is not str
                or not value
                or len(value) > 128
                or any(character.isspace() or ord(character) < 33 for character in value)
            ):
                raise _schema_error(name, "must be a bounded platform identity")
        exact_types = (
            (self.kernel, LinuxVerifierVMBuildBlobV2, "kernel"),
            (self.static_init, LinuxVerifierVMBuildBlobV2, "static-init"),
            (self.root_packager, LinuxVerifierVMBuildBlobV2, "root-packager"),
            (self.root_tree, LinuxVerifierVMRootTreeV2, None),
            (self.lifecycle, LinuxVerifierVMInitLifecycleV2, None),
            (self.init_build_contract, LinuxVerifierVMInitBuildContractV2, None),
        )
        for value, expected_type, expected_role in exact_types:
            if type(value) is not expected_type:
                raise _schema_error("image build spec", "contains an inexact nested record")
            if value.IDENTITY_FIELD is not None:
                value.require_valid_digest()
            if expected_role is not None and value.role != expected_role:
                raise _schema_error("image build blob", "occupies the wrong role")
        if self.kernel.architecture != self.architecture:
            raise _schema_error("kernel architecture", "differs from the guest")
        if self.static_init.architecture != self.architecture:
            raise _schema_error("static init architecture", "differs from the guest")
        if self.root_packager.architecture != self.builder_architecture:
            raise _schema_error("root packager architecture", "differs from the builder")
        if self.lifecycle.architecture != self.architecture:
            raise _schema_error("init lifecycle architecture", "differs from the guest")
        if (
            self.init_build_contract.architecture != self.architecture
            or self.init_build_contract.builder_architecture
            != self.builder_architecture
        ):
            raise _schema_error(
                "init build contract architecture", "differs from the image recipe"
            )
        if (
            self.init_build_contract.expected_output_digest
            != self.static_init.content_digest
            or self.init_build_contract.expected_output_size
            != self.static_init.size_bytes
        ):
            raise _schema_error(
                "static init output", "differs from its reviewed build contract"
            )
        if type(self.bootstrap) not in (
            LinuxVerifierVMCandidateBootstrapV2,
            LinuxVerifierVMGuestBootstrap,
        ):
            raise _schema_error("image bootstrap", "has an inexact phase type")
        self.bootstrap.require_valid_digest()
        if self.bootstrap.architecture != self.architecture:
            raise _schema_error("bootstrap architecture", "differs from the guest")
        if self.root_filesystem_format != ROOT_FILESYSTEM_FORMAT:
            raise _schema_error("root filesystem format", "must be SquashFS v4")
        if self.initramfs_format != INITRAMFS_FORMAT:
            raise _schema_error("initramfs format", "must be uncompressed newc")
        if self.build_network_policy != BUILD_NETWORK_POLICY:
            raise _schema_error("build network policy", "must be disabled")
        if self.source_date_epoch != NORMALIZED_BUILD_EPOCH:
            raise _schema_error("source_date_epoch", "must be exactly zero")
        if self.build_phase not in _BUILD_PHASES:
            raise _schema_error("build phase", "is outside the closed phase set")
        if self.build_phase == PROVISIONAL_CANDIDATE_BUILD_PHASE:
            if type(self.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
                raise _schema_error(
                    "provisional bootstrap",
                    "must be the exact candidate-only bootstrap type",
                )
            if self.candidate_observation_digest != "":
                raise _schema_error(
                    "candidate observation digest",
                    "must be empty for a provisional recipe",
                )
            if self.live_boot_observation_completed is not False:
                raise _schema_error(
                    "live boot observation",
                    "cannot be asserted by a provisional recipe",
                )
        else:
            if type(self.bootstrap) is not LinuxVerifierVMGuestBootstrap:
                raise _schema_error(
                    "final bootstrap",
                    "must be the exact observed verifier bootstrap type",
                )
            _require_digest(
                self.candidate_observation_digest,
                field="candidate observation digest",
            )
            if self.live_boot_observation_completed is not True:
                raise _schema_error(
                    "live boot observation",
                    "must be retained by a final observed recipe",
                )
        if self.production_authority_created is not False:
            raise _schema_error("production authority", "cannot be created by a build")
        _require_digest(
            self.guest_agent_implementation_digest,
            field="guest agent implementation digest",
        )
        for name in (
            "expected_initial_ramdisk_digest",
            "expected_root_filesystem_digest",
        ):
            _require_digest(getattr(self, name), field=name)
        for name, maximum in (
            ("expected_initial_ramdisk_size", MAX_INITRAMFS_BYTES),
            ("expected_root_filesystem_size", MAX_BUILD_BLOB_BYTES),
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise _schema_error(name, "is outside its byte cap")
        if type(self.bootstrap) is LinuxVerifierVMCandidateBootstrapV2:
            if self.bootstrap.expected_kernel_release != self.kernel_release:
                raise _schema_error(
                    "candidate kernel release", "differs from the image recipe"
                )
            if self.bootstrap.final_guest_agent_implementation_digest != (
                self.guest_agent_implementation_digest
            ):
                raise _schema_error(
                    "guest agent implementation digest",
                    "differs from the candidate final-agent identity",
                )
        else:
            environment = self.bootstrap.environment_manifest
            if environment.executor_configuration_digest != (
                self.bootstrap.expected_executor_configuration_digest
            ):
                raise _schema_error(
                    "bootstrap executor configuration digest",
                    "differs from the environment manifest",
                )
            if environment.coordinator_runtime_implementation_digest != (
                self.guest_agent_implementation_digest
            ):
                raise _schema_error(
                    "guest agent implementation digest",
                    "differs from the environment coordinator runtime",
                )
        if self.bootstrap.command_registry.command_registry_digest == "":
            raise _schema_error("command registry", "is not sealed")
        if self.bootstrap.scratch_root != self.lifecycle.scratch_root:
            raise _schema_error("bootstrap scratch root", "differs from init lifecycle")
        _require_inert(self, profile=VM_IMAGE_BUILD_SPEC_PROFILE)

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_BUILD_SPEC_BYTES:
            raise SchemaValidationError("image build spec exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMImageBuildSpecV2":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_BUILD_SPEC_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMInitCompilePlanV2(StrictModel):
    """Exact, non-executing plan for one externally isolated PID-1 build."""

    IDENTITY_FIELD: ClassVar[str] = "plan_digest"

    schema_version: int = SCHEMA_VERSION
    plan_digest: str = ""
    recipe_digest: str
    contract_digest: str
    source_digest: str
    toolchain_tree_digest: str
    compiler_digest: str
    architecture: str
    builder_architecture: str
    source_path: str
    toolchain_path: str
    work_directory: str
    output_path: str
    argv: tuple[str, ...]
    environment: Mapping[str, str]
    expected_output_digest: str
    expected_output_size: int
    allowed_read_paths: tuple[str, ...]
    allowed_write_paths: tuple[str, ...]
    network_policy: str = BUILD_NETWORK_POLICY
    requires_external_network_isolation: bool = True
    requires_external_filesystem_isolation: bool = True
    requires_fresh_work_directory: bool = True
    requires_fresh_output_path: bool = True
    execution_performed: bool = False
    output_observed: bool = False
    profile: str = VM_INIT_COMPILE_PLAN_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.plan_digest, field="init compile plan digest", draft=True)
        for name in (
            "recipe_digest",
            "contract_digest",
            "source_digest",
            "toolchain_tree_digest",
            "compiler_digest",
            "expected_output_digest",
        ):
            _require_digest(getattr(self, name), field=f"init compile plan {name}")
        if self.architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("init plan architecture", "is unsupported")
        if self.builder_architecture not in _SUPPORTED_ARCHITECTURES:
            raise _schema_error("init plan builder architecture", "is unsupported")
        for name in (
            "source_path",
            "toolchain_path",
            "work_directory",
            "output_path",
        ):
            _safe_absolute_path(getattr(self, name), field=f"init compile plan {name}")
        if type(self.argv) is not tuple or len(self.argv) < 8:
            raise _schema_error("init compile plan argv", "must be a bounded exact tuple")
        if len(self.argv) > 128 or any(
            type(value) is not str or not value or "\x00" in value
            for value in self.argv
        ):
            raise _schema_error("init compile plan argv", "contains an unsafe value")
        target = _INIT_TARGET_TRIPLES[self.architecture]
        expected_argv = (
            f"{self.toolchain_path}/bin/zig",
            "cc",
            "-target",
            target,
            *_INIT_COMPILE_ARGUMENTS,
            f"-ffile-prefix-map={self.source_path}=/usr/src/{REVIEWED_INIT_SOURCE_NAME}",
            "-o",
            self.output_path,
            self.source_path,
        )
        if self.argv != expected_argv:
            raise _schema_error("init compile plan argv", "is not the exact reviewed command")
        expected_environment = {
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": f"{self.toolchain_path}/bin",
            "SOURCE_DATE_EPOCH": "0",
            "TZ": "UTC",
            "ZERO_AR_DATE": "1",
            "ZIG_GLOBAL_CACHE_DIR": f"{self.work_directory}/zig-global-cache",
            "ZIG_LOCAL_CACHE_DIR": f"{self.work_directory}/zig-local-cache",
        }
        if dict(self.environment) != expected_environment:
            raise _schema_error(
                "init compile plan environment", "is not the exact clean environment"
            )
        if (
            type(self.expected_output_size) is not int
            or not 1 <= self.expected_output_size <= _BLOB_ROLE_BYTE_CAPS["static-init"]
        ):
            raise _schema_error("init compile plan output size", "is outside its byte cap")
        expected_reads = tuple(sorted((self.source_path, self.toolchain_path)))
        expected_writes = tuple(sorted((self.output_path, self.work_directory)))
        if self.allowed_read_paths != expected_reads:
            raise _schema_error(
                "init compile plan reads", "must be exactly source and toolchain"
            )
        if self.allowed_write_paths != expected_writes:
            raise _schema_error(
                "init compile plan writes", "must be exactly output and work directory"
            )
        if self.network_policy != BUILD_NETWORK_POLICY:
            raise _schema_error("init compile plan network", "must be disabled")
        for name in (
            "requires_external_network_isolation",
            "requires_external_filesystem_isolation",
            "requires_fresh_work_directory",
            "requires_fresh_output_path",
        ):
            if getattr(self, name) is not True:
                raise _schema_error(f"init compile plan {name}", "must be true")
        if self.execution_performed is not False or self.output_observed is not False:
            raise _schema_error(
                "init compile plan observation", "cannot be asserted by a plan"
            )
        _require_inert(self, profile=VM_INIT_COMPILE_PLAN_PROFILE)

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_BUILD_SPEC_BYTES:
            raise SchemaValidationError("init compile plan exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMInitCompilePlanV2":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_BUILD_SPEC_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMRootAssemblyPlanV2(StrictModel):
    """Exact external command and support bytes; this record executes nothing."""

    IDENTITY_FIELD: ClassVar[str] = "plan_digest"

    schema_version: int = SCHEMA_VERSION
    plan_digest: str = ""
    recipe_digest: str
    root_tree_digest: str
    root_packager_digest: str
    argv: tuple[str, ...]
    environment: Mapping[str, str]
    sort_file_path: str
    sort_file_base64: str
    sort_file_digest: str
    output_path: str
    expected_output_digest: str
    expected_output_size: int
    allowed_read_paths: tuple[str, ...]
    allowed_write_paths: tuple[str, ...]
    network_policy: str = BUILD_NETWORK_POLICY
    requires_external_network_isolation: bool = True
    requires_external_filesystem_isolation: bool = True
    requires_fresh_output_path: bool = True
    profile: str = VM_ROOT_ASSEMBLY_PLAN_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.plan_digest, field="root assembly plan digest", draft=True)
        for name in (
            "recipe_digest",
            "root_tree_digest",
            "root_packager_digest",
            "sort_file_digest",
            "expected_output_digest",
        ):
            _require_digest(getattr(self, name), field=f"root plan {name}")
        if type(self.argv) is not tuple or len(self.argv) < 3:
            raise _schema_error("root plan argv", "must be a nonempty exact tuple")
        for value in self.argv:
            if type(value) is not str or not value or "\x00" in value:
                raise _schema_error("root plan argv", "contains an unsafe value")
        if dict(self.environment) != {
            "LANG": "C",
            "LC_ALL": "C",
            "SOURCE_DATE_EPOCH": "0",
            "TZ": "UTC",
        }:
            raise _schema_error("root plan environment", "is not the exact clean build environment")
        for name in ("sort_file_path", "output_path"):
            _safe_absolute_path(getattr(self, name), field=f"root plan {name}")
        if type(self.sort_file_base64) is not str:
            raise _schema_error("root plan sort file", "is not canonical base64")
        try:
            encoded_sort_payload = self.sort_file_base64.encode("ascii")
            if len(encoded_sort_payload) > 4 * (
                (MAX_ROOT_SORT_FILE_BYTES + 2) // 3
            ):
                raise ValueError("encoded sort file exceeds its decoded byte cap")
            sort_payload = base64.b64decode(encoded_sort_payload, validate=True)
        except (ValueError, UnicodeEncodeError) as exc:
            raise _schema_error("root plan sort file", "is not canonical base64") from exc
        if len(sort_payload) > MAX_ROOT_SORT_FILE_BYTES:
            raise _schema_error("root plan sort file", "exceeds its decoded byte cap")
        if base64.b64encode(sort_payload).decode("ascii") != self.sort_file_base64:
            raise _schema_error("root plan sort file", "is not canonical base64")
        if sha256_digest(sort_payload) != self.sort_file_digest:
            raise _schema_error("root plan sort file", "does not match its digest")
        if type(self.expected_output_size) is not int or self.expected_output_size < 1:
            raise _schema_error("root plan output size", "must be positive")
        if self.network_policy != BUILD_NETWORK_POLICY:
            raise _schema_error("root plan network policy", "must be disabled")
        if self.requires_external_network_isolation is not True:
            raise _schema_error("root plan network isolation", "must be externally enforced")
        if self.requires_external_filesystem_isolation is not True:
            raise _schema_error(
                "root plan filesystem isolation", "must be externally enforced"
            )
        if self.requires_fresh_output_path is not True:
            raise _schema_error("root plan output", "must be fresh")
        for name, values in (
            ("allowed_read_paths", self.allowed_read_paths),
            ("allowed_write_paths", self.allowed_write_paths),
        ):
            if (
                type(values) is not tuple
                or not values
                or values != tuple(sorted(set(values)))
            ):
                raise _schema_error(f"root plan {name}", "must be sorted and unique")
            for value in values:
                _safe_absolute_path(value, field=f"root plan {name}")
        expected_reads = tuple(sorted((self.argv[0], self.argv[1], self.sort_file_path)))
        if self.allowed_read_paths != expected_reads:
            raise _schema_error(
                "root plan allowed reads", "must be exactly packager, tree, and sort file"
            )
        if self.allowed_write_paths != (self.output_path,):
            raise _schema_error(
                "root plan allowed writes", "must be exactly the root output"
            )
        _require_inert(self, profile=VM_ROOT_ASSEMBLY_PLAN_PROFILE)

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_BUILD_SPEC_BYTES:
            raise SchemaValidationError("root assembly plan exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMRootAssemblyPlanV2":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_BUILD_SPEC_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMArtifactVerificationV2(StrictModel):
    """Durable identities from re-reading all three launch artifacts."""

    IDENTITY_FIELD: ClassVar[str] = "artifact_verification_digest"

    schema_version: int = SCHEMA_VERSION
    artifact_verification_digest: str = ""
    recipe_digest: str
    build_phase: str
    kernel_image_digest: str
    kernel_image_size: int
    initial_ramdisk_digest: str
    initial_ramdisk_size: int
    root_filesystem_digest: str
    root_filesystem_size: int
    all_artifacts_verified: bool = True
    profile: str = VM_ARTIFACT_VERIFICATION_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.artifact_verification_digest,
            field="artifact verification digest",
            draft=True,
        )
        _require_digest(self.recipe_digest, field="artifact recipe digest")
        if self.build_phase not in _BUILD_PHASES:
            raise _schema_error("artifact build phase", "is invalid")
        for name in (
            "kernel_image_digest",
            "initial_ramdisk_digest",
            "root_filesystem_digest",
        ):
            _require_digest(getattr(self, name), field=f"artifact {name}")
        for name, maximum in (
            ("kernel_image_size", _BLOB_ROLE_BYTE_CAPS["kernel"]),
            ("initial_ramdisk_size", MAX_INITRAMFS_BYTES),
            ("root_filesystem_size", MAX_BUILD_BLOB_BYTES),
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise _schema_error(f"artifact {name}", "is outside its byte cap")
        if self.all_artifacts_verified is not True:
            raise _schema_error("artifact verification", "must cover every artifact")
        _require_inert(self, profile=VM_ARTIFACT_VERIFICATION_PROFILE)

    @property
    def artifact_identities(self) -> Mapping[str, str]:
        return {
            "kernel_image_digest": self.kernel_image_digest,
            "initial_ramdisk_digest": self.initial_ramdisk_digest,
            "root_filesystem_digest": self.root_filesystem_digest,
        }

    def require_for(self, spec: LinuxVerifierVMImageBuildSpecV2) -> None:
        self.require_valid_digest()
        if type(spec) is not LinuxVerifierVMImageBuildSpecV2:
            raise VerifierVMImageBuildV2Error(
                "artifact verification requires an exact image build spec"
            )
        spec.require_valid_digest()
        expected = (
            spec.recipe_digest,
            spec.build_phase,
            spec.kernel.content_digest,
            spec.kernel.size_bytes,
            spec.expected_initial_ramdisk_digest,
            spec.expected_initial_ramdisk_size,
            spec.expected_root_filesystem_digest,
            spec.expected_root_filesystem_size,
        )
        observed = (
            self.recipe_digest,
            self.build_phase,
            self.kernel_image_digest,
            self.kernel_image_size,
            self.initial_ramdisk_digest,
            self.initial_ramdisk_size,
            self.root_filesystem_digest,
            self.root_filesystem_size,
        )
        if observed != expected:
            raise VerifierVMImageBuildV2Error(
                "artifact verification differs from the exact image recipe"
            )

    def to_bytes(self) -> bytes:
        return _canonical_record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMArtifactVerificationV2":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_BUILD_SPEC_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateEnrollmentV2(StrictModel):
    """Non-authorizing launch identity for one provisional observation boot."""

    IDENTITY_FIELD: ClassVar[str] = "enrollment_digest"

    schema_version: int = SCHEMA_VERSION
    enrollment_digest: str = ""
    nonce: str
    host_architecture: str
    architecture: str
    kernel_release: str
    provisional_recipe_digest: str
    artifact_verification_digest: str
    lifecycle_digest: str
    init_build_contract_digest: str
    root_tree_digest: str
    candidate_bootstrap_digest: str
    observation_implementation_digest: str
    kernel_image_digest: str
    kernel_image_size: int
    candidate_initial_ramdisk_digest: str
    candidate_initial_ramdisk_size: int
    candidate_root_filesystem_digest: str
    candidate_root_filesystem_size: int
    guest_port: int
    kernel_command_line: str
    candidate_only: bool = True
    live_observation_completed: bool = False
    final_build_created: bool = False
    profile: str = VM_CANDIDATE_ENROLLMENT_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.enrollment_digest, field="enrollment digest", draft=True)
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None:
            raise _schema_error("candidate nonce", "must be 32 lowercase hexadecimal bytes")
        if self.nonce == "0" * 64:
            raise _schema_error("candidate nonce", "must not be all-zero")
        if (self.host_architecture, self.architecture) not in _NATIVE_PAIRS:
            raise _schema_error(
                "candidate architecture",
                "must be a native Darwin/Linux pair",
            )
        if (
            type(self.kernel_release) is not str
            or not self.kernel_release
            or len(self.kernel_release) > 128
            or any(character.isspace() for character in self.kernel_release)
        ):
            raise _schema_error("candidate kernel release", "is invalid")
        for name in (
            "provisional_recipe_digest",
            "artifact_verification_digest",
            "lifecycle_digest",
            "init_build_contract_digest",
            "root_tree_digest",
            "candidate_bootstrap_digest",
            "observation_implementation_digest",
            "kernel_image_digest",
            "candidate_initial_ramdisk_digest",
            "candidate_root_filesystem_digest",
        ):
            _require_digest(getattr(self, name), field=f"candidate {name}")
        for name, maximum in (
            ("kernel_image_size", _BLOB_ROLE_BYTE_CAPS["kernel"]),
            ("candidate_initial_ramdisk_size", MAX_INITRAMFS_BYTES),
            ("candidate_root_filesystem_size", MAX_BUILD_BLOB_BYTES),
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise _schema_error(f"candidate {name}", "is outside its byte cap")
        if type(self.guest_port) is not int or not 1024 <= self.guest_port <= (1 << 32) - 1:
            raise _schema_error("candidate guest port", "is outside its range")
        if self.kernel_command_line != "console=hvc0 panic=-1 ro rdinit=/init":
            raise _schema_error("candidate kernel command line", "is not sealed")
        if (
            self.candidate_only is not True
            or self.live_observation_completed is not False
            or self.final_build_created is not False
        ):
            raise _schema_error(
                "candidate enrollment phase",
                "must remain provisional and unobserved",
            )
        _require_inert(self, profile=VM_CANDIDATE_ENROLLMENT_PROFILE)

    def require_for(
        self,
        spec: LinuxVerifierVMImageBuildSpecV2,
        artifacts: LinuxVerifierVMArtifactVerificationV2,
    ) -> None:
        self.require_valid_digest()
        if type(spec) is not LinuxVerifierVMImageBuildSpecV2:
            raise VerifierVMImageBuildV2Error("candidate spec has an inexact type")
        if spec.build_phase != PROVISIONAL_CANDIDATE_BUILD_PHASE:
            raise VerifierVMImageBuildV2Error(
                "candidate enrollment requires a provisional recipe"
            )
        artifacts.require_for(spec)
        if type(spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
            raise VerifierVMImageBuildV2Error(
                "candidate enrollment requires the candidate bootstrap type"
            )
        expected = (
            spec.recipe_digest,
            artifacts.artifact_verification_digest,
            spec.lifecycle.lifecycle_digest,
            spec.init_build_contract.contract_digest,
            spec.root_tree.tree_digest,
            spec.bootstrap.bootstrap_digest,
            spec.bootstrap.observer_implementation_digest,
            artifacts.kernel_image_digest,
            artifacts.kernel_image_size,
            artifacts.initial_ramdisk_digest,
            artifacts.initial_ramdisk_size,
            artifacts.root_filesystem_digest,
            artifacts.root_filesystem_size,
            spec.bootstrap.guest_port,
            spec.lifecycle.kernel_command_line,
        )
        observed = (
            self.provisional_recipe_digest,
            self.artifact_verification_digest,
            self.lifecycle_digest,
            self.init_build_contract_digest,
            self.root_tree_digest,
            self.candidate_bootstrap_digest,
            self.observation_implementation_digest,
            self.kernel_image_digest,
            self.kernel_image_size,
            self.candidate_initial_ramdisk_digest,
            self.candidate_initial_ramdisk_size,
            self.candidate_root_filesystem_digest,
            self.candidate_root_filesystem_size,
            self.guest_port,
            self.kernel_command_line,
        )
        if observed != expected:
            raise VerifierVMImageBuildV2Error(
                "candidate enrollment differs from its provisional recipe/artifacts"
            )
        if (
            self.host_architecture != spec.host_architecture
            or self.architecture != spec.architecture
            or self.kernel_release != spec.kernel_release
        ):
            raise VerifierVMImageBuildV2Error(
                "candidate platform identity differs from its provisional recipe"
            )

    def to_bytes(self) -> bytes:
        return _canonical_record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCandidateEnrollmentV2":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_BUILD_SPEC_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateLaunchPlanV2(StrictModel):
    """Exact Darwin/Swift launch configuration for one candidate boot."""

    IDENTITY_FIELD: ClassVar[str] = "plan_digest"

    schema_version: int = SCHEMA_VERSION
    plan_digest: str = ""
    enrollment_digest: str
    request_digest: str
    candidate_bootstrap_digest: str
    host_architecture: str
    architecture: str
    runner_path: str
    host_adapter_implementation_digest: str
    runner_implementation_digest: str
    runner_executable_digest: str
    kernel_path: str
    kernel_image_digest: str
    initial_ramdisk_path: str
    candidate_initial_ramdisk_digest: str
    root_filesystem_path: str
    candidate_root_filesystem_digest: str
    guest_port: int
    kernel_command_line: str
    virtual_cpu_count: int
    vm_memory_bytes: int
    scratch_disk_bytes: int
    timeout_seconds: int
    maximum_response_bytes: int = MAX_CANDIDATE_OBSERVATION_BYTES
    runner_startup_timeout_seconds: int = (
        MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
    )
    runner_response_grace_seconds: int = (
        MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
    )
    runner_cleanup_grace_seconds: int = (
        MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
    )
    runner_profile: str = "proofgraph.macos-linux-verifier-vm-runner/1"
    fresh_workspace_required: bool = True
    fresh_scratch_required: bool = True
    execution_performed: bool = False
    candidate_only: bool = True
    profile: str = VM_CANDIDATE_LAUNCH_PLAN_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "plan_digest",
            "enrollment_digest",
            "request_digest",
            "candidate_bootstrap_digest",
            "host_adapter_implementation_digest",
            "runner_implementation_digest",
            "runner_executable_digest",
            "kernel_image_digest",
            "candidate_initial_ramdisk_digest",
            "candidate_root_filesystem_digest",
        ):
            _require_digest(
                getattr(self, name),
                field=f"candidate launch {name}",
                draft=name == "plan_digest",
            )
        if (self.host_architecture, self.architecture) not in _NATIVE_PAIRS:
            raise _schema_error("candidate launch architecture", "is not native")
        for name in (
            "runner_path",
            "kernel_path",
            "initial_ramdisk_path",
            "root_filesystem_path",
        ):
            _safe_absolute_path(getattr(self, name), field=f"candidate launch {name}")
        paths = (
            self.runner_path,
            self.kernel_path,
            self.initial_ramdisk_path,
            self.root_filesystem_path,
        )
        if len(set(paths)) != len(paths):
            raise _schema_error("candidate launch paths", "must be distinct")
        if type(self.guest_port) is not int or not 1024 <= self.guest_port <= (1 << 32) - 1:
            raise _schema_error("candidate launch guest port", "is outside its range")
        if self.kernel_command_line != "console=hvc0 panic=-1 ro rdinit=/init":
            raise _schema_error("candidate launch kernel command line", "is not sealed")
        if type(self.virtual_cpu_count) is not int or not 1 <= self.virtual_cpu_count <= 256:
            raise _schema_error("candidate launch CPU count", "is outside its range")
        if (
            type(self.vm_memory_bytes) is not int
            or self.vm_memory_bytes < 512 * 1024 * 1024
            or self.vm_memory_bytes % (1024 * 1024)
        ):
            raise _schema_error("candidate launch memory", "must be aligned and at least 512 MiB")
        if (
            type(self.scratch_disk_bytes) is not int
            or self.scratch_disk_bytes < 64 * 1024 * 1024
            or self.scratch_disk_bytes % 4096
        ):
            raise _schema_error("candidate launch scratch", "is outside its aligned range")
        if type(self.timeout_seconds) is not int or not 1 <= self.timeout_seconds <= 86400:
            raise _schema_error("candidate launch timeout", "is outside its range")
        if (
            self.runner_startup_timeout_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
            or self.runner_response_grace_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
            or self.runner_cleanup_grace_seconds
            != MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
        ):
            raise _schema_error(
                "candidate launch phase budgets",
                "differ from the fixed runner contract",
            )
        if self.maximum_response_bytes != MAX_CANDIDATE_OBSERVATION_BYTES:
            raise _schema_error("candidate launch response cap", "is not the fixed profile")
        if self.runner_profile != "proofgraph.macos-linux-verifier-vm-runner/1":
            raise _schema_error("candidate launch runner profile", "is unsupported")
        if (
            self.fresh_workspace_required is not True
            or self.fresh_scratch_required is not True
            or self.execution_performed is not False
            or self.candidate_only is not True
        ):
            raise _schema_error("candidate launch phase", "must remain unexecuted/inert")
        _require_inert(self, profile=VM_CANDIDATE_LAUNCH_PLAN_PROFILE)

    def require_for(
        self,
        enrollment: LinuxVerifierVMCandidateEnrollmentV2,
        spec: LinuxVerifierVMImageBuildSpecV2,
        artifacts: LinuxVerifierVMArtifactVerificationV2,
    ) -> None:
        """Require this plan to be the exact launch of one candidate build."""

        self.require_valid_digest()
        if type(enrollment) is not LinuxVerifierVMCandidateEnrollmentV2:
            raise VerifierVMImageBuildV2Error(
                "candidate launch enrollment has an inexact type"
            )
        if type(spec) is not LinuxVerifierVMImageBuildSpecV2:
            raise VerifierVMImageBuildV2Error(
                "candidate launch spec has an inexact type"
            )
        if type(artifacts) is not LinuxVerifierVMArtifactVerificationV2:
            raise VerifierVMImageBuildV2Error(
                "candidate launch artifacts have an inexact type"
            )
        enrollment.require_for(spec, artifacts)
        if type(spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
            raise VerifierVMImageBuildV2Error(
                "candidate launch spec lacks its candidate bootstrap"
            )
        request = candidate_enrollment_request_v2(
            enrollment,
            provisional_spec=spec,
            candidate_artifacts=artifacts,
        )
        expected = (
            enrollment.enrollment_digest,
            request.request_digest,
            spec.bootstrap.bootstrap_digest,
            spec.host_architecture,
            spec.architecture,
            artifacts.kernel_image_digest,
            artifacts.initial_ramdisk_digest,
            artifacts.root_filesystem_digest,
            spec.bootstrap.guest_port,
            spec.lifecycle.kernel_command_line,
        )
        observed = (
            self.enrollment_digest,
            self.request_digest,
            self.candidate_bootstrap_digest,
            self.host_architecture,
            self.architecture,
            self.kernel_image_digest,
            self.candidate_initial_ramdisk_digest,
            self.candidate_root_filesystem_digest,
            self.guest_port,
            self.kernel_command_line,
        )
        if observed != expected:
            raise VerifierVMImageBuildV2Error(
                "candidate launch plan differs from its candidate build"
            )

    def to_bytes(self) -> bytes:
        return _canonical_record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCandidateLaunchPlanV2":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_BUILD_SPEC_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateRunReceiptV2(StrictModel):
    """Exact Swift launch/status/response bytes from one candidate run."""

    IDENTITY_FIELD: ClassVar[str] = "receipt_digest"

    schema_version: int = SCHEMA_VERSION
    receipt_digest: str = ""
    launch_plan_digest: str
    request_digest: str
    launch_manifest_base64: str
    launch_manifest_digest: str
    launch_manifest_size: int
    runner_status_base64: str
    runner_status_digest: str
    runner_status_size: int
    response_base64: str
    response_digest: str
    response_size: int
    runner_exit_code: int = 0
    artifacts_rechecked_before_and_after: bool = True
    staged_runner_rechecked: bool = True
    fresh_workspace_used: bool = True
    fresh_scratch_used: bool = True
    transport_authenticated: bool = False
    candidate_only: bool = True
    profile: str = VM_CANDIDATE_RUN_RECEIPT_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "receipt_digest",
            "launch_plan_digest",
            "request_digest",
            "launch_manifest_digest",
            "runner_status_digest",
            "response_digest",
        ):
            _require_digest(
                getattr(self, name),
                field=f"candidate receipt {name}",
                draft=name == "receipt_digest",
            )
        decoded: dict[str, bytes] = {}
        for name, encoded, size, maximum in (
            (
                "launch manifest",
                self.launch_manifest_base64,
                self.launch_manifest_size,
                1024 * 1024,
            ),
            ("runner status", self.runner_status_base64, self.runner_status_size, 4096),
            (
                "response",
                self.response_base64,
                self.response_size,
                MAX_CANDIDATE_OBSERVATION_BYTES,
            ),
        ):
            if (
                type(encoded) is not str
                or type(size) is not int
                or not 1 <= size <= maximum
            ):
                raise _schema_error(f"candidate receipt {name}", "has an invalid size")
            try:
                encoded_bytes = encoded.encode("ascii")
                if len(encoded_bytes) != 4 * ((size + 2) // 3):
                    raise ValueError("encoded length differs from declared size")
                payload = base64.b64decode(encoded_bytes, validate=True)
            except (UnicodeEncodeError, ValueError) as exc:
                raise _schema_error(f"candidate receipt {name}", "is not base64") from exc
            if base64.b64encode(payload).decode("ascii") != encoded:
                raise _schema_error(f"candidate receipt {name}", "is not canonical base64")
            if size != len(payload):
                raise _schema_error(f"candidate receipt {name}", "has an invalid size")
            digest_name = {
                "launch manifest": "launch_manifest_digest",
                "runner status": "runner_status_digest",
                "response": "response_digest",
            }[name]
            if sha256_digest(payload) != getattr(self, digest_name):
                raise _schema_error(f"candidate receipt {name}", "digest differs")
            decoded[name] = payload
        launch = _decode_bounded_canonical_json_object(
            decoded["launch manifest"],
            label="candidate receipt launch manifest",
            maximum_bytes=1024 * 1024,
            maximum_items=256,
        )
        status_bytes = decoded["runner status"]
        if not status_bytes.endswith(b"\n") or status_bytes.endswith(b"\n\n"):
            raise _schema_error("candidate receipt runner status", "is not canonical")
        status = _decode_bounded_canonical_json_object(
            status_bytes[:-1],
            label="candidate receipt runner status",
            maximum_bytes=4095,
            maximum_items=16,
        )
        if status != {
            "profile": "proofgraph.macos-linux-verifier-vm-runner/1",
            "response_digest": self.response_digest,
        }:
            raise _schema_error("candidate receipt runner status", "does not bind response")
        LinuxVerifierVMCandidateResponseV2.from_bytes(decoded["response"])
        if self.runner_exit_code != 0:
            raise _schema_error("candidate receipt runner exit", "must be zero")
        for name in (
            "artifacts_rechecked_before_and_after",
            "staged_runner_rechecked",
            "fresh_workspace_used",
            "fresh_scratch_used",
            "candidate_only",
        ):
            if getattr(self, name) is not True:
                raise _schema_error(f"candidate receipt {name}", "must be true")
        if self.transport_authenticated is not False:
            raise _schema_error("candidate receipt transport", "cannot claim authentication")
        _require_inert(self, profile=VM_CANDIDATE_RUN_RECEIPT_PROFILE)

    @property
    def response_bytes(self) -> bytes:
        return base64.b64decode(self.response_base64.encode("ascii"), validate=True)

    @property
    def launch_manifest_bytes(self) -> bytes:
        return base64.b64decode(
            self.launch_manifest_base64.encode("ascii"), validate=True
        )

    def require_for(
        self,
        plan: LinuxVerifierVMCandidateLaunchPlanV2,
        request: LinuxVerifierVMCandidateRequestV2,
    ) -> None:
        self.require_valid_digest()
        plan.require_valid_digest()
        request.require_valid_digest()
        if (
            self.launch_plan_digest != plan.plan_digest
            or self.request_digest != request.request_digest
            or plan.request_digest != request.request_digest
        ):
            raise VerifierVMImageBuildV2Error(
                "candidate run receipt names a different launch/request"
            )
        launch = _decode_bounded_canonical_json_object(
            self.launch_manifest_bytes,
            label="candidate receipt launch manifest",
            maximum_bytes=1024 * 1024,
            maximum_items=256,
        )
        expected_launch_fields = {
            "schema_version",
            "profile",
            "host_architecture",
            "guest_architecture",
            "kernel",
            "initial_ramdisk",
            "root_disk",
            "scratch_path",
            "scratch_bytes",
            "cpu_count",
            "memory_bytes",
            "guest_port",
            "kernel_command_line",
            "request_path",
            "response_path",
            "startup_timeout_seconds",
            "timeout_seconds",
            "response_grace_seconds",
            "maximum_response_bytes",
        }
        if type(launch) is not dict or set(launch) != expected_launch_fields:
            raise VerifierVMImageBuildV2Error(
                "candidate launch manifest has a different field set"
            )
        expected = {
            "host_architecture": plan.host_architecture,
            "guest_architecture": plan.architecture,
            "kernel": {"path": plan.kernel_path, "digest": plan.kernel_image_digest},
            "initial_ramdisk": {
                "path": plan.initial_ramdisk_path,
                "digest": plan.candidate_initial_ramdisk_digest,
            },
            "root_disk": {
                "path": plan.root_filesystem_path,
                "digest": plan.candidate_root_filesystem_digest,
            },
            "cpu_count": plan.virtual_cpu_count,
            "memory_bytes": plan.vm_memory_bytes,
            "guest_port": plan.guest_port,
            "kernel_command_line": plan.kernel_command_line,
            "startup_timeout_seconds": plan.runner_startup_timeout_seconds,
            "timeout_seconds": plan.timeout_seconds,
            "response_grace_seconds": plan.runner_response_grace_seconds,
            "maximum_response_bytes": plan.maximum_response_bytes,
            "profile": plan.runner_profile,
            "schema_version": SCHEMA_VERSION,
        }
        for name, value in expected.items():
            if launch.get(name) != value:
                raise VerifierVMImageBuildV2Error(
                    f"candidate launch manifest differs at {name}"
                )
        for name in ("request_path", "response_path", "scratch_path"):
            try:
                _safe_absolute_path(launch.get(name), field=f"candidate launch {name}")
            except SchemaValidationError as exc:
                raise VerifierVMImageBuildV2Error(str(exc)) from exc
        ephemeral_paths = tuple(
            launch[name] for name in ("request_path", "response_path", "scratch_path")
        )
        if len(set(ephemeral_paths)) != len(ephemeral_paths):
            raise VerifierVMImageBuildV2Error(
                "candidate launch ephemeral paths must be distinct"
            )
        if len({PurePosixPath(path).parent for path in ephemeral_paths}) != 1:
            raise VerifierVMImageBuildV2Error(
                "candidate launch ephemeral paths must share one private workspace"
            )
        if launch.get("scratch_bytes") != plan.scratch_disk_bytes:
            raise VerifierVMImageBuildV2Error("candidate launch scratch differs")
        response = LinuxVerifierVMCandidateResponseV2.from_bytes(self.response_bytes)
        if (
            response.request_digest != request.request_digest
            or response.enrollment_digest != plan.enrollment_digest
            or response.candidate_bootstrap_digest != plan.candidate_bootstrap_digest
        ):
            raise VerifierVMImageBuildV2Error(
                "candidate run response differs from its launch plan"
            )

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_CANDIDATE_RUN_RECEIPT_BYTES:
            raise SchemaValidationError("candidate run receipt exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCandidateRunReceiptV2":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_CANDIDATE_RUN_RECEIPT_BYTES,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateObservationV2(StrictModel):
    """Retained candidate-boot observation; evidence only, never authority."""

    IDENTITY_FIELD: ClassVar[str] = "observation_digest"

    schema_version: int = SCHEMA_VERSION
    observation_digest: str = ""
    request_digest: str
    launch_plan_digest: str
    run_receipt: LinuxVerifierVMCandidateRunReceiptV2
    guest_response: LinuxVerifierVMCandidateResponseV2
    enrollment_digest: str
    nonce: str
    boot_id: str
    observation_implementation_digest: str
    provisional_recipe_digest: str
    candidate_bootstrap_digest: str
    candidate_initial_ramdisk_digest: str
    candidate_root_filesystem_digest: str
    final_bootstrap: LinuxVerifierVMGuestBootstrap
    final_environment_manifest_digest: str
    final_executor_configuration_digest: str
    final_toolchain_manifest_digest: str
    fresh_boot_observed: bool = True
    candidate_only: bool = True
    final_artifacts_verified: bool = False
    profile: str = VM_CANDIDATE_OBSERVATION_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.observation_digest, field="observation digest", draft=True)
        for name in (
            "enrollment_digest",
            "request_digest",
            "launch_plan_digest",
            "observation_implementation_digest",
            "provisional_recipe_digest",
            "candidate_bootstrap_digest",
            "candidate_initial_ramdisk_digest",
            "candidate_root_filesystem_digest",
            "final_environment_manifest_digest",
            "final_executor_configuration_digest",
            "final_toolchain_manifest_digest",
        ):
            _require_digest(getattr(self, name), field=f"observation {name}")
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None or self.nonce == "0" * 64:
            raise _schema_error("observation nonce", "is invalid")
        if type(self.boot_id) is not str or _BOOT_ID.fullmatch(self.boot_id) is None:
            raise _schema_error("observation boot id", "is not a canonical Linux boot id")
        if type(self.guest_response) is not LinuxVerifierVMCandidateResponseV2:
            raise _schema_error("candidate guest response", "has an inexact type")
        self.guest_response.require_valid_digest()
        if type(self.run_receipt) is not LinuxVerifierVMCandidateRunReceiptV2:
            raise _schema_error("candidate run receipt", "has an inexact type")
        self.run_receipt.require_valid_digest()
        if self.run_receipt.response_bytes != self.guest_response.to_bytes():
            raise _schema_error(
                "candidate run receipt", "does not retain the exact guest response"
            )
        if type(self.final_bootstrap) is not LinuxVerifierVMGuestBootstrap:
            raise _schema_error("final bootstrap", "must be an exact guest bootstrap")
        self.final_bootstrap.require_valid_digest()
        environment = self.final_bootstrap.environment_manifest
        if (
            environment.environment_manifest_digest
            != self.final_environment_manifest_digest
            or environment.executor_configuration_digest
            != self.final_executor_configuration_digest
            or environment.toolchain_manifest_digest
            != self.final_toolchain_manifest_digest
            or self.final_bootstrap.expected_executor_configuration_digest
            != self.final_executor_configuration_digest
        ):
            raise _schema_error(
                "final observation identities",
                "differ from the retained final bootstrap/environment",
            )
        if self.final_bootstrap.bootstrap_digest == self.candidate_bootstrap_digest:
            raise _schema_error(
                "final bootstrap",
                "must not reuse the provisional candidate bootstrap",
            )
        if (
            self.fresh_boot_observed is not True
            or self.candidate_only is not True
            or self.final_artifacts_verified is not False
        ):
            raise _schema_error(
                "candidate observation phase",
                "cannot claim final artifact verification or authority",
            )
        _require_inert(self, profile=VM_CANDIDATE_OBSERVATION_PROFILE)

    def require_for(
        self,
        enrollment: LinuxVerifierVMCandidateEnrollmentV2,
        candidate_bootstrap: LinuxVerifierVMCandidateBootstrapV2,
        launch_plan: LinuxVerifierVMCandidateLaunchPlanV2,
    ) -> None:
        self.require_valid_digest()
        if type(enrollment) is not LinuxVerifierVMCandidateEnrollmentV2:
            raise VerifierVMImageBuildV2Error("candidate enrollment has an inexact type")
        enrollment.require_valid_digest()
        if type(candidate_bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
            raise VerifierVMImageBuildV2Error("candidate bootstrap has an inexact type")
        candidate_bootstrap.require_valid_digest()
        request = candidate_request_for_enrollment_v2(
            enrollment_digest=enrollment.enrollment_digest,
            bootstrap=candidate_bootstrap,
            kernel_image_digest=enrollment.kernel_image_digest,
            candidate_initial_ramdisk_digest=(
                enrollment.candidate_initial_ramdisk_digest
            ),
            candidate_root_filesystem_digest=(
                enrollment.candidate_root_filesystem_digest
            ),
        )
        if type(launch_plan) is not LinuxVerifierVMCandidateLaunchPlanV2:
            raise VerifierVMImageBuildV2Error("candidate launch plan has an inexact type")
        launch_plan.require_valid_digest()
        if (
            launch_plan.enrollment_digest != enrollment.enrollment_digest
            or launch_plan.candidate_bootstrap_digest
            != candidate_bootstrap.bootstrap_digest
            or launch_plan.kernel_image_digest != enrollment.kernel_image_digest
            or launch_plan.candidate_initial_ramdisk_digest
            != enrollment.candidate_initial_ramdisk_digest
            or launch_plan.candidate_root_filesystem_digest
            != enrollment.candidate_root_filesystem_digest
        ):
            raise VerifierVMImageBuildV2Error(
                "candidate launch plan differs from enrollment artifacts"
            )
        self.run_receipt.require_for(launch_plan, request)
        self.guest_response.require_for(request, candidate_bootstrap)
        expected = (
            request.request_digest,
            launch_plan.plan_digest,
            enrollment.enrollment_digest,
            enrollment.nonce,
            enrollment.observation_implementation_digest,
            enrollment.provisional_recipe_digest,
            enrollment.candidate_bootstrap_digest,
            enrollment.candidate_initial_ramdisk_digest,
            enrollment.candidate_root_filesystem_digest,
        )
        observed = (
            self.request_digest,
            self.launch_plan_digest,
            self.enrollment_digest,
            self.nonce,
            self.observation_implementation_digest,
            self.provisional_recipe_digest,
            self.candidate_bootstrap_digest,
            self.candidate_initial_ramdisk_digest,
            self.candidate_root_filesystem_digest,
        )
        if observed != expected:
            raise VerifierVMImageBuildV2Error(
                "candidate observation names a different enrollment or boot"
            )
        if (
            self.guest_response.request_digest != self.request_digest
            or self.guest_response.enrollment_digest != self.enrollment_digest
            or self.guest_response.nonce != self.nonce
            or self.guest_response.boot_id != self.boot_id
            or self.guest_response.observer_implementation_digest
            != self.observation_implementation_digest
            or self.guest_response.final_bootstrap != self.final_bootstrap
        ):
            raise VerifierVMImageBuildV2Error(
                "retained observation differs from the exact guest response"
            )
        if (
            self.final_bootstrap.architecture != enrollment.architecture
            or self.final_bootstrap.guest_port != enrollment.guest_port
        ):
            raise VerifierVMImageBuildV2Error(
                "final bootstrap platform/port differs from the candidate launch"
            )

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_CANDIDATE_OBSERVATION_BYTES:
            raise SchemaValidationError("candidate observation exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCandidateObservationV2":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_CANDIDATE_OBSERVATION_BYTES,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMFinalBuildBindingV2(StrictModel):
    """Exact provisional→observation→final-recipe transition, still inert."""

    IDENTITY_FIELD: ClassVar[str] = "binding_digest"

    schema_version: int = SCHEMA_VERSION
    binding_digest: str = ""
    provisional_recipe_digest: str
    candidate_artifact_verification_digest: str
    candidate_enrollment_digest: str
    candidate_launch_plan_digest: str
    candidate_run_receipt_digest: str
    candidate_observation_digest: str
    final_recipe_digest: str
    candidate_bootstrap_digest: str
    final_bootstrap_digest: str
    final_environment_manifest_digest: str
    final_executor_configuration_digest: str
    candidate_initial_ramdisk_digest: str
    final_initial_ramdisk_digest: str
    root_filesystem_digest: str
    provisional_evidence_authoritative: bool = False
    final_artifacts_verified: bool = False
    profile: str = VM_FINAL_BUILD_BINDING_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.binding_digest, field="final build binding digest", draft=True)
        for name in (
            "provisional_recipe_digest",
            "candidate_artifact_verification_digest",
            "candidate_enrollment_digest",
            "candidate_launch_plan_digest",
            "candidate_run_receipt_digest",
            "candidate_observation_digest",
            "final_recipe_digest",
            "candidate_bootstrap_digest",
            "final_bootstrap_digest",
            "final_environment_manifest_digest",
            "final_executor_configuration_digest",
            "candidate_initial_ramdisk_digest",
            "final_initial_ramdisk_digest",
            "root_filesystem_digest",
        ):
            _require_digest(getattr(self, name), field=f"final binding {name}")
        if self.provisional_recipe_digest == self.final_recipe_digest:
            raise _schema_error("final recipe", "must differ from the provisional recipe")
        if self.candidate_bootstrap_digest == self.final_bootstrap_digest:
            raise _schema_error("final bootstrap", "must differ from the provisional bootstrap")
        if self.candidate_initial_ramdisk_digest == self.final_initial_ramdisk_digest:
            raise _schema_error(
                "final initial ramdisk",
                "must be rebuilt instead of reusing the candidate artifact",
            )
        if (
            self.provisional_evidence_authoritative is not False
            or self.final_artifacts_verified is not False
        ):
            raise _schema_error(
                "final build binding",
                "cannot claim authority or artifact verification",
            )
        _require_inert(self, profile=VM_FINAL_BUILD_BINDING_PROFILE)

    def require_for(
        self,
        final_spec: LinuxVerifierVMImageBuildSpecV2,
        artifacts: LinuxVerifierVMArtifactVerificationV2,
    ) -> None:
        self.require_valid_digest()
        if type(final_spec) is not LinuxVerifierVMImageBuildSpecV2:
            raise VerifierVMImageBuildV2Error("final spec has an inexact type")
        if final_spec.build_phase != FINAL_OBSERVED_BUILD_PHASE:
            raise VerifierVMImageBuildV2Error(
                "final build binding cannot be used with a provisional recipe"
            )
        if type(artifacts) is not LinuxVerifierVMArtifactVerificationV2:
            raise VerifierVMImageBuildV2Error(
                "final artifact verification has an inexact type"
            )
        artifacts.require_for(final_spec)
        environment = final_spec.bootstrap.environment_manifest
        expected = (
            final_spec.recipe_digest,
            final_spec.candidate_observation_digest,
            final_spec.bootstrap.bootstrap_digest,
            environment.environment_manifest_digest,
            environment.executor_configuration_digest,
            final_spec.expected_initial_ramdisk_digest,
            final_spec.expected_root_filesystem_digest,
        )
        observed = (
            self.final_recipe_digest,
            self.candidate_observation_digest,
            self.final_bootstrap_digest,
            self.final_environment_manifest_digest,
            self.final_executor_configuration_digest,
            self.final_initial_ramdisk_digest,
            self.root_filesystem_digest,
        )
        if observed != expected:
            raise VerifierVMImageBuildV2Error(
                "final build binding differs from the final recipe/artifacts"
            )

    def to_bytes(self) -> bytes:
        return _canonical_record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMFinalBuildBindingV2":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_BUILD_SPEC_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMBuildReviewBlobV2(StrictModel):
    """One exact canonical record retained inside a build-review bundle."""

    schema_version: int = SCHEMA_VERSION
    role: str
    payload_base64: str
    payload_digest: str
    size_bytes: int
    profile: str = VM_BUILD_REVIEW_BLOB_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.role not in _BUILD_REVIEW_ROLES:
            raise _schema_error("build review blob role", "is outside the closed role set")
        if (
            type(self.payload_base64) is not str
            or type(self.size_bytes) is not int
            or not 1 <= self.size_bytes <= MAX_BUILD_REVIEW_BLOB_BYTES
        ):
            raise _schema_error(
                "build review payload identity",
                "differs from its exact bounded bytes",
            )
        try:
            encoded = self.payload_base64.encode("ascii")
            if len(encoded) != 4 * ((self.size_bytes + 2) // 3):
                raise ValueError("encoded length differs from declared size")
            payload = base64.b64decode(encoded, validate=True)
        except (UnicodeEncodeError, ValueError) as exc:
            raise _schema_error("build review payload", "is not canonical base64") from exc
        if base64.b64encode(payload).decode("ascii") != self.payload_base64:
            raise _schema_error("build review payload", "is not canonical base64")
        _require_digest(self.payload_digest, field="build review payload digest")
        if (
            self.size_bytes != len(payload)
            or self.payload_digest != sha256_digest(payload)
        ):
            raise _schema_error(
                "build review payload identity",
                "differs from its exact bounded bytes",
            )
        _require_inert(self, profile=VM_BUILD_REVIEW_BLOB_PROFILE)

    @classmethod
    def capture(cls, role: str, payload: bytes) -> "LinuxVerifierVMBuildReviewBlobV2":
        if type(payload) is not bytes or not payload:
            raise TypeError("build review payload must be nonempty exact bytes")
        if len(payload) > MAX_BUILD_REVIEW_BLOB_BYTES:
            raise VerifierVMImageBuildV2Error("build review payload exceeds its byte cap")
        return cls(
            role=role,
            payload_base64=base64.b64encode(payload).decode("ascii"),
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
        )

    @property
    def payload(self) -> bytes:
        return base64.b64decode(self.payload_base64.encode("ascii"), validate=True)

    @property
    def canonical_record(self) -> Mapping[str, object]:
        """Decode the retained typed build record under the build JSON bounds."""

        try:
            rebuilt = type(self).from_dict(self.to_dict())
            if rebuilt != self:
                raise ValueError("build-review blob was mutated")
            return _decode_bounded_canonical_json_object(
                rebuilt.payload,
                label=f"build review {rebuilt.role}",
                maximum_bytes=MAX_BUILD_REVIEW_BLOB_BYTES,
                maximum_items=_MAX_BUILD_JSON_ITEMS,
            )
        except Exception as exc:
            if isinstance(exc, SchemaValidationError):
                raise
            raise SchemaValidationError(
                "build review blob does not contain one exact canonical record"
            ) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMBuildReviewBundleV2(StrictModel):
    """Portable, canonical, authority-inert evidence for one final VM build."""

    IDENTITY_FIELD: ClassVar[str] = "bundle_digest"

    schema_version: int = SCHEMA_VERSION
    bundle_digest: str = ""
    provisional_recipe_digest: str
    candidate_artifact_verification_digest: str
    candidate_enrollment_digest: str
    candidate_launch_plan_digest: str
    candidate_run_receipt_digest: str
    candidate_observation_digest: str
    final_recipe_digest: str
    final_build_binding_digest: str
    init_compile_plan_digest: str
    root_assembly_plan_digest: str
    final_artifact_verification_digest: str
    image_manifest_digest: str
    blobs: tuple[LinuxVerifierVMBuildReviewBlobV2, ...]
    external_review_required: bool = True
    approval_created: bool = False
    activation_created: bool = False
    profile: str = VM_BUILD_REVIEW_BUNDLE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.bundle_digest, field="build review bundle digest", draft=True)
        for name in (
            "provisional_recipe_digest",
            "candidate_artifact_verification_digest",
            "candidate_enrollment_digest",
            "candidate_launch_plan_digest",
            "candidate_run_receipt_digest",
            "candidate_observation_digest",
            "final_recipe_digest",
            "final_build_binding_digest",
            "init_compile_plan_digest",
            "root_assembly_plan_digest",
            "final_artifact_verification_digest",
            "image_manifest_digest",
        ):
            _require_digest(getattr(self, name), field=f"build review {name}")
        if type(self.blobs) is not tuple or any(
            type(item) is not LinuxVerifierVMBuildReviewBlobV2 for item in self.blobs
        ):
            raise _schema_error("build review blobs", "must use exact blob records")
        roles = tuple(item.role for item in self.blobs)
        if roles != _BUILD_REVIEW_ROLES:
            raise _schema_error(
                "build review blobs",
                "must contain each exact role in canonical order",
            )
        if sum(item.size_bytes for item in self.blobs) > MAX_BUILD_REVIEW_PAYLOAD_BYTES:
            raise _schema_error("build review blobs", "exceed their aggregate byte cap")
        if (
            self.external_review_required is not True
            or self.approval_created is not False
            or self.activation_created is not False
        ):
            raise _schema_error(
                "build review authority",
                "must remain external and uncreated",
            )
        _require_inert(self, profile=VM_BUILD_REVIEW_BUNDLE_PROFILE)
        _require_build_review_bundle_consistency(self)

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_BUILD_REVIEW_BUNDLE_BYTES:
            raise SchemaValidationError("build review bundle exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMBuildReviewBundleV2":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_BUILD_REVIEW_BUNDLE_BYTES,
        )


def _review_record(blob: LinuxVerifierVMBuildReviewBlobV2, cls):
    if hasattr(cls, "from_bytes"):
        return cls.from_bytes(blob.payload)
    return _from_canonical_bytes(
        cls,
        blob.payload,
        maximum_bytes=MAX_BUILD_REVIEW_BLOB_BYTES,
    )


def _require_build_review_bundle_consistency(
    bundle: LinuxVerifierVMBuildReviewBundleV2,
) -> None:
    """Parse every retained byte and require one exact two-phase build chain."""

    by_role = {item.role: item for item in bundle.blobs}
    candidate_artifacts = _review_record(
        by_role["candidate-artifact-verification"],
        LinuxVerifierVMArtifactVerificationV2,
    )
    enrollment = _review_record(
        by_role["candidate-enrollment"], LinuxVerifierVMCandidateEnrollmentV2
    )
    launch_plan = _review_record(
        by_role["candidate-launch-plan"], LinuxVerifierVMCandidateLaunchPlanV2
    )
    observation = _review_record(
        by_role["candidate-observation"], LinuxVerifierVMCandidateObservationV2
    )
    run_receipt = _review_record(
        by_role["candidate-run-receipt"], LinuxVerifierVMCandidateRunReceiptV2
    )
    final_artifacts = _review_record(
        by_role["final-artifact-verification"],
        LinuxVerifierVMArtifactVerificationV2,
    )
    binding = _review_record(
        by_role["final-build-binding"], LinuxVerifierVMFinalBuildBindingV2
    )
    final_spec = _review_record(
        by_role["final-build-spec"], LinuxVerifierVMImageBuildSpecV2
    )
    image = _review_record(by_role["image-manifest"], LinuxVerifierVMImageManifest)
    init_contract = _review_record(
        by_role["init-build-contract"], LinuxVerifierVMInitBuildContractV2
    )
    init_plan = _review_record(
        by_role["init-compile-plan"], LinuxVerifierVMInitCompilePlanV2
    )
    lifecycle = _review_record(
        by_role["lifecycle"], LinuxVerifierVMInitLifecycleV2
    )
    provisional_spec = _review_record(
        by_role["provisional-build-spec"], LinuxVerifierVMImageBuildSpecV2
    )
    root_plan = _review_record(
        by_role["root-assembly-plan"], LinuxVerifierVMRootAssemblyPlanV2
    )
    if type(provisional_spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise SchemaValidationError(
            "build review provisional spec lacks an exact candidate bootstrap"
        )
    enrollment.require_for(provisional_spec, candidate_artifacts)
    request = candidate_enrollment_request_v2(
        enrollment,
        provisional_spec=provisional_spec,
        candidate_artifacts=candidate_artifacts,
    )
    launch_plan.require_for(enrollment, provisional_spec, candidate_artifacts)
    run_receipt.require_for(launch_plan, request)
    observation.require_for(enrollment, provisional_spec.bootstrap, launch_plan)
    binding.require_for(final_spec, final_artifacts)
    if (
        binding.provisional_recipe_digest != provisional_spec.recipe_digest
        or binding.candidate_artifact_verification_digest
        != candidate_artifacts.artifact_verification_digest
        or binding.candidate_enrollment_digest != enrollment.enrollment_digest
        or binding.candidate_launch_plan_digest != launch_plan.plan_digest
        or binding.candidate_run_receipt_digest != run_receipt.receipt_digest
        or observation.run_receipt != run_receipt
        or binding.candidate_observation_digest != observation.observation_digest
        or binding.candidate_bootstrap_digest
        != provisional_spec.bootstrap.bootstrap_digest
        or final_spec.candidate_observation_digest != observation.observation_digest
        or final_spec.bootstrap != observation.final_bootstrap
    ):
        raise SchemaValidationError("build review two-phase chain is inconsistent")
    if (
        init_contract != final_spec.init_build_contract
        or lifecycle != final_spec.lifecycle
        or init_plan.recipe_digest != final_spec.recipe_digest
        or init_plan.contract_digest != init_contract.contract_digest
        or init_plan.source_digest != init_contract.source_digest
        or init_plan.toolchain_tree_digest != init_contract.toolchain.tree_digest
        or init_plan.compiler_digest != init_contract.compiler_digest
        or init_plan.expected_output_digest != init_contract.expected_output_digest
        or init_plan.expected_output_size != init_contract.expected_output_size
        or init_plan.expected_output_digest != final_spec.static_init.content_digest
        or init_plan.expected_output_size != final_spec.static_init.size_bytes
        or root_plan.recipe_digest != final_spec.recipe_digest
        or root_plan.root_tree_digest != final_spec.root_tree.tree_digest
        or root_plan.root_packager_digest
        != final_spec.root_packager.content_digest
        or root_plan.expected_output_digest
        != final_spec.expected_root_filesystem_digest
        or root_plan.expected_output_size != final_spec.expected_root_filesystem_size
        or final_artifacts.recipe_digest != final_spec.recipe_digest
    ):
        raise SchemaValidationError("build review plans differ from the final recipe")
    image.require_valid_digest()
    environment = final_spec.bootstrap.environment_manifest
    if (
        image.image_build_recipe_digest != final_spec.recipe_digest
        or image.init_lifecycle_digest != final_spec.lifecycle.lifecycle_digest
        or image.host_architecture != final_spec.host_architecture
        or image.architecture != final_spec.architecture
        or image.linux_distribution != final_spec.linux_distribution
        or image.linux_release != final_spec.linux_release
        or image.kernel_release != final_spec.kernel_release
        or image.kernel_image_digest != final_artifacts.kernel_image_digest
        or image.initial_ramdisk_digest != final_artifacts.initial_ramdisk_digest
        or image.root_filesystem_digest != final_artifacts.root_filesystem_digest
        or image.runtime_manifest_digest != final_spec.bootstrap.bootstrap_digest
        or image.guest_agent_implementation_digest
        != final_spec.guest_agent_implementation_digest
        or image.executor_implementation_digest
        != environment.executor_implementation_digest
        or image.executor_configuration_digest
        != final_spec.bootstrap.expected_executor_configuration_digest
        or image.environment_manifest_digest
        != environment.environment_manifest_digest
        or image.toolchain_manifest_digest != environment.toolchain_manifest_digest
        or image.command_registry_digest
        != final_spec.bootstrap.command_registry.command_registry_digest
        or image.guest_port != final_spec.bootstrap.guest_port
        or image.kernel_command_line != final_spec.lifecycle.kernel_command_line
        or image.vm_runner_implementation_digest
        != launch_plan.runner_implementation_digest
        or image.vm_runner_executable_digest
        != launch_plan.runner_executable_digest
        or image.memory_bytes
        < int(final_spec.bootstrap.executor_policy["min_memory_bytes"])
        + MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
    ):
        raise SchemaValidationError(
            "build review image manifest differs from final artifacts/recipe"
        )
    top_level = (
        bundle.provisional_recipe_digest,
        bundle.candidate_artifact_verification_digest,
        bundle.candidate_enrollment_digest,
        bundle.candidate_launch_plan_digest,
        bundle.candidate_run_receipt_digest,
        bundle.candidate_observation_digest,
        bundle.final_recipe_digest,
        bundle.final_build_binding_digest,
        bundle.init_compile_plan_digest,
        bundle.root_assembly_plan_digest,
        bundle.final_artifact_verification_digest,
        bundle.image_manifest_digest,
    )
    retained = (
        provisional_spec.recipe_digest,
        candidate_artifacts.artifact_verification_digest,
        enrollment.enrollment_digest,
        launch_plan.plan_digest,
        run_receipt.receipt_digest,
        observation.observation_digest,
        final_spec.recipe_digest,
        binding.binding_digest,
        init_plan.plan_digest,
        root_plan.plan_digest,
        final_artifacts.artifact_verification_digest,
        image.manifest_digest,
    )
    if top_level != retained:
        raise SchemaValidationError(
            "build review top-level identities differ from retained bytes"
        )


def capture_build_blob_v2(
    *,
    role: str,
    source_path: str,
    source_directory: Path,
    architecture: str,
) -> LinuxVerifierVMBuildBlobV2:
    """Capture an exact kernel, static init, or static root packager."""

    if role not in _BLOB_ROLES:
        raise VerifierVMImageBuildV2Error("build blob role is unsupported")
    path = _path_under(source_directory, source_path, label=f"{role} source path")
    payload, observed_digest, metadata = _read_stable_regular_file(
        path,
        maximum_bytes=_BLOB_ROLE_BYTE_CAPS[role],
        label=role,
    )
    if payload is None:
        raise AssertionError("captured build blob payload was not retained")
    blob_format = "opaque" if role == "kernel" else "static-elf64"
    if role == "kernel":
        _require_linux_kernel_image(payload, architecture=architecture)
    else:
        _require_static_elf64(payload, architecture=architecture, label=role)
    return LinuxVerifierVMBuildBlobV2(
        role=role,
        source_path=source_path,
        content_digest=observed_digest,
        size_bytes=len(payload),
        mode=stat.S_IMODE(metadata.st_mode),
        blob_format=blob_format,
        architecture=architecture,
    )


def _scan_root_tree(
    path: Path,
    *,
    output_owner_uid: int,
    output_owner_gid: int,
) -> tuple[int, tuple[LinuxVerifierVMRootTreeEntryV2, ...]]:
    try:
        root_metadata = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise VerifierVMImageBuildV2Error("root tree is unavailable") from exc
    if stat.S_ISLNK(root_metadata.st_mode) or not stat.S_ISDIR(root_metadata.st_mode):
        raise VerifierVMImageBuildV2Error("root tree must be a non-symlink directory")
    root_mode = stat.S_IMODE(root_metadata.st_mode)
    try:
        _require_mode(root_mode, field="staged root mode", directory=True)
    except SchemaValidationError as exc:
        raise VerifierVMImageBuildV2Error(str(exc)) from exc
    entries: list[LinuxVerifierVMRootTreeEntryV2] = []
    seen_inodes: set[tuple[int, int]] = set()
    stack: list[tuple[Path, PurePosixPath | None]] = [(path, None)]
    while stack:
        directory, relative_directory = stack.pop()
        try:
            children = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as exc:
            raise VerifierVMImageBuildV2Error("root tree cannot be scanned") from exc
        for child in reversed(children):
            try:
                child.name.encode("ascii")
            except UnicodeEncodeError as exc:
                raise VerifierVMImageBuildV2Error("root tree path is not ASCII") from exc
            relative = (
                PurePosixPath(child.name)
                if relative_directory is None
                else relative_directory / child.name
            )
            relative_text = relative.as_posix()
            try:
                _safe_relative_path(relative_text, field="staged root path")
                metadata = child.stat(follow_symlinks=False)
            except (OSError, SchemaValidationError) as exc:
                raise VerifierVMImageBuildV2Error(
                    f"unsafe staged root entry: {relative_text}"
                ) from exc
            if stat.S_ISLNK(metadata.st_mode):
                raise VerifierVMImageBuildV2Error("root tree symbolic links are forbidden")
            mode = stat.S_IMODE(metadata.st_mode)
            try:
                xattrs = os.listxattr(child.path, follow_symlinks=False)
            except (AttributeError, NotImplementedError):
                xattrs = []
            except OSError as exc:
                raise VerifierVMImageBuildV2Error(
                    "root tree extended attributes cannot be inspected"
                ) from exc
            if xattrs:
                raise VerifierVMImageBuildV2Error(
                    "root tree extended attributes are unmodelled and forbidden"
                )
            if stat.S_ISDIR(metadata.st_mode):
                try:
                    _require_mode(mode, field="staged directory mode", directory=True)
                except SchemaValidationError as exc:
                    raise VerifierVMImageBuildV2Error(str(exc)) from exc
                entries.append(
                    LinuxVerifierVMRootTreeEntryV2(
                        relative_path=relative_text,
                        kind="directory",
                        content_digest=_ZERO_DIGEST,
                        size_bytes=0,
                        mode=mode,
                        owner_uid=output_owner_uid,
                        owner_gid=output_owner_gid,
                    )
                )
                stack.append((Path(child.path), relative))
            elif stat.S_ISREG(metadata.st_mode):
                inode = (metadata.st_dev, metadata.st_ino)
                if metadata.st_nlink != 1 or inode in seen_inodes:
                    raise VerifierVMImageBuildV2Error(
                        "root tree hard links are forbidden"
                    )
                seen_inodes.add(inode)
                _payload, observed_digest, checked = _read_stable_regular_file(
                    Path(child.path),
                    maximum_bytes=MAX_ROOT_TREE_FILE_BYTES,
                    label=f"root file {relative_text}",
                    retain_payload=False,
                )
                if _metadata_key(metadata) != _metadata_key(checked):
                    raise VerifierVMImageBuildV2Error(
                        "root file changed between scan and capture"
                    )
                try:
                    _require_mode(mode, field="staged file mode", directory=False)
                except SchemaValidationError as exc:
                    raise VerifierVMImageBuildV2Error(str(exc)) from exc
                entries.append(
                    LinuxVerifierVMRootTreeEntryV2(
                        relative_path=relative_text,
                        kind="regular-file",
                        content_digest=observed_digest,
                        size_bytes=checked.st_size,
                        mode=mode,
                        owner_uid=output_owner_uid,
                        owner_gid=output_owner_gid,
                    )
                )
            else:
                raise VerifierVMImageBuildV2Error(
                    "root tree sockets, devices, FIFOs, and other special files are forbidden"
                )
            if len(entries) > MAX_ROOT_TREE_ENTRIES:
                raise VerifierVMImageBuildV2Error("root tree exceeds its entry cap")
    entries.sort(key=lambda item: item.relative_path)
    return root_mode, tuple(entries)


def capture_root_tree_v2(
    *,
    source_path: str,
    source_directory: Path,
) -> LinuxVerifierVMRootTreeV2:
    """Capture a complete no-link tree, normalizing output ownership and time."""

    root = _path_under(source_directory, source_path, label="root-tree source path")
    root_mode, entries = _scan_root_tree(
        root,
        output_owner_uid=0,
        output_owner_gid=0,
    )
    return LinuxVerifierVMRootTreeV2(
        source_path=source_path,
        root_mode=root_mode,
        output_owner_uid=0,
        output_owner_gid=0,
        normalized_mtime=NORMALIZED_BUILD_EPOCH,
        entries=entries,
    ).with_digest()


def capture_init_build_contract_v2(
    *,
    source_path: str,
    toolchain_source_path: str,
    source_directory: Path,
    architecture: str,
    builder_architecture: str,
    expected_static_init: LinuxVerifierVMBuildBlobV2,
) -> LinuxVerifierVMInitBuildContractV2:
    """Capture reviewed source and a complete pre-staged Zig toolchain.

    This function reads local inputs only.  It neither obtains a compiler nor
    invokes one, and the returned contract remains authority-inert.
    """

    if architecture not in _SUPPORTED_ARCHITECTURES:
        raise VerifierVMImageBuildV2Error("init target architecture is unsupported")
    if builder_architecture not in _SUPPORTED_ARCHITECTURES:
        raise VerifierVMImageBuildV2Error("init builder architecture is unsupported")
    if (
        type(expected_static_init) is not LinuxVerifierVMBuildBlobV2
        or expected_static_init.role != "static-init"
        or expected_static_init.architecture != architecture
    ):
        raise VerifierVMImageBuildV2Error(
            "expected_static_init must be the exact native static-init blob"
        )
    source = _path_under(source_directory, source_path, label="reviewed init source")
    source_payload, source_digest, source_metadata = _read_stable_regular_file(
        source,
        maximum_bytes=MAX_INIT_SOURCE_BYTES,
        label="reviewed init source",
    )
    if source_payload is None:
        raise AssertionError("reviewed init source payload was not retained")
    if (
        source_digest != REVIEWED_INIT_SOURCE_DIGEST
        or PurePosixPath(source_path).name != REVIEWED_INIT_SOURCE_NAME
        or stat.S_IMODE(source_metadata.st_mode) != 0o444
    ):
        raise VerifierVMImageBuildV2Error(
            "init source differs from the reviewed read-only PID-1 source"
        )
    source_parts = PurePosixPath(source_path).parts
    toolchain_parts = PurePosixPath(toolchain_source_path).parts
    if (
        source_parts[: len(toolchain_parts)] == toolchain_parts
        or toolchain_parts[: len(source_parts)] == source_parts
    ):
        raise VerifierVMImageBuildV2Error(
            "init source and toolchain tree must use disjoint staged paths"
        )
    toolchain = capture_root_tree_v2(
        source_path=toolchain_source_path,
        source_directory=source_directory,
    )
    compiler_relative_path = "bin/zig"
    compiler_entry = {
        entry.relative_path: entry for entry in toolchain.entries
    }.get(compiler_relative_path)
    if (
        compiler_entry is None
        or compiler_entry.kind != "regular-file"
        or compiler_entry.mode & 0o111 == 0
    ):
        raise VerifierVMImageBuildV2Error(
            "init toolchain must contain an executable regular bin/zig"
        )
    compiler_source_path = (
        PurePosixPath(toolchain_source_path) / compiler_relative_path
    ).as_posix()
    compiler = _path_under(
        source_directory,
        compiler_source_path,
        label="init compiler",
    )
    compiler_payload, compiler_digest, compiler_metadata = _read_stable_regular_file(
        compiler,
        maximum_bytes=MAX_ROOT_TREE_FILE_BYTES,
        label="init compiler",
    )
    if compiler_payload is None:
        raise AssertionError("init compiler payload was not retained")
    _require_static_elf64(
        compiler_payload,
        architecture=builder_architecture,
        label="init compiler",
    )
    if (
        compiler_digest != compiler_entry.content_digest
        or len(compiler_payload) != compiler_entry.size_bytes
        or stat.S_IMODE(compiler_metadata.st_mode) != compiler_entry.mode
    ):
        raise VerifierVMImageBuildV2Error(
            "init compiler differs from the complete toolchain tree"
        )
    return LinuxVerifierVMInitBuildContractV2(
        architecture=architecture,
        builder_architecture=builder_architecture,
        source_path=source_path,
        source_digest=source_digest,
        source_size=len(source_payload),
        source_mode=stat.S_IMODE(source_metadata.st_mode),
        toolchain=toolchain,
        compiler_digest=compiler_digest,
        compiler_size=len(compiler_payload),
        compiler_mode=stat.S_IMODE(compiler_metadata.st_mode),
        target_triple=_INIT_TARGET_TRIPLES[architecture],
        expected_output_digest=expected_static_init.content_digest,
        expected_output_size=expected_static_init.size_bytes,
    ).with_digest()


def _require_blob_current(
    blob: LinuxVerifierVMBuildBlobV2,
    *,
    source_directory: Path,
) -> bytes:
    path = _path_under(source_directory, blob.source_path, label=f"{blob.role} source path")
    payload, observed_digest, metadata = _read_stable_regular_file(
        path,
        maximum_bytes=_BLOB_ROLE_BYTE_CAPS[blob.role],
        label=blob.role,
    )
    if payload is None:
        raise AssertionError("build blob payload was not retained")
    if (
        len(payload) != blob.size_bytes
        or observed_digest != blob.content_digest
        or stat.S_IMODE(metadata.st_mode) != blob.mode
    ):
        raise VerifierVMImageBuildV2Error(
            f"{blob.role} bytes, size, or mode drifted from the recipe"
        )
    if blob.blob_format == "static-elf64":
        _require_static_elf64(payload, architecture=blob.architecture, label=blob.role)
    else:
        _require_linux_kernel_image(payload, architecture=blob.architecture)
    return payload


def _require_init_build_contract_current(
    contract: LinuxVerifierVMInitBuildContractV2,
    *,
    source_directory: Path,
) -> None:
    source = _path_under(
        source_directory, contract.source_path, label="reviewed init source"
    )
    source_payload, source_digest, source_metadata = _read_stable_regular_file(
        source,
        maximum_bytes=MAX_INIT_SOURCE_BYTES,
        label="reviewed init source",
    )
    if (
        source_payload is None
        or source_digest != contract.source_digest
        or len(source_payload) != contract.source_size
        or stat.S_IMODE(source_metadata.st_mode) != contract.source_mode
        or source_digest != REVIEWED_INIT_SOURCE_DIGEST
    ):
        raise VerifierVMImageBuildV2Error(
            "reviewed init source drifted from the build contract"
        )
    current_toolchain = capture_root_tree_v2(
        source_path=contract.toolchain.source_path,
        source_directory=source_directory,
    )
    if current_toolchain != contract.toolchain:
        raise VerifierVMImageBuildV2Error(
            "init compiler toolchain drifted from the build contract"
        )
    compiler_source_path = (
        PurePosixPath(contract.toolchain.source_path)
        / contract.compiler_relative_path
    ).as_posix()
    compiler = _path_under(
        source_directory, compiler_source_path, label="init compiler"
    )
    compiler_payload, compiler_digest, compiler_metadata = _read_stable_regular_file(
        compiler,
        maximum_bytes=MAX_ROOT_TREE_FILE_BYTES,
        label="init compiler",
    )
    if compiler_payload is None:
        raise AssertionError("init compiler payload was not retained")
    _require_static_elf64(
        compiler_payload,
        architecture=contract.builder_architecture,
        label="init compiler",
    )
    if (
        compiler_digest != contract.compiler_digest
        or len(compiler_payload) != contract.compiler_size
        or stat.S_IMODE(compiler_metadata.st_mode) != contract.compiler_mode
    ):
        raise VerifierVMImageBuildV2Error(
            "init compiler differs from the build contract"
        )


def _root_entry_map(root_tree: LinuxVerifierVMRootTreeV2) -> dict[str, LinuxVerifierVMRootTreeEntryV2]:
    return {item.relative_path: item for item in root_tree.entries}


def _installed_entry(
    entries: Mapping[str, LinuxVerifierVMRootTreeEntryV2],
    absolute_path: str,
    *,
    label: str,
) -> LinuxVerifierVMRootTreeEntryV2:
    _safe_absolute_path(absolute_path, field=label)
    relative = PurePosixPath(absolute_path).relative_to("/").as_posix()
    try:
        entry = entries[relative]
    except KeyError as exc:
        raise VerifierVMImageBuildV2Error(
            f"{label} is missing from the locked root tree: {absolute_path}"
        ) from exc
    if entry.kind != "regular-file":
        raise VerifierVMImageBuildV2Error(f"{label} is not a regular root-tree file")
    return entry


def _installed_directory(
    entries: Mapping[str, LinuxVerifierVMRootTreeEntryV2],
    absolute_path: str,
    *,
    label: str,
) -> LinuxVerifierVMRootTreeEntryV2:
    _safe_absolute_path(absolute_path, field=label)
    relative = PurePosixPath(absolute_path).relative_to("/").as_posix()
    try:
        entry = entries[relative]
    except KeyError as exc:
        raise VerifierVMImageBuildV2Error(
            f"{label} is missing from the locked root tree: {absolute_path}"
        ) from exc
    if (
        entry.kind != "directory"
        or entry.owner_uid != 0
        or entry.owner_gid != 0
        or entry.mode & 0o022
    ):
        raise VerifierVMImageBuildV2Error(
            f"{label} must be a non-writable root-owned directory"
        )
    prefix = relative + "/"
    if any(path.startswith(prefix) for path in entries):
        raise VerifierVMImageBuildV2Error(
            f"{label} must be an empty image mount point"
        )
    return entry


def _require_bootstrap_root_consistency(spec: LinuxVerifierVMImageBuildSpecV2) -> None:
    entries = _root_entry_map(spec.root_tree)
    lifecycle = spec.lifecycle
    bootstrap = spec.bootstrap
    for path, label in (
        ("/dev", "guest devtmpfs mount point"),
        ("/proc", "guest proc mount point"),
        ("/sys", "guest sysfs mount point"),
        (lifecycle.scratch_mount, "guest scratch mount point"),
    ):
        _installed_directory(entries, path, label=label)
    python_entry = _installed_entry(
        entries, lifecycle.guest_python_path, label="guest Python"
    )
    if python_entry.mode & 0o111 == 0:
        raise VerifierVMImageBuildV2Error("guest Python is not executable")
    agent_entry = _installed_entry(
        entries, lifecycle.guest_agent_path, label="guest agent entry point"
    )
    if agent_entry.mode & 0o111 == 0:
        raise VerifierVMImageBuildV2Error("guest agent entry point is not executable")
    format_tool = _installed_entry(
        entries, lifecycle.scratch_format_tool, label="scratch format tool"
    )
    if format_tool.mode & 0o111 == 0:
        raise VerifierVMImageBuildV2Error("scratch format tool is not executable")
    required_critical_paths = {
        lifecycle.guest_python_path,
        lifecycle.guest_agent_path,
        lifecycle.scratch_format_tool,
        *bootstrap.system_read_paths,
    }
    for binding in bootstrap.executable_bindings:
        command = _installed_entry(entries, binding.path, label=f"command {binding.alias}")
        if command.content_digest != binding.digest or command.mode & 0o111 == 0:
            raise VerifierVMImageBuildV2Error(
                f"command {binding.alias} differs from its bootstrap binding"
            )
        required_critical_paths.add(binding.path)
        for path in binding.runtime_read_paths:
            _installed_entry(entries, path, label=f"runtime read for {binding.alias}")
            required_critical_paths.add(path)
        for path in binding.runtime_execute_paths:
            runtime = _installed_entry(
                entries, path, label=f"runtime executable for {binding.alias}"
            )
            if runtime.mode & 0o111 == 0:
                raise VerifierVMImageBuildV2Error(
                    f"runtime executable for {binding.alias} is not executable"
                )
            required_critical_paths.add(path)
    for path in bootstrap.system_read_paths:
        _installed_entry(entries, path, label="system read path")
    aliases = {binding.alias for binding in bootstrap.executable_bindings}
    for command in bootstrap.command_registry.commands:
        if command.command[0] not in aliases:
            raise VerifierVMImageBuildV2Error(
                "command registry selects an alias absent from executable bindings"
            )
    if type(bootstrap) is LinuxVerifierVMCandidateBootstrapV2:
        declared_critical_paths = {
            critical.absolute_path for critical in bootstrap.critical_paths
        }
        for critical in bootstrap.critical_paths:
            _installed_entry(
                entries,
                critical.absolute_path,
                label=f"candidate critical file role {critical.role}",
            )
        missing_critical_paths = sorted(
            required_critical_paths - declared_critical_paths
        )
        if missing_critical_paths:
            raise VerifierVMImageBuildV2Error(
                "candidate critical path request omits installed bootstrap/runtime "
                "paths: " + ", ".join(missing_critical_paths)
            )
        if bootstrap.expected_kernel_release != spec.kernel_release:
            raise VerifierVMImageBuildV2Error(
                "candidate kernel release differs from the image recipe"
            )
        return
    environment = bootstrap.environment_manifest
    for critical in environment.critical_files:
        installed = _installed_entry(
            entries,
            critical.absolute_path,
            label=f"critical file role {critical.role}",
        )
        observed = (
            installed.content_digest,
            installed.size_bytes,
            installed.mode,
            installed.owner_uid,
            installed.owner_gid,
            bool(installed.mode & 0o111),
        )
        declared = (
            critical.content_digest,
            critical.size_bytes,
            critical.mode,
            critical.owner_uid,
            critical.owner_gid,
            critical.executable,
        )
        if observed != declared:
            raise VerifierVMImageBuildV2Error(
                f"critical file role {critical.role} differs from the root tree"
            )
    declared_critical_paths = {
        critical.absolute_path for critical in environment.critical_files
    }
    missing_critical_paths = sorted(required_critical_paths - declared_critical_paths)
    if missing_critical_paths:
        raise VerifierVMImageBuildV2Error(
            "environment critical manifest omits installed bootstrap/runtime paths: "
            + ", ".join(missing_critical_paths)
        )
    if environment.kernel_release != spec.kernel_release:
        raise VerifierVMImageBuildV2Error(
            "environment kernel release differs from the image recipe"
        )
    if environment.architecture != spec.architecture:
        raise VerifierVMImageBuildV2Error(
            "environment architecture differs from the image recipe"
        )


def _cpio_newc_entry(
    *,
    name: str,
    inode: int,
    mode: int,
    payload: bytes,
    links: int,
) -> bytes:
    name_bytes = name.encode("ascii") + b"\x00"
    fields = (
        inode,
        mode,
        0,
        0,
        links,
        NORMALIZED_BUILD_EPOCH,
        len(payload),
        0,
        0,
        0,
        0,
        len(name_bytes),
        0,
    )
    header = b"070701" + b"".join(f"{value:08x}".encode("ascii") for value in fields)
    if len(header) != 110:
        raise AssertionError("newc header has an unexpected size")
    result = bytearray(header)
    result.extend(name_bytes)
    result.extend(b"\x00" * ((-len(result)) % 4))
    result.extend(payload)
    result.extend(b"\x00" * ((-len(result)) % 4))
    return bytes(result)


def deterministic_initramfs_bytes_v2(
    *,
    static_init_payload: bytes,
    lifecycle: LinuxVerifierVMInitLifecycleV2,
    bootstrap: LinuxVerifierVMCandidateBootstrapV2 | LinuxVerifierVMGuestBootstrap,
) -> bytes:
    """Build the exact uncompressed initramfs without external host tools."""

    if type(static_init_payload) is not bytes:
        raise TypeError("static_init_payload must be exact bytes")
    if type(lifecycle) is not LinuxVerifierVMInitLifecycleV2:
        raise TypeError("lifecycle must be an exact LinuxVerifierVMInitLifecycleV2")
    if type(bootstrap) not in (
        LinuxVerifierVMCandidateBootstrapV2,
        LinuxVerifierVMGuestBootstrap,
    ):
        raise TypeError("bootstrap must be an exact candidate or final VM bootstrap")
    lifecycle.require_valid_digest()
    bootstrap.require_valid_digest()
    _require_static_elf64(
        static_init_payload,
        architecture=lifecycle.architecture,
        label="static-init",
    )
    init_digest = sha256_digest(static_init_payload)
    if type(bootstrap) is LinuxVerifierVMCandidateBootstrapV2:
        initramfs_manifest: StrictModel = LinuxVerifierVMCandidateInitramfsManifestV2(
            architecture=lifecycle.architecture,
            init_program_digest=init_digest,
            lifecycle_digest=lifecycle.lifecycle_digest,
            candidate_bootstrap_digest=bootstrap.bootstrap_digest,
            observer_implementation_digest=bootstrap.observer_implementation_digest,
        ).with_digest()
    else:
        initramfs_manifest = LinuxVerifierVMInitramfsManifestV2(
            architecture=lifecycle.architecture,
            init_program_digest=init_digest,
            lifecycle_digest=lifecycle.lifecycle_digest,
            bootstrap_digest=bootstrap.bootstrap_digest,
            environment_manifest_digest=(
                bootstrap.environment_manifest.environment_manifest_digest
            ),
            command_registry_digest=(
                bootstrap.command_registry.command_registry_digest
            ),
        ).with_digest()
    files = (
        ("init", stat.S_IFREG | 0o500, static_init_payload, 1),
        ("proofgraph", stat.S_IFDIR | 0o500, b"", 2),
        (
            "proofgraph/bootstrap.json",
            stat.S_IFREG | 0o400,
            bootstrap.to_bytes(),
            1,
        ),
        (
            "proofgraph/initramfs-manifest.json",
            stat.S_IFREG | 0o400,
            _canonical_record_bytes(initramfs_manifest),
            1,
        ),
        (
            "proofgraph/lifecycle.json",
            stat.S_IFREG | 0o400,
            _canonical_record_bytes(lifecycle),
            1,
        ),
    )
    result = bytearray()
    for inode, (name, mode, payload, links) in enumerate(files, start=1):
        result.extend(
            _cpio_newc_entry(
                name=name,
                inode=inode,
                mode=mode,
                payload=payload,
                links=links,
            )
        )
    result.extend(
        _cpio_newc_entry(
            name="TRAILER!!!",
            inode=len(files) + 1,
            mode=0,
            payload=b"",
            links=1,
        )
    )
    result.extend(b"\x00" * ((-len(result)) % 512))
    payload = bytes(result)
    if not payload or len(payload) > MAX_INITRAMFS_BYTES:
        raise VerifierVMImageBuildV2Error("deterministic initramfs exceeds its byte cap")
    return payload


def preflight_image_build_v2(
    spec: object,
    *,
    source_directory: Path,
) -> LinuxVerifierVMImageBuildSpecV2:
    """Re-read every offline input and require the sealed recipe exactly."""

    if type(spec) is not LinuxVerifierVMImageBuildSpecV2:
        raise VerifierVMImageBuildV2Error(
            "image spec must be an exact LinuxVerifierVMImageBuildSpecV2"
        )
    try:
        spec.require_valid_digest()
    except (TypeError, ValueError) as exc:
        raise VerifierVMImageBuildV2Error("image recipe digest is invalid") from exc
    paths = (
        spec.kernel.source_path,
        spec.static_init.source_path,
        spec.root_packager.source_path,
        spec.root_tree.source_path,
        spec.init_build_contract.source_path,
        spec.init_build_contract.toolchain.source_path,
    )
    if len(set(paths)) != len(paths):
        raise VerifierVMImageBuildV2Error("build inputs must use distinct source paths")
    root_parts = PurePosixPath(spec.root_tree.source_path).parts
    for path in (*paths[:3], *paths[4:]):
        candidate = PurePosixPath(path).parts
        if candidate[: len(root_parts)] == root_parts:
            raise VerifierVMImageBuildV2Error(
                "kernel/init/packager/source/toolchain inputs must be outside the staged root tree"
            )
    _require_blob_current(spec.kernel, source_directory=source_directory)
    init_payload = _require_blob_current(spec.static_init, source_directory=source_directory)
    _require_blob_current(spec.root_packager, source_directory=source_directory)
    _require_init_build_contract_current(
        spec.init_build_contract,
        source_directory=source_directory,
    )
    current_tree = capture_root_tree_v2(
        source_path=spec.root_tree.source_path,
        source_directory=source_directory,
    )
    if current_tree != spec.root_tree:
        raise VerifierVMImageBuildV2Error(
            "staged root contents or modeled metadata drifted from the recipe"
        )
    _require_bootstrap_root_consistency(spec)
    initramfs = deterministic_initramfs_bytes_v2(
        static_init_payload=init_payload,
        lifecycle=spec.lifecycle,
        bootstrap=spec.bootstrap,
    )
    if (
        sha256_digest(initramfs) != spec.expected_initial_ramdisk_digest
        or len(initramfs) != spec.expected_initial_ramdisk_size
    ):
        raise VerifierVMImageBuildV2Error(
            "deterministic initramfs differs from the recipe's expected identity"
        )
    return spec


def build_initramfs_v2(
    spec: object,
    *,
    source_directory: Path,
) -> bytes:
    """Preflight and return the exact recipe-bound initramfs bytes."""

    checked = preflight_image_build_v2(spec, source_directory=source_directory)
    init_payload = _require_blob_current(
        checked.static_init,
        source_directory=source_directory,
    )
    return deterministic_initramfs_bytes_v2(
        static_init_payload=init_payload,
        lifecycle=checked.lifecycle,
        bootstrap=checked.bootstrap,
    )


def init_compile_plan_v2(
    spec: object,
    *,
    source_directory: Path,
    output_path: Path,
    work_directory: Path,
) -> LinuxVerifierVMInitCompilePlanV2:
    """Emit, but never run, the exact reviewed static PID-1 compilation."""

    checked = preflight_image_build_v2(spec, source_directory=source_directory)
    for path, label in (
        (output_path, "init output"),
        (work_directory, "init build work directory"),
    ):
        if type(path) is not type(Path()) or not path.is_absolute():
            raise VerifierVMImageBuildV2Error(
                f"{label} must be an exact absolute pathlib.Path"
            )
        try:
            _safe_absolute_path(path.as_posix(), field=label)
        except SchemaValidationError as exc:
            raise VerifierVMImageBuildV2Error(str(exc)) from exc
        try:
            os.lstat(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise VerifierVMImageBuildV2Error(f"cannot inspect {label}") from exc
        else:
            raise VerifierVMImageBuildV2Error(f"{label} must not preexist")
    try:
        resolved_output_path = output_path.resolve(strict=False)
        resolved_work_directory = work_directory.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error(
            "cannot resolve init build write path"
        ) from exc
    output_parts = PurePosixPath(resolved_output_path.as_posix()).parts
    work_parts = PurePosixPath(resolved_work_directory.as_posix()).parts
    if (
        output_parts[: len(work_parts)] == work_parts
        or work_parts[: len(output_parts)] == output_parts
    ):
        raise VerifierVMImageBuildV2Error(
            "init output and work directory must be disjoint paths"
        )
    try:
        staged_root = source_directory.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error("source directory is unavailable") from exc
    staged_parts = PurePosixPath(staged_root.as_posix()).parts
    for parts in (output_parts, work_parts):
        if parts[: len(staged_parts)] == staged_parts:
            raise VerifierVMImageBuildV2Error(
                "init build writes must be outside the staged input directory"
            )
    contract = checked.init_build_contract
    source = _path_under(
        source_directory, contract.source_path, label="reviewed init source"
    ).resolve(strict=True)
    toolchain = _path_under(
        source_directory,
        contract.toolchain.source_path,
        label="init toolchain",
    ).resolve(strict=True)
    compiler = toolchain.joinpath(*PurePosixPath(contract.compiler_relative_path).parts)
    target = _INIT_TARGET_TRIPLES[contract.architecture]
    argv = (
        compiler.as_posix(),
        "cc",
        "-target",
        target,
        *contract.compile_arguments,
        f"-ffile-prefix-map={source.as_posix()}=/usr/src/{REVIEWED_INIT_SOURCE_NAME}",
        "-o",
        output_path.as_posix(),
        source.as_posix(),
    )
    environment = {
        "HOME": "/nonexistent",
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": f"{toolchain.as_posix()}/bin",
        "SOURCE_DATE_EPOCH": "0",
        "TZ": "UTC",
        "ZERO_AR_DATE": "1",
        "ZIG_GLOBAL_CACHE_DIR": f"{work_directory.as_posix()}/zig-global-cache",
        "ZIG_LOCAL_CACHE_DIR": f"{work_directory.as_posix()}/zig-local-cache",
    }
    return LinuxVerifierVMInitCompilePlanV2(
        recipe_digest=checked.recipe_digest,
        contract_digest=contract.contract_digest,
        source_digest=contract.source_digest,
        toolchain_tree_digest=contract.toolchain.tree_digest,
        compiler_digest=contract.compiler_digest,
        architecture=contract.architecture,
        builder_architecture=contract.builder_architecture,
        source_path=source.as_posix(),
        toolchain_path=toolchain.as_posix(),
        work_directory=work_directory.as_posix(),
        output_path=output_path.as_posix(),
        argv=argv,
        environment=environment,
        expected_output_digest=contract.expected_output_digest,
        expected_output_size=contract.expected_output_size,
        allowed_read_paths=tuple(sorted((source.as_posix(), toolchain.as_posix()))),
        allowed_write_paths=tuple(
            sorted((output_path.as_posix(), work_directory.as_posix()))
        ),
    ).with_digest()


def _root_sort_payload(root_tree: LinuxVerifierVMRootTreeV2) -> bytes:
    count = len(root_tree.entries)
    lines = [
        f"{item.relative_path} {count - index}\n"
        for index, item in enumerate(root_tree.entries)
    ]
    return "".join(lines).encode("ascii")


def root_filesystem_assembly_plan_v2(
    spec: object,
    *,
    source_directory: Path,
    output_path: Path,
    sort_file_path: Path,
) -> LinuxVerifierVMRootAssemblyPlanV2:
    """Emit, but never run, the exact offline SquashFS assembly command."""

    checked = preflight_image_build_v2(spec, source_directory=source_directory)
    if type(output_path) is not type(Path()) or not output_path.is_absolute():
        raise VerifierVMImageBuildV2Error("output_path must be an exact absolute Path")
    if type(sort_file_path) is not type(Path()) or not sort_file_path.is_absolute():
        raise VerifierVMImageBuildV2Error("sort_file_path must be an exact absolute Path")
    if output_path == sort_file_path:
        raise VerifierVMImageBuildV2Error("output and sort file paths must differ")
    for path, label in ((output_path, "root output"), (sort_file_path, "sort file")):
        try:
            os.lstat(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise VerifierVMImageBuildV2Error(f"cannot inspect {label} path") from exc
        else:
            raise VerifierVMImageBuildV2Error(f"{label} path must not preexist")
    try:
        staged_root = source_directory.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise VerifierVMImageBuildV2Error("source directory is unavailable") from exc
    staged_parts = PurePosixPath(staged_root.as_posix()).parts
    resolved_writes: list[tuple[Path, tuple[str, ...]]] = []
    for path in (output_path, sort_file_path):
        try:
            resolved_path = path.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise VerifierVMImageBuildV2Error(
                "cannot resolve root build write path"
            ) from exc
        path_parts = PurePosixPath(resolved_path.as_posix()).parts
        resolved_writes.append((resolved_path, path_parts))
        if path_parts[: len(staged_parts)] == staged_parts:
            raise VerifierVMImageBuildV2Error(
                "root build writes must be outside the staged input directory"
            )
    left, left_parts = resolved_writes[0]
    right, right_parts = resolved_writes[1]
    if (
        left_parts[: len(right_parts)] == right_parts
        or right_parts[: len(left_parts)] == left_parts
    ):
        raise VerifierVMImageBuildV2Error(
            f"root output and sort file must resolve to disjoint paths: {left} and {right}"
        )
    source_root = _path_under(
        source_directory,
        checked.root_tree.source_path,
        label="root-tree source path",
    )
    packager = _path_under(
        source_directory,
        checked.root_packager.source_path,
        label="root-packager source path",
    )
    sort_payload = _root_sort_payload(checked.root_tree)
    argv = (
        packager.as_posix(),
        source_root.as_posix(),
        output_path.as_posix(),
        "-noappend",
        "-all-root",
        "-no-xattrs",
        "-no-exports",
        "-no-progress",
        "-no-sparse",
        "-mkfs-time",
        "0",
        "-all-time",
        "0",
        "-comp",
        "xz",
        "-b",
        "1048576",
        "-sort",
        sort_file_path.as_posix(),
    )
    plan = LinuxVerifierVMRootAssemblyPlanV2(
        recipe_digest=checked.recipe_digest,
        root_tree_digest=checked.root_tree.tree_digest,
        root_packager_digest=checked.root_packager.content_digest,
        argv=argv,
        environment={
            "LANG": "C",
            "LC_ALL": "C",
            "SOURCE_DATE_EPOCH": "0",
            "TZ": "UTC",
        },
        sort_file_path=sort_file_path.as_posix(),
        sort_file_base64=base64.b64encode(sort_payload).decode("ascii"),
        sort_file_digest=sha256_digest(sort_payload),
        output_path=output_path.as_posix(),
        expected_output_digest=checked.expected_root_filesystem_digest,
        expected_output_size=checked.expected_root_filesystem_size,
        allowed_read_paths=tuple(
            sorted(
                (
                    packager.as_posix(),
                    source_root.as_posix(),
                    sort_file_path.as_posix(),
                )
            )
        ),
        allowed_write_paths=(output_path.as_posix(),),
    ).with_digest()
    plan.to_bytes()
    return plan


def _require_artifact(
    path: Path,
    *,
    digest: str,
    size: int,
    label: str,
) -> str:
    if type(path) is not type(Path()) or not path.is_absolute():
        raise VerifierVMImageBuildV2Error(f"{label} path must be an exact absolute Path")
    try:
        _safe_absolute_path(path.as_posix(), field=f"{label} path")
    except SchemaValidationError as exc:
        raise VerifierVMImageBuildV2Error(str(exc)) from exc
    _payload, observed, metadata = _read_stable_regular_file(
        path,
        maximum_bytes=MAX_BUILD_BLOB_BYTES,
        label=label,
        retain_payload=False,
    )
    if metadata.st_size != size or observed != digest:
        raise VerifierVMImageBuildV2Error(
            f"{label} differs from its recipe-bound identity"
        )
    return observed


def verify_image_artifacts_v2(
    spec: object,
    *,
    source_directory: Path,
    kernel_path: Path,
    initial_ramdisk_path: Path,
    root_filesystem_path: Path,
) -> Mapping[str, str]:
    """Verify artifacts and return the legacy digest-only view."""

    return verify_image_artifacts_record_v2(
        spec,
        source_directory=source_directory,
        kernel_path=kernel_path,
        initial_ramdisk_path=initial_ramdisk_path,
        root_filesystem_path=root_filesystem_path,
    ).artifact_identities


def verify_image_artifacts_record_v2(
    spec: object,
    *,
    source_directory: Path,
    kernel_path: Path,
    initial_ramdisk_path: Path,
    root_filesystem_path: Path,
) -> LinuxVerifierVMArtifactVerificationV2:
    """Re-read launch artifacts into one durable authority-inert record."""

    checked = preflight_image_build_v2(spec, source_directory=source_directory)
    kernel_digest = _require_artifact(
        kernel_path,
        digest=checked.kernel.content_digest,
        size=checked.kernel.size_bytes,
        label="kernel image",
    )
    initial_ramdisk_digest = _require_artifact(
        initial_ramdisk_path,
        digest=checked.expected_initial_ramdisk_digest,
        size=checked.expected_initial_ramdisk_size,
        label="initial ramdisk",
    )
    root_filesystem_digest = _require_artifact(
        root_filesystem_path,
        digest=checked.expected_root_filesystem_digest,
        size=checked.expected_root_filesystem_size,
        label="root filesystem",
    )
    return LinuxVerifierVMArtifactVerificationV2(
        recipe_digest=checked.recipe_digest,
        build_phase=checked.build_phase,
        kernel_image_digest=kernel_digest,
        kernel_image_size=checked.kernel.size_bytes,
        initial_ramdisk_digest=initial_ramdisk_digest,
        initial_ramdisk_size=checked.expected_initial_ramdisk_size,
        root_filesystem_digest=root_filesystem_digest,
        root_filesystem_size=checked.expected_root_filesystem_size,
    ).with_digest()


def create_candidate_bootstrap_v2(
    *,
    nonce: str,
    architecture: str,
    kernel_release: str,
    command_registry: LinuxVerifierVMCommandRegistry,
    executable_bindings: tuple[LinuxVerifierVMExecutableBootstrap, ...],
    system_read_paths: tuple[str, ...],
    execution_roots: tuple[str, ...],
    scratch_root: str,
    executor_policy: Mapping[str, int],
    critical_paths: tuple[LinuxVerifierVMCandidateCriticalPathV2, ...],
    guest_port: int,
) -> LinuxVerifierVMCandidateBootstrapV2:
    """Create a candidate-only bootstrap from desired configuration, not facts."""

    executor_type = (
        LocalExecutorV2
        if architecture == "x86_64"
        else LocalExecutorV2Arm64
        if architecture == "aarch64"
        else None
    )
    if executor_type is None:
        raise VerifierVMImageBuildV2Error("candidate architecture is unsupported")
    interface_digest = sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.local-executor-interface/2",
                "interface_version": LocalExecutorV2.interface_version,
                "request_type": "proofgraph.interfaces.ExecutionRequest",
                "result_type": "proofgraph.interfaces.ExecutionResult",
            }
        )
    )
    return LinuxVerifierVMCandidateBootstrapV2(
        nonce=nonce,
        architecture=architecture,
        expected_kernel_release=kernel_release,
        command_registry=command_registry,
        executable_bindings=executable_bindings,
        system_read_paths=system_read_paths,
        execution_roots=execution_roots,
        scratch_root=scratch_root,
        executor_policy=executor_policy,
        critical_paths=critical_paths,
        guest_port=guest_port,
        expected_executor_interface_digest=interface_digest,
        expected_executor_implementation_digest=executor_type.implementation_digest(),
        expected_isolation_backend=executor_type.isolation_backend,
        final_guest_agent_implementation_digest=guest_agent_implementation_digest(),
        observer_implementation_digest=candidate_observer_implementation_digest(),
    ).with_digest()


def create_candidate_enrollment_v2(
    spec: object,
    *,
    artifacts: LinuxVerifierVMArtifactVerificationV2,
    nonce: str,
) -> LinuxVerifierVMCandidateEnrollmentV2:
    """Bind one exact provisional image to a fresh non-authorizing boot."""

    if type(spec) is not LinuxVerifierVMImageBuildSpecV2:
        raise VerifierVMImageBuildV2Error("candidate spec has an inexact type")
    spec.require_valid_digest()
    if spec.build_phase != PROVISIONAL_CANDIDATE_BUILD_PHASE:
        raise VerifierVMImageBuildV2Error(
            "candidate enrollment requires a provisional build spec"
        )
    if type(artifacts) is not LinuxVerifierVMArtifactVerificationV2:
        raise VerifierVMImageBuildV2Error(
            "candidate artifacts require an exact verification record"
        )
    artifacts.require_for(spec)
    if type(spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMImageBuildV2Error(
            "candidate enrollment requires an exact candidate bootstrap"
        )
    if nonce != spec.bootstrap.nonce:
        raise VerifierVMImageBuildV2Error(
            "candidate enrollment nonce differs from its initramfs bootstrap"
        )
    enrollment = LinuxVerifierVMCandidateEnrollmentV2(
        nonce=nonce,
        host_architecture=spec.host_architecture,
        architecture=spec.architecture,
        kernel_release=spec.kernel_release,
        provisional_recipe_digest=spec.recipe_digest,
        artifact_verification_digest=artifacts.artifact_verification_digest,
        lifecycle_digest=spec.lifecycle.lifecycle_digest,
        init_build_contract_digest=spec.init_build_contract.contract_digest,
        root_tree_digest=spec.root_tree.tree_digest,
        candidate_bootstrap_digest=spec.bootstrap.bootstrap_digest,
        observation_implementation_digest=(
            spec.bootstrap.observer_implementation_digest
        ),
        kernel_image_digest=artifacts.kernel_image_digest,
        kernel_image_size=artifacts.kernel_image_size,
        candidate_initial_ramdisk_digest=artifacts.initial_ramdisk_digest,
        candidate_initial_ramdisk_size=artifacts.initial_ramdisk_size,
        candidate_root_filesystem_digest=artifacts.root_filesystem_digest,
        candidate_root_filesystem_size=artifacts.root_filesystem_size,
        guest_port=spec.bootstrap.guest_port,
        kernel_command_line=spec.lifecycle.kernel_command_line,
    ).with_digest()
    enrollment.require_for(spec, artifacts)
    return enrollment


def candidate_enrollment_request_v2(
    enrollment: LinuxVerifierVMCandidateEnrollmentV2,
    *,
    provisional_spec: LinuxVerifierVMImageBuildSpecV2,
    candidate_artifacts: LinuxVerifierVMArtifactVerificationV2,
) -> LinuxVerifierVMCandidateRequestV2:
    """Return the exact framed payload the provisional guest will accept."""

    if type(enrollment) is not LinuxVerifierVMCandidateEnrollmentV2:
        raise VerifierVMImageBuildV2Error("candidate enrollment has an inexact type")
    enrollment.require_for(provisional_spec, candidate_artifacts)
    if type(provisional_spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMImageBuildV2Error("provisional spec has no candidate bootstrap")
    return candidate_request_for_enrollment_v2(
        enrollment_digest=enrollment.enrollment_digest,
        bootstrap=provisional_spec.bootstrap,
        kernel_image_digest=enrollment.kernel_image_digest,
        candidate_initial_ramdisk_digest=enrollment.candidate_initial_ramdisk_digest,
        candidate_root_filesystem_digest=enrollment.candidate_root_filesystem_digest,
    )


def create_candidate_launch_plan_v2(
    enrollment: LinuxVerifierVMCandidateEnrollmentV2,
    *,
    provisional_spec: LinuxVerifierVMImageBuildSpecV2,
    candidate_artifacts: LinuxVerifierVMArtifactVerificationV2,
    runner_path: Path,
    host_adapter_implementation_digest: str,
    runner_implementation_digest: str,
    runner_executable_digest: str,
    kernel_path: Path,
    initial_ramdisk_path: Path,
    root_filesystem_path: Path,
    virtual_cpu_count: int,
    vm_memory_bytes: int,
    scratch_disk_bytes: int,
    timeout_seconds: int,
) -> LinuxVerifierVMCandidateLaunchPlanV2:
    """Bind exact checked host paths/resources for the provisional Swift run."""

    request = candidate_enrollment_request_v2(
        enrollment,
        provisional_spec=provisional_spec,
        candidate_artifacts=candidate_artifacts,
    )
    if type(provisional_spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMImageBuildV2Error("provisional spec has no candidate bootstrap")
    for name, value in (
        ("candidate host adapter", host_adapter_implementation_digest),
        ("runner implementation", runner_implementation_digest),
        ("runner executable", runner_executable_digest),
    ):
        try:
            validate_digest(value)
        except (TypeError, ValueError) as exc:
            raise VerifierVMImageBuildV2Error(f"{name} digest is invalid") from exc
    if type(runner_path) is not type(Path()) or not runner_path.is_absolute():
        raise VerifierVMImageBuildV2Error(
            "candidate VM runner path must be an exact absolute Path"
        )
    _payload, observed_runner_digest, _metadata = _read_stable_regular_file(
        runner_path,
        maximum_bytes=256 * 1024 * 1024,
        label="candidate VM runner",
        retain_payload=False,
    )
    if observed_runner_digest != runner_executable_digest:
        raise VerifierVMImageBuildV2Error(
            "candidate VM runner differs from its digest"
        )
    _require_artifact(
        kernel_path,
        digest=candidate_artifacts.kernel_image_digest,
        size=candidate_artifacts.kernel_image_size,
        label="candidate kernel image",
    )
    _require_artifact(
        initial_ramdisk_path,
        digest=candidate_artifacts.initial_ramdisk_digest,
        size=candidate_artifacts.initial_ramdisk_size,
        label="candidate initial ramdisk",
    )
    _require_artifact(
        root_filesystem_path,
        digest=candidate_artifacts.root_filesystem_digest,
        size=candidate_artifacts.root_filesystem_size,
        label="candidate root filesystem",
    )
    plan = LinuxVerifierVMCandidateLaunchPlanV2(
        enrollment_digest=enrollment.enrollment_digest,
        request_digest=request.request_digest,
        candidate_bootstrap_digest=provisional_spec.bootstrap.bootstrap_digest,
        host_architecture=provisional_spec.host_architecture,
        architecture=provisional_spec.architecture,
        runner_path=runner_path.as_posix(),
        host_adapter_implementation_digest=host_adapter_implementation_digest,
        runner_implementation_digest=runner_implementation_digest,
        runner_executable_digest=runner_executable_digest,
        kernel_path=kernel_path.as_posix(),
        kernel_image_digest=candidate_artifacts.kernel_image_digest,
        initial_ramdisk_path=initial_ramdisk_path.as_posix(),
        candidate_initial_ramdisk_digest=(
            candidate_artifacts.initial_ramdisk_digest
        ),
        root_filesystem_path=root_filesystem_path.as_posix(),
        candidate_root_filesystem_digest=candidate_artifacts.root_filesystem_digest,
        guest_port=provisional_spec.bootstrap.guest_port,
        kernel_command_line=provisional_spec.lifecycle.kernel_command_line,
        virtual_cpu_count=virtual_cpu_count,
        vm_memory_bytes=vm_memory_bytes,
        scratch_disk_bytes=scratch_disk_bytes,
        timeout_seconds=timeout_seconds,
    ).with_digest()
    plan.require_for(enrollment, provisional_spec, candidate_artifacts)
    return plan


def record_candidate_observation_v2(
    enrollment: object,
    *,
    provisional_spec: LinuxVerifierVMImageBuildSpecV2,
    candidate_artifacts: LinuxVerifierVMArtifactVerificationV2,
    launch_plan: LinuxVerifierVMCandidateLaunchPlanV2,
    run_receipt: LinuxVerifierVMCandidateRunReceiptV2,
) -> LinuxVerifierVMCandidateObservationV2:
    """Parse and retain the exact response emitted by the candidate guest."""

    if type(enrollment) is not LinuxVerifierVMCandidateEnrollmentV2:
        raise VerifierVMImageBuildV2Error("candidate enrollment has an inexact type")
    if type(provisional_spec) is not LinuxVerifierVMImageBuildSpecV2:
        raise VerifierVMImageBuildV2Error("provisional spec has an inexact type")
    provisional_spec.require_valid_digest()
    if type(provisional_spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMImageBuildV2Error("provisional spec has no candidate bootstrap")
    enrollment.require_for(provisional_spec, candidate_artifacts)
    request = candidate_request_for_enrollment_v2(
        enrollment_digest=enrollment.enrollment_digest,
        bootstrap=provisional_spec.bootstrap,
        kernel_image_digest=enrollment.kernel_image_digest,
        candidate_initial_ramdisk_digest=enrollment.candidate_initial_ramdisk_digest,
        candidate_root_filesystem_digest=enrollment.candidate_root_filesystem_digest,
    )
    if type(launch_plan) is not LinuxVerifierVMCandidateLaunchPlanV2:
        raise VerifierVMImageBuildV2Error("candidate launch plan has an inexact type")
    if type(run_receipt) is not LinuxVerifierVMCandidateRunReceiptV2:
        raise VerifierVMImageBuildV2Error("candidate run receipt has an inexact type")
    launch_plan.require_for(enrollment, provisional_spec, candidate_artifacts)
    run_receipt.require_for(launch_plan, request)
    try:
        guest_response = LinuxVerifierVMCandidateResponseV2.from_bytes(
            run_receipt.response_bytes
        )
    except (SchemaValidationError, ValueError, TypeError) as exc:
        raise VerifierVMImageBuildV2Error(
            "candidate response is malformed, fabricated, or unbounded"
        ) from exc
    guest_response.require_for(request, provisional_spec.bootstrap)
    final_bootstrap = guest_response.final_bootstrap
    environment = final_bootstrap.environment_manifest
    observation = LinuxVerifierVMCandidateObservationV2(
        request_digest=request.request_digest,
        launch_plan_digest=launch_plan.plan_digest,
        run_receipt=run_receipt,
        guest_response=guest_response,
        enrollment_digest=enrollment.enrollment_digest,
        nonce=guest_response.nonce,
        boot_id=guest_response.boot_id,
        observation_implementation_digest=(
            enrollment.observation_implementation_digest
        ),
        provisional_recipe_digest=enrollment.provisional_recipe_digest,
        candidate_bootstrap_digest=enrollment.candidate_bootstrap_digest,
        candidate_initial_ramdisk_digest=(
            enrollment.candidate_initial_ramdisk_digest
        ),
        candidate_root_filesystem_digest=(
            enrollment.candidate_root_filesystem_digest
        ),
        final_bootstrap=final_bootstrap,
        final_environment_manifest_digest=(
            environment.environment_manifest_digest
        ),
        final_executor_configuration_digest=(
            environment.executor_configuration_digest
        ),
        final_toolchain_manifest_digest=environment.toolchain_manifest_digest,
    ).with_digest()
    observation.require_for(enrollment, provisional_spec.bootstrap, launch_plan)
    return observation


def finalize_observed_image_build_spec_v2(
    provisional_spec: object,
    *,
    source_directory: Path,
    candidate_artifacts: LinuxVerifierVMArtifactVerificationV2,
    enrollment: LinuxVerifierVMCandidateEnrollmentV2,
    launch_plan: LinuxVerifierVMCandidateLaunchPlanV2,
    observation: LinuxVerifierVMCandidateObservationV2,
) -> LinuxVerifierVMImageBuildSpecV2:
    """Feed observed identities into a deterministic, distinct final rebuild."""

    checked = preflight_image_build_v2(
        provisional_spec,
        source_directory=source_directory,
    )
    if checked.build_phase != PROVISIONAL_CANDIDATE_BUILD_PHASE:
        raise VerifierVMImageBuildV2Error(
            "finalization requires the exact provisional candidate recipe"
        )
    if type(candidate_artifacts) is not LinuxVerifierVMArtifactVerificationV2:
        raise VerifierVMImageBuildV2Error(
            "candidate artifact verification has an inexact type"
        )
    if type(enrollment) is not LinuxVerifierVMCandidateEnrollmentV2:
        raise VerifierVMImageBuildV2Error("candidate enrollment has an inexact type")
    if type(observation) is not LinuxVerifierVMCandidateObservationV2:
        raise VerifierVMImageBuildV2Error("candidate observation has an inexact type")
    enrollment.require_for(checked, candidate_artifacts)
    if type(checked.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMImageBuildV2Error("provisional recipe lost its candidate bootstrap")
    observation.require_for(enrollment, checked.bootstrap, launch_plan)
    init_payload = _require_blob_current(
        checked.static_init,
        source_directory=source_directory,
    )
    final_initramfs = deterministic_initramfs_bytes_v2(
        static_init_payload=init_payload,
        lifecycle=checked.lifecycle,
        bootstrap=observation.final_bootstrap,
    )
    final = replace(
        checked,
        recipe_digest="",
        bootstrap=observation.final_bootstrap,
        expected_initial_ramdisk_digest=sha256_digest(final_initramfs),
        expected_initial_ramdisk_size=len(final_initramfs),
        build_phase=FINAL_OBSERVED_BUILD_PHASE,
        candidate_observation_digest=observation.observation_digest,
        live_boot_observation_completed=True,
    ).with_digest()
    if final.expected_initial_ramdisk_digest == (
        candidate_artifacts.initial_ramdisk_digest
    ):
        raise VerifierVMImageBuildV2Error(
            "final initramfs reused the provisional candidate artifact"
        )
    return preflight_image_build_v2(final, source_directory=source_directory)


_UNCHANGED_FINAL_BUILD_FIELDS = (
    "host_architecture",
    "architecture",
    "builder_architecture",
    "linux_distribution",
    "linux_release",
    "kernel_release",
    "kernel",
    "static_init",
    "root_packager",
    "root_tree",
    "lifecycle",
    "init_build_contract",
    "guest_agent_implementation_digest",
    "expected_root_filesystem_digest",
    "expected_root_filesystem_size",
    "root_filesystem_format",
    "initramfs_format",
    "build_network_policy",
    "source_date_epoch",
)


def create_final_build_binding_v2(
    provisional_spec: object,
    *,
    candidate_artifacts: LinuxVerifierVMArtifactVerificationV2,
    enrollment: LinuxVerifierVMCandidateEnrollmentV2,
    launch_plan: LinuxVerifierVMCandidateLaunchPlanV2,
    observation: LinuxVerifierVMCandidateObservationV2,
    final_spec: LinuxVerifierVMImageBuildSpecV2,
) -> LinuxVerifierVMFinalBuildBindingV2:
    """Bind the exact two-phase transition before final artifact assembly."""

    if type(provisional_spec) is not LinuxVerifierVMImageBuildSpecV2:
        raise VerifierVMImageBuildV2Error("provisional spec has an inexact type")
    if type(final_spec) is not LinuxVerifierVMImageBuildSpecV2:
        raise VerifierVMImageBuildV2Error("final spec has an inexact type")
    provisional_spec.require_valid_digest()
    final_spec.require_valid_digest()
    if (
        provisional_spec.build_phase != PROVISIONAL_CANDIDATE_BUILD_PHASE
        or final_spec.build_phase != FINAL_OBSERVED_BUILD_PHASE
    ):
        raise VerifierVMImageBuildV2Error(
            "final build binding requires provisional and final observed phases"
        )
    enrollment.require_for(provisional_spec, candidate_artifacts)
    if type(provisional_spec.bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMImageBuildV2Error("provisional recipe lost its candidate bootstrap")
    observation.require_for(enrollment, provisional_spec.bootstrap, launch_plan)
    if final_spec.candidate_observation_digest != observation.observation_digest:
        raise VerifierVMImageBuildV2Error(
            "final recipe does not bind the exact candidate observation"
        )
    if final_spec.bootstrap != observation.final_bootstrap:
        raise VerifierVMImageBuildV2Error(
            "final recipe bootstrap differs from the observed bootstrap"
        )
    for name in _UNCHANGED_FINAL_BUILD_FIELDS:
        if getattr(provisional_spec, name) != getattr(final_spec, name):
            raise VerifierVMImageBuildV2Error(
                f"final recipe changed non-observed build field {name}"
            )
    binding = LinuxVerifierVMFinalBuildBindingV2(
        provisional_recipe_digest=provisional_spec.recipe_digest,
        candidate_artifact_verification_digest=(
            candidate_artifacts.artifact_verification_digest
        ),
        candidate_enrollment_digest=enrollment.enrollment_digest,
        candidate_launch_plan_digest=launch_plan.plan_digest,
        candidate_run_receipt_digest=observation.run_receipt.receipt_digest,
        candidate_observation_digest=observation.observation_digest,
        final_recipe_digest=final_spec.recipe_digest,
        candidate_bootstrap_digest=provisional_spec.bootstrap.bootstrap_digest,
        final_bootstrap_digest=final_spec.bootstrap.bootstrap_digest,
        final_environment_manifest_digest=(
            final_spec.bootstrap.environment_manifest.environment_manifest_digest
        ),
        final_executor_configuration_digest=(
            final_spec.bootstrap.expected_executor_configuration_digest
        ),
        candidate_initial_ramdisk_digest=(
            candidate_artifacts.initial_ramdisk_digest
        ),
        final_initial_ramdisk_digest=final_spec.expected_initial_ramdisk_digest,
        root_filesystem_digest=final_spec.expected_root_filesystem_digest,
    ).with_digest()
    return binding


def create_image_manifest_v2(
    spec: object,
    *,
    artifact_verification: LinuxVerifierVMArtifactVerificationV2,
    final_build_binding: LinuxVerifierVMFinalBuildBindingV2,
    vm_runner_implementation_digest: str,
    vm_runner_executable_digest: str,
    virtual_cpu_count: int,
    memory_bytes: int,
    scratch_disk_bytes: int,
) -> LinuxVerifierVMImageManifest:
    """Create the inert image manifest after exact artifacts were verified.

    Artifact paths are intentionally not accepted here.  The caller must pass
    the durable final-artifact record and the exact provisional→observed→final
    binding.  A provisional candidate therefore cannot be shaped into the
    image-manifest type consumed by qualification.
    """

    if type(spec) is not LinuxVerifierVMImageBuildSpecV2:
        raise VerifierVMImageBuildV2Error("image spec has an inexact type")
    spec.require_valid_digest()
    if spec.build_phase != FINAL_OBSERVED_BUILD_PHASE:
        raise VerifierVMImageBuildV2Error(
            "image manifest requires a final observed build spec"
        )
    if type(artifact_verification) is not LinuxVerifierVMArtifactVerificationV2:
        raise VerifierVMImageBuildV2Error(
            "image manifest requires exact final artifact verification"
        )
    if type(final_build_binding) is not LinuxVerifierVMFinalBuildBindingV2:
        raise VerifierVMImageBuildV2Error(
            "image manifest requires an exact final build binding"
        )
    final_build_binding.require_for(spec, artifact_verification)
    for name, value in (
        ("vm runner implementation", vm_runner_implementation_digest),
        ("vm runner executable", vm_runner_executable_digest),
    ):
        try:
            validate_digest(value)
        except (TypeError, ValueError) as exc:
            raise VerifierVMImageBuildV2Error(f"{name} digest is invalid") from exc
    environment = spec.bootstrap.environment_manifest
    minimum_target_memory = int(spec.bootstrap.executor_policy["min_memory_bytes"])
    if memory_bytes < minimum_target_memory + MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES:
        raise VerifierVMImageBuildV2Error(
            "image memory cannot fit the minimum target allocation plus the fixed "
            "guest protocol overhead"
        )
    return LinuxVerifierVMImageManifest(
        host_operating_system="darwin",
        guest_operating_system="linux",
        linux_distribution=spec.linux_distribution,
        linux_release=spec.linux_release,
        kernel_release=spec.kernel_release,
        host_architecture=spec.host_architecture,
        architecture=spec.architecture,
        virtualization_backend=APPLE_VIRTUALIZATION_BACKEND,
        management_transport=VIRTIO_SOCKET_TRANSPORT,
        image_build_recipe_digest=spec.recipe_digest,
        init_lifecycle_digest=spec.lifecycle.lifecycle_digest,
        vm_runner_implementation_digest=vm_runner_implementation_digest,
        vm_runner_executable_digest=vm_runner_executable_digest,
        kernel_image_digest=spec.kernel.content_digest,
        initial_ramdisk_digest=spec.expected_initial_ramdisk_digest,
        root_filesystem_digest=spec.expected_root_filesystem_digest,
        guest_agent_implementation_digest=spec.guest_agent_implementation_digest,
        executor_implementation_digest=environment.executor_implementation_digest,
        executor_configuration_digest=(
            spec.bootstrap.expected_executor_configuration_digest
        ),
        runtime_manifest_digest=spec.bootstrap.bootstrap_digest,
        environment_manifest_digest=environment.environment_manifest_digest,
        toolchain_manifest_digest=environment.toolchain_manifest_digest,
        command_registry_digest=(
            spec.bootstrap.command_registry.command_registry_digest
        ),
        guest_port=spec.bootstrap.guest_port,
        kernel_command_line=spec.lifecycle.kernel_command_line,
        virtual_cpu_count=virtual_cpu_count,
        memory_bytes=memory_bytes,
        scratch_disk_bytes=scratch_disk_bytes,
        root_filesystem_read_only=True,
        disposable_scratch=True,
        network_device_present=False,
        directory_sharing_device_present=False,
        rosetta_enabled=False,
        snapshot_resume_enabled=False,
    ).with_digest()


def create_build_review_bundle_v2(
    *,
    provisional_spec: LinuxVerifierVMImageBuildSpecV2,
    candidate_artifacts: LinuxVerifierVMArtifactVerificationV2,
    enrollment: LinuxVerifierVMCandidateEnrollmentV2,
    candidate_launch_plan: LinuxVerifierVMCandidateLaunchPlanV2,
    candidate_run_receipt: LinuxVerifierVMCandidateRunReceiptV2,
    observation: LinuxVerifierVMCandidateObservationV2,
    final_spec: LinuxVerifierVMImageBuildSpecV2,
    final_build_binding: LinuxVerifierVMFinalBuildBindingV2,
    init_compile_plan: LinuxVerifierVMInitCompilePlanV2,
    root_assembly_plan: LinuxVerifierVMRootAssemblyPlanV2,
    final_artifacts: LinuxVerifierVMArtifactVerificationV2,
    image_manifest: LinuxVerifierVMImageManifest,
) -> LinuxVerifierVMBuildReviewBundleV2:
    """Seal a portable evidence package for external build review only."""

    records: Mapping[str, StrictModel] = {
        "candidate-artifact-verification": candidate_artifacts,
        "candidate-enrollment": enrollment,
        "candidate-launch-plan": candidate_launch_plan,
        "candidate-observation": observation,
        "candidate-run-receipt": candidate_run_receipt,
        "final-artifact-verification": final_artifacts,
        "final-build-binding": final_build_binding,
        "final-build-spec": final_spec,
        "image-manifest": image_manifest,
        "init-build-contract": final_spec.init_build_contract,
        "init-compile-plan": init_compile_plan,
        "lifecycle": final_spec.lifecycle,
        "provisional-build-spec": provisional_spec,
        "root-assembly-plan": root_assembly_plan,
    }
    blobs = tuple(
        LinuxVerifierVMBuildReviewBlobV2.capture(
            role,
            _canonical_record_bytes(records[role]),
        )
        for role in _BUILD_REVIEW_ROLES
    )
    bundle = LinuxVerifierVMBuildReviewBundleV2(
        provisional_recipe_digest=provisional_spec.recipe_digest,
        candidate_artifact_verification_digest=(
            candidate_artifacts.artifact_verification_digest
        ),
        candidate_enrollment_digest=enrollment.enrollment_digest,
        candidate_launch_plan_digest=candidate_launch_plan.plan_digest,
        candidate_run_receipt_digest=candidate_run_receipt.receipt_digest,
        candidate_observation_digest=observation.observation_digest,
        final_recipe_digest=final_spec.recipe_digest,
        final_build_binding_digest=final_build_binding.binding_digest,
        init_compile_plan_digest=init_compile_plan.plan_digest,
        root_assembly_plan_digest=root_assembly_plan.plan_digest,
        final_artifact_verification_digest=(
            final_artifacts.artifact_verification_digest
        ),
        image_manifest_digest=image_manifest.manifest_digest,
        blobs=blobs,
    ).with_digest()
    # Force the final encoded cap before returning a review package.
    bundle.to_bytes()
    return bundle


def review_build_review_bundle_v2(
    payload: bytes,
) -> LinuxVerifierVMBuildReviewBundleV2:
    """Bounded canonical import plus full cross-record consistency review."""

    return LinuxVerifierVMBuildReviewBundleV2.from_bytes(payload)


def kernel_command_line_v2(spec: object) -> str:
    """Return the sole command line compatible with the sealed init lifecycle."""

    if type(spec) is not LinuxVerifierVMImageBuildSpecV2:
        raise VerifierVMImageBuildV2Error("image spec has an inexact type")
    spec.require_valid_digest()
    return spec.lifecycle.kernel_command_line


def default_executor_policy_mapping_v2() -> Mapping[str, int]:
    """Return the exact default executor policy in bootstrap wire form."""

    return LocalExecutorV2Policy().as_identity_object()  # type: ignore[return-value]


__all__ = [
    "BUILD_NETWORK_POLICY",
    "INIT_COMPILER_PROFILE",
    "INITRAMFS_FORMAT",
    "FINAL_OBSERVED_BUILD_PHASE",
    "PROVISIONAL_CANDIDATE_BUILD_PHASE",
    "LinuxVerifierVMArtifactVerificationV2",
    "LinuxVerifierVMBuildBlobV2",
    "LinuxVerifierVMBuildReviewBlobV2",
    "LinuxVerifierVMBuildReviewBundleV2",
    "LinuxVerifierVMCandidateEnrollmentV2",
    "LinuxVerifierVMCandidateInitramfsManifestV2",
    "LinuxVerifierVMCandidateLaunchPlanV2",
    "LinuxVerifierVMCandidateObservationV2",
    "LinuxVerifierVMCandidateRunReceiptV2",
    "LinuxVerifierVMFinalBuildBindingV2",
    "LinuxVerifierVMImageBuildSpecV2",
    "LinuxVerifierVMInitBuildContractV2",
    "LinuxVerifierVMInitCompilePlanV2",
    "LinuxVerifierVMInitLifecycleV2",
    "LinuxVerifierVMInitramfsManifestV2",
    "LinuxVerifierVMRootAssemblyPlanV2",
    "LinuxVerifierVMRootTreeEntryV2",
    "LinuxVerifierVMRootTreeV2",
    "MAX_BUILD_REVIEW_BUNDLE_BYTES",
    "MAX_CANDIDATE_OBSERVATION_BYTES",
    "MAX_CANDIDATE_RUN_RECEIPT_BYTES",
    "NORMALIZED_BUILD_EPOCH",
    "REVIEWED_INIT_SOURCE_DIGEST",
    "REVIEWED_INIT_SOURCE_NAME",
    "ROOT_FILESYSTEM_FORMAT",
    "SCRATCH_FILESYSTEM_FORMAT",
    "VerifierVMImageBuildV2Error",
    "build_initramfs_v2",
    "capture_build_blob_v2",
    "capture_init_build_contract_v2",
    "capture_root_tree_v2",
    "candidate_enrollment_request_v2",
    "create_build_review_bundle_v2",
    "create_candidate_bootstrap_v2",
    "create_candidate_enrollment_v2",
    "create_candidate_launch_plan_v2",
    "create_final_build_binding_v2",
    "create_image_manifest_v2",
    "default_executor_policy_mapping_v2",
    "deterministic_initramfs_bytes_v2",
    "init_compile_plan_v2",
    "kernel_command_line_v2",
    "preflight_image_build_v2",
    "record_candidate_observation_v2",
    "review_build_review_bundle_v2",
    "root_filesystem_assembly_plan_v2",
    "finalize_observed_image_build_spec_v2",
    "verify_image_artifacts_v2",
    "verify_image_artifacts_record_v2",
]
