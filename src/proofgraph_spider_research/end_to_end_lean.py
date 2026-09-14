"""Deterministic Lean execution boundary for the spider research POC.

The boundary consumes three exact CAS objects: a :class:`LeanGoal`, a
canonical base-project tar archive, and a canonical two-file candidate-source
archive.  It materializes those bytes in a private directory and executes the
goal command through ProofGraph's Landlock/seccomp sandbox.  Worker output is
still untrusted: the checker re-parses the exact source and raw stream bytes
and grants only the research-level ``valid_candidate`` verdict.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import threading
import time
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.errors import IsolationError, SchemaError
from proofgraph.executor import LocalExecutor
from proofgraph.interfaces import ExecutionRequest, ExecutionResult
from proofgraph.research import (
    MAX_OUTPUT_BLOB_BYTES,
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph.sandbox import sandbox_capabilities
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
    bind_check_outcome,
)
from proofgraph_research.resource_usage import process_peak_memory_bytes

from .end_to_end_wire import (
    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
    LEAN_GOAL_MEDIA_TYPE,
    LEAN_MAX_AXIOMS,
    LEAN_MAX_DIAGNOSTIC_BYTES,
    LEAN_MAX_STREAM_BYTES,
    LEAN_MAX_SURFACES,
    LEAN_MAX_TYPE_BYTES,
    LEAN_MAX_WALL_TIME_MS,
    LeanCheckObservation,
    LeanGoal,
    lean_command_digest,
)


class SpiderLeanBoundaryError(ValueError):
    """An archive, Lean execution, or submitted observation is malformed."""


LEAN_PROJECT_ARCHIVE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.lean-project.tar"
)
LEAN_SOURCE_ARCHIVE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.lean-source.tar"
)
LEAN_STDOUT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-lean-stdout"
)
LEAN_STDERR_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-lean-stderr"
)

LEAN_CHECK_ACTION_KIND: Final[str] = "lean-check-four-twos"
LEAN_CHECKER_CAPABILITY: Final[str] = "check-lean-four-twos"
LEAN_TOOL_ID: Final[str] = "lean-exact-command"
LEAN_SOURCE_ROOT: Final[str] = "lean"

LEAN_ARCHIVE_MAX_FILES: Final[int] = 4_096
LEAN_ARCHIVE_MAX_PATH_BYTES: Final[int] = 255
LEAN_ARCHIVE_MAX_FILE_BYTES: Final[int] = 16 * 1024 * 1024
LEAN_ARCHIVE_MAX_TOTAL_BYTES: Final[int] = 48 * 1024 * 1024
LEAN_ARCHIVE_MAX_BYTES: Final[int] = 64 * 1024 * 1024
LEAN_TOOL_MAX_STREAM_BYTES: Final[int] = min(
    LEAN_MAX_STREAM_BYTES,
    MAX_OUTPUT_BLOB_BYTES,
)
LEAN_TOOL_MAX_BUILD_FILE_BYTES: Final[int] = 64 * 1024 * 1024

# The production Spider checker is intentionally narrower than the generic
# test-command seam below.  Its project files select this exact Elan
# toolchain, and its runtime identity binds the selected installation rather
# than merely hashing Elan's multi-call shim.
PINNED_LEAN_TOOLCHAIN: Final[str] = "leanprover/lean4:v4.32.2"
PINNED_LEAN_TOOLCHAIN_FILE_BYTES: Final[bytes] = (
    b"leanprover/lean4:v4.32.2\n"
)
PINNED_LEAN_PRODUCTION_COMMAND: Final[tuple[str, ...]] = (
    "lake",
    "build",
    "ProofGraphSpiderUniversal",
)
# Lean's default worker pool reserves more than 8 GiB of virtual address space
# on the experiment VM even when resident use is small.  Keep the checker
# deterministic and within its enforced RLIMIT_AS instead of weakening that
# memory boundary.
PINNED_LEAN_NUM_THREADS: Final[str] = "1"
_SEALED_LEAN_ENVIRONMENT: Final[tuple[tuple[str, str], ...]] = (
    ("LEAN_NUM_THREADS", PINNED_LEAN_NUM_THREADS),
)

_PINNED_ELAN_HOME: Final[Path] = Path("/root/.elan")
_PINNED_ELAN_TOOLCHAIN_DIRECTORY: Final[str] = (
    "leanprover--lean4---v4.32.2"
)
_TOOLCHAIN_IDENTITY_PROFILE: Final[str] = (
    "proofgraph.spiders.research.pinned-lean-toolchain-tree/1"
)
_TOOLCHAIN_MAX_ENTRIES: Final[int] = 32_768
_TOOLCHAIN_MAX_PATH_BYTES: Final[int] = 512
_TOOLCHAIN_MAX_FILE_BYTES: Final[int] = 1 << 30
_TOOLCHAIN_MAX_TOTAL_FILE_BYTES: Final[int] = 8 << 30
_TOOLCHAIN_MAX_IDENTITY_BYTES: Final[int] = 16 << 20
_TOOLCHAIN_IDENTITY_CACHE_MAX_ENTRIES: Final[int] = 8
_PYTHON_LDD: Final[Path] = Path("/usr/bin/ldd")
_PYTHON_LDD_TIMEOUT_SECONDS: Final[int] = 10
_PYTHON_LDD_STREAM_BYTES: Final[int] = 64 * 1024
_PYTHON_LDD_MAX_DEPENDENCIES: Final[int] = 64
_PYTHON_LDD_DEPENDENCY = re.compile(
    rb"\A\s*(?:[^\s]+\s+=>\s+)?(/[^\s()]+)\s+\(0x[0-9a-fA-F]+\)\s*\Z"
)
_PYTHON_LDD_VDSO = re.compile(
    rb"\A\s*linux-(?:vdso|gate)\.so(?:\.[0-9]+)?\s+"
    rb"\(0x[0-9a-fA-F]+\)\s*\Z"
)
_PYTHON_STATIC_LDD_MESSAGES: Final[frozenset[bytes]] = frozenset(
    {b"statically linked", b"not a dynamic executable"}
)
_PYTHON_LDD_ENVIRONMENT: Final[dict[str, str]] = {
    "HOME": "/nonexistent",
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/bin",
    "TZ": "UTC",
}

_ARCHIVE_FILE_MODES: Final[frozenset[int]] = frozenset({0o644, 0o755})
_LEAN_NAME = re.compile(
    r"\A[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*\Z"
)
LEAN_EXACT_TYPE_AUDIT_MARKER: Final[str] = (
    "PROOFGRAPH_LEAN_EXACT_TYPE_OK"
)
LEAN_TRANSIENT_PROCESS_FAILURE_REASON: Final[str] = (
    "lean-process-transient-thread-unavailable"
)
LEAN_TRANSIENT_THREAD_FAILURE_STDERR: Final[bytes] = (
    b"libc++abi: terminating due to uncaught exception of type "
    b"lean::exception: failed to create thread\n"
)
_NO_AXIOMS_TEMPLATE = "'{theorem}' does not depend on any axioms"
_EXECUTION_DIAGNOSTIC_PROFILE: Final[str] = (
    "proofgraph.spiders.research.lean-stream-diagnostic/1"
)
_EXECUTION_PROFILE: Final[str] = (
    "proofgraph.spiders.research.bounded-sandboxed-lean/2"
)


def _fail(message: str) -> None:
    raise SpiderLeanBoundaryError(message)


def _safe_archive_path(value: object, *, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\\" in value
        or "\x00" in value
    ):
        _fail(f"{label} must be a safe relative POSIX path")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise SpiderLeanBoundaryError(f"{label} is not UTF-8 text") from exc
    candidate = PurePosixPath(value)
    if (
        size > LEAN_ARCHIVE_MAX_PATH_BYTES
        or candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        _fail(f"{label} must be a bounded canonical relative POSIX path")
    try:
        tarfile.TarInfo(value).tobuf(
            format=tarfile.USTAR_FORMAT,
            encoding="utf-8",
            errors="strict",
        )
    except (UnicodeError, ValueError) as exc:
        raise SpiderLeanBoundaryError(
            f"{label} is not representable in canonical USTAR"
        ) from exc
    return value


@dataclass(frozen=True, slots=True)
class _ArchiveEntry:
    path: str
    payload: bytes
    executable: bool

    def __post_init__(self) -> None:
        _safe_archive_path(self.path, label="Lean archive member path")
        if type(self.payload) is not bytes:
            _fail("Lean archive member payload must be exact bytes")
        if len(self.payload) > LEAN_ARCHIVE_MAX_FILE_BYTES:
            _fail("Lean archive member exceeds its file-size cap")
        if type(self.executable) is not bool:
            _fail("Lean archive executable flag must be an exact boolean")


def _archive_bytes(entries: tuple[_ArchiveEntry, ...]) -> bytes:
    if type(entries) is not tuple or not entries:
        _fail("Lean archive must contain at least one regular file")
    if len(entries) > LEAN_ARCHIVE_MAX_FILES:
        _fail("Lean archive exceeds its file-count cap")
    paths = tuple(entry.path for entry in entries)
    if paths != tuple(sorted(set(paths))):
        _fail("Lean archive paths must be sorted and duplicate-free")
    if sum(len(entry.payload) for entry in entries) > LEAN_ARCHIVE_MAX_TOTAL_BYTES:
        _fail("Lean archive exceeds its aggregate uncompressed byte cap")
    output = io.BytesIO()
    try:
        with tarfile.open(
            fileobj=output,
            mode="w:",
            format=tarfile.USTAR_FORMAT,
            encoding="utf-8",
            errors="strict",
        ) as archive:
            for entry in entries:
                entry.__post_init__()
                member = tarfile.TarInfo(entry.path)
                member.size = len(entry.payload)
                member.mode = 0o755 if entry.executable else 0o644
                member.mtime = 0
                member.uid = 0
                member.gid = 0
                member.uname = ""
                member.gname = ""
                member.type = tarfile.REGTYPE
                member.linkname = ""
                member.devmajor = 0
                member.devminor = 0
                member.pax_headers = {}
                archive.addfile(member, io.BytesIO(entry.payload))
    except (OSError, tarfile.TarError, UnicodeError, ValueError) as exc:
        raise SpiderLeanBoundaryError("could not build canonical Lean archive") from exc
    payload = output.getvalue()
    if len(payload) > LEAN_ARCHIVE_MAX_BYTES:
        _fail("canonical Lean archive exceeds its encoded byte cap")
    return payload


def _read_regular_file(path: Path, expected: os.stat_result) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    try:
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_dev != expected.st_dev
            or observed.st_ino != expected.st_ino
            or observed.st_size != expected.st_size
        ):
            _fail("Lean archive input file changed during capture")
        chunks: list[bytes] = []
        remaining = expected.st_size
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                _fail("Lean archive input file ended before its declared size")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            _fail("Lean archive input file grew during capture")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def build_lean_project_archive(root: Path) -> bytes:
    """Build a metadata-normalized, path-sorted USTAR archive of ``root``."""

    if type(root) is not type(Path()):
        _fail("Lean archive root must be an exact Path")
    if root.is_symlink():
        _fail("Lean archive root cannot be a symbolic link")
    try:
        resolved = root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLeanBoundaryError("Lean archive root does not resolve") from exc
    if not resolved.is_dir():
        _fail("Lean archive root must be a directory")

    captured: list[_ArchiveEntry] = []
    aggregate = 0
    for current, directory_names, file_names in os.walk(
        resolved,
        topdown=True,
        followlinks=False,
    ):
        directory_names.sort()
        file_names.sort()
        current_path = Path(current)
        for directory_name in directory_names:
            directory = current_path / directory_name
            metadata = directory.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                _fail("Lean archive input contains a symbolic-link directory")
            if not stat.S_ISDIR(metadata.st_mode):
                _fail("Lean archive input contains a special directory entry")
        for file_name in file_names:
            path = current_path / file_name
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                _fail("Lean archive input contains a symbolic-link file")
            if not stat.S_ISREG(metadata.st_mode):
                _fail("Lean archive input contains a special file")
            if metadata.st_size > LEAN_ARCHIVE_MAX_FILE_BYTES:
                _fail("Lean archive input exceeds its per-file byte cap")
            aggregate += metadata.st_size
            if aggregate > LEAN_ARCHIVE_MAX_TOTAL_BYTES:
                _fail("Lean archive input exceeds its aggregate byte cap")
            relative = path.relative_to(resolved).as_posix()
            _safe_archive_path(relative, label="Lean archive input path")
            captured.append(
                _ArchiveEntry(
                    relative,
                    _read_regular_file(path, metadata),
                    bool(metadata.st_mode & 0o111),
                )
            )
            if len(captured) > LEAN_ARCHIVE_MAX_FILES:
                _fail("Lean archive input exceeds its file-count cap")
    return _archive_bytes(tuple(sorted(captured, key=lambda item: item.path)))


def build_lean_source_archive(sources: Mapping[str, bytes]) -> bytes:
    """Build a canonical nonexecutable archive from exact source bytes."""

    if not isinstance(sources, Mapping) or not sources:
        _fail("Lean source archive requires a nonempty mapping")
    if len(sources) > LEAN_ARCHIVE_MAX_FILES:
        _fail("Lean source archive exceeds its file-count cap")
    entries: list[_ArchiveEntry] = []
    observed_paths: set[str] = set()
    try:
        items = tuple(sources.items())
    except Exception as exc:
        raise SpiderLeanBoundaryError(
            "Lean source archive mapping cannot be enumerated"
        ) from exc
    if len(items) != len(sources):
        _fail("Lean source archive mapping changed during capture")
    for index, item in enumerate(items):
        if type(item) is not tuple or len(item) != 2:
            _fail("Lean source archive mapping emitted a malformed item")
        path, payload = item
        checked_path = _safe_archive_path(
            path,
            label=f"Lean source archive path[{index}]",
        )
        if checked_path in observed_paths:
            _fail("Lean source archive paths must be duplicate-free")
        observed_paths.add(checked_path)
        if type(payload) is not bytes:
            _fail("Lean source archive values must be exact bytes")
        entries.append(_ArchiveEntry(checked_path, payload, False))
    return _archive_bytes(tuple(sorted(entries, key=lambda entry: entry.path)))


def _read_lean_project_archive(payload: bytes) -> tuple[_ArchiveEntry, ...]:
    if type(payload) is not bytes or not payload:
        _fail("Lean archive payload must be nonempty exact bytes")
    if len(payload) > LEAN_ARCHIVE_MAX_BYTES:
        _fail("Lean archive payload exceeds its encoded byte cap")
    entries: list[_ArchiveEntry] = []
    aggregate = 0
    previous_path: str | None = None
    try:
        with tarfile.open(
            fileobj=io.BytesIO(payload),
            mode="r:",
            encoding="utf-8",
            errors="strict",
        ) as archive:
            for member in archive:
                if len(entries) >= LEAN_ARCHIVE_MAX_FILES:
                    _fail("Lean archive payload exceeds its file-count cap")
                path = _safe_archive_path(
                    member.name,
                    label="Lean archive member path",
                )
                if previous_path is not None and path <= previous_path:
                    _fail("Lean archive members are not strictly path-sorted")
                previous_path = path
                if (
                    member.type != tarfile.REGTYPE
                    or member.mode not in _ARCHIVE_FILE_MODES
                    or member.mtime != 0
                    or member.uid != 0
                    or member.gid != 0
                    or member.uname != ""
                    or member.gname != ""
                    or member.linkname != ""
                    or member.devmajor != 0
                    or member.devminor != 0
                    or member.pax_headers
                ):
                    _fail("Lean archive member metadata is not canonical")
                if member.size < 0 or member.size > LEAN_ARCHIVE_MAX_FILE_BYTES:
                    _fail("Lean archive member size is outside its bound")
                aggregate += member.size
                if aggregate > LEAN_ARCHIVE_MAX_TOTAL_BYTES:
                    _fail("Lean archive payload exceeds its uncompressed byte cap")
                stream = archive.extractfile(member)
                if stream is None:
                    _fail("Lean archive regular member has no payload stream")
                member_payload = stream.read(member.size + 1)
                if len(member_payload) != member.size:
                    _fail("Lean archive member payload differs from its size")
                entries.append(
                    _ArchiveEntry(path, member_payload, member.mode == 0o755)
                )
    except SpiderLeanBoundaryError:
        raise
    except (OSError, tarfile.TarError, UnicodeError, ValueError) as exc:
        raise SpiderLeanBoundaryError("Lean archive payload is malformed") from exc
    result = tuple(entries)
    if not result:
        _fail("Lean archive payload cannot be empty")
    if _archive_bytes(result) != payload:
        _fail("Lean archive payload is not byte-canonical")
    return result


def _write_entries(
    root: Path,
    entries: tuple[_ArchiveEntry, ...],
    *,
    allow_replace: bool,
) -> None:
    resolved_root = root.resolve(strict=True)
    if not resolved_root.is_dir() or resolved_root.is_symlink():
        _fail("Lean archive extraction root is not a safe directory")
    for entry in entries:
        relative = PurePosixPath(entry.path)
        parent = resolved_root
        for component in relative.parts[:-1]:
            parent = parent / component
            if parent.exists() or parent.is_symlink():
                if parent.is_symlink() or not parent.is_dir():
                    _fail("Lean archive extraction path crosses a non-directory")
            else:
                parent.mkdir(mode=0o755)
        destination = parent / relative.name
        if destination.is_symlink() or (
            destination.exists() and not destination.is_file()
        ):
            _fail("Lean archive extraction target is not a regular file")
        flags = os.O_WRONLY | os.O_CREAT
        flags |= os.O_TRUNC if allow_replace else os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(
                destination,
                flags,
                0o755 if entry.executable else 0o644,
            )
        except FileExistsError as exc:
            raise SpiderLeanBoundaryError(
                "Lean archive extraction refuses to overwrite a file"
            ) from exc
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(entry.payload)
                stream.flush()
            os.fchmod(descriptor, 0o755 if entry.executable else 0o644)
        finally:
            os.close(descriptor)


def extract_lean_project_archive(payload: bytes, destination: Path) -> tuple[str, ...]:
    """Safely extract one canonical archive into a new exact directory."""

    entries = _read_lean_project_archive(payload)
    if type(destination) is not type(Path()):
        _fail("Lean archive destination must be an exact Path")
    if destination.exists() or destination.is_symlink():
        _fail("Lean archive destination must not already exist")
    try:
        parent = destination.parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLeanBoundaryError(
            "Lean archive destination parent does not resolve"
        ) from exc
    if not parent.is_dir():
        _fail("Lean archive destination parent must be a directory")
    destination.mkdir(mode=0o700)
    try:
        _write_entries(destination, entries, allow_replace=False)
    except BaseException:
        shutil.rmtree(destination)
        raise
    return tuple(entry.path for entry in entries)


@dataclass(frozen=True, slots=True)
class _ToolchainMetadataEntry:
    """One cache-validation fact for the installed pinned toolchain."""

    relative_path: str
    kind: str
    mode: int
    size_bytes: int
    device: int
    inode: int
    link_count: int
    modified_ns: int
    changed_ns: int
    link_target: str | None


@dataclass(frozen=True, slots=True)
class _CachedToolchainTreeIdentity:
    metadata: tuple[_ToolchainMetadataEntry, ...]
    payload_digest: str
    entry_count: int
    total_file_bytes: int


_TOOLCHAIN_IDENTITY_CACHE: dict[str, _CachedToolchainTreeIdentity] = {}
_TOOLCHAIN_IDENTITY_CACHE_LOCK = threading.Lock()


def _pinned_toolchain_root() -> Path:
    configured = os.environ.get("PROOFGRAPH_LEAN_TOOLCHAIN_ROOT")
    candidate = Path(configured) if configured is not None else (
        _PINNED_ELAN_HOME / "toolchains" / _PINNED_ELAN_TOOLCHAIN_DIRECTORY
    )
    if not candidate.is_absolute():
        _fail("pinned Lean toolchain root must be absolute")
    try:
        metadata = candidate.lstat()
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLeanBoundaryError(
            "pinned Lean toolchain is not installed"
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or resolved != candidate
    ):
        _fail("pinned Lean toolchain root is not a canonical directory")
    return candidate


def _toolchain_relative_path(path: Path, root: Path) -> str:
    try:
        relative = path.relative_to(root).as_posix()
        encoded = relative.encode("utf-8", errors="strict")
    except (ValueError, UnicodeEncodeError) as exc:
        raise SpiderLeanBoundaryError(
            "pinned Lean toolchain contains an unsafe path"
        ) from exc
    if (
        not relative
        or len(encoded) > _TOOLCHAIN_MAX_PATH_BYTES
        or "\\" in relative
        or "\x00" in relative
        or any(part in {"", ".", ".."} for part in PurePosixPath(relative).parts)
    ):
        _fail("pinned Lean toolchain contains an unsafe path")
    return relative


def _toolchain_stat_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_mode,
        metadata.st_size,
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_nlink,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _toolchain_metadata_entry(
    path: Path,
    root: Path,
    *,
    root_entry: bool = False,
) -> _ToolchainMetadataEntry:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise SpiderLeanBoundaryError(
            "pinned Lean toolchain entry could not be inspected"
        ) from exc
    if stat.S_ISREG(metadata.st_mode):
        kind = "regular_file"
        link_target = None
    elif stat.S_ISDIR(metadata.st_mode):
        kind = "directory"
        link_target = None
    elif stat.S_ISLNK(metadata.st_mode):
        if root_entry:
            _fail("pinned Lean toolchain root cannot be a symbolic link")
        kind = "symbolic_link"
        try:
            link_target = os.readlink(path)
            target_bytes = link_target.encode("utf-8", errors="strict")
        except (OSError, UnicodeEncodeError) as exc:
            raise SpiderLeanBoundaryError(
                "pinned Lean toolchain link could not be inspected"
            ) from exc
        target = PurePosixPath(link_target)
        if (
            not link_target
            or len(target_bytes) > _TOOLCHAIN_MAX_PATH_BYTES
            or target.is_absolute()
            or target.as_posix() != link_target
            or any(part in {"", ".", ".."} for part in target.parts)
        ):
            _fail("pinned Lean toolchain contains an unsafe symbolic link")
        try:
            resolved_target = (path.parent / link_target).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise SpiderLeanBoundaryError(
                "pinned Lean toolchain contains a broken symbolic link"
            ) from exc
        if root not in resolved_target.parents:
            _fail("pinned Lean toolchain symbolic link escapes its root")
    else:
        _fail("pinned Lean toolchain contains a non-file filesystem entry")
    return _ToolchainMetadataEntry(
        relative_path="." if root_entry else _toolchain_relative_path(path, root),
        kind=kind,
        mode=stat.S_IMODE(metadata.st_mode),
        size_bytes=metadata.st_size,
        device=metadata.st_dev,
        inode=metadata.st_ino,
        link_count=metadata.st_nlink,
        modified_ns=metadata.st_mtime_ns,
        changed_ns=metadata.st_ctime_ns,
        link_target=link_target,
    )


def _toolchain_metadata_inventory(
    root: Path,
) -> tuple[_ToolchainMetadataEntry, ...]:
    if root != _pinned_toolchain_root():
        _fail("Lean toolchain inventory root differs from the pinned installation")
    result = [_toolchain_metadata_entry(root, root, root_entry=True)]
    total_file_bytes = 0
    try:
        walker = os.walk(root, topdown=True, followlinks=False)
        for current, directory_names, file_names in walker:
            current_path = Path(current)
            current_metadata = current_path.lstat()
            if not stat.S_ISDIR(current_metadata.st_mode):
                _fail("pinned Lean toolchain directory changed during inventory")
            names = sorted({*directory_names, *file_names})
            real_directories: list[str] = []
            for name in names:
                path = current_path / name
                entry = _toolchain_metadata_entry(path, root)
                result.append(entry)
                if entry.kind == "directory":
                    real_directories.append(name)
                elif entry.kind == "regular_file":
                    if entry.size_bytes > _TOOLCHAIN_MAX_FILE_BYTES:
                        _fail("pinned Lean toolchain file exceeds its byte bound")
                    total_file_bytes += entry.size_bytes
                    if total_file_bytes > _TOOLCHAIN_MAX_TOTAL_FILE_BYTES:
                        _fail("pinned Lean toolchain exceeds its total byte bound")
                if len(result) > _TOOLCHAIN_MAX_ENTRIES:
                    _fail("pinned Lean toolchain exceeds its entry-count bound")
            directory_names[:] = real_directories
    except SpiderLeanBoundaryError:
        raise
    except OSError as exc:
        raise SpiderLeanBoundaryError(
            "pinned Lean toolchain could not be inventoried"
        ) from exc
    ordered = tuple(sorted(result, key=lambda item: item.relative_path))
    if len({item.relative_path for item in ordered}) != len(ordered):
        _fail("pinned Lean toolchain inventory contains duplicate paths")
    return ordered


def _toolchain_file_digest(
    root: Path,
    entry: _ToolchainMetadataEntry,
) -> str:
    path = root.joinpath(*PurePosixPath(entry.relative_path).parts)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise SpiderLeanBoundaryError(
            "pinned Lean toolchain file could not be opened safely"
        ) from exc
    digest = hashlib.sha256()
    observed = 0
    try:
        before = os.fstat(descriptor)
        expected = (
            entry.mode,
            entry.size_bytes,
            entry.device,
            entry.inode,
            entry.link_count,
            entry.modified_ns,
            entry.changed_ns,
        )
        actual = (
            stat.S_IMODE(before.st_mode),
            before.st_size,
            before.st_dev,
            before.st_ino,
            before.st_nlink,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        if not stat.S_ISREG(before.st_mode) or actual != expected:
            _fail("pinned Lean toolchain file changed before hashing")
        while observed < entry.size_bytes:
            chunk = os.read(descriptor, min(1024 * 1024, entry.size_bytes - observed))
            if not chunk:
                _fail("pinned Lean toolchain file ended during hashing")
            observed += len(chunk)
            digest.update(chunk)
        if os.read(descriptor, 1):
            _fail("pinned Lean toolchain file grew during hashing")
        after = os.fstat(descriptor)
        if _toolchain_stat_identity(after) != _toolchain_stat_identity(before):
            _fail("pinned Lean toolchain file changed while hashing")
    finally:
        os.close(descriptor)
    return f"sha256:{digest.hexdigest()}"


def _compute_toolchain_tree_identity(
    root: Path,
    metadata: tuple[_ToolchainMetadataEntry, ...],
) -> _CachedToolchainTreeIdentity:
    entries: list[dict[str, object]] = []
    total_file_bytes = 0
    for item in metadata:
        record: dict[str, object] = {
            "kind": item.kind,
            "mode": item.mode,
            "path": item.relative_path,
        }
        if item.kind == "regular_file":
            total_file_bytes += item.size_bytes
            record.update(
                {
                    "payload_digest": _toolchain_file_digest(root, item),
                    "size_bytes": item.size_bytes,
                }
            )
        elif item.kind == "symbolic_link":
            record["target"] = item.link_target
        entries.append(record)
    payload = canonical_json_bytes(
        {
            "entries": entries,
            "entry_count": len(entries),
            "profile": _TOOLCHAIN_IDENTITY_PROFILE,
            "total_file_bytes": total_file_bytes,
        }
    )
    if len(payload) > _TOOLCHAIN_MAX_IDENTITY_BYTES:
        _fail("pinned Lean toolchain identity exceeds its byte bound")
    return _CachedToolchainTreeIdentity(
        metadata=metadata,
        payload_digest=sha256_digest(payload),
        entry_count=len(entries),
        total_file_bytes=total_file_bytes,
    )


def _toolchain_tree_identity(root: Path) -> _CachedToolchainTreeIdentity:
    before = _toolchain_metadata_inventory(root)
    cache_key = root.as_posix()
    with _TOOLCHAIN_IDENTITY_CACHE_LOCK:
        cached = _TOOLCHAIN_IDENTITY_CACHE.get(cache_key)
        if cached is not None and cached.metadata == before:
            return cached
    computed = _compute_toolchain_tree_identity(root, before)
    after = _toolchain_metadata_inventory(root)
    if after != before:
        _fail("pinned Lean toolchain changed while its identity was captured")
    with _TOOLCHAIN_IDENTITY_CACHE_LOCK:
        concurrent = _TOOLCHAIN_IDENTITY_CACHE.get(cache_key)
        if concurrent is not None and concurrent.metadata == after:
            return concurrent
        if (
            cache_key not in _TOOLCHAIN_IDENTITY_CACHE
            and len(_TOOLCHAIN_IDENTITY_CACHE)
            >= _TOOLCHAIN_IDENTITY_CACHE_MAX_ENTRIES
        ):
            _TOOLCHAIN_IDENTITY_CACHE.clear()
        _TOOLCHAIN_IDENTITY_CACHE[cache_key] = computed
    return computed


def _parse_python_ldd_dependencies(
    *,
    stdout: bytes,
    stderr: bytes,
    returncode: int,
) -> tuple[Path, ...]:
    """Return exact dynamic-loader files required by this CPython."""

    if (
        len(stdout) > _PYTHON_LDD_STREAM_BYTES
        or len(stderr) > _PYTHON_LDD_STREAM_BYTES
    ):
        raise IsolationError("Python ldd inspection exceeded its output bound")
    stripped_stdout = stdout.strip()
    stripped_stderr = stderr.strip()
    static_message = stripped_stdout or stripped_stderr
    if (
        static_message in _PYTHON_STATIC_LDD_MESSAGES
        and (not stripped_stdout or not stripped_stderr)
        and returncode in {0, 1}
    ):
        return ()
    if returncode != 0 or stripped_stderr:
        raise IsolationError("Python ldd inspection failed")

    dependencies: list[Path] = []
    for line in stdout.splitlines():
        if not line.strip() or _PYTHON_LDD_VDSO.fullmatch(line):
            continue
        if b"=> not found" in line:
            raise IsolationError(
                "Python has an unresolved shared-library dependency"
            )
        match = _PYTHON_LDD_DEPENDENCY.fullmatch(line)
        if match is None:
            raise IsolationError("Python produced unrecognized ldd output")
        try:
            raw_path = match.group(1).decode("utf-8", errors="strict")
            dependency = Path(raw_path).resolve(strict=True)
        except (OSError, RuntimeError, UnicodeError) as exc:
            raise IsolationError(
                "Python shared-library dependency does not resolve"
            ) from exc
        if not dependency.is_file():
            raise IsolationError(
                "Python shared-library dependency is not a regular file"
            )
        dependencies.append(dependency)
        if len(dependencies) > _PYTHON_LDD_MAX_DEPENDENCIES:
            raise IsolationError(
                "Python shared-library dependency count exceeded its bound"
            )
    if not dependencies:
        raise IsolationError(
            "Python was neither a recognized static nor dynamic binary"
        )
    return tuple(sorted(set(dependencies), key=lambda item: item.as_posix()))


def _python_interpreter_shared_libraries() -> tuple[Path, ...]:
    """Discover the exact Linux loader closure without granting its parent."""

    if sys.platform != "linux":
        return ()
    try:
        ldd = _PYTHON_LDD.resolve(strict=True)
        interpreter = Path(sys.executable).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IsolationError("Python dependency inspector does not resolve") from exc
    if not ldd.is_file() or not os.access(ldd, os.X_OK):
        raise IsolationError("Python dependency inspector is not executable")
    if not interpreter.is_file() or not os.access(interpreter, os.X_OK):
        raise IsolationError("Python interpreter is not executable")
    try:
        result = subprocess.run(
            (ldd.as_posix(), interpreter.as_posix()),
            cwd=ldd.parent,
            env=dict(_PYTHON_LDD_ENVIRONMENT),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=_PYTHON_LDD_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise IsolationError("Python ldd inspection could not run") from exc
    return _parse_python_ldd_dependencies(
        stdout=result.stdout,
        stderr=result.stderr,
        returncode=result.returncode,
    )


class _BoundedLeanExecutor(LocalExecutor):
    """LocalExecutor sandbox construction with ceiling-aware pipe capture."""

    interface_version = "proofgraph.spiders.research.lean-executor/1"

    @staticmethod
    def sealed_system_paths() -> tuple[Path, ...]:
        """Return tool/runtime roots without exposing the ProofGraph source."""

        candidates = (
            Path("/usr"),
            Path("/usr/local"),
            Path("/bin"),
            Path("/lib"),
            Path("/lib64"),
            Path("/etc/ld.so.cache"),
            Path("/etc/localtime"),
            Path("/dev/null"),
            Path("/dev/urandom"),
            Path("/root/.elan"),
            *((_pinned_toolchain_root(),) if "PROOFGRAPH_LEAN_TOOLCHAIN_ROOT" in os.environ else ()),
            Path(sysconfig.get_path("stdlib")),
            *_python_interpreter_shared_libraries(),
        )
        selected: list[Path] = []
        for candidate in candidates:
            if not candidate.exists():
                continue
            resolved = candidate.resolve(strict=True)
            if resolved not in selected:
                selected.append(resolved)
        return tuple(selected)

    def __init__(self) -> None:
        super().__init__(system_read_paths=self.sealed_system_paths())

    def require_sealed_configuration(self) -> None:
        if (
            type(self) is not _BoundedLeanExecutor
            or set(vars(self)) != {"_executable_overrides", "_system_read_paths"}
            or self._executable_overrides != {}
            or self._system_read_paths != self.sealed_system_paths()
        ):
            raise IsolationError("bounded Lean executor configuration drifted")

    @staticmethod
    def _invocation_identity(executable: str) -> tuple[Path, Path, str]:
        """Bind executable bytes while preserving a multi-call shim's name.

        Elan installs ``lean`` and ``lake`` as symbolic links to one multi-call
        binary. Replacing ``/usr/bin/lake`` with its resolved target
        ``/usr/bin/elan`` changes argv[0] and therefore changes the program
        selected by that binary. The generic LocalExecutor intentionally
        resolves links, so this Lean-specific boundary keeps the canonical
        invocation path while still hashing and validating the final target.
        """

        if (
            type(executable) is not str
            or not executable
            or "\x00" in executable
        ):
            raise SchemaError("Lean executable must be a nonempty safe string")
        if "/" in executable:
            invocation = Path(executable)
            if (
                not invocation.is_absolute()
                or invocation != Path(os.path.normpath(executable))
            ):
                raise SchemaError(
                    "Lean executable path must be canonical and absolute"
                )
        else:
            found = shutil.which(
                executable,
                path="/usr/local/bin:/usr/bin:/bin",
            )
            if found is None:
                raise SchemaError(
                    f"Lean executable not found in frozen PATH: {executable}"
                )
            invocation = Path(found)
        try:
            resolved = invocation.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise SchemaError("Lean executable does not resolve") from exc
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise SchemaError(f"Lean command is not executable: {resolved}")
        return invocation, resolved, sha256_digest(resolved.read_bytes())

    def resolved_executable_identity(self, executable: str) -> tuple[Path, str]:
        _invocation, resolved, digest = self._invocation_identity(executable)
        return resolved, digest

    def _resolve_command(self, command: tuple[str, ...]) -> tuple[str, ...]:
        if (
            type(command) is not tuple
            or not command
            or any(type(part) is not str or "\x00" in part for part in command)
        ):
            raise SchemaError("Lean command must be a nonempty tuple of safe strings")
        if command == PINNED_LEAN_PRODUCTION_COMMAND:
            lake = _direct_pinned_tool("lake")
            return (lake.as_posix(), *command[1:])
        if _is_lean_tool_command(command[0]):
            _fail(
                "lake/lean commands must be the exact pinned production command"
            )
        self._invocation_identity(command[0])
        return command

    @staticmethod
    def _bounded_capture(
        process: subprocess.Popen[bytes],
        *,
        stdout_limit: int,
        stderr_limit: int,
        timeout_seconds: float,
    ) -> tuple[bytes, bytes, bool, bool]:
        if process.stdout is None or process.stderr is None:
            raise IsolationError("bounded Lean executor pipes were not created")
        selector = selectors.DefaultSelector()
        streams = {
            process.stdout.fileno(): (
                process.stdout,
                bytearray(),
                stdout_limit,
            ),
            process.stderr.fileno(): (
                process.stderr,
                bytearray(),
                stderr_limit,
            ),
        }
        stdout_descriptor = process.stdout.fileno()
        stderr_descriptor = process.stderr.fileno()
        started = time.monotonic()
        timed_out = False
        exceeded = False
        killed = False

        def kill_group() -> None:
            nonlocal killed
            if killed:
                return
            killed = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        try:
            for descriptor, (stream, _buffer, _limit) in streams.items():
                os.set_blocking(descriptor, False)
                selector.register(stream, selectors.EVENT_READ, descriptor)
            while selector.get_map():
                remaining = timeout_seconds - (time.monotonic() - started)
                if remaining <= 0 and not killed:
                    timed_out = True
                    kill_group()
                events = selector.select(max(0.0, min(0.1, remaining)))
                for key, _mask in events:
                    descriptor = key.data
                    stream, buffer, limit = streams[descriptor]
                    try:
                        chunk = os.read(descriptor, 64 * 1024)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                        stream.close()
                        continue
                    available = max(0, limit - len(buffer))
                    buffer.extend(chunk[:available])
                    if len(chunk) > available:
                        exceeded = True
                        kill_group()
        except BaseException:
            if process.poll() is None:
                kill_group()
            process.wait()
            raise
        finally:
            for stream, _buffer, _limit in streams.values():
                if not stream.closed:
                    stream.close()
            selector.close()
        process.wait()
        return (
            bytes(streams[stdout_descriptor][1]),
            bytes(streams[stderr_descriptor][1]),
            timed_out,
            exceeded,
        )

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.require_sealed_configuration()
        if type(request) is not ExecutionRequest:
            raise SchemaError("Lean execution request has wrong type")
        if "PROOFGRAPH_LEAN_EXECUTION_PROFILE" in os.environ:
            from proofgraph_research.darwin_lean import execute
            return execute(self, request)
        if request.network_policy != "disabled":
            raise IsolationError("Lean executor requires disabled network")
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            raise IsolationError(
                "host cannot enforce Landlock filesystem and seccomp isolation"
            )
        if request.process_limit is not None:
            raise IsolationError("Lean executor requires its fixed process policy")
        if request.input_paths or request.environment:
            raise IsolationError("Lean executor received undeclared ambient inputs")
        if request.timeout_seconds is None or request.timeout_seconds <= 0:
            raise SchemaError("Lean executor requires a positive hard timeout")

        command = self._resolve_command(request.command)
        invocation, resolved_executable, _digest = self._invocation_identity(
            command[0]
        )
        working = request.working_directory.resolve(strict=True)
        if not working.is_dir():
            raise SchemaError("Lean working directory must be a directory")
        output = self._ensure_narrow_output(request.output_directory)
        if output == working or working not in output.parents:
            raise IsolationError(
                "Lean writable build tree must be a strict working-tree descendant"
            )
        environment = {
            "HOME": "/nonexistent",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "PROOFGRAPH_OUTPUT_DIR": str(output),
            "PYTHONHASHSEED": "0",
            "TZ": "UTC",
        }
        if Path("/root/.elan").is_dir():
            environment["ELAN_HOME"] = "/root/.elan"
        environment.update(_SEALED_LEAN_ENVIRONMENT)
        environment.update(self._validate_environment(request.environment))

        sandbox_command = [
            sys.executable,
            "-m",
            "proofgraph.sandbox_worker",
            "--cwd",
            str(working),
        ]
        for path in (
            *self._system_read_paths,
            invocation,
            resolved_executable,
            working,
        ):
            sandbox_command.extend(("--read-only", str(path)))
        sandbox_command.extend(("--read-write", str(output)))
        sandbox_command.extend(
            ("--environment-json", json.dumps(environment, sort_keys=True))
        )
        sandbox_command.extend(("--cpu-seconds", str(request.timeout_seconds)))
        if request.memory_bytes is not None:
            sandbox_command.extend(("--memory-bytes", str(request.memory_bytes)))
        if request.process_limit is not None:
            sandbox_command.extend(("--process-limit", str(request.process_limit)))
        sandbox_command.extend(
            ("--file-size-bytes", str(LEAN_TOOL_MAX_BUILD_FILE_BYTES))
        )
        sandbox_command.extend(("--", *command))

        self.require_sealed_configuration()
        started = time.monotonic()
        process = subprocess.Popen(
            sandbox_command,
            cwd=working,
            env={
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
                "PYTHONHASHSEED": "0",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        stdout, stderr, timed_out, exceeded = self._bounded_capture(
            process,
            stdout_limit=LEAN_TOOL_MAX_STREAM_BYTES,
            stderr_limit=LEAN_TOOL_MAX_STREAM_BYTES,
            timeout_seconds=request.timeout_seconds,
        )
        elapsed = time.monotonic() - started
        if timed_out:
            status = "timed_out"
        elif exceeded:
            status = "invalid_output"
        elif process.returncode == 0:
            status = "succeeded"
        elif process.returncode == 125:
            status = "sandbox_failure"
        elif process.returncode is not None and process.returncode < 0:
            status = "signaled"
        else:
            status = "failed"
        return ExecutionResult(
            exit_code=process.returncode,
            exit_status=status,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=elapsed,
            timed_out=timed_out,
            peak_memory_bytes=None,
            isolation_backend=self.isolation_backend,
            output_paths=(),
        )


def _direct_pinned_tool(tool: str) -> Path:
    if tool not in {"lake", "lean"}:
        _fail("pinned Lean path resolution received an unsupported tool")
    root = _pinned_toolchain_root()
    selected = root / "bin" / tool
    try:
        metadata = selected.lstat()
        resolved = selected.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLeanBoundaryError(
            "direct pinned Lean tool is absent"
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or resolved != selected
        or not os.access(selected, os.X_OK)
    ):
        _fail("direct pinned Lean tool is not a canonical executable")
    return selected


def _is_lean_tool_command(executable: str) -> bool:
    return Path(executable).name in {"lake", "lean"}


def _production_lean_toolchain_digest(command: tuple[str, ...]) -> str:
    executor = _BoundedLeanExecutor()
    try:
        invocation, resolved_shim, shim_digest = executor._invocation_identity(
            str(_direct_pinned_tool("lake")) if "PROOFGRAPH_LEAN_TOOLCHAIN_ROOT" in os.environ else command[0]
        )
    except (OSError, SchemaError) as exc:
        raise SpiderLeanBoundaryError(
            "Lean command executable does not resolve"
        ) from exc
    lake = _direct_pinned_tool("lake")
    lean = _direct_pinned_tool("lean")
    root = _pinned_toolchain_root()
    tree = _toolchain_tree_identity(root)
    platform_identity = {}
    if "PROOFGRAPH_LEAN_EXECUTION_PROFILE" in os.environ:
        from proofgraph_research.darwin_campaign import native_identity, source_identity
        from proofgraph_research import darwin_lean
        platform_identity = {"research_execution": native_identity(os.environ["PROOFGRAPH_LEAN_EXECUTION_PROFILE"]),
                             "darwin_containment": source_identity(),
                             "darwin_lean": sha256_digest(Path(darwin_lean.__file__).read_bytes())}
    return sha256_digest(
        canonical_json_bytes(
            {
                "command": list(command),
                "pinned_toolchain": PINNED_LEAN_TOOLCHAIN,
                "profile": _TOOLCHAIN_IDENTITY_PROFILE,
                "selected_lake_path": lake.as_posix(),
                "selected_lean_path": lean.as_posix(),
                "shim_invocation_path": invocation.as_posix(),
                "shim_payload_digest": shim_digest,
                "shim_resolved_path": resolved_shim.as_posix(),
                "toolchain_entry_count": tree.entry_count,
                "toolchain_total_file_bytes": tree.total_file_bytes,
                "toolchain_tree_payload_digest": tree.payload_digest,
                **platform_identity,
            }
        )
    )


def resolved_lean_toolchain_digest(command: tuple[str, ...]) -> str:
    """Bind the exact production toolchain or a cheap injected executable.

    Test and non-production commands preserve the original executable-content
    identity.  The one production command directly selects the executables in
    the pinned Elan installation and binds its complete bounded tree.  Other
    ``lake``/``lean``-named commands are rejected instead of receiving an
    unsafe shim-only identity.
    """

    if type(command) is not tuple or not command:
        _fail("Lean command must be a nonempty exact tuple")
    try:
        lean_command_digest(command)
    except ValueError as exc:
        raise SpiderLeanBoundaryError("Lean command is malformed") from exc
    if command == PINNED_LEAN_PRODUCTION_COMMAND:
        return _production_lean_toolchain_digest(command)
    if _is_lean_tool_command(command[0]):
        _fail("lake/lean commands must be the exact pinned production command")
    try:
        _path, digest = _BoundedLeanExecutor().resolved_executable_identity(command[0])
    except (OSError, SchemaError) as exc:
        raise SpiderLeanBoundaryError(
            "Lean command executable does not resolve"
        ) from exc
    return digest


def _diagnostic_payload(stdout: bytes, stderr: bytes) -> bytes:
    payload = canonical_json_bytes(
        {
            "profile": _EXECUTION_DIAGNOSTIC_PROFILE,
            "stderr_digest": sha256_digest(stderr),
            "stderr_size_bytes": len(stderr),
            "stdout_digest": sha256_digest(stdout),
            "stdout_size_bytes": len(stdout),
        }
    )
    if len(payload) > LEAN_MAX_DIAGNOSTIC_BYTES:
        _fail("Lean diagnostic identity unexpectedly exceeds its cap")
    return payload


@dataclass(frozen=True, slots=True)
class _AuditFacts:
    theorem_types: tuple[str, ...]
    axiom_surfaces: tuple[tuple[str, ...], ...]
    escape_tokens: tuple[str, ...]

    def exact_for(self, goal: LeanGoal) -> bool:
        return (
            self.theorem_types == (goal.expected_rendered_type,)
            and len(self.axiom_surfaces) == 1
            and set(self.axiom_surfaces[0]).issubset(goal.allowed_axioms)
            and not self.escape_tokens
        )


def _forbidden_tokens(
    goal: LeanGoal,
    source_entries: tuple[_ArchiveEntry, ...],
) -> tuple[str, ...]:
    found: set[str] = set()
    for entry in source_entries:
        try:
            text = entry.payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SpiderLeanBoundaryError("Lean candidate source is not UTF-8") from exc
        for token in goal.forbidden_tokens:
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_']){re.escape(token)}(?![A-Za-z0-9_'])"
            )
            if pattern.search(text) is not None:
                found.add(token)
    return tuple(sorted(found))


def _require_exact_audit_source(
    goal: LeanGoal,
    source_entries: tuple[_ArchiveEntry, ...],
) -> None:
    expected = build_deterministic_lean_audit_source(
        module_name=goal.module_name,
        theorem_name=goal.theorem_name,
        expected_rendered_type=goal.expected_rendered_type,
    )
    matches = tuple(
        entry.payload for entry in source_entries if entry.path == goal.audit_path
    )
    if matches != (expected,):
        _fail("Lean audit source differs from the deterministic exact surface")


def build_deterministic_lean_audit_source(
    *,
    module_name: str,
    theorem_name: str,
    expected_rendered_type: str,
) -> bytes:
    """Build the one trusted audit module accepted by the Lean boundary.

    The anonymous ``example`` makes Lean's kernel check the candidate theorem
    against the exact expected type.  The marker is therefore only emitted
    after that declaration elaborates, avoiding any dependence on pretty-
    printer line wrapping in ``#check`` output.
    """

    if (
        type(module_name) is not str
        or _LEAN_NAME.fullmatch(module_name) is None
        or type(theorem_name) is not str
        or _LEAN_NAME.fullmatch(theorem_name) is None
        or type(expected_rendered_type) is not str
        or not expected_rendered_type
        or expected_rendered_type.strip() != expected_rendered_type
        or any(character in expected_rendered_type for character in "\x00\r\n")
        or len(expected_rendered_type.encode("utf-8", errors="strict"))
        > LEAN_MAX_TYPE_BYTES
    ):
        _fail("deterministic Lean audit inputs are malformed")
    return (
        f"import {module_name}\n\n"
        f"example : {expected_rendered_type} := {theorem_name}\n\n"
        f'#eval IO.println "{LEAN_EXACT_TYPE_AUDIT_MARKER}"\n'
        f"#print axioms {theorem_name}\n"
    ).encode("utf-8")


def _lean_audit_message(goal: LeanGoal, line: str) -> str:
    """Strip only Lake's exact source-location prefix for the bound audit."""

    prefix = re.compile(
        rf"\Ainfo: lean/{re.escape(goal.audit_path)}:"
        r"(?:0|[1-9][0-9]{0,8}):(?:0|[1-9][0-9]{0,8}): (.*)\Z"
    )
    match = prefix.fullmatch(line)
    return line if match is None else match.group(1)


def _audit_facts(
    goal: LeanGoal,
    source_entries: tuple[_ArchiveEntry, ...],
    stdout: bytes,
    stderr: bytes,
) -> _AuditFacts:
    _require_exact_audit_source(goal, source_entries)
    escape_tokens = _forbidden_tokens(goal, source_entries)
    try:
        stdout_text = stdout.decode("utf-8", errors="strict")
        stderr_text = stderr.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return _AuditFacts((), (), escape_tokens)
    line_groups = tuple(
        tuple(
            _lean_audit_message(goal, line)
            for line in stream.splitlines()
        )
        for stream in (stdout_text, stderr_text)
    )
    lines = tuple(line for group in line_groups for line in group)
    type_markers = sum(
        line == LEAN_EXACT_TYPE_AUDIT_MARKER for line in lines
    )
    theorem_types = (
        (goal.expected_rendered_type,) if type_markers == 1 else ()
    )
    no_axioms = _NO_AXIOMS_TEMPLATE.format(theorem=goal.theorem_name)
    # Lake wraps long `#print axioms` surfaces onto space-indented lines.
    depends = re.compile(
        rf"(?:\A|\n)'{re.escape(goal.theorem_name)}' depends on axioms: "
        r"\[([^\]\r\n]*(?:\n [^\]\r\n]*)*)\](?=\n|\Z)"
    )
    surfaces: list[tuple[str, ...]] = [
        () for line in lines if line == no_axioms
    ]
    too_many_surfaces = len(surfaces) > LEAN_MAX_SURFACES
    for group in line_groups:
        if too_many_surfaces:
            break
        stream = "\n".join(group)
        for match in depends.finditer(stream):
            items = tuple(
                item.strip()
                for item in match.group(1).split(",")
                if item.strip()
            )
            if (
                all(_LEAN_NAME.fullmatch(item) is not None for item in items)
                and len(items) == len(set(items))
                and len(items) <= LEAN_MAX_AXIOMS
            ):
                surfaces.append(tuple(sorted(items)))
            if len(surfaces) > LEAN_MAX_SURFACES:
                too_many_surfaces = True
                break
    if too_many_surfaces:
        surfaces = []
    axiom_surfaces = tuple(surfaces)
    if len(theorem_types) != len(axiom_surfaces):
        theorem_types = ()
        axiom_surfaces = ()
    return _AuditFacts(theorem_types, axiom_surfaces, escape_tokens)


def _classify_result(
    execution: ExecutionResult,
    facts: _AuditFacts,
    goal: LeanGoal,
) -> str:
    if execution.timed_out or execution.exit_status == "timed_out":
        return "timeout"
    if execution.exit_status == "succeeded" and execution.exit_code == 0:
        return "pass" if facts.exact_for(goal) else "partial"
    return "compile_error"


def _build_observation(
    goal: LeanGoal,
    execution: ExecutionResult,
    source_entries: tuple[_ArchiveEntry, ...],
) -> LeanCheckObservation:
    if len(execution.stdout) > LEAN_TOOL_MAX_STREAM_BYTES or len(
        execution.stderr
    ) > LEAN_TOOL_MAX_STREAM_BYTES:
        _fail("Lean executor returned a stream outside its cap")
    facts = _audit_facts(goal, source_entries, execution.stdout, execution.stderr)
    result = _classify_result(execution, facts, goal)
    if result == "timeout":
        raw_exit_status = "timed_out"
        raw_exit_code: int | None = None
    elif result == "compile_error":
        raw_exit_status = "failed"
        if type(execution.exit_code) is not int or execution.exit_code == 0:
            _fail("failed Lean execution lacks a nonzero exact exit code")
        raw_exit_code = max(-255, min(255, execution.exit_code))
    else:
        raw_exit_status = "succeeded"
        raw_exit_code = 0
    diagnostic = _diagnostic_payload(execution.stdout, execution.stderr)
    return LeanCheckObservation(
        goal_payload_digest=goal.payload_digest,
        module_name=goal.module_name,
        theorem_name=goal.theorem_name,
        base_project_payload_digest=goal.base_project_payload_digest,
        source_payload_digest=goal.source_payload_digest,
        toolchain_digest=goal.toolchain_digest,
        command_digest=goal.command_digest,
        result=result,
        raw_exit_status=raw_exit_status,
        raw_exit_code=raw_exit_code,
        wall_time_ms=min(
            LEAN_MAX_WALL_TIME_MS,
            max(0, math.ceil(execution.wall_time_seconds * 1_000)),
        ),
        stdout_digest=sha256_digest(execution.stdout),
        stdout_size_bytes=len(execution.stdout),
        stderr_digest=sha256_digest(execution.stderr),
        stderr_size_bytes=len(execution.stderr),
        diagnostic_digest=sha256_digest(diagnostic),
        diagnostic_size_bytes=len(diagnostic),
        reported_theorem_types=facts.theorem_types,
        reported_axiom_surfaces=facts.axiom_surfaces,
        escape_hatches_absent=not facts.escape_tokens,
        escape_hatch_tokens=facts.escape_tokens,
    )


def _exact_inputs(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> tuple[LeanGoal, bytes, tuple[_ArchiveEntry, ...]]:
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("Lean envelope has wrong type")
    envelope.__post_init__()
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        _fail("Lean resolved inputs differ from target and contexts")
    exact: dict[str, bytes] = {}
    for digest_value, payload in resolved_inputs.items():
        validate_digest(digest_value)
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("Lean resolved input bytes differ from their digest")
        exact[digest_value] = payload
    goal = LeanGoal.from_bytes(exact[envelope.target_digest])
    expected_contexts = tuple(
        sorted(
            {
                goal.base_project_payload_digest,
                goal.source_payload_digest,
            }
        )
    )
    if (
        goal.base_project_payload_digest == goal.source_payload_digest
        or envelope.context_digests != expected_contexts
    ):
        _fail("Lean archive contexts differ from the exact goal")
    base_archive = exact[goal.base_project_payload_digest]
    _read_lean_project_archive(base_archive)
    source_entries = _read_lean_project_archive(exact[goal.source_payload_digest])
    expected_source_paths = tuple(sorted((goal.audit_path, goal.source_path)))
    if (
        tuple(entry.path for entry in source_entries) != expected_source_paths
        or any(entry.executable for entry in source_entries)
    ):
        _fail("Lean source archive must contain exactly two nonexecutable goal paths")
    if resolved_lean_toolchain_digest(goal.command) != goal.toolchain_digest:
        _fail("Lean command executable differs from goal.toolchain_digest")
    return goal, base_archive, source_entries


_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())


def deterministic_lean_worker_identity() -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "archive_profile": "canonical-ustar-regular-files/1",
                "execution_profile": _EXECUTION_PROFILE,
                "local_executor_authority_digest": LocalExecutor.authority_digest(),
                "lean_num_threads": PINNED_LEAN_NUM_THREADS,
                "profile": "proofgraph.spiders.research.lean-worker/1",
                "source_digest": _SOURCE_DIGEST,
                "system_read_paths": tuple(
                    str(path) for path in _BoundedLeanExecutor.sealed_system_paths()
                ),
            }
        )
    )


def deterministic_lean_checker_identity() -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "capability": LEAN_CHECKER_CAPABILITY,
                "execution_profile": _EXECUTION_PROFILE,
                "local_executor_authority_digest": LocalExecutor.authority_digest(),
                "lean_num_threads": PINNED_LEAN_NUM_THREADS,
                "profile": "proofgraph.spiders.research.lean-checker/1",
                "source_digest": _SOURCE_DIGEST,
                "system_read_paths": tuple(
                    str(path) for path in _BoundedLeanExecutor.sealed_system_paths()
                ),
            }
        )
    )


def _execute_materialized_goal(
    *,
    executor: _BoundedLeanExecutor,
    envelope: ResearchNodeEnvelope,
    goal: LeanGoal,
    base_archive: bytes,
    source_entries: tuple[_ArchiveEntry, ...],
) -> ExecutionResult:
    if type(executor) is not _BoundedLeanExecutor:
        _fail("Lean executor implementation was substituted")
    with tempfile.TemporaryDirectory(prefix="proofgraph-lean-") as temporary:
        workspace = Path(temporary) / "workspace"
        extract_lean_project_archive(base_archive, workspace)
        source_root = workspace / LEAN_SOURCE_ROOT
        if source_root.exists() or source_root.is_symlink():
            if source_root.is_symlink() or not source_root.is_dir():
                _fail("base Lean project has an unsafe source root")
        else:
            source_root.mkdir(mode=0o755)
        _write_entries(source_root, source_entries, allow_replace=True)
        build_root = workspace / ".lake"
        if build_root.exists() or build_root.is_symlink():
            if build_root.is_symlink() or not build_root.is_dir():
                _fail("base Lean project has an unsafe .lake build root")
        else:
            build_root.mkdir(mode=0o700)
        return executor.execute(
            ExecutionRequest(
                attempt_id=f"lean-{goal.payload_digest[7:19]}",
                node_spec_digest=envelope.payload_digest,
                command=goal.command,
                input_paths=(),
                output_directory=build_root,
                working_directory=workspace,
                timeout_seconds=envelope.budget.max_wall_time_ms / 1_000,
                memory_bytes=envelope.budget.max_peak_memory_bytes,
                process_limit=None,
                network_policy="disabled",
            )
        )


class DeterministicLeanWorker:
    """Materialize exact archives and execute one sandboxed Lean goal."""

    __slots__ = ("store", "_executor", "_call_count")

    def __init__(self, store: ContentAddressedStore) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("deterministic Lean worker requires a content-addressed store")
        self.store = store
        self._executor = _BoundedLeanExecutor()
        self._call_count = 0

    @property
    def call_count(self) -> int:
        return self._call_count

    def __call__(self, envelope: ResearchNodeEnvelope) -> tuple[tuple[str, bytes], ...]:
        required = {envelope.target_digest, *envelope.context_digests}
        resolved = {
            digest_value: self.store.get(digest_value)
            for digest_value in required
        }
        goal, base_archive, source_entries = _exact_inputs(envelope, resolved)
        execution = _execute_materialized_goal(
            executor=self._executor,
            envelope=envelope,
            goal=goal,
            base_archive=base_archive,
            source_entries=source_entries,
        )
        observation = _build_observation(goal, execution, source_entries)
        self._call_count += 1
        return (
            (LEAN_CHECK_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),
            (LEAN_STDOUT_MEDIA_TYPE, execution.stdout),
            (LEAN_STDERR_MEDIA_TYPE, execution.stderr),
    )


def is_transient_lean_process_failure(
    observation: LeanCheckObservation,
    stdout: bytes,
    stderr: bytes,
) -> bool:
    """Recognize one exact host-resource crash, never a Lean compile error.

    The signature was observed from Lean's libc++ runtime when the host could
    not create a worker thread.  All structured and raw facts are required so
    a lookalike compiler diagnostic cannot consume the retry allowance.
    """

    observation.__post_init__()
    return (
        observation.result == "compile_error"
        and observation.raw_exit_status == "failed"
        and observation.raw_exit_code == -6
        and stdout == b""
        and stderr == LEAN_TRANSIENT_THREAD_FAILURE_STDERR
        and observation.stdout_digest == sha256_digest(stdout)
        and observation.stdout_size_bytes == 0
        and observation.stderr_digest == sha256_digest(stderr)
        and observation.stderr_size_bytes
        == len(LEAN_TRANSIENT_THREAD_FAILURE_STDERR)
        and not observation.reported_theorem_types
        and not observation.reported_axiom_surfaces
    )


def is_exact_transient_lean_submission(
    envelope: ResearchNodeEnvelope,
    submission: ResearchSubmission,
    resolved_inputs: Mapping[str, bytes],
) -> bool:
    """Revalidate the complete pre-replay boundary for the one retry signal."""

    try:
        envelope.__post_init__()
        submission.require_for(envelope)
        if (
            submission.worker_identity_digest
            != deterministic_lean_worker_identity()
            or tuple(item.media_type for item in submission.outputs)
            != (
                LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
                LEAN_STDOUT_MEDIA_TYPE,
                LEAN_STDERR_MEDIA_TYPE,
            )
        ):
            return False
        observation_blob, stdout_blob, stderr_blob = submission.outputs
        goal, _base_archive, source_entries = _exact_inputs(
            envelope,
            resolved_inputs,
        )
        observation = LeanCheckObservation.from_bytes(observation_blob.payload)
        observation.require_for(goal)
        facts = _audit_facts(
            goal,
            source_entries,
            stdout_blob.payload,
            stderr_blob.payload,
        )
        diagnostic = _diagnostic_payload(
            stdout_blob.payload,
            stderr_blob.payload,
        )
        if (
            observation.stdout_digest != stdout_blob.payload_digest
            or observation.stdout_size_bytes != stdout_blob.size_bytes
            or observation.stderr_digest != stderr_blob.payload_digest
            or observation.stderr_size_bytes != stderr_blob.size_bytes
            or observation.diagnostic_digest != sha256_digest(diagnostic)
            or observation.diagnostic_size_bytes != len(diagnostic)
            or observation.reported_theorem_types != facts.theorem_types
            or observation.reported_axiom_surfaces != facts.axiom_surfaces
            or observation.escape_hatch_tokens != facts.escape_tokens
            or observation.escape_hatches_absent != (not facts.escape_tokens)
            or observation.wall_time_ms > envelope.budget.max_wall_time_ms + 1_000
        ):
            return False
        return is_transient_lean_process_failure(
            observation,
            stdout_blob.payload,
            stderr_blob.payload,
        )
    except Exception:
        return False


class DeterministicLeanChecker:
    """Recompute source/log audits and bind one exact Lean observation."""

    interface_version = "research.checker/1"
    capability = LEAN_CHECKER_CAPABILITY

    @staticmethod
    def _invalid(reason: str) -> RawResearchCheckOutcome:
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INVALID_CANDIDATE,
            (),
            (reason,),
        )

    @staticmethod
    def _stable_replay_semantics(
        observation: LeanCheckObservation,
    ) -> tuple[object, ...]:
        """Project kernel/checker facts while excluding volatile diagnostics.

        Lake progress lines contain elapsed milliseconds and sandbox failures
        may include fresh temporary paths.  The submitted observation remains
        byte-bound to its exact raw streams above; independent replay compares
        the goal, exit classification, exact-type marker, axiom surface, and
        source escape-hatch scan instead of demanding identical presentation.
        """

        observation.__post_init__()
        return (
            observation.goal_payload_digest,
            observation.module_name,
            observation.theorem_name,
            observation.base_project_payload_digest,
            observation.source_payload_digest,
            observation.toolchain_digest,
            observation.command_digest,
            observation.result,
            observation.raw_exit_status,
            observation.raw_exit_code,
            observation.reported_theorem_types,
            observation.reported_axiom_surfaces,
            observation.escape_hatches_absent,
            observation.escape_hatch_tokens,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            envelope.__post_init__()
            submission.require_for(envelope)
        except Exception:
            return self._invalid("lean-submission-malformed")
        if submission.worker_identity_digest != deterministic_lean_worker_identity():
            return self._invalid("lean-worker-binding-mismatch")
        if tuple(item.media_type for item in submission.outputs) != (
            LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
            LEAN_STDOUT_MEDIA_TYPE,
            LEAN_STDERR_MEDIA_TYPE,
        ):
            return self._invalid("lean-output-shape-mismatch")
        observation_blob, stdout_blob, stderr_blob = submission.outputs
        try:
            goal, base_archive, source_entries = _exact_inputs(
                envelope,
                resolved_inputs,
            )
            observation = LeanCheckObservation.from_bytes(observation_blob.payload)
            observation.require_for(goal)
            if (
                len(stdout_blob.payload) > LEAN_TOOL_MAX_STREAM_BYTES
                or len(stderr_blob.payload) > LEAN_TOOL_MAX_STREAM_BYTES
            ):
                _fail("submitted Lean stream exceeds its cap")
            facts = _audit_facts(
                goal,
                source_entries,
                stdout_blob.payload,
                stderr_blob.payload,
            )
            diagnostic = _diagnostic_payload(
                stdout_blob.payload,
                stderr_blob.payload,
            )
            if (
                observation.stdout_digest != stdout_blob.payload_digest
                or observation.stdout_size_bytes != stdout_blob.size_bytes
                or observation.stderr_digest != stderr_blob.payload_digest
                or observation.stderr_size_bytes != stderr_blob.size_bytes
                or observation.diagnostic_digest != sha256_digest(diagnostic)
                or observation.diagnostic_size_bytes != len(diagnostic)
                or observation.reported_theorem_types != facts.theorem_types
                or observation.reported_axiom_surfaces != facts.axiom_surfaces
                or observation.escape_hatch_tokens != facts.escape_tokens
                or observation.escape_hatches_absent != (not facts.escape_tokens)
                or observation.wall_time_ms > envelope.budget.max_wall_time_ms + 1_000
            ):
                _fail("submitted Lean observation differs from raw checked bytes")
            expected_result = (
                "timeout"
                if observation.raw_exit_status == "timed_out"
                else (
                    "compile_error"
                    if observation.raw_exit_status == "failed"
                    else ("pass" if facts.exact_for(goal) else "partial")
                )
            )
            if observation.result != expected_result:
                _fail("submitted Lean result differs from checked facts")
            transient_process_failure = is_transient_lean_process_failure(
                observation,
                stdout_blob.payload,
                stderr_blob.payload,
            )
            replay_execution = _execute_materialized_goal(
                executor=_BoundedLeanExecutor(),
                envelope=envelope,
                goal=goal,
                base_archive=base_archive,
                source_entries=source_entries,
            )
            replay_observation = _build_observation(
                goal,
                replay_execution,
                source_entries,
            )
            replay_observation.require_for(goal)
            if self._stable_replay_semantics(
                observation
            ) != self._stable_replay_semantics(
                replay_observation
            ) and not transient_process_failure:
                _fail("submitted Lean result is not deterministic on checker replay")
        except Exception:
            return self._invalid("lean-output-invalid")
        checked = tuple(sorted({item.payload_digest for item in submission.outputs}))
        if transient_process_failure:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INCONCLUSIVE,
                checked,
                (LEAN_TRANSIENT_PROCESS_FAILURE_REASON,),
            )
        if observation.result == "pass":
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                checked,
                ("lean-goal-exact-pass",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INCONCLUSIVE,
            checked,
            (f"lean-goal-{observation.result.replace('_', '-')}",),
        )


_LEAN_SANDBOX_POLICY_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "archive_max_bytes": LEAN_ARCHIVE_MAX_BYTES,
            "execution_profile": _EXECUTION_PROFILE,
            "environment": _SEALED_LEAN_ENVIRONMENT,
            "local_executor_authority_digest": LocalExecutor.authority_digest(),
            "network": "disabled",
            "profile": "proofgraph.spiders.research.lean-tool-policy/2",
            "stderr_max_bytes": LEAN_TOOL_MAX_STREAM_BYTES,
            "stdout_max_bytes": LEAN_TOOL_MAX_STREAM_BYTES,
            "system_read_paths": tuple(
                str(path) for path in _BoundedLeanExecutor.sealed_system_paths()
            ),
        }
    )
)


def build_lean_check_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    goal: LeanGoal,
    max_wall_time_ms: int = 120_000,
    max_peak_memory_bytes: int = 8 * 1024 * 1024 * 1024,
) -> ProposedResearchAction:
    """Build one exact sandboxed-tool action for an already retained goal."""

    if type(goal) is not LeanGoal:
        _fail("Lean action goal has wrong type")
    goal.__post_init__()
    validate_digest(frontier_digest)
    if goal.base_project_payload_digest == goal.source_payload_digest:
        _fail("Lean goal base and source archive identities must differ")
    if resolved_lean_toolchain_digest(goal.command) != goal.toolchain_digest:
        _fail("Lean goal toolchain differs from its resolved executable")
    goal_blob = ResearchOutputBlob.capture(
        LEAN_GOAL_MEDIA_TYPE,
        goal.to_bytes(),
    )
    envelope = ResearchNodeEnvelope(
        node_id=f"spider-lean-check-{goal.payload_digest[7:19]}",
        frontier_digest=frontier_digest,
        target_digest=goal.payload_digest,
        context_digests=tuple(
            sorted(
                (
                    goal.base_project_payload_digest,
                    goal.source_payload_digest,
                )
            )
        ),
        instruction=(
            "Materialize the exact base project and candidate-source archives, "
            "run only LeanGoal.command in the disabled-network sandbox, and "
            "return the canonical observation followed by bounded raw streams."
        ),
        budget=ResearchResourceBudget(
            max_output_blobs=3,
            max_output_blob_bytes=MAX_OUTPUT_BLOB_BYTES,
            max_total_output_bytes=3 * MAX_OUTPUT_BLOB_BYTES,
            max_wall_time_ms=max_wall_time_ms,
            max_peak_memory_bytes=max_peak_memory_bytes,
            max_tool_calls=1,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            _LEAN_SANDBOX_POLICY_DIGEST,
            (LEAN_TOOL_ID,),
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=LEAN_CHECK_ACTION_KIND,
        strategy_id="deterministic-lean-check-v1",
        worker_identity_digest=deterministic_lean_worker_identity(),
        checker_capability=LEAN_CHECKER_CAPABILITY,
        checker_identity_digest=deterministic_lean_checker_identity(),
    ).with_digest()
    return ProposedResearchAction(binding, envelope, (goal_blob,))


class DeterministicLeanAttemptExecutor:
    """Adapt the exact Lean worker/checker pair to the campaign runner."""

    interface_version = "proofgraph.spiders.research.lean-attempt-executor/1"
    __slots__ = (
        "_checker",
        "_monotonic_ns",
        "_peak_memory_bytes",
        "_worker",
        "store",
    )

    def __init__(
        self,
        store: ContentAddressedStore,
        *,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
        peak_memory_bytes: Callable[[], int] = process_peak_memory_bytes,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("Lean attempt executor requires a content-addressed store")
        if not callable(monotonic_ns) or not callable(peak_memory_bytes):
            _fail("Lean attempt telemetry providers must be callable")
        self.store = store
        self._worker = DeterministicLeanWorker(store)
        self._checker = DeterministicLeanChecker()
        self._monotonic_ns = monotonic_ns
        self._peak_memory_bytes = peak_memory_bytes

    def _require_exact_action(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> None:
        if type(self._worker) is not DeterministicLeanWorker or type(
            self._checker
        ) is not DeterministicLeanChecker:
            _fail("Lean attempt worker or checker implementation was substituted")
        if type(action) is not ProposedResearchAction:
            _fail("Lean attempt action has wrong type")
        action.__post_init__()
        if type(resolved_inputs) is not dict:
            _fail("Lean attempt resolved inputs must be an exact dictionary")
        goal, _base_archive, _source_entries = _exact_inputs(
            action.envelope,
            resolved_inputs,
        )
        expected = build_lean_check_action(
            adapter_id=action.binding.adapter_id,
            frontier_digest=action.envelope.frontier_digest,
            goal=goal,
            max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
            max_peak_memory_bytes=(
                action.envelope.budget.max_peak_memory_bytes
            ),
        )
        if (
            action.binding != expected.binding
            or action.envelope != expected.envelope
            or action.new_input_blobs not in ((), expected.new_input_blobs)
        ):
            _fail("Lean attempt action differs from its exact boundary binding")
        for digest_value, payload in resolved_inputs.items():
            try:
                retained = self.store.get(digest_value)
            except Exception as exc:
                raise SpiderLeanBoundaryError(
                    "Lean attempt input is absent from its configured store"
                ) from exc
            if retained != payload:
                _fail("Lean attempt store bytes differ from resolved inputs")

    def _telemetry(
        self,
        action: ProposedResearchAction,
        *,
        started_ns: int,
        outcome: str,
        submission_digest: str | None,
        diagnostic: str,
    ) -> ResearchNodeTelemetry:
        measurement_diagnostic = ""
        try:
            ended_ns = self._monotonic_ns()
            peak = self._peak_memory_bytes()
            if type(ended_ns) is not int or type(peak) is not int or peak < 0:
                raise ValueError("telemetry provider returned an invalid value")
            wall_time_ms = (max(0, ended_ns - started_ns) + 999_999) // 1_000_000
            budget = action.envelope.budget
            measured = (
                wall_time_ms <= budget.max_wall_time_ms
                and peak <= budget.max_peak_memory_bytes
                and 1 <= budget.max_tool_calls
            )
        except Exception as exc:
            measured = False
            wall_time_ms = 0
            peak = 0
            measurement_diagnostic = f"telemetry-unavailable:{type(exc).__name__}"
        if measured:
            measurement_state = "measured"
            counters: tuple[int | None, int | None, int | None, int | None] = (
                wall_time_ms,
                peak,
                1,
                0,
            )
        else:
            measurement_state = "unmeasured_external_import"
            counters = (None, None, None, None)
            if not measurement_diagnostic:
                measurement_diagnostic = "telemetry-outside-node-budget"
        combined_diagnostic = diagnostic
        if measurement_diagnostic:
            combined_diagnostic = ";".join(
                item
                for item in (diagnostic, measurement_diagnostic)
                if item
            )
        wall, peak_value, tools, network = counters
        return ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            outcome,
            submission_digest,
            combined_diagnostic,
            measurement_state,
            wall,
            peak_value,
            tools,
            network,
        )

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        """Execute and check one exact Lean action without leaking exceptions."""

        self._require_exact_action(action, resolved_inputs)
        started_ns = self._monotonic_ns()
        if type(started_ns) is not int:
            _fail("Lean attempt monotonic clock returned a non-integer")
        try:
            raw_outputs = self._worker(action.envelope)
            submission = wrap_worker_outputs(
                action.envelope,
                deterministic_lean_worker_identity(),
                raw_outputs,
            )
        except Exception as exc:
            telemetry = self._telemetry(
                action,
                started_ns=started_ns,
                outcome="failed",
                submission_digest=None,
                diagnostic=f"lean-worker-failed:{type(exc).__name__}",
            )
            return CheckedResearchAttempt(action, None, telemetry, None)
        try:
            raw_check = self._checker.check(
                action.envelope,
                submission,
                resolved_inputs,
            )
            check_result = bind_check_outcome(action, submission, raw_check)
            diagnostic = ""
        except Exception as exc:
            check_result = None
            diagnostic = f"lean-checker-failed:{type(exc).__name__}"
        telemetry = self._telemetry(
            action,
            started_ns=started_ns,
            outcome="submitted",
            submission_digest=submission.payload_digest,
            diagnostic=diagnostic,
        )
        return CheckedResearchAttempt(
            action,
            submission,
            telemetry,
            check_result,
        )


__all__ = [
    "LEAN_ARCHIVE_MAX_BYTES",
    "LEAN_ARCHIVE_MAX_FILES",
    "LEAN_ARCHIVE_MAX_FILE_BYTES",
    "LEAN_ARCHIVE_MAX_PATH_BYTES",
    "LEAN_ARCHIVE_MAX_TOTAL_BYTES",
    "LEAN_CHECK_ACTION_KIND",
    "LEAN_CHECKER_CAPABILITY",
    "LEAN_EXACT_TYPE_AUDIT_MARKER",
    "LEAN_TRANSIENT_PROCESS_FAILURE_REASON",
    "LEAN_TRANSIENT_THREAD_FAILURE_STDERR",
    "LEAN_PROJECT_ARCHIVE_MEDIA_TYPE",
    "LEAN_SOURCE_ARCHIVE_MEDIA_TYPE",
    "LEAN_SOURCE_ROOT",
    "LEAN_STDERR_MEDIA_TYPE",
    "LEAN_STDOUT_MEDIA_TYPE",
    "LEAN_TOOL_ID",
    "LEAN_TOOL_MAX_STREAM_BYTES",
    "PINNED_LEAN_PRODUCTION_COMMAND",
    "PINNED_LEAN_NUM_THREADS",
    "PINNED_LEAN_TOOLCHAIN",
    "PINNED_LEAN_TOOLCHAIN_FILE_BYTES",
    "DeterministicLeanAttemptExecutor",
    "DeterministicLeanChecker",
    "DeterministicLeanWorker",
    "SpiderLeanBoundaryError",
    "build_deterministic_lean_audit_source",
    "build_lean_check_action",
    "build_lean_project_archive",
    "build_lean_source_archive",
    "deterministic_lean_checker_identity",
    "deterministic_lean_worker_identity",
    "extract_lean_project_archive",
    "is_exact_transient_lean_submission",
    "is_transient_lean_process_failure",
    "resolved_lean_toolchain_digest",
]
