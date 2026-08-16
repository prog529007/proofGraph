#!/usr/bin/env python3
"""Offline CaDiCaL 3.0.1 source/build conformance probe.

This is an authority-inert incubator tool.  It verifies a complete
materialized Git tree, copies only that tree into a fresh build directory,
checks a pinned host-toolchain input manifest, and executes a fixed no-shell
object build.  Its JSON output is local reproduction metadata, not an
executor receipt, solver receipt, validator receipt, or mathematical
evidence.

The source import deliberately does not require ``.git``.  Git's SHA-1 blob
and tree object algorithm is recomputed directly from regular-file bytes,
executable bits, symlink targets, paths, and directory structure.  The exact
upstream commit remains a reviewed locator; the exact materialized input is
the pinned tree object.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence


PACK = Path(__file__).resolve().parent
BUILD_LOCK_PATH = PACK / "BUILD_CONFORMANCE_LOCK.json"
HEADER_LOCK_PATH = PACK / "TOOLCHAIN_HEADERS_LOCK.json"

AUTHORITY = "none-local-build-conformance-only"
SOURCE_IMPORT_PROFILE = "materialized-git-tree-sha1-v1"
BUILD_PROFILE = "cadical-fixed-object-build-v1"
REPORT_TYPE = "proofgraph.cadical-local-build-conformance/1"

MAX_SOURCE_FILES = 2_048
MAX_SOURCE_DIRECTORIES = 256
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_SOURCE_FILE_BYTES = 16 * 1024 * 1024
MAX_SOURCE_DEPTH = 32
MAX_SYMLINK_BYTES = 4_096
MAX_TOOLCHAIN_INPUTS = 2_048
MAX_SELF_REPORT_BYTES = 4_096


class ConformanceError(RuntimeError):
    """Fail-closed source, lock, toolchain, build, or output rejection."""


@dataclass(frozen=True, slots=True)
class SourceTreeFacts:
    profile: str
    git_tree_sha1: str
    snapshot_sha256: str
    file_count: int
    directory_count: int
    payload_byte_count: int
    regular_file_count: int
    executable_file_count: int
    symlink_count: int
    git_metadata_ignored: bool
    license_sha256: str


@dataclass(slots=True)
class _TreeCounters:
    files: int = 0
    directories: int = 0
    payload_bytes: int = 0
    regular_files: int = 0
    executable_files: int = 0
    symlinks: int = 0


@dataclass(frozen=True, slots=True)
class _TreeEntry:
    name: bytes
    is_directory: bool
    mode: bytes
    object_id: bytes


def _sha1() -> Any:
    # ``usedforsecurity=False`` keeps the Git compatibility operation usable
    # on FIPS-configured Python builds.  This is an identity algorithm, not a
    # collision-resistance claim for newly selected sources.
    try:
        return hashlib.sha1(usedforsecurity=False)
    except TypeError:  # pragma: no cover - compatibility with older Python
        return hashlib.sha1()


def _sha256_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path, *, maximum: int | None = None) -> tuple[str, int]:
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except (OSError, TypeError, ValueError) as exc:
        raise ConformanceError("cannot open a locked regular file") from exc
    digest = hashlib.sha256()
    total = 0
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ConformanceError("locked input is not a regular file")
        if maximum is not None and before.st_size > maximum:
            raise ConformanceError("locked input exceeds its byte cap")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if maximum is not None and total > maximum:
                raise ConformanceError("locked input grew beyond its byte cap")
            digest.update(chunk)
        after = os.fstat(descriptor)
        identity_before = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        identity_after = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if identity_before != identity_after or total != before.st_size:
            raise ConformanceError("locked input changed while hashing")
    finally:
        os.close(descriptor)
    return "sha256:" + digest.hexdigest(), total


def _read_regular_bytes(
    path: Path, *, maximum: int
) -> tuple[bytes, str, int]:
    """Read and hash one bounded, stable regular-file descriptor snapshot."""

    if type(maximum) is not int or maximum < 1:
        raise ConformanceError("regular-file byte cap must be a positive integer")
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except (OSError, TypeError, ValueError) as exc:
        raise ConformanceError("cannot open a bounded regular file") from exc
    digest = hashlib.sha256()
    payload = bytearray()
    total = 0
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ConformanceError("bounded input is not a regular file")
        if before.st_size > maximum:
            raise ConformanceError("bounded input exceeds its byte cap")
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum - total + 1))
            if not chunk:
                break
            if total > maximum - len(chunk):
                raise ConformanceError("bounded input grew beyond its byte cap")
            total += len(chunk)
            digest.update(chunk)
            payload.extend(chunk)
        after = os.fstat(descriptor)
        identity_before = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        identity_after = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if identity_before != identity_after or total != before.st_size:
            raise ConformanceError("bounded input changed while reading")
    except OSError as exc:
        raise ConformanceError("cannot read a bounded regular file") from exc
    finally:
        try:
            os.close(descriptor)
        except OSError as exc:
            raise ConformanceError("cannot close a bounded regular file") from exc
    frozen = bytes(payload)
    return frozen, "sha256:" + digest.hexdigest(), total


def _canonical_json_bytes(value: Mapping[str, Any]) -> bytes:
    try:
        return (
            json.dumps(
                value,
                ensure_ascii=True,
                allow_nan=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
            + b"\n"
        )
    except (TypeError, ValueError) as exc:
        raise ConformanceError("value is not canonical-JSON encodable") from exc


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConformanceError("JSON lock contains a duplicate key")
        result[key] = value
    return result


def _load_json_with_identity(
    path: Path, *, maximum: int = 2 * 1024 * 1024
) -> tuple[dict[str, Any], str, int]:
    payload, digest, size = _read_regular_bytes(path, maximum=maximum)
    if size == 0:
        raise ConformanceError("JSON lock is empty")
    try:
        value = json.loads(
            payload,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=lambda _token: (_ for _ in ()).throw(
                ConformanceError("JSON lock contains a non-finite number")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConformanceError("JSON lock is malformed") from exc
    if type(value) is not dict:
        raise ConformanceError("JSON lock root must be an object")
    return value, digest, size


def _load_json(path: Path, *, maximum: int = 2 * 1024 * 1024) -> dict[str, Any]:
    value, _digest, _size = _load_json_with_identity(path, maximum=maximum)
    return value


def _require_keys(value: Mapping[str, Any], expected: set[str], *, label: str) -> None:
    if set(value) != expected:
        raise ConformanceError(f"{label} has unsupported fields")


def _require_string(value: object, *, label: str) -> str:
    if type(value) is not str or not value or "\x00" in value:
        raise ConformanceError(f"{label} must be a nonempty string")
    return value


def _require_int(value: object, *, label: str, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ConformanceError(f"{label} must be an integer >= {minimum}")
    return value


def _require_bool(value: object, *, label: str) -> bool:
    if type(value) is not bool:
        raise ConformanceError(f"{label} must be a boolean")
    return value


def _require_digest(value: object, *, algorithm: str = "sha256") -> str:
    text = _require_string(value, label=f"{algorithm} digest")
    length = 64 if algorithm == "sha256" else 40
    prefix = algorithm + ":"
    tail = text.removeprefix(prefix)
    if (
        not text.startswith(prefix)
        or len(tail) != length
        or any(character not in "0123456789abcdef" for character in tail)
    ):
        raise ConformanceError(f"digest is not canonical {algorithm}")
    return text


def _validate_build_lock(lock: dict[str, Any]) -> dict[str, Any]:
    _require_keys(
        lock,
        {
            "authority",
            "build",
            "local_report",
            "output",
            "schema_version",
            "source_import",
            "toolchain",
        },
        label="build conformance lock",
    )
    if _require_int(lock["schema_version"], label="schema_version") != 1:
        raise ConformanceError("unsupported build conformance schema")
    if lock["authority"] != AUTHORITY:
        raise ConformanceError("build conformance lock grants authority")
    source = lock["source_import"]
    if type(source) is not dict:
        raise ConformanceError("source_import must be an object")
    _require_keys(
        source,
        {
            "commit",
            "expected_directory_count",
            "expected_executable_file_count",
            "expected_file_count",
            "expected_git_tree_sha1",
            "expected_payload_byte_count",
            "expected_regular_file_count",
            "expected_snapshot_sha256",
            "expected_symlink_count",
            "git_metadata_required",
            "license_path",
            "license_sha256",
            "profile",
            "repository",
            "tag",
        },
        label="source_import",
    )
    if source["profile"] != SOURCE_IMPORT_PROFILE:
        raise ConformanceError("unsupported source import profile")
    _require_digest(source["expected_git_tree_sha1"], algorithm="git-tree-sha1")
    _require_digest(source["expected_snapshot_sha256"])
    _require_digest(source["license_sha256"])
    for key in (
        "expected_directory_count",
        "expected_executable_file_count",
        "expected_file_count",
        "expected_payload_byte_count",
        "expected_regular_file_count",
        "expected_symlink_count",
    ):
        _require_int(source[key], label=f"source_import.{key}")
    if _require_bool(
        source["git_metadata_required"], label="git_metadata_required"
    ):
        raise ConformanceError("v1 materialized imports must not require ambient Git")
    if source["license_path"] != "LICENSE":
        raise ConformanceError("source license path must be exact LICENSE")

    build = lock["build"]
    if type(build) is not dict:
        raise ConformanceError("build must be an object")
    _require_keys(
        build,
        {
            "application_source",
            "c_source",
            "command_count",
            "command_plan_sha256",
            "compiler_flags",
            "environment",
            "include_flags",
            "library_cpp_count",
            "method",
            "stdout_stderr",
            "upstream_configure_argv",
            "upstream_make_argv",
        },
        label="build",
    )
    if build["method"] != BUILD_PROFILE:
        raise ConformanceError("unsupported build method")
    if build["stdout_stderr"] != "discard-to-devnull":
        raise ConformanceError("build output must use the bounded discard policy")
    _require_digest(build["command_plan_sha256"])
    _require_int(build["command_count"], label="build.command_count", minimum=1)
    _require_int(
        build["library_cpp_count"], label="build.library_cpp_count", minimum=1
    )
    for key in ("compiler_flags", "include_flags"):
        raw = build[key]
        if type(raw) is not list or not raw or any(type(item) is not str for item in raw):
            raise ConformanceError(f"build.{key} must be a nonempty string array")
    environment = build["environment"]
    if type(environment) is not dict or any(
        type(key) is not str or type(value) is not str
        for key, value in environment.items()
    ):
        raise ConformanceError("build.environment must be a string map")
    return lock


def _read_build_lock_with_identity(
    path: Path = BUILD_LOCK_PATH,
) -> tuple[dict[str, Any], str, int]:
    lock, digest, size = _load_json_with_identity(path)
    return _validate_build_lock(lock), digest, size


def _read_build_lock(path: Path = BUILD_LOCK_PATH) -> dict[str, Any]:
    lock, _digest, _size = _read_build_lock_with_identity(path)
    return lock


def _git_object_id(kind: bytes, payload: bytes) -> bytes:
    digest = _sha1()
    digest.update(kind)
    digest.update(b" ")
    digest.update(str(len(payload)).encode("ascii"))
    digest.update(b"\x00")
    digest.update(payload)
    return digest.digest()


def _git_blob_id_at(directory_fd: int, name: str, size: int) -> bytes:
    if size > MAX_SOURCE_FILE_BYTES:
        raise ConformanceError("source file exceeds the per-file byte cap")
    try:
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
    except OSError as exc:
        raise ConformanceError("cannot open source file without following links") from exc
    digest = _sha1()
    digest.update(b"blob ")
    digest.update(str(size).encode("ascii"))
    digest.update(b"\x00")
    total = 0
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size != size:
            raise ConformanceError("source file identity changed before hashing")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > size:
                raise ConformanceError("source file grew while hashing")
            digest.update(chunk)
        after = os.fstat(descriptor)
        identity_before = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        identity_after = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if total != size or identity_before != identity_after:
            raise ConformanceError("source file changed while hashing")
    finally:
        os.close(descriptor)
    return digest.digest()


def _git_name(raw: str) -> bytes:
    try:
        name = raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ConformanceError("source path is not UTF-8") from exc
    if (
        not name
        or name in (b".", b"..")
        or b"/" in name
        or b"\x00" in name
        or len(name) > 255
    ):
        raise ConformanceError("source path component is outside the import profile")
    return name


def _bounded_entries(directory_fd: int, *, context: str) -> list[os.DirEntry[str]]:
    entries: list[os.DirEntry[str]] = []
    try:
        with os.scandir(directory_fd) as iterator:
            for entry in iterator:
                if len(entries) >= MAX_SOURCE_FILES + MAX_SOURCE_DIRECTORIES + 1:
                    raise ConformanceError(f"{context} exceeds its entry cap")
                entries.append(entry)
    except ConformanceError:
        raise
    except OSError as exc:
        raise ConformanceError(f"cannot enumerate {context}") from exc
    entries.sort(key=lambda item: os.fsencode(item.name))
    return entries


def _scan_git_tree_fd(
    directory_fd: int,
    counters: _TreeCounters,
    *,
    depth: int,
    root: bool,
) -> bytes:
    if depth > MAX_SOURCE_DEPTH:
        raise ConformanceError("source tree exceeds its depth cap")
    entries: list[_TreeEntry] = []
    for entry in _bounded_entries(directory_fd, context="source directory"):
        if root and entry.name == ".git":
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ConformanceError("cannot inspect root .git metadata") from exc
            if not stat.S_ISDIR(metadata.st_mode):
                raise ConformanceError("root .git may only be an ignored directory")
            continue
        name = _git_name(entry.name)
        try:
            metadata = entry.stat(follow_symlinks=False)
        except OSError as exc:
            raise ConformanceError("cannot inspect source entry") from exc
        mode = metadata.st_mode
        if stat.S_ISDIR(mode):
            counters.directories += 1
            if counters.directories > MAX_SOURCE_DIRECTORIES:
                raise ConformanceError("source tree exceeds its directory cap")
            try:
                child_fd = os.open(
                    entry.name,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=directory_fd,
                )
            except OSError as exc:
                raise ConformanceError("source directory changed while scanning") from exc
            try:
                object_id = _scan_git_tree_fd(
                    child_fd, counters, depth=depth + 1, root=False
                )
            finally:
                os.close(child_fd)
            entries.append(_TreeEntry(name, True, b"40000", object_id))
            continue
        if stat.S_ISREG(mode):
            if mode & 0o7000:
                raise ConformanceError("source file has special permission bits")
            execute_bits = mode & 0o111
            if execute_bits not in (0, 0o111):
                raise ConformanceError("source executable bits are not canonical")
            counters.files += 1
            counters.regular_files += 1
            counters.payload_bytes += metadata.st_size
            if execute_bits:
                counters.executable_files += 1
            if counters.files > MAX_SOURCE_FILES:
                raise ConformanceError("source tree exceeds its file cap")
            if counters.payload_bytes > MAX_SOURCE_BYTES:
                raise ConformanceError("source tree exceeds its total byte cap")
            object_id = _git_blob_id_at(directory_fd, entry.name, metadata.st_size)
            entries.append(
                _TreeEntry(
                    name,
                    False,
                    b"100755" if execute_bits else b"100644",
                    object_id,
                )
            )
            continue
        if stat.S_ISLNK(mode):
            try:
                target = os.fsencode(os.readlink(entry.name, dir_fd=directory_fd))
            except OSError as exc:
                raise ConformanceError("cannot read source symlink") from exc
            if not target or b"\x00" in target or len(target) > MAX_SYMLINK_BYTES:
                raise ConformanceError("source symlink target is outside the profile")
            counters.files += 1
            counters.symlinks += 1
            counters.payload_bytes += len(target)
            if counters.files > MAX_SOURCE_FILES:
                raise ConformanceError("source tree exceeds its file cap")
            if counters.payload_bytes > MAX_SOURCE_BYTES:
                raise ConformanceError("source tree exceeds its total byte cap")
            entries.append(
                _TreeEntry(name, False, b"120000", _git_object_id(b"blob", target))
            )
            continue
        raise ConformanceError("source tree contains a special filesystem entry")

    # Git compares a directory as though its name has a trailing slash.
    entries.sort(key=lambda item: item.name + (b"/" if item.is_directory else b""))
    payload = bytearray()
    for item in entries:
        payload.extend(item.mode)
        payload.extend(b" ")
        payload.extend(item.name)
        payload.extend(b"\x00")
        payload.extend(item.object_id)
    return _git_object_id(b"tree", bytes(payload))


def _scan_git_tree(
    path: Path,
    counters: _TreeCounters,
    *,
    depth: int,
    root: bool,
) -> bytes:
    try:
        directory_fd = os.open(
            path, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
        )
    except OSError as exc:
        raise ConformanceError("cannot open source tree without following links") from exc
    try:
        return _scan_git_tree_fd(
            directory_fd, counters, depth=depth, root=root
        )
    finally:
        os.close(directory_fd)


def _sha256_regular_at(
    directory_fd: int, name: str, *, expected_size: int, maximum: int
) -> tuple[str, int]:
    if expected_size > maximum:
        raise ConformanceError("source file exceeds the per-file byte cap")
    try:
        descriptor = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
    except OSError as exc:
        raise ConformanceError("cannot open source snapshot file safely") from exc
    digest = hashlib.sha256()
    total = 0
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size:
            raise ConformanceError("source snapshot file identity changed")
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            if total > maximum - len(chunk):
                raise ConformanceError("source snapshot file exceeds its byte cap")
            total += len(chunk)
            digest.update(chunk)
        after = os.fstat(descriptor)
        before_key = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        after_key = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if total != expected_size or before_key != after_key:
            raise ConformanceError("source snapshot file changed while hashing")
    finally:
        os.close(descriptor)
    return "sha256:" + digest.hexdigest(), total


def _snapshot_sha256(root: Path) -> str:
    """Hash a normalized full-tree manifest with SHA-256.

    This independently strengthens the upstream Git SHA-1 tree locator.  Each
    directory, file mode/path/size/content digest, and symlink path/target is
    domain-separated and length-delimited.
    """

    digest = hashlib.sha256()
    digest.update(b"proofgraph-cadical-materialized-tree-sha256-v1\x00")

    def field(payload: bytes) -> None:
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)

    counters = _TreeCounters()

    def visit(
        directory_fd: int,
        prefix: bytes,
        *,
        root_level: bool,
        depth: int,
    ) -> None:
        if depth > MAX_SOURCE_DEPTH:
            raise ConformanceError("source snapshot exceeds its depth cap")
        for entry in _bounded_entries(
            directory_fd, context="source snapshot directory"
        ):
            if root_level and entry.name == ".git":
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise ConformanceError("cannot inspect snapshot .git metadata") from exc
                if not stat.S_ISDIR(metadata.st_mode):
                    raise ConformanceError("snapshot .git may only be an ignored directory")
                continue
            name = _git_name(entry.name)
            relative = name if not prefix else prefix + b"/" + name
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ConformanceError("cannot inspect source snapshot entry") from exc
            if stat.S_ISDIR(metadata.st_mode):
                counters.directories += 1
                if counters.directories > MAX_SOURCE_DIRECTORIES:
                    raise ConformanceError("source snapshot exceeds its directory cap")
                digest.update(b"D")
                field(relative)
                try:
                    child_fd = os.open(
                        entry.name,
                        os.O_RDONLY
                        | os.O_CLOEXEC
                        | os.O_DIRECTORY
                        | os.O_NOFOLLOW,
                        dir_fd=directory_fd,
                    )
                except OSError as exc:
                    raise ConformanceError(
                        "source snapshot directory changed while opening"
                    ) from exc
                try:
                    visit(
                        child_fd,
                        relative,
                        root_level=False,
                        depth=depth + 1,
                    )
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(metadata.st_mode):
                if metadata.st_mode & 0o7000:
                    raise ConformanceError("source snapshot has special permission bits")
                execute_bits = metadata.st_mode & 0o111
                if execute_bits not in (0, 0o111):
                    raise ConformanceError("source snapshot executable bits are not canonical")
                counters.files += 1
                counters.regular_files += 1
                counters.payload_bytes += metadata.st_size
                if execute_bits:
                    counters.executable_files += 1
                if counters.files > MAX_SOURCE_FILES:
                    raise ConformanceError("source snapshot exceeds its file cap")
                if metadata.st_size > MAX_SOURCE_FILE_BYTES:
                    raise ConformanceError("source snapshot file exceeds its byte cap")
                if counters.payload_bytes > MAX_SOURCE_BYTES:
                    raise ConformanceError("source snapshot exceeds its total byte cap")
                mode = b"100755" if execute_bits else b"100644"
                content_digest, size = _sha256_regular_at(
                    directory_fd,
                    entry.name,
                    expected_size=metadata.st_size,
                    maximum=MAX_SOURCE_FILE_BYTES,
                )
                digest.update(b"F")
                field(relative)
                field(mode)
                field(str(size).encode("ascii"))
                field(content_digest.encode("ascii"))
            elif stat.S_ISLNK(metadata.st_mode):
                try:
                    target = os.fsencode(os.readlink(entry.name, dir_fd=directory_fd))
                except OSError as exc:
                    raise ConformanceError("cannot read source snapshot symlink") from exc
                if not target or b"\x00" in target or len(target) > MAX_SYMLINK_BYTES:
                    raise ConformanceError("source snapshot symlink exceeds its cap")
                counters.files += 1
                counters.symlinks += 1
                counters.payload_bytes += len(target)
                if counters.files > MAX_SOURCE_FILES:
                    raise ConformanceError("source snapshot exceeds its file cap")
                if counters.payload_bytes > MAX_SOURCE_BYTES:
                    raise ConformanceError("source snapshot exceeds its total byte cap")
                digest.update(b"L")
                field(relative)
                field(target)
            else:
                raise ConformanceError("source snapshot contains a special entry")

    try:
        root_fd = os.open(
            root, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
        )
    except OSError as exc:
        raise ConformanceError("cannot open source snapshot root safely") from exc
    try:
        visit(root_fd, b"", root_level=True, depth=0)
    finally:
        os.close(root_fd)
    return "sha256:" + digest.hexdigest()


def inspect_source_tree(
    source_root: Path | str,
    *,
    build_lock_path: Path = BUILD_LOCK_PATH,
    _build_lock: dict[str, Any] | None = None,
) -> SourceTreeFacts:
    """Verify and describe one complete, pristine materialized source tree."""

    lock = _read_build_lock(build_lock_path) if _build_lock is None else _build_lock
    expected = lock["source_import"]
    raw_root = Path(source_root)
    try:
        root_metadata = raw_root.lstat()
    except OSError as exc:
        raise ConformanceError("source root does not exist") from exc
    if not stat.S_ISDIR(root_metadata.st_mode) or stat.S_ISLNK(root_metadata.st_mode):
        raise ConformanceError("source root must be a real directory")
    root = raw_root.resolve(strict=True)
    dot_git = root / ".git"
    git_metadata_ignored = dot_git.exists() and dot_git.is_dir() and not dot_git.is_symlink()
    counters = _TreeCounters()
    tree = "git-tree-sha1:" + _scan_git_tree(
        root, counters, depth=0, root=True
    ).hex()
    snapshot = _snapshot_sha256(root)
    license_digest, _license_size = _sha256_file(
        root / expected["license_path"], maximum=MAX_SOURCE_FILE_BYTES
    )
    facts = SourceTreeFacts(
        profile=SOURCE_IMPORT_PROFILE,
        git_tree_sha1=tree,
        snapshot_sha256=snapshot,
        file_count=counters.files,
        directory_count=counters.directories,
        payload_byte_count=counters.payload_bytes,
        regular_file_count=counters.regular_files,
        executable_file_count=counters.executable_files,
        symlink_count=counters.symlinks,
        git_metadata_ignored=git_metadata_ignored,
        license_sha256=license_digest,
    )
    comparisons = {
        "git_tree_sha1": "expected_git_tree_sha1",
        "snapshot_sha256": "expected_snapshot_sha256",
        "file_count": "expected_file_count",
        "directory_count": "expected_directory_count",
        "payload_byte_count": "expected_payload_byte_count",
        "regular_file_count": "expected_regular_file_count",
        "executable_file_count": "expected_executable_file_count",
        "symlink_count": "expected_symlink_count",
        "license_sha256": "license_sha256",
    }
    for fact_name, expected_name in comparisons.items():
        if getattr(facts, fact_name) != expected[expected_name]:
            raise ConformanceError(f"source import mismatch: {fact_name}")
    return facts


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(view):
        try:
            count = os.write(descriptor, view[written:])
        except OSError as exc:
            raise ConformanceError("cannot write the bounded source copy") from exc
        if count < 1:
            raise ConformanceError("bounded source copy made no write progress")
        written += count


def _copy_regular_at(
    source_fd: int,
    destination_fd: int,
    name: str,
    metadata: os.stat_result,
    *,
    executable: bool,
) -> None:
    expected_size = metadata.st_size
    if expected_size > MAX_SOURCE_FILE_BYTES:
        raise ConformanceError("source copy file exceeds its byte cap")
    try:
        input_fd = os.open(
            name,
            os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=source_fd,
        )
    except OSError as exc:
        raise ConformanceError("cannot open source copy file safely") from exc
    output_fd: int | None = None
    try:
        before = os.fstat(input_fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size != expected_size
            or before.st_dev != metadata.st_dev
            or before.st_ino != metadata.st_ino
        ):
            raise ConformanceError("source copy file identity changed before opening")
        try:
            output_fd = os.open(
                name,
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | os.O_CLOEXEC
                | os.O_NOFOLLOW,
                0o600,
                dir_fd=destination_fd,
            )
        except OSError as exc:
            raise ConformanceError("cannot create bounded source copy file") from exc
        total = 0
        while True:
            maximum_read = min(1024 * 1024, expected_size - total + 1)
            try:
                chunk = os.read(input_fd, maximum_read)
            except OSError as exc:
                raise ConformanceError("cannot read bounded source copy file") from exc
            if not chunk:
                break
            if total > expected_size - len(chunk):
                raise ConformanceError("source copy file grew while reading")
            _write_all(output_fd, chunk)
            total += len(chunk)
        after = os.fstat(input_fd)
        before_key = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        after_key = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if total != expected_size or before_key != after_key:
            raise ConformanceError("source copy file changed while reading")
        try:
            os.fchmod(output_fd, 0o755 if executable else 0o644)
            copied = os.fstat(output_fd)
        except OSError as exc:
            raise ConformanceError("cannot finalize bounded source copy file") from exc
        if not stat.S_ISREG(copied.st_mode) or copied.st_size != total:
            raise ConformanceError("bounded source copy file has the wrong size")
    finally:
        if output_fd is not None:
            try:
                os.close(output_fd)
            except OSError:
                pass
        try:
            os.close(input_fd)
        except OSError:
            pass


def _copy_materialized_tree_fd(
    source_fd: int,
    destination_fd: int,
    counters: _TreeCounters,
    *,
    root: bool,
    depth: int,
) -> None:
    if depth > MAX_SOURCE_DEPTH:
        raise ConformanceError("source copy exceeds its depth cap")
    for entry in _bounded_entries(source_fd, context="source copy directory"):
        if root and entry.name == ".git":
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ConformanceError("cannot inspect source copy .git metadata") from exc
            if not stat.S_ISDIR(metadata.st_mode):
                raise ConformanceError("source copy .git may only be an ignored directory")
            continue
        _git_name(entry.name)
        try:
            metadata = entry.stat(follow_symlinks=False)
        except OSError as exc:
            raise ConformanceError("cannot inspect source entry during copy") from exc
        mode = metadata.st_mode
        if stat.S_ISDIR(mode):
            counters.directories += 1
            if counters.directories > MAX_SOURCE_DIRECTORIES:
                raise ConformanceError("source copy exceeds its directory cap")
            try:
                child_source_fd = os.open(
                    entry.name,
                    os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=source_fd,
                )
            except OSError as exc:
                raise ConformanceError("cannot open source copy directory safely") from exc
            child_destination_fd: int | None = None
            try:
                opened = os.fstat(child_source_fd)
                if (
                    not stat.S_ISDIR(opened.st_mode)
                    or opened.st_dev != metadata.st_dev
                    or opened.st_ino != metadata.st_ino
                ):
                    raise ConformanceError("source copy directory identity changed")
                try:
                    os.mkdir(entry.name, 0o755, dir_fd=destination_fd)
                    child_destination_fd = os.open(
                        entry.name,
                        os.O_RDONLY
                        | os.O_CLOEXEC
                        | os.O_DIRECTORY
                        | os.O_NOFOLLOW,
                        dir_fd=destination_fd,
                    )
                except OSError as exc:
                    raise ConformanceError("cannot create source copy directory") from exc
                _copy_materialized_tree_fd(
                    child_source_fd,
                    child_destination_fd,
                    counters,
                    root=False,
                    depth=depth + 1,
                )
            finally:
                if child_destination_fd is not None:
                    try:
                        os.close(child_destination_fd)
                    except OSError:
                        pass
                try:
                    os.close(child_source_fd)
                except OSError:
                    pass
            continue
        if stat.S_ISREG(mode):
            if mode & 0o7000:
                raise ConformanceError("source copy file has special permission bits")
            execute_bits = mode & 0o111
            if execute_bits not in (0, 0o111):
                raise ConformanceError("source copy executable bits are not canonical")
            if metadata.st_size > MAX_SOURCE_FILE_BYTES:
                raise ConformanceError("source copy file exceeds its byte cap")
            counters.files += 1
            counters.regular_files += 1
            if execute_bits:
                counters.executable_files += 1
            counters.payload_bytes += metadata.st_size
            if counters.files > MAX_SOURCE_FILES:
                raise ConformanceError("source copy exceeds its file cap")
            if counters.payload_bytes > MAX_SOURCE_BYTES:
                raise ConformanceError("source copy exceeds its total byte cap")
            _copy_regular_at(
                source_fd,
                destination_fd,
                entry.name,
                metadata,
                executable=bool(execute_bits),
            )
            continue
        if stat.S_ISLNK(mode):
            try:
                target = os.fsencode(os.readlink(entry.name, dir_fd=source_fd))
                after = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ConformanceError("cannot read source copy symlink") from exc
            before_key = (
                metadata.st_dev,
                metadata.st_ino,
                metadata.st_mode,
                metadata.st_size,
                metadata.st_mtime_ns,
                metadata.st_ctime_ns,
            )
            after_key = (
                after.st_dev,
                after.st_ino,
                after.st_mode,
                after.st_size,
                after.st_mtime_ns,
                after.st_ctime_ns,
            )
            if before_key != after_key or not stat.S_ISLNK(after.st_mode):
                raise ConformanceError("source copy symlink changed while reading")
            if not target or b"\x00" in target or len(target) > MAX_SYMLINK_BYTES:
                raise ConformanceError("source copy symlink exceeds its byte cap")
            counters.files += 1
            counters.symlinks += 1
            counters.payload_bytes += len(target)
            if counters.files > MAX_SOURCE_FILES:
                raise ConformanceError("source copy exceeds its file cap")
            if counters.payload_bytes > MAX_SOURCE_BYTES:
                raise ConformanceError("source copy exceeds its total byte cap")
            try:
                os.symlink(
                    target,
                    os.fsencode(entry.name),
                    dir_fd=destination_fd,
                )
            except OSError as exc:
                raise ConformanceError("cannot create source copy symlink") from exc
            continue
        raise ConformanceError("source changed to a special entry during copy")


def _copy_materialized_tree(source: Path, destination: Path, *, root: bool) -> None:
    try:
        source_fd = os.open(
            source, os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW
        )
    except OSError as exc:
        raise ConformanceError("cannot open source copy root safely") from exc
    destination_fd: int | None = None
    try:
        try:
            destination.mkdir(mode=0o755)
            destination_fd = os.open(
                destination,
                os.O_RDONLY | os.O_CLOEXEC | os.O_DIRECTORY | os.O_NOFOLLOW,
            )
        except OSError as exc:
            raise ConformanceError("cannot create source copy root") from exc
        counters = _TreeCounters()
        _copy_materialized_tree_fd(
            source_fd,
            destination_fd,
            counters,
            root=root,
            depth=0,
        )
    finally:
        if destination_fd is not None:
            try:
                os.close(destination_fd)
            except OSError:
                pass
        try:
            os.close(source_fd)
        except OSError:
            pass


def materialize_verified_source(
    source_root: Path | str,
    destination: Path | str,
    *,
    build_lock_path: Path = BUILD_LOCK_PATH,
    _build_lock: dict[str, Any] | None = None,
) -> SourceTreeFacts:
    """Copy exactly one verified tree, then independently verify the copy."""

    source = Path(source_root).resolve(strict=True)
    before = inspect_source_tree(
        source,
        build_lock_path=build_lock_path,
        _build_lock=_build_lock,
    )
    target = Path(destination)
    if target.exists() or target.is_symlink():
        raise ConformanceError("source materialization target must not exist")
    _copy_materialized_tree(source, target, root=True)
    after = inspect_source_tree(
        target,
        build_lock_path=build_lock_path,
        _build_lock=_build_lock,
    )
    if before != after and asdict(before) | {"git_metadata_ignored": False} != asdict(after):
        # The only intentional difference is omission of root .git metadata.
        comparable_before = asdict(before)
        comparable_after = asdict(after)
        comparable_before["git_metadata_ignored"] = False
        comparable_after["git_metadata_ignored"] = False
        if comparable_before != comparable_after:
            raise ConformanceError("materialized source differs from verified input")
    return after


def _verify_locked_file(
    record: Mapping[str, Any],
    *,
    label: str,
    environment: Mapping[str, str],
) -> None:
    _require_keys(
        record,
        {"path", "resolved_path", "sha256", "size", "version_first_line"},
        label=label,
    )
    path_text = _require_string(record["path"], label=f"{label}.path")
    resolved_text = _require_string(
        record["resolved_path"], label=f"{label}.resolved_path"
    )
    if not path_text.startswith("/") or not resolved_text.startswith("/"):
        raise ConformanceError("toolchain paths must be absolute")
    path = Path(path_text)
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise ConformanceError("toolchain input does not resolve") from exc
    if str(resolved) != resolved_text:
        raise ConformanceError("toolchain resolved path changed")
    expected_size = _require_int(record["size"], label=f"{label}.size")
    expected_digest = _require_digest(record["sha256"])
    digest, size = _sha256_file(resolved)
    if digest != expected_digest or size != expected_size:
        raise ConformanceError("toolchain input identity changed")
    version = record["version_first_line"]
    if version is not None:
        expected_version = _require_string(version, label=f"{label}.version")
        actual = _bounded_process_output(
            [path_text, "--version"], environment=environment
        )
        try:
            first_line = actual.decode("utf-8").splitlines()[0]
        except (UnicodeDecodeError, IndexError) as exc:
            raise ConformanceError("tool version output is malformed") from exc
        if first_line != expected_version:
            raise ConformanceError("tool version output changed")


def _bounded_process_output(
    argv: Sequence[str],
    *,
    environment: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    allowed_exit_codes: tuple[int, ...] = (0,),
) -> bytes:
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        try:
            completed = subprocess.run(
                list(argv),
                cwd=cwd,
                env=None if environment is None else dict(environment),
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ConformanceError("bounded subprocess failed") from exc
        stdout.flush()
        stderr.flush()
        stdout_size = os.fstat(stdout.fileno()).st_size
        stderr_size = os.fstat(stderr.fileno()).st_size
        if stdout_size > MAX_SELF_REPORT_BYTES or stderr_size > MAX_SELF_REPORT_BYTES:
            raise ConformanceError("bounded subprocess output exceeds its cap")
        if completed.returncode not in allowed_exit_codes:
            raise ConformanceError("bounded subprocess returned an unexpected exit")
        stdout.seek(0)
        stderr.seek(0)
        output = stdout.read()
        error = stderr.read()
    if error:
        raise ConformanceError("bounded subprocess wrote to stderr")
    return output


def verify_toolchain(
    *,
    build_lock_path: Path = BUILD_LOCK_PATH,
    header_lock_path: Path = HEADER_LOCK_PATH,
    _build_lock: dict[str, Any] | None = None,
    _header_snapshot: tuple[dict[str, Any], str, int] | None = None,
) -> dict[str, Any]:
    """Verify every locked executable/runtime/link/header input byte."""

    build_lock = (
        _read_build_lock(build_lock_path) if _build_lock is None else _build_lock
    )
    toolchain = build_lock["toolchain"]
    if type(toolchain) is not dict:
        raise ConformanceError("toolchain must be an object")
    _require_keys(
        toolchain,
        {
            "component_count",
            "components",
            "headers_lock_path",
            "headers_lock_sha256",
            "host_architecture",
            "host_kernel_abi_bound",
            "runtime_closure_complete",
        },
        label="toolchain",
    )
    if toolchain["headers_lock_path"] != "sat_cadical/TOOLCHAIN_HEADERS_LOCK.json":
        raise ConformanceError("header lock path is not exact")
    expected_header_digest = _require_digest(toolchain["headers_lock_sha256"])
    headers, actual_header_digest, _header_size = (
        _load_json_with_identity(header_lock_path)
        if _header_snapshot is None
        else _header_snapshot
    )
    if actual_header_digest != expected_header_digest:
        raise ConformanceError("header lock identity changed")
    components = toolchain["components"]
    if type(components) is not list or len(components) > MAX_TOOLCHAIN_INPUTS:
        raise ConformanceError("toolchain components must be a bounded array")
    if len(components) != _require_int(
        toolchain["component_count"], label="toolchain.component_count"
    ):
        raise ConformanceError("toolchain component count changed")
    build_environment = build_lock["build"]["environment"]
    for index, component in enumerate(components):
        if type(component) is not dict:
            raise ConformanceError("toolchain component must be an object")
        _verify_locked_file(
            component,
            label=f"toolchain.components[{index}]",
            environment=build_environment,
        )
    if _require_bool(
        toolchain["runtime_closure_complete"], label="runtime_closure_complete"
    ) is not True:
        raise ConformanceError("toolchain runtime closure is not locked complete")
    if _require_bool(
        toolchain["host_kernel_abi_bound"], label="host_kernel_abi_bound"
    ) is not False:
        raise ConformanceError("v1 must disclose its unbound host kernel ABI")
    if toolchain["host_architecture"] != "x86_64-linux-gnu":
        raise ConformanceError("unsupported host architecture lock")

    _require_keys(
        headers,
        {
            "authority",
            "generation_profile",
            "input_count",
            "inputs",
            "schema_version",
            "total_bytes",
        },
        label="toolchain header lock",
    )
    if (
        headers["authority"] != AUTHORITY
        or headers["generation_profile"]
        != "gcc-dependency-union-for-exact-cadical-tree-v1"
        or headers["schema_version"] != 1
    ):
        raise ConformanceError("unsupported toolchain header lock")
    inputs = headers["inputs"]
    if type(inputs) is not list or len(inputs) > MAX_TOOLCHAIN_INPUTS:
        raise ConformanceError("header inputs must be a bounded array")
    if len(inputs) != _require_int(headers["input_count"], label="input_count"):
        raise ConformanceError("header input count changed")
    total = 0
    previous = ""
    for index, item in enumerate(inputs):
        if type(item) is not dict:
            raise ConformanceError("header input must be an object")
        _require_keys(item, {"path", "sha256", "size"}, label="header input")
        path_text = _require_string(item["path"], label="header path")
        if not path_text.startswith("/") or path_text <= previous:
            raise ConformanceError("header paths must be absolute, unique, and sorted")
        previous = path_text
        path = Path(path_text)
        if path.is_symlink():
            raise ConformanceError("header lock paths must already be resolved")
        digest, size = _sha256_file(path, maximum=MAX_SOURCE_FILE_BYTES)
        if digest != _require_digest(item["sha256"]):
            raise ConformanceError("header input digest changed")
        if size != _require_int(item["size"], label="header size"):
            raise ConformanceError("header input size changed")
        total += size
    if total != _require_int(headers["total_bytes"], label="header total bytes"):
        raise ConformanceError("header total byte count changed")
    return {
        "component_count": len(components),
        "header_input_count": len(inputs),
        "header_input_bytes": total,
        "headers_lock_sha256": actual_header_digest,
        "host_architecture": toolchain["host_architecture"],
        "host_kernel_abi_bound": False,
        "runtime_closure_complete": True,
    }


def _build_command_plan(source_root: Path, lock: Mapping[str, Any]) -> list[list[str]]:
    build = lock["build"]
    src = source_root / "src"
    cpp_names = sorted(path.name for path in src.glob("*.cpp") if path.is_file())
    application = _require_string(
        build["application_source"], label="application_source"
    )
    if application != "cadical.cpp" or "mobical.cpp" not in cpp_names:
        raise ConformanceError("unexpected CaDiCaL application source layout")
    if application not in cpp_names:
        raise ConformanceError("CaDiCaL application source is missing")
    library = [name for name in cpp_names if name not in ("cadical.cpp", "mobical.cpp")]
    if len(library) != build["library_cpp_count"]:
        raise ConformanceError("CaDiCaL library translation-unit count changed")
    c_names = sorted(path.name for path in src.glob("*.c") if path.is_file())
    c_source = _require_string(build["c_source"], label="c_source")
    if c_names != [c_source] or c_source != "kitten.c":
        raise ConformanceError("CaDiCaL C translation-unit layout changed")

    flags = list(build["compiler_flags"])
    includes = list(build["include_flags"])
    cxx = "/usr/bin/g++"
    cc = "/usr/bin/gcc"
    ar = "/usr/bin/ar"
    commands: list[list[str]] = [
        [cxx, *flags, *includes, "-c", "../src/cadical.cpp"]
    ]
    commands.extend(
        [cxx, *flags, *includes, "-c", f"../src/{name}"]
        for name in library
    )
    commands.append(
        [
            cc,
            *flags,
            *includes,
            "-x",
            "c",
            "-c",
            f"../src/{c_source}",
            "-o",
            "kitten.o",
        ]
    )
    objects = [name.removesuffix(".cpp") + ".o" for name in library]
    commands.append([ar, "rc", "libcadical.a", *objects, "kitten.o"])
    commands.append(
        [
            cxx,
            *flags,
            *includes,
            "-o",
            "cadical",
            "cadical.o",
            "-L.",
            "libcadical.a",
        ]
    )
    digest = _sha256_bytes(_canonical_json_bytes({"commands": commands}))
    if len(commands) != build["command_count"]:
        raise ConformanceError("build command count changed")
    if digest != build["command_plan_sha256"]:
        raise ConformanceError("build command plan identity changed")
    return commands


def _inspect_static_elf(payload: bytes) -> dict[str, Any]:
    if len(payload) < 64 or payload[:16] != bytes.fromhex(
        "7f454c46020101030000000000000000"
    ):
        raise ConformanceError("built solver is not the locked ELF64 GNU profile")
    try:
        (
            elf_type,
            machine,
            version,
            _entry,
            program_offset,
            _section_offset,
            flags,
            header_size,
            program_entry_size,
            program_count,
            _section_entry_size,
            _section_count,
            _section_name_index,
        ) = struct.unpack_from("<HHIQQQIHHHHHH", payload, 16)
    except struct.error as exc:
        raise ConformanceError("built ELF header is truncated") from exc
    if (
        elf_type != 2
        or machine != 62
        or version != 1
        or flags != 0
        or header_size != 64
        or program_entry_size != 56
        or program_count == 0
        or program_count > 128
    ):
        raise ConformanceError("built ELF header differs from the locked profile")
    end = program_offset + program_entry_size * program_count
    if program_offset < header_size or end > len(payload):
        raise ConformanceError("built ELF program headers are out of bounds")
    program_types: list[int] = []
    for index in range(program_count):
        offset = program_offset + index * program_entry_size
        program_type = struct.unpack_from("<I", payload, offset)[0]
        program_types.append(program_type)
    if 3 in program_types or 2 in program_types:
        raise ConformanceError("built solver has an interpreter or dynamic segment")
    return {
        "elf_class": "ELF64",
        "elf_data": "little-endian",
        "elf_machine": "x86-64",
        "elf_type": "EXEC",
        "has_dynamic_segment": False,
        "has_interpreter_segment": False,
        "program_header_count": program_count,
    }


def _safe_fresh_output(path: Path, source: Path) -> Path:
    absolute = Path(os.path.abspath(path))
    if absolute in (Path("/"), Path("/root"), Path("/tmp")):
        raise ConformanceError("refusing a broad build output path")
    if absolute.exists() or absolute.is_symlink():
        raise ConformanceError("build output path must not exist")
    try:
        parent = absolute.parent.resolve(strict=True)
    except OSError as exc:
        raise ConformanceError("build output parent does not exist") from exc
    candidate = parent / absolute.name
    if source == candidate or source in candidate.parents or candidate in source.parents:
        raise ConformanceError("build output must be disjoint from the source import")
    candidate.mkdir(mode=0o700)
    return candidate


def reproduce_local_build(
    source_root: Path | str,
    output_root: Path | str,
    *,
    build_lock_path: Path = BUILD_LOCK_PATH,
    header_lock_path: Path = HEADER_LOCK_PATH,
) -> dict[str, Any]:
    """Perform the locked local build and return authority-free exact facts."""

    lock, build_lock_digest, _build_lock_size = _read_build_lock_with_identity(
        build_lock_path
    )
    header_snapshot = _load_json_with_identity(header_lock_path)
    _headers, header_lock_digest, _header_lock_size = header_snapshot
    source = Path(source_root).resolve(strict=True)
    # Fail before creating output when source or host-toolchain identity drifts.
    inspect_source_tree(
        source,
        build_lock_path=build_lock_path,
        _build_lock=lock,
    )
    toolchain_facts = verify_toolchain(
        build_lock_path=build_lock_path,
        header_lock_path=header_lock_path,
        _build_lock=lock,
        _header_snapshot=header_snapshot,
    )
    output = _safe_fresh_output(Path(output_root), source)
    materialized = output / "source"
    source_facts = materialize_verified_source(
        source,
        materialized,
        build_lock_path=build_lock_path,
        _build_lock=lock,
    )
    build_directory = materialized / "build"
    build_directory.mkdir(mode=0o700)
    commands = _build_command_plan(materialized, lock)
    environment = dict(lock["build"]["environment"])
    for command in commands:
        try:
            completed = subprocess.run(
                command,
                cwd=build_directory,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=180,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ConformanceError("locked build command could not complete") from exc
        if completed.returncode != 0:
            raise ConformanceError("locked build command failed")

    binary = build_directory / "cadical"
    binary_payload, digest, size = _read_regular_bytes(
        binary, maximum=8 * 1024 * 1024
    )
    expected_output = lock["output"]
    if type(expected_output) is not dict:
        raise ConformanceError("output lock must be an object")
    _require_keys(
        expected_output,
        {
            "binary_sha256",
            "binary_size",
            "build_stdout",
            "static_elf_required",
            "version_stdout",
        },
        label="output",
    )
    if digest != _require_digest(expected_output["binary_sha256"]):
        raise ConformanceError("built solver digest differs from the lock")
    if size != _require_int(expected_output["binary_size"], label="binary_size"):
        raise ConformanceError("built solver size differs from the lock")
    if _require_bool(
        expected_output["static_elf_required"], label="static_elf_required"
    ) is not True:
        raise ConformanceError("output lock does not require a static ELF")
    elf = _inspect_static_elf(binary_payload)
    version_stdout = _bounded_process_output(
        [str(binary), "--version"], environment=environment, cwd=build_directory
    )
    build_stdout = _bounded_process_output(
        [str(binary), "--build"], environment=environment, cwd=build_directory
    )
    expected_version = _require_string(
        expected_output["version_stdout"], label="version_stdout"
    ).encode("ascii")
    expected_build = _require_string(
        expected_output["build_stdout"], label="build_stdout"
    ).encode("ascii")
    if version_stdout != expected_version or build_stdout != expected_build:
        raise ConformanceError("solver self-report differs from the lock")

    report = {
        "authority": AUTHORITY,
        "binary": {
            "elf": elf,
            "sha256": digest,
            "size": size,
        },
        "build": {
            "command_count": len(commands),
            "command_plan_sha256": lock["build"]["command_plan_sha256"],
            "environment_sha256": _sha256_bytes(
                _canonical_json_bytes({"environment": environment})
            ),
            "method": BUILD_PROFILE,
            "stderr_policy": "discard-to-devnull",
            "stdout_policy": "discard-to-devnull",
        },
        "build_lock_sha256": build_lock_digest,
        "execution_controls": {
            "executor_receipt_issued": False,
            "filesystem_isolation_enforced": False,
            "network_isolation_enforced": False,
            "process_limit_enforced": False,
            "receipt_eligible": False,
            "runner": "standalone-local-no-shell-driver-v1",
        },
        "report_type": REPORT_TYPE,
        "schema_version": 1,
        "self_report": {
            "build_stdout_sha256": _sha256_bytes(build_stdout),
            "version_stdout_sha256": _sha256_bytes(version_stdout),
        },
        "source": asdict(source_facts),
        "toolchain": toolchain_facts,
        "toolchain_headers_lock_sha256": header_lock_digest,
    }
    return report


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proofgraph-cadical-build-conformance",
        description="authority-inert offline CaDiCaL build conformance",
    )
    subparsers = parser.add_subparsers(dest="operation", required=True)
    verify = subparsers.add_parser("verify-source")
    verify.add_argument("source", type=Path)
    build = subparsers.add_parser("build")
    build.add_argument("source", type=Path)
    build.add_argument("output", type=Path)
    return parser


def main(arguments: list[str] | None = None) -> int:
    args = _parser().parse_args(arguments)
    try:
        if args.operation == "verify-source":
            facts = inspect_source_tree(args.source)
            result: dict[str, Any] = {
                "authority": AUTHORITY,
                "facts": asdict(facts),
                "report_type": "proofgraph.cadical-source-import-conformance/1",
                "schema_version": 1,
            }
        else:
            result = reproduce_local_build(args.source, args.output)
    except ConformanceError as exc:
        print(f"cadical build conformance rejected: {exc}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(_canonical_json_bytes(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
