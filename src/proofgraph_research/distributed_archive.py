"""Fail-closed archive and replay drill for the pinned single-host campaign.

The archive is an expanded, immutable-by-convention directory rather than a
backup service or a container format.  Its intentionally small source surface
is derived from a validated :class:`PinnedSingleVMLaunchManifest`: the
authority/control SQLite databases, optional SQLite observation sidecars, the
complete filesystem CAS, and the two explicitly public launch/topology
documents.  Secret roots, auth files, TLS private keys, worker spools, and
arbitrary run files are not parameters and are never traversed.

SQLite files are captured with SQLite's online backup API, not filesystem
copies.  Every backup is reopened read-only and checked with
``integrity_check`` and ``foreign_key_check``.  Published CAS objects are
copied byte-for-byte, checked against their path-derived content IDs, and
inventoried twice so a changing source fails closed.  Creation is published
only after an independent restore/reopen drill succeeds.

This is a bounded single-host POC gate.  It does not coordinate a pause across
multiple SQLite files, retain secrets, restart processes, provide retention,
encrypt media, upload off-host, or claim high availability.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
from typing import Any, ClassVar, Final, Mapping
import urllib.parse

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.storage import FilesystemContentAddressedStore

from .distributed_runtime import COORDINATOR_STATE_FILENAME
from .distributed_static import StaticDistributedTopology
from .single_vm_launch import PinnedSingleVMLaunchManifest


DISTRIBUTED_CAMPAIGN_ARCHIVE_PROFILE: Final[str] = (
    "proofgraph.research.single-host-campaign-archive/1"
)
ARCHIVE_MANIFEST_FILENAME: Final[str] = "archive-manifest.json"

MAX_ARCHIVE_MANIFEST_BYTES: Final[int] = 64 * 1024 * 1024
MAX_ARCHIVE_FILES: Final[int] = 200_000
MAX_ARCHIVE_TOTAL_BYTES: Final[int] = 512 * 1024**3
MAX_SQLITE_DATABASE_BYTES: Final[int] = 128 * 1024**3
MAX_PUBLIC_METADATA_BYTES: Final[int] = 2 * 1024 * 1024
SQLITE_BACKUP_TIMEOUT_SECONDS: Final[float] = 120.0
_COPY_CHUNK_BYTES: Final[int] = 1024 * 1024

_GIT_OBJECT_ID = re.compile(r"\A(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_SQLITE_ROLES: Final[frozenset[str]] = frozenset(
    {
        "authority-ledger",
        "broker-control",
        "coordinator-fence",
        "distributed-activity",
        "observation-index",
    }
)
_REQUIRED_SQLITE_ROLES: Final[frozenset[str]] = frozenset(
    {"authority-ledger", "broker-control"}
)
_PUBLIC_ROLES: Final[dict[str, str]] = {
    "public-launch-manifest": "public/launch-manifest.json",
    "public-topology": "public/topology.json",
}
_CAS_ROLE_PREFIXES: Final[dict[str, str]] = {
    "cas-ordinary": "cas/v1/objects/sha256/",
    "cas-quarantine": "cas/v1/quarantine/sha256/",
}
_FIXED_ARCHIVE_DIRECTORIES: Final[frozenset[str]] = frozenset(
    {
        "cas",
        "cas/v1",
        "cas/v1/objects",
        "cas/v1/objects/sha256",
        "cas/v1/quarantine",
        "cas/v1/quarantine/sha256",
        "public",
        "sqlite",
    }
)


class DistributedArchiveError(RuntimeError):
    """A campaign archive operation is unsafe or cannot complete."""


class DistributedArchiveIntegrityError(DistributedArchiveError):
    """Archive/source bytes, paths, or identities failed verification."""


class DistributedArchiveConflictError(DistributedArchiveError):
    """A destination or immutable archive identity already conflicts."""


def _fail(message: str) -> None:
    raise DistributedArchiveIntegrityError(message)


def _exact_dict(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        _fail(f"{label} has inexact fields")
    return value


def _canonical_digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise DistributedArchiveIntegrityError(
            f"{label} is not a canonical SHA-256 digest"
        ) from exc


def _bounded_size(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= MAX_ARCHIVE_TOTAL_BYTES:
        _fail(f"{label} is outside the archive byte bound")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class GitRepositoryIdentity:
    """The immutable commit and root-tree identities of the campaign build."""

    commit: str
    tree: str

    _FIELDS: ClassVar[frozenset[str]] = frozenset({"commit", "tree"})

    def __post_init__(self) -> None:
        if (
            type(self.commit) is not str
            or _GIT_OBJECT_ID.fullmatch(self.commit) is None
            or type(self.tree) is not str
            or _GIT_OBJECT_ID.fullmatch(self.tree) is None
            or len(self.commit) != len(self.tree)
        ):
            _fail("Git commit/tree identities are not canonical same-algorithm IDs")

    def to_dict(self) -> dict[str, str]:
        self.__post_init__()
        return {"commit": self.commit, "tree": self.tree}

    @classmethod
    def from_dict(cls, value: object) -> "GitRepositoryIdentity":
        raw = _exact_dict(value, cls._FIELDS, "Git repository identity")
        return cls(
            commit=raw["commit"],  # type: ignore[arg-type]
            tree=raw["tree"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignArchiveFile:
    """One exact regular file retained by the secret-free archive format."""

    path: str
    role: str
    sha256: str
    size: int

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"path", "role", "sha256", "size"}
    )

    def __post_init__(self) -> None:
        _archive_relative_path(self.path, "archive file path")
        _canonical_digest(self.sha256, "archive file digest")
        _bounded_size(self.size, "archive file size")
        _validate_role_path(self.role, self.path, self.sha256)

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "path": self.path,
            "role": self.role,
            "sha256": self.sha256,
            "size": self.size,
        }

    @classmethod
    def from_dict(cls, value: object) -> "CampaignArchiveFile":
        raw = _exact_dict(value, cls._FIELDS, "archive file")
        return cls(
            path=raw["path"],  # type: ignore[arg-type]
            role=raw["role"],  # type: ignore[arg-type]
            sha256=raw["sha256"],  # type: ignore[arg-type]
            size=raw["size"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignArchiveManifest:
    """Canonical secret-free inventory for one theorem-campaign snapshot."""

    campaign_digests: tuple[str, ...]
    git_identity: GitRepositoryIdentity
    files: tuple[CampaignArchiveFile, ...]
    schema_version: int = SCHEMA_VERSION
    profile: str = DISTRIBUTED_CAMPAIGN_ARCHIVE_PROFILE

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"campaign_digests", "files", "git_identity", "profile", "schema_version"}
    )

    def __post_init__(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version != SCHEMA_VERSION
            or self.profile != DISTRIBUTED_CAMPAIGN_ARCHIVE_PROFILE
        ):
            _fail("campaign archive schema/profile is unsupported")
        if (
            type(self.campaign_digests) is not tuple
            or not 1 <= len(self.campaign_digests) <= 256
        ):
            _fail("campaign archive campaign inventory is empty or unbounded")
        campaigns = tuple(
            _canonical_digest(item, "campaign identity")
            for item in self.campaign_digests
        )
        if campaigns != tuple(sorted(set(campaigns))):
            _fail("campaign archive identities must be sorted and unique")
        if type(self.git_identity) is not GitRepositoryIdentity:
            _fail("campaign archive Git identity has another type")
        self.git_identity.__post_init__()
        if (
            type(self.files) is not tuple
            or not 4 <= len(self.files) <= MAX_ARCHIVE_FILES
            or any(type(item) is not CampaignArchiveFile for item in self.files)
        ):
            _fail("campaign archive file inventory is malformed or unbounded")
        for item in self.files:
            item.__post_init__()
        paths = tuple(item.path for item in self.files)
        if paths != tuple(sorted(paths)) or len(paths) != len(set(paths)):
            _fail("campaign archive files must be path-sorted and unique")
        roles = tuple(item.role for item in self.files)
        for required in _PUBLIC_ROLES:
            if roles.count(required) != 1:
                _fail(f"campaign archive requires exactly one {required} file")
        sqlite_roles = frozenset(
            item.role.removeprefix("sqlite-")
            for item in self.files
            if item.role.startswith("sqlite-")
        )
        if not _REQUIRED_SQLITE_ROLES.issubset(sqlite_roles):
            _fail("campaign archive omits a required authority/control database")
        if len(sqlite_roles) != sum(
            item.role.startswith("sqlite-") for item in self.files
        ):
            _fail("campaign archive repeats a SQLite role")
        total = sum(item.size for item in self.files)
        if total > MAX_ARCHIVE_TOTAL_BYTES:
            _fail("campaign archive exceeds its total byte bound")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "campaign_digests": list(self.campaign_digests),
            "files": [item.to_dict() for item in self.files],
            "git_identity": self.git_identity.to_dict(),
            "profile": self.profile,
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if not 0 < len(payload) <= MAX_ARCHIVE_MANIFEST_BYTES:
            _fail("campaign archive manifest exceeds its byte bound")
        return payload

    @property
    def manifest_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CampaignArchiveManifest":
        if type(payload) is not bytes or not 0 < len(payload) <= MAX_ARCHIVE_MANIFEST_BYTES:
            _fail("campaign archive manifest is empty or unbounded")
        try:
            decoded = json.loads(payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise DistributedArchiveIntegrityError(
                "campaign archive manifest is not canonical JSON"
            ) from exc
        raw = _exact_dict(decoded, cls._FIELDS, "campaign archive manifest")
        if canonical_json_bytes(raw) != payload:
            _fail("campaign archive manifest is not canonically encoded")
        campaigns = raw["campaign_digests"]
        files = raw["files"]
        if type(campaigns) is not list or type(files) is not list:
            _fail("campaign archive arrays are malformed")
        result = cls(
            campaign_digests=tuple(campaigns),  # type: ignore[arg-type]
            git_identity=GitRepositoryIdentity.from_dict(raw["git_identity"]),
            files=tuple(CampaignArchiveFile.from_dict(item) for item in files),
            schema_version=raw["schema_version"],  # type: ignore[arg-type]
            profile=raw["profile"],  # type: ignore[arg-type]
        )
        if result.to_bytes() != payload:
            _fail("campaign archive manifest canonical bytes changed on reopen")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignArchiveReopenReport:
    """Evidence that one independently restored archive reopened successfully."""

    manifest_digest: str
    database_roles: tuple[str, ...]
    ordinary_content_ids: tuple[str, ...]
    quarantined_content_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        _canonical_digest(self.manifest_digest, "reopened manifest")
        if self.database_roles != tuple(sorted(set(self.database_roles))):
            _fail("reopened database roles are not sorted and unique")
        for values, label in (
            (self.ordinary_content_ids, "ordinary CAS reopen inventory"),
            (self.quarantined_content_ids, "quarantine CAS reopen inventory"),
        ):
            if values != tuple(sorted(set(values))):
                _fail(f"{label} is not sorted and unique")
            for value in values:
                _canonical_digest(value, label)


def _archive_relative_path(value: object, label: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        _fail(f"{label} is not a canonical relative POSIX path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or any(part in ("", ".", "..") for part in path.parts)
    ):
        _fail(f"{label} is not a canonical relative POSIX path")
    return value


def _validate_role_path(role: object, path: str, digest: str) -> None:
    if type(role) is not str:
        _fail("archive file role is malformed")
    if role.startswith("sqlite-"):
        database_role = role.removeprefix("sqlite-")
        if database_role not in _SQLITE_ROLES or path != f"sqlite/{database_role}.sqlite3":
            _fail("archive SQLite role/path is outside the fixed whitelist")
        return
    expected_public = _PUBLIC_ROLES.get(role)
    if expected_public is not None:
        if path != expected_public:
            _fail("archive public metadata role/path is invalid")
        return
    prefix = _CAS_ROLE_PREFIXES.get(role)
    if prefix is None or not path.startswith(prefix):
        _fail("archive file role/path is outside the fixed whitelist")
    suffix = path.removeprefix(prefix)
    parts = suffix.split("/")
    if (
        len(parts) != 2
        or re.fullmatch(r"[0-9a-f]{2}", parts[0]) is None
        or re.fullmatch(r"[0-9a-f]{62}", parts[1]) is None
        or digest != "sha256:" + parts[0] + parts[1]
    ):
        _fail("archive CAS path, role, and content digest disagree")


def _absolute_without_symlinks(value: str | os.PathLike[str], label: str) -> Path:
    path = Path(value)
    if ".." in path.parts:
        _fail(f"{label} contains a parent-directory escape")
    try:
        absolute = path if path.is_absolute() else Path.cwd() / path
        absolute = Path(os.path.abspath(absolute))
        metadata = absolute.lstat()
    except OSError as exc:
        raise DistributedArchiveIntegrityError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(metadata.st_mode):
        _fail(f"{label} must not be a symlink")
    _require_no_symlink_chain(absolute, label)
    return absolute


def _require_no_symlink_chain(path: Path, label: str) -> None:
    absolute = path if path.is_absolute() else Path.cwd() / path
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise DistributedArchiveIntegrityError(
                f"cannot inspect {label} path components"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode):
            _fail(f"{label} traverses a symlink")


def _existing_directory(value: str | os.PathLike[str], label: str) -> Path:
    path = _absolute_without_symlinks(value, label)
    if not stat.S_ISDIR(path.lstat().st_mode):
        _fail(f"{label} is not a directory")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise DistributedArchiveIntegrityError(f"{label} cannot be resolved") from exc
    if resolved != path:
        _fail(f"{label} is not a canonical non-symlink path")
    return path


def _new_root(value: str | os.PathLike[str], label: str) -> tuple[Path, Path]:
    candidate = Path(value)
    if ".." in candidate.parts:
        _fail(f"{label} contains a parent-directory escape")
    absolute = candidate if candidate.is_absolute() else Path.cwd() / candidate
    absolute = Path(os.path.abspath(absolute))
    if absolute == Path(absolute.anchor) or absolute.name in ("", ".", ".."):
        _fail(f"{label} is too broad")
    parent = _existing_directory(absolute.parent, f"{label} parent")
    target = parent / absolute.name
    try:
        target.lstat()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise DistributedArchiveIntegrityError(f"cannot inspect {label}") from exc
    else:
        raise DistributedArchiveConflictError(f"{label} already exists: {target}")
    return target, parent


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _source_path(run_root: Path, value: Path, label: str, *, required: bool) -> Path | None:
    if not value.is_absolute() or ".." in value.parts:
        _fail(f"{label} is not an absolute pinned run path")
    lexical = Path(os.path.abspath(value))
    if not _is_within(lexical, run_root):
        _fail(f"{label} escapes the pinned run root")
    try:
        metadata = lexical.lstat()
    except FileNotFoundError:
        if required:
            _fail(f"required {label} is missing")
        return None
    except OSError as exc:
        raise DistributedArchiveIntegrityError(f"cannot inspect {label}") from exc
    if stat.S_ISLNK(metadata.st_mode):
        _fail(f"{label} must not be a symlink")
    _require_no_symlink_chain(lexical, label)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        _fail(f"{label} is not a singly linked regular file")
    try:
        resolved = lexical.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise DistributedArchiveIntegrityError(f"cannot resolve {label}") from exc
    if not _is_within(resolved, run_root) or resolved != lexical:
        _fail(f"{label} escapes the pinned run root")
    return lexical


def _read_regular_bytes(path: Path, label: str, maximum: int) -> bytes:
    _require_no_symlink_chain(path, label)
    before = path.lstat()
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
    ):
        _fail(f"{label} is not a singly linked regular non-symlink file")
    if not 0 < before.st_size <= maximum:
        _fail(f"{label} is empty or exceeds its byte bound")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise DistributedArchiveIntegrityError(f"cannot open {label}") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            _fail(f"{label} changed identity while opening")
        chunks: list[bytes] = []
        observed = 0
        while True:
            chunk = os.read(descriptor, min(_COPY_CHUNK_BYTES, maximum + 1 - observed))
            if not chunk:
                break
            chunks.append(chunk)
            observed += len(chunk)
            if observed > maximum:
                _fail(f"{label} exceeds its byte bound")
        after = os.fstat(descriptor)
        if (
            (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            or after.st_nlink != 1
            or after.st_size != observed
        ):
            _fail(f"{label} changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _mkdirs_for_file(root: Path, relative: str) -> Path:
    _archive_relative_path(relative, "archive output path")
    destination = root.joinpath(*PurePosixPath(relative).parts)
    if not _is_within(destination, root):
        _fail("archive output path escapes its staging root")
    destination.parent.mkdir(parents=True, exist_ok=True)
    _require_no_symlink_chain(destination.parent, "archive staging directory")
    return destination


def _write_exact(root: Path, relative: str, payload: bytes) -> None:
    destination = _mkdirs_for_file(root, relative)
    try:
        with destination.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        raise DistributedArchiveIntegrityError(
            f"cannot write archive file {relative}"
        ) from exc


def _make_fixed_directories(root: Path) -> None:
    for relative in sorted(_FIXED_ARCHIVE_DIRECTORIES):
        path = root.joinpath(*PurePosixPath(relative).parts)
        if not _is_within(path, root):
            _fail("fixed archive directory escapes its staging root")
        path.mkdir(parents=True, exist_ok=True)
        _require_no_symlink_chain(path, "fixed archive directory")


def _metadata_record(
    root: Path,
    *,
    relative: str,
    role: str,
    payload: bytes,
) -> CampaignArchiveFile:
    destination = _mkdirs_for_file(root, relative)
    try:
        with destination.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        raise DistributedArchiveIntegrityError(
            f"cannot write archive metadata {relative}"
        ) from exc
    return CampaignArchiveFile(
        path=relative,
        role=role,
        sha256=sha256_digest(payload),
        size=len(payload),
    )


def _sqlite_uri(path: Path, *, immutable: bool) -> str:
    encoded = urllib.parse.quote(path.as_posix(), safe="/")
    suffix = "?mode=ro&immutable=1" if immutable else "?mode=ro"
    return "file:" + encoded + suffix


def _sqlite_integrity(path: Path, label: str) -> None:
    before = path.lstat()
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
    ):
        _fail(f"{label} is not a singly linked regular non-symlink SQLite file")
    try:
        connection = sqlite3.connect(
            _sqlite_uri(path, immutable=True),
            uri=True,
            isolation_level=None,
            timeout=30.0,
        )
    except sqlite3.Error as exc:
        raise DistributedArchiveIntegrityError(f"cannot reopen {label}") from exc
    try:
        connection.execute("PRAGMA query_only = ON")
        integrity_cursor = connection.execute("PRAGMA integrity_check")
        first_integrity_row = integrity_cursor.fetchone()
        second_integrity_row = integrity_cursor.fetchone()
        if first_integrity_row != ("ok",) or second_integrity_row is not None:
            _fail(f"{label} SQLite integrity check failed")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            _fail(f"{label} SQLite foreign-key check failed")
    except sqlite3.Error as exc:
        raise DistributedArchiveIntegrityError(
            f"{label} SQLite integrity check could not complete"
        ) from exc
    finally:
        connection.close()
    after = path.lstat()
    if (
        stat.S_ISLNK(after.st_mode)
        or after.st_nlink != 1
        or (after.st_dev, after.st_ino, after.st_size)
        != (before.st_dev, before.st_ino, before.st_size)
    ):
        _fail(f"{label} changed during its integrity check")


def _backup_sqlite(
    source: Path,
    destination_root: Path,
    database_role: str,
) -> CampaignArchiveFile:
    if database_role not in _SQLITE_ROLES:
        _fail("SQLite archive role is outside the fixed whitelist")
    before = source.lstat()
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
    ):
        _fail(
            f"source SQLite database {database_role} is not a singly linked regular file"
        )
    if not 0 < before.st_size <= MAX_SQLITE_DATABASE_BYTES:
        _fail(f"source SQLite database {database_role} is empty or unbounded")
    relative = f"sqlite/{database_role}.sqlite3"
    destination = _mkdirs_for_file(destination_root, relative)
    deadline = time.monotonic() + SQLITE_BACKUP_TIMEOUT_SECONDS

    def progress(_status: int, _remaining: int, _total: int) -> None:
        if time.monotonic() > deadline:
            raise DistributedArchiveIntegrityError(
                f"online SQLite backup timed out for {database_role}"
            )

    source_connection: sqlite3.Connection | None = None
    destination_connection: sqlite3.Connection | None = None
    try:
        source_connection = sqlite3.connect(
            _sqlite_uri(source, immutable=False),
            uri=True,
            isolation_level=None,
            timeout=30.0,
        )
        source_connection.execute("PRAGMA query_only = ON")
        destination_connection = sqlite3.connect(
            destination,
            isolation_level=None,
            timeout=30.0,
        )
        source_connection.backup(
            destination_connection,
            pages=1024,
            progress=progress,
            sleep=0.01,
        )
    except (OSError, sqlite3.Error) as exc:
        raise DistributedArchiveIntegrityError(
            f"online SQLite backup failed for {database_role}"
        ) from exc
    finally:
        if destination_connection is not None:
            destination_connection.close()
        if source_connection is not None:
            source_connection.close()
    after = source.lstat()
    if (
        stat.S_ISLNK(after.st_mode)
        or not stat.S_ISREG(after.st_mode)
        or after.st_nlink != 1
        or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
    ):
        _fail(f"source SQLite database {database_role} changed file identity")
    _sqlite_integrity(destination, f"archived {database_role}")
    try:
        size = destination.stat().st_size
        if not 0 < size <= MAX_SQLITE_DATABASE_BYTES:
            _fail(f"archived SQLite database {database_role} is empty or unbounded")
        digest = _hash_regular_file(destination, f"archived {database_role}")[0]
        with destination.open("rb") as stream:
            os.fsync(stream.fileno())
    except OSError as exc:
        raise DistributedArchiveIntegrityError(
            f"cannot finalize archived SQLite database {database_role}"
        ) from exc
    return CampaignArchiveFile(
        path=relative,
        role=f"sqlite-{database_role}",
        sha256=digest,
        size=size,
    )


def _hash_regular_file(path: Path, label: str) -> tuple[str, int]:
    _require_no_symlink_chain(path, label)
    before = path.lstat()
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
    ):
        _fail(f"{label} is not a singly linked regular non-symlink file")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise DistributedArchiveIntegrityError(f"cannot open {label}") from exc
    hasher = hashlib.sha256()
    observed = 0
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            _fail(f"{label} changed identity while opening")
        while True:
            chunk = os.read(descriptor, _COPY_CHUNK_BYTES)
            if not chunk:
                break
            observed += len(chunk)
            if observed > MAX_ARCHIVE_TOTAL_BYTES:
                _fail(f"{label} exceeds the archive byte bound")
            hasher.update(chunk)
        after = os.fstat(descriptor)
        if (
            after.st_size != observed
            or after.st_nlink != 1
            or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
        ):
            _fail(f"{label} changed while hashing")
    finally:
        os.close(descriptor)
    return "sha256:" + hasher.hexdigest(), observed


def _copy_hashed_regular(
    source: Path,
    destination: Path,
    label: str,
) -> tuple[str, int]:
    _require_no_symlink_chain(source, label)
    _require_no_symlink_chain(destination.parent, f"{label} destination")
    before = source.lstat()
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
    ):
        _fail(f"{label} is not a singly linked regular non-symlink file")
    source_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        source_flags |= os.O_NOFOLLOW
    try:
        source_descriptor = os.open(source, source_flags)
    except OSError as exc:
        raise DistributedArchiveIntegrityError(f"cannot open {label}") from exc
    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        destination_descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
    except OSError as exc:
        os.close(source_descriptor)
        raise DistributedArchiveIntegrityError(f"cannot create copy of {label}") from exc
    hasher = hashlib.sha256()
    observed = 0
    try:
        opened = os.fstat(source_descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            _fail(f"{label} changed identity while opening")
        while True:
            chunk = os.read(source_descriptor, _COPY_CHUNK_BYTES)
            if not chunk:
                break
            observed += len(chunk)
            if observed > MAX_ARCHIVE_TOTAL_BYTES:
                _fail(f"{label} exceeds the archive byte bound")
            hasher.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(destination_descriptor, view)
                if written <= 0:
                    _fail(f"short write while copying {label}")
                view = view[written:]
        source_after = os.fstat(source_descriptor)
        if (
            source_after.st_size != observed
            or source_after.st_nlink != 1
            or (source_after.st_dev, source_after.st_ino)
            != (before.st_dev, before.st_ino)
        ):
            _fail(f"{label} changed while copying")
        os.fsync(destination_descriptor)
    finally:
        os.close(destination_descriptor)
        os.close(source_descriptor)
    return "sha256:" + hasher.hexdigest(), observed


def _cas_inventory(cas_root: Path) -> tuple[tuple[str, str, Path], ...]:
    if not stat.S_ISDIR(cas_root.lstat().st_mode):
        _fail("authority CAS root is not a directory")
    _require_no_symlink_chain(cas_root, "authority CAS root")
    expected_names: Mapping[Path, frozenset[str]] = {
        cas_root: frozenset({"v1"}),
        cas_root / "v1": frozenset({"objects", "quarantine"}),
        cas_root / "v1" / "objects": frozenset({"sha256"}),
        cas_root / "v1" / "quarantine": frozenset({"sha256"}),
    }
    for directory, expected in expected_names.items():
        try:
            entries = tuple(os.scandir(directory))
        except OSError as exc:
            raise DistributedArchiveIntegrityError(
                "authority CAS layout is incomplete"
            ) from exc
        names = frozenset(entry.name for entry in entries)
        if names != expected:
            _fail("authority CAS layout contains an unexpected entry")
        for entry in entries:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                _fail("authority CAS layout contains a non-directory or symlink")

    found: list[tuple[str, str, Path]] = []
    namespaces = (
        ("cas-ordinary", cas_root / "v1" / "objects" / "sha256"),
        ("cas-quarantine", cas_root / "v1" / "quarantine" / "sha256"),
    )
    for role, namespace in namespaces:
        try:
            prefixes = tuple(sorted(os.scandir(namespace), key=lambda item: item.name))
        except OSError as exc:
            raise DistributedArchiveIntegrityError(
                "cannot inventory authority CAS namespace"
            ) from exc
        for prefix in prefixes:
            if (
                prefix.is_symlink()
                or not prefix.is_dir(follow_symlinks=False)
                or re.fullmatch(r"[0-9a-f]{2}", prefix.name) is None
            ):
                _fail("authority CAS contains an invalid digest-prefix entry")
            try:
                blobs = tuple(sorted(os.scandir(prefix.path), key=lambda item: item.name))
            except OSError as exc:
                raise DistributedArchiveIntegrityError(
                    "cannot inventory authority CAS prefix"
                ) from exc
            for blob in blobs:
                # FilesystemContentAddressedStore uses these only before its
                # atomic hard-link publication.  They are not addressable CAS
                # state and are deliberately excluded from the snapshot.
                if blob.name.startswith(".pending-"):
                    if blob.is_symlink() or not blob.is_file(follow_symlinks=False):
                        _fail("authority CAS has a malformed pending publication")
                    continue
                if (
                    blob.is_symlink()
                    or not blob.is_file(follow_symlinks=False)
                    or re.fullmatch(r"[0-9a-f]{62}", blob.name) is None
                ):
                    _fail("authority CAS contains an invalid blob entry")
                content_id = "sha256:" + prefix.name + blob.name
                found.append((role, content_id, Path(blob.path)))
                if len(found) > MAX_ARCHIVE_FILES:
                    _fail("authority CAS object inventory exceeds its bound")
    result = tuple(found)
    keys = tuple((role, content_id) for role, content_id, _path in result)
    if keys != tuple(sorted(set(keys))):
        _fail("authority CAS inventory is not sorted and unique")
    return result


def _snapshot_cas(cas_root: Path, destination_root: Path) -> tuple[CampaignArchiveFile, ...]:
    first = _cas_inventory(cas_root)
    records: list[CampaignArchiveFile] = []
    total = 0
    for role, content_id, source in first:
        hexadecimal = content_id.removeprefix("sha256:")
        namespace = "objects" if role == "cas-ordinary" else "quarantine"
        relative = f"cas/v1/{namespace}/sha256/{hexadecimal[:2]}/{hexadecimal[2:]}"
        destination = _mkdirs_for_file(destination_root, relative)
        digest, size = _copy_hashed_regular(source, destination, f"CAS object {content_id}")
        if digest != content_id:
            _fail(f"authority CAS bytes do not match content ID {content_id}")
        total += size
        if total > MAX_ARCHIVE_TOTAL_BYTES:
            _fail("authority CAS snapshot exceeds its total byte bound")
        records.append(
            CampaignArchiveFile(
                path=relative,
                role=role,
                sha256=digest,
                size=size,
            )
        )
    second = _cas_inventory(cas_root)
    if tuple((r, d) for r, d, _p in first) != tuple((r, d) for r, d, _p in second):
        _fail("authority CAS changed during its exact inventory/copy snapshot")
    return tuple(records)


def _walk_archive(root: Path) -> tuple[frozenset[str], frozenset[str]]:
    directories: set[str] = set()
    files: set[str] = set()

    def walk_error(error: OSError) -> None:
        raise DistributedArchiveIntegrityError(
            "cannot enumerate campaign archive"
        ) from error

    for current, directory_names, file_names in os.walk(
        root,
        followlinks=False,
        onerror=walk_error,
    ):
        current_path = Path(current)
        for name in tuple(directory_names):
            path = current_path / name
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                _fail("campaign archive contains a symlink or special directory entry")
            relative = path.relative_to(root).as_posix()
            _archive_relative_path(relative, "archive directory")
            directories.add(relative)
        for name in file_names:
            path = current_path / name
            metadata = path.lstat()
            if (
                stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
            ):
                _fail("campaign archive contains a symlink or special file entry")
            relative = path.relative_to(root).as_posix()
            _archive_relative_path(relative, "archive file")
            files.add(relative)
    return frozenset(directories), frozenset(files)


def _fsync_directory(directory: Path) -> None:
    metadata = directory.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        _fail("cannot fsync a symlink or non-directory archive path")
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(directory, flags)
    except OSError as exc:
        raise DistributedArchiveIntegrityError(
            "cannot open archive directory for durability sync"
        ) from exc
    try:
        os.fsync(descriptor)
    except OSError as exc:
        raise DistributedArchiveIntegrityError(
            "cannot durably sync archive directory"
        ) from exc
    finally:
        os.close(descriptor)


def _fsync_archive_directories(root: Path) -> None:
    observed: list[Path] = []

    def walk_error(error: OSError) -> None:
        raise DistributedArchiveIntegrityError(
            "cannot enumerate archive directories for durability sync"
        ) from error

    for current, _directories, _files in os.walk(
        root,
        topdown=False,
        followlinks=False,
        onerror=walk_error,
    ):
        observed.append(Path(current))
    for directory in observed:
        _fsync_directory(directory)


def _expected_directories(paths: frozenset[str]) -> frozenset[str]:
    result = set(_FIXED_ARCHIVE_DIRECTORIES)
    for value in paths:
        parent = PurePosixPath(value).parent
        while parent.as_posix() != ".":
            result.add(parent.as_posix())
            parent = parent.parent
    return frozenset(result)


def _load_public_metadata(
    launch_payload: bytes,
    topology_payload: bytes,
) -> tuple[PinnedSingleVMLaunchManifest, StaticDistributedTopology]:
    try:
        launch = PinnedSingleVMLaunchManifest.from_bytes(launch_payload)
        topology = StaticDistributedTopology.from_bytes(topology_payload)
    except (TypeError, ValueError, RuntimeError) as exc:
        raise DistributedArchiveIntegrityError(
            "archive launch/topology metadata is not canonical public metadata"
        ) from exc
    if (
        launch.topology_digest != topology.topology_digest
        or launch.campaign_digests != topology.campaign_digests
        or launch.coordinator_identity_digest
        != topology.coordinator.coordinator_identity_digest
    ):
        _fail("archive launch and topology identities are cross-wired")
    return launch, topology


def capture_git_identity(
    repository_root: str | os.PathLike[str],
) -> GitRepositoryIdentity:
    """Capture HEAD commit/tree from a clean, non-symlink Git checkout."""

    root = _existing_directory(repository_root, "Git repository root")

    def run(arguments: tuple[str, ...]) -> bytes:
        try:
            result = subprocess.run(
                ("git", "-C", root.as_posix(), *arguments),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise DistributedArchiveIntegrityError(
                "cannot inspect Git repository identity"
            ) from exc
        if result.returncode != 0 or len(result.stdout) > 1024 * 1024:
            _fail("Git repository identity command failed")
        return result.stdout

    status = run(("status", "--porcelain=v1", "--untracked-files=all"))
    if status:
        _fail("Git repository is dirty; commit or snapshot source before archiving")
    commit_raw = run(("rev-parse", "--verify", "HEAD^{commit}"))
    tree_raw = run(("rev-parse", "--verify", "HEAD^{tree}"))
    try:
        lines = (
            commit_raw.decode("ascii").strip(),
            tree_raw.decode("ascii").strip(),
        )
    except UnicodeError as exc:
        raise DistributedArchiveIntegrityError(
            "Git repository returned a non-ASCII identity"
        ) from exc
    if any("\n" in item or not item for item in lines):
        _fail("Git repository did not return exact commit/tree identities")
    return GitRepositoryIdentity(commit=lines[0], tree=lines[1])


def _source_inventory(
    run_root: Path,
    launch: PinnedSingleVMLaunchManifest,
) -> tuple[dict[str, Path], Path]:
    if Path(os.path.abspath(launch.paths.run_root)) != run_root:
        _fail("launch manifest belongs to another pinned run root")
    required: dict[str, tuple[Path, bool]] = {
        "authority-ledger": (launch.paths.authority_ledger_path, True),
        "broker-control": (launch.paths.broker_database_path, True),
        "observation-index": (launch.paths.observation_index_path, False),
        "distributed-activity": (launch.paths.distributed_activity_path, False),
        "coordinator-fence": (
            launch.paths.fence_root / COORDINATOR_STATE_FILENAME,
            False,
        ),
    }
    databases: dict[str, Path] = {}
    for role, (path, mandatory) in required.items():
        source = _source_path(run_root, path, f"{role} database", required=mandatory)
        if source is not None:
            databases[role] = source
    if len(set(databases.values())) != len(databases):
        _fail("pinned SQLite source roles alias one physical file")
    cas_root = Path(os.path.abspath(launch.paths.authority_store_root))
    if not _is_within(cas_root, run_root):
        _fail("authority CAS root escapes the pinned run root")
    cas_root = _existing_directory(cas_root, "authority CAS root")
    return databases, cas_root


def create_campaign_archive(
    run_root: str | os.PathLike[str],
    archive_root: str | os.PathLike[str],
    *,
    git_identity: GitRepositoryIdentity,
) -> CampaignArchiveManifest:
    """Create, verify, independently restore/reopen, then publish an archive.

    Callers should pause new campaign mutations before this gate if they need a
    cross-database application checkpoint.  Each individual SQLite backup is
    online and transactionally consistent, but SQLite cannot atomically
    snapshot several independent database files.
    """

    source_root = _existing_directory(run_root, "pinned run root")
    destination, parent = _new_root(archive_root, "campaign archive root")
    if _is_within(destination, source_root) or _is_within(source_root, destination):
        _fail("campaign archive root overlaps its live run root")
    if type(git_identity) is not GitRepositoryIdentity:
        raise TypeError("git_identity must be an exact GitRepositoryIdentity")
    git_identity.__post_init__()

    launch_path = _source_path(
        source_root,
        source_root / "launch-manifest.json",
        "public launch manifest",
        required=True,
    )
    topology_path = _source_path(
        source_root,
        source_root / "topology.json",
        "public topology",
        required=True,
    )
    if launch_path is None or topology_path is None:
        _fail("required public launch/topology metadata is missing")
    launch_payload = _read_regular_bytes(
        launch_path,
        "public launch manifest",
        MAX_PUBLIC_METADATA_BYTES,
    )
    topology_payload = _read_regular_bytes(
        topology_path,
        "public topology",
        MAX_PUBLIC_METADATA_BYTES,
    )
    launch, _topology = _load_public_metadata(launch_payload, topology_payload)
    databases, cas_root = _source_inventory(source_root, launch)

    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=parent))
    published = False
    try:
        _make_fixed_directories(staging)
        records: list[CampaignArchiveFile] = []
        for role in sorted(databases):
            records.append(_backup_sqlite(databases[role], staging, role))
        records.extend(_snapshot_cas(cas_root, staging))
        records.append(
            _metadata_record(
                staging,
                relative=_PUBLIC_ROLES["public-launch-manifest"],
                role="public-launch-manifest",
                payload=launch_payload,
            )
        )
        records.append(
            _metadata_record(
                staging,
                relative=_PUBLIC_ROLES["public-topology"],
                role="public-topology",
                payload=topology_payload,
            )
        )
        manifest = CampaignArchiveManifest(
            campaign_digests=launch.campaign_digests,
            git_identity=git_identity,
            files=tuple(sorted(records, key=lambda item: item.path)),
        )
        _write_exact(staging, ARCHIVE_MANIFEST_FILENAME, manifest.to_bytes())
        _fsync_archive_directories(staging)
        verified = verify_campaign_archive(
            staging,
            expected_manifest_digest=manifest.manifest_digest,
        )
        if verified != manifest:
            _fail("fresh campaign archive changed during verification")

        # Exercise the same public restore path into a disjoint temporary root
        # before publishing the archive as a successful gate result.
        drill_parent = Path(
            tempfile.mkdtemp(prefix=f".{destination.name}.drill-", dir=parent)
        )
        try:
            report = restore_campaign_archive(
                staging,
                drill_parent / "restored",
                expected_manifest_digest=manifest.manifest_digest,
            )
            if report.manifest_digest != manifest.manifest_digest:
                _fail("independent restore/reopen drill changed manifest identity")
        finally:
            _remove_owned_tree(drill_parent, parent)

        try:
            os.rename(staging, destination)
        except OSError as exc:
            raise DistributedArchiveConflictError(
                f"cannot publish campaign archive at {destination}"
            ) from exc
        published = True
        _fsync_directory(parent)
        final = verify_campaign_archive(
            destination,
            expected_manifest_digest=manifest.manifest_digest,
        )
        if final != manifest:
            _fail("published campaign archive changed after atomic rename")
        return final
    finally:
        if not published and staging.exists() and not staging.is_symlink():
            _remove_owned_tree(staging, parent)


def verify_campaign_archive(
    archive_root: str | os.PathLike[str],
    *,
    expected_manifest_digest: str | None = None,
) -> CampaignArchiveManifest:
    """Verify an exact inventory, optionally against an externally retained ID."""

    root = _existing_directory(archive_root, "campaign archive root")
    manifest_path = root / ARCHIVE_MANIFEST_FILENAME
    manifest_payload = _read_regular_bytes(
        manifest_path,
        "campaign archive manifest",
        MAX_ARCHIVE_MANIFEST_BYTES,
    )
    if expected_manifest_digest is not None:
        expected = _canonical_digest(
            expected_manifest_digest,
            "expected campaign archive manifest",
        )
        if sha256_digest(manifest_payload) != expected:
            _fail("campaign archive manifest differs from its expected identity")
    manifest = CampaignArchiveManifest.from_bytes(manifest_payload)
    expected_files = frozenset(
        {ARCHIVE_MANIFEST_FILENAME, *(item.path for item in manifest.files)}
    )
    directories, files = _walk_archive(root)
    if files != expected_files:
        _fail("campaign archive contains missing or unmanifested files")
    if directories != _expected_directories(expected_files):
        _fail("campaign archive directory inventory is inexact")

    by_role: dict[str, CampaignArchiveFile] = {}
    total = 0
    for item in manifest.files:
        path = root.joinpath(*PurePosixPath(item.path).parts)
        if not _is_within(path, root):
            _fail("campaign archive manifest path escapes archive root")
        digest, size = _hash_regular_file(path, f"archived file {item.path}")
        if digest != item.sha256 or size != item.size:
            _fail(f"campaign archive file digest/size mismatch: {item.path}")
        total += size
        if total > MAX_ARCHIVE_TOTAL_BYTES:
            _fail("campaign archive exceeds its total byte bound")
        by_role[item.role] = item
        if item.role.startswith("sqlite-"):
            _sqlite_integrity(path, f"archived database {item.role}")

    launch_item = by_role["public-launch-manifest"]
    topology_item = by_role["public-topology"]
    launch_payload = _read_regular_bytes(
        root.joinpath(*PurePosixPath(launch_item.path).parts),
        "archived public launch manifest",
        MAX_PUBLIC_METADATA_BYTES,
    )
    topology_payload = _read_regular_bytes(
        root.joinpath(*PurePosixPath(topology_item.path).parts),
        "archived public topology",
        MAX_PUBLIC_METADATA_BYTES,
    )
    launch, topology = _load_public_metadata(launch_payload, topology_payload)
    if (
        manifest.campaign_digests != launch.campaign_digests
        or manifest.campaign_digests != topology.campaign_digests
    ):
        _fail("archive campaign identities differ from public launch/topology")
    return manifest


def _copy_verified_archive(
    source_root: Path,
    destination_root: Path,
    *,
    expected_manifest_digest: str,
) -> None:
    manifest = verify_campaign_archive(
        source_root,
        expected_manifest_digest=expected_manifest_digest,
    )
    _make_fixed_directories(destination_root)
    records_by_path = {item.path: item for item in manifest.files}
    manifest_payload = manifest.to_bytes()
    relative_files = (ARCHIVE_MANIFEST_FILENAME,) + tuple(
        item.path for item in manifest.files
    )
    for relative in relative_files:
        source = source_root.joinpath(*PurePosixPath(relative).parts)
        destination = _mkdirs_for_file(destination_root, relative)
        digest, size = _copy_hashed_regular(
            source,
            destination,
            f"verified archive file {relative}",
        )
        if relative == ARCHIVE_MANIFEST_FILENAME:
            expected_digest = sha256_digest(manifest_payload)
            expected_size = len(manifest_payload)
        else:
            record = records_by_path[relative]
            expected_digest = record.sha256
            expected_size = record.size
        if digest != expected_digest or size != expected_size:
            _fail(f"archive file changed while restoring: {relative}")


def _reopen_restored_archive(
    root: Path,
    *,
    expected_manifest_digest: str,
) -> CampaignArchiveReopenReport:
    manifest = verify_campaign_archive(
        root,
        expected_manifest_digest=expected_manifest_digest,
    )
    ordinary: list[str] = []
    quarantined: list[str] = []
    database_roles: list[str] = []
    store = FilesystemContentAddressedStore(root / "cas")
    for item in manifest.files:
        if item.role.startswith("sqlite-"):
            database_roles.append(item.role.removeprefix("sqlite-"))
            # A second, independent connection is the explicit reopen drill.
            _sqlite_integrity(
                root.joinpath(*PurePosixPath(item.path).parts),
                f"restored database {item.role}",
            )
        elif item.role in _CAS_ROLE_PREFIXES:
            content_id = item.sha256
            try:
                payload = (
                    store.get(content_id)
                    if item.role == "cas-ordinary"
                    else store.get_quarantined(content_id)
                )
            except (OSError, ValueError, KeyError) as exc:
                raise DistributedArchiveIntegrityError(
                    f"restored CAS cannot reopen {content_id}"
                ) from exc
            if sha256_digest(payload) != content_id:
                _fail(f"restored CAS returned different bytes for {content_id}")
            (ordinary if item.role == "cas-ordinary" else quarantined).append(
                content_id
            )
    return CampaignArchiveReopenReport(
        manifest_digest=manifest.manifest_digest,
        database_roles=tuple(sorted(database_roles)),
        ordinary_content_ids=tuple(sorted(ordinary)),
        quarantined_content_ids=tuple(sorted(quarantined)),
    )


def restore_campaign_archive(
    archive_root: str | os.PathLike[str],
    restore_root: str | os.PathLike[str],
    *,
    expected_manifest_digest: str | None = None,
) -> CampaignArchiveReopenReport:
    """Restore into a new root, verify every copy, and reopen DB/CAS state."""

    source = _existing_directory(archive_root, "campaign archive root")
    source_manifest = verify_campaign_archive(
        source,
        expected_manifest_digest=expected_manifest_digest,
    )
    anchored_manifest_digest = source_manifest.manifest_digest
    destination, parent = _new_root(restore_root, "campaign restore root")
    if _is_within(destination, source) or _is_within(source, destination):
        _fail("campaign restore root overlaps its source archive")
    staging = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=parent))
    published = False
    try:
        _copy_verified_archive(
            source,
            staging,
            expected_manifest_digest=anchored_manifest_digest,
        )
        report = _reopen_restored_archive(
            staging,
            expected_manifest_digest=anchored_manifest_digest,
        )
        _fsync_archive_directories(staging)
        try:
            os.rename(staging, destination)
        except OSError as exc:
            raise DistributedArchiveConflictError(
                f"cannot publish restored campaign at {destination}"
            ) from exc
        published = True
        _fsync_directory(parent)
        final_report = _reopen_restored_archive(
            destination,
            expected_manifest_digest=anchored_manifest_digest,
        )
        if final_report != report:
            _fail("restored campaign changed after atomic rename")
        return final_report
    finally:
        if not published and staging.exists() and not staging.is_symlink():
            _remove_owned_tree(staging, parent)


def _remove_owned_tree(path: Path, parent: Path) -> None:
    try:
        resolved_parent = parent.resolve(strict=True)
        resolved_path = path.resolve(strict=True)
        resolved_path.relative_to(resolved_parent)
    except (OSError, RuntimeError, ValueError) as exc:
        raise DistributedArchiveIntegrityError(
            "refusing to clean a temporary tree outside its owned parent"
        ) from exc
    if resolved_path == resolved_parent or path.is_symlink():
        _fail("refusing to clean an unsafe temporary tree")
    shutil.rmtree(resolved_path)


__all__ = [
    "ARCHIVE_MANIFEST_FILENAME",
    "DISTRIBUTED_CAMPAIGN_ARCHIVE_PROFILE",
    "CampaignArchiveFile",
    "CampaignArchiveManifest",
    "CampaignArchiveReopenReport",
    "DistributedArchiveConflictError",
    "DistributedArchiveError",
    "DistributedArchiveIntegrityError",
    "GitRepositoryIdentity",
    "capture_git_identity",
    "create_campaign_archive",
    "restore_campaign_archive",
    "verify_campaign_archive",
]
