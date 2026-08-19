#!/usr/bin/env python3
"""Verify and stage the portable universal-spider historical replay fixtures.

The checked-in fixture bytes are authority-inert historical inputs.  This tool
does not run a research worker or a discovery search.  Its default operation
verifies the fixture manifest, stages the reviewed source bytes at the legacy
ignored paths, rebuilds rounds one through ten with the frozen materializers,
and safely installs the reviewed round-eleven workspace archive.

Round twelve is opt-in because its Shan--Zhong PDF is not redistributable in
this repository.  Supplying both exact external files builds that round while
reading the files in place; the PDF is never copied into the repository.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Iterable


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(REPOSITORY_ROOT))
    sys.path.insert(0, str(REPOSITORY_ROOT / "src"))
FIXTURE_ROOT = (
    REPOSITORY_ROOT
    / "problems"
    / "spider_six_arm_universal_campaign"
    / "fixtures"
    / "v1"
)
MANIFEST_PATH = FIXTURE_ROOT / "manifest.json"
MANIFEST_PROFILE = "proofgraph.spiders.universal.portable-replay-fixtures/1"
MANIFEST_SCHEMA_VERSION = 1
EXPECTED_FIXTURE_FILE_COUNT = 74
EXPECTED_STAGED_FILE_COUNT = 73
WORKSPACE_ARCHIVE_RELATIVE = PurePosixPath("eleventh-workspace.tar.gz")

ELEVENTH_WORKSPACE_RELATIVE = PurePosixPath(
    "runtime/spider_universal_eleventh_campaign"
)
ELEVENTH_ARCHIVE_MEMBER_COUNT = 319
ELEVENTH_ARCHIVE_FILE_COUNT = 177
ELEVENTH_CAS_OBJECT_COUNT = 175
ELEVENTH_SNAPSHOT_RELATIVE = (
    ELEVENTH_WORKSPACE_RELATIVE / "campaign.snapshot.json"
)
ELEVENTH_SNAPSHOT_SIZE = 24_291
ELEVENTH_SNAPSHOT_DIGEST = (
    "sha256:51e92f0171100f7b9658b2521065cd03721ff5c9d94fed52703eb47e22f55122"
)
ELEVENTH_LEDGER_RELATIVE = ELEVENTH_WORKSPACE_RELATIVE / "research.sqlite3"
ELEVENTH_LEDGER_SIZE = 6_565_888
ELEVENTH_LEDGER_DIGEST = (
    "sha256:0fdf577525cb40bd5cad13cd07ec4f03f22019455b7cc0dffc549bea2a8c6559"
)
MAX_MANIFEST_BYTES = 256 * 1024
MAX_ARCHIVE_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_MEMBER_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 32 * 1024 * 1024
SQLITE3_HEADER = b"SQLite format 3\x00"
HISTORICAL_HUB_ZERO_NOTE_SIZE = 1_591
HISTORICAL_HUB_ZERO_NOTE_DIGEST = (
    "sha256:40d3e6c1afa4139d983ffe43f06291ac29597e8f88e4d85c3d78a216d2884b65"
)


class FixtureBootstrapError(RuntimeError):
    """Raised when a portable fixture or legacy destination is unsafe."""


@dataclass(frozen=True, slots=True)
class FixtureFile:
    path: PurePosixPath
    size: int
    sha256: str

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path.as_posix(), "sha256": self.sha256, "size": self.size}


@dataclass(frozen=True, slots=True)
class FixtureManifest:
    files: tuple[FixtureFile, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "authority": False,
            "files": [item.to_dict() for item in self.files],
            "fixture_profile": MANIFEST_PROFILE,
            "schema_version": MANIFEST_SCHEMA_VERSION,
        }

    @property
    def by_path(self) -> dict[PurePosixPath, FixtureFile]:
        return {item.path: item for item in self.files}


@dataclass(frozen=True, slots=True)
class ArchiveWorkspace:
    directories: tuple[PurePosixPath, ...]
    files: tuple[tuple[PurePosixPath, bytes], ...]


@dataclass(frozen=True, slots=True)
class ExternalInput:
    label: str
    default_path: Path
    size: int
    sha256: str


SHAN_ZHONG_PDF = ExternalInput(
    label="Shan--Zhong PDF",
    default_path=Path("/tmp/five_arm_complement_shan_zhong_v2.pdf"),
    size=381_044,
    sha256="sha256:ff93c4587735be31f7339e17b5c7472696b83ec1bf852c807ec07d7a376fe36f",
)
SHAN_ZHONG_TEXT = ExternalInput(
    label="Shan--Zhong pdftotext -layout output",
    default_path=Path("/tmp/five_arm_complement_shan_zhong_v2.txt"),
    size=48_543,
    sha256="sha256:6ac3cbbcc7eef724d2cdaa449aee01f49ff45553229a73c822d91a8f534bf06b",
)
PDFTOTEXT_PATH = Path("/usr/bin/pdftotext")


@dataclass(frozen=True, slots=True)
class RunnerSpec:
    round_number: int
    script: PurePosixPath
    workspace: PurePosixPath
    extra_arguments: tuple[str, ...] = ()


ROUND_RUNNERS = (
    RunnerSpec(
        1,
        PurePosixPath("tools/run_spider_universal_research.py"),
        PurePosixPath("runtime/spider_universal_first_campaign"),
        (
            "--safe-zone-followup",
            "runtime/spider_universal_first_campaign/safe_zone_followup.md",
            "--hub-zero-followup",
            "runtime/spider_universal_first_campaign/five_arm_hub_zero_followup.md",
        ),
    ),
    RunnerSpec(
        2,
        PurePosixPath("tools/run_spider_universal_research_round2.py"),
        PurePosixPath("runtime/spider_universal_second_campaign"),
    ),
    RunnerSpec(
        3,
        PurePosixPath("tools/run_spider_universal_research_round3.py"),
        PurePosixPath("runtime/spider_universal_third_campaign"),
    ),
    RunnerSpec(
        4,
        PurePosixPath("tools/run_spider_universal_research_round4.py"),
        PurePosixPath("runtime/spider_universal_fourth_campaign"),
    ),
    RunnerSpec(
        5,
        PurePosixPath("tools/run_spider_universal_research_round5.py"),
        PurePosixPath("runtime/spider_universal_fifth_campaign"),
    ),
    RunnerSpec(
        6,
        PurePosixPath("tools/run_spider_universal_research_round6.py"),
        PurePosixPath("runtime/spider_universal_sixth_campaign"),
    ),
    RunnerSpec(
        7,
        PurePosixPath("tools/run_spider_universal_research_round7.py"),
        PurePosixPath("runtime/spider_universal_seventh_campaign"),
    ),
    RunnerSpec(
        8,
        PurePosixPath("tools/run_spider_universal_research_round8.py"),
        PurePosixPath("runtime/spider_universal_eighth_campaign"),
    ),
    RunnerSpec(
        9,
        PurePosixPath("tools/run_spider_universal_research_round9.py"),
        PurePosixPath("runtime/spider_universal_ninth_campaign"),
    ),
    RunnerSpec(
        10,
        PurePosixPath("tools/run_spider_universal_research_round10.py"),
        PurePosixPath("runtime/spider_universal_tenth_campaign"),
    ),
)


def _sha256(payload: bytes) -> str:
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def _canonical_json_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _read_regular_file(path: Path, *, maximum: int, label: str) -> bytes:
    """Read a bounded regular file without following its final symlink."""

    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise FixtureBootstrapError(f"{label} is not safely readable: {path}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise FixtureBootstrapError(f"{label} is not a regular file: {path}")
        if before.st_size < 0 or before.st_size > maximum:
            raise FixtureBootstrapError(f"{label} exceeds its byte boundary: {path}")
        chunks: list[bytes] = []
        remaining = maximum + 1
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        after = os.fstat(descriptor)
        identity_before = (
            before.st_dev,
            before.st_ino,
            before.st_mode,
            before.st_size,
            before.st_mtime_ns,
        )
        identity_after = (
            after.st_dev,
            after.st_ino,
            after.st_mode,
            after.st_size,
            after.st_mtime_ns,
        )
        if identity_before != identity_after or len(payload) != before.st_size:
            raise FixtureBootstrapError(f"{label} changed while being read: {path}")
        if len(payload) > maximum:
            raise FixtureBootstrapError(f"{label} exceeds its byte boundary: {path}")
        return payload
    finally:
        os.close(descriptor)


def _validated_relative_path(raw: object, *, label: str) -> PurePosixPath:
    if type(raw) is not str or not raw or "\\" in raw or "\x00" in raw:
        raise FixtureBootstrapError(f"{label} is not a canonical relative path")
    path = PurePosixPath(raw)
    if path.is_absolute() or path.as_posix() != raw:
        raise FixtureBootstrapError(f"{label} is not a canonical relative path")
    if any(part in ("", ".", "..") for part in path.parts):
        raise FixtureBootstrapError(f"{label} contains an unsafe component")
    return path


def _walk_regular_tree(root: Path, *, omit_manifest: bool) -> tuple[Path, ...]:
    try:
        root_metadata = root.lstat()
    except OSError as exc:
        raise FixtureBootstrapError(f"fixture root is unavailable: {root}") from exc
    if root.is_symlink() or not stat.S_ISDIR(root_metadata.st_mode):
        raise FixtureBootstrapError(f"fixture root is not a real directory: {root}")

    files: list[Path] = []
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            children = sorted(directory.iterdir(), key=lambda item: item.name)
        except OSError as exc:
            raise FixtureBootstrapError(
                f"fixture directory is not safely readable: {directory}"
            ) from exc
        for child in children:
            metadata = child.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                raise FixtureBootstrapError(f"fixture tree contains a symlink: {child}")
            if stat.S_ISDIR(metadata.st_mode):
                pending.append(child)
            elif stat.S_ISREG(metadata.st_mode):
                if not (omit_manifest and child == root / "manifest.json"):
                    files.append(child)
            else:
                raise FixtureBootstrapError(
                    f"fixture tree contains a special file: {child}"
                )
    return tuple(sorted(files, key=lambda item: item.relative_to(root).as_posix()))


def generate_fixture_manifest(fixture_root: Path = FIXTURE_ROOT) -> FixtureManifest:
    """Generate the exact manifest model for the stored fixture payloads."""

    files: list[FixtureFile] = []
    for path in _walk_regular_tree(fixture_root, omit_manifest=True):
        relative = PurePosixPath(path.relative_to(fixture_root).as_posix())
        if relative != WORKSPACE_ARCHIVE_RELATIVE and relative.parts[0] not in {
            "checkers",
            "runtime",
        }:
            raise FixtureBootstrapError(f"unexpected fixture payload path: {relative}")
        payload = _read_regular_file(
            path,
            maximum=MAX_ARCHIVE_BYTES
            if relative == WORKSPACE_ARCHIVE_RELATIVE
            else 1024 * 1024,
            label="fixture payload",
        )
        files.append(FixtureFile(relative, len(payload), _sha256(payload)))
    if len(files) != EXPECTED_FIXTURE_FILE_COUNT:
        raise FixtureBootstrapError(
            "fixture payload inventory must contain exactly "
            f"{EXPECTED_FIXTURE_FILE_COUNT} files, found {len(files)}"
        )
    staged = tuple(item for item in files if item.path != WORKSPACE_ARCHIVE_RELATIVE)
    if len(staged) != EXPECTED_STAGED_FILE_COUNT:
        raise FixtureBootstrapError("fixture staged-file inventory count drifted")
    return FixtureManifest(tuple(files))


def write_fixture_manifest(
    fixture_root: Path = FIXTURE_ROOT,
    manifest_path: Path | None = None,
) -> FixtureManifest:
    """Mechanically regenerate the canonical fixture manifest."""

    manifest = generate_fixture_manifest(fixture_root)
    destination = fixture_root / "manifest.json" if manifest_path is None else manifest_path
    payload = _canonical_json_bytes(manifest.to_dict())
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".manifest.", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return manifest


def _decode_manifest(payload: bytes) -> FixtureManifest:
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FixtureBootstrapError("fixture manifest is not valid UTF-8 JSON") from exc
    if _canonical_json_bytes(decoded) != payload:
        raise FixtureBootstrapError("fixture manifest is not canonical JSON")
    if type(decoded) is not dict or set(decoded) != {
        "authority",
        "files",
        "fixture_profile",
        "schema_version",
    }:
        raise FixtureBootstrapError("fixture manifest has an unexpected schema")
    if decoded["authority"] is not False:
        raise FixtureBootstrapError("fixture manifest must remain authority-inert")
    if decoded["fixture_profile"] != MANIFEST_PROFILE:
        raise FixtureBootstrapError("fixture manifest profile drifted")
    if decoded["schema_version"] != MANIFEST_SCHEMA_VERSION:
        raise FixtureBootstrapError("fixture manifest schema version drifted")
    rows = decoded["files"]
    if type(rows) is not list or len(rows) != EXPECTED_FIXTURE_FILE_COUNT:
        raise FixtureBootstrapError("fixture manifest file count drifted")
    files: list[FixtureFile] = []
    for index, row in enumerate(rows):
        if type(row) is not dict or set(row) != {"path", "sha256", "size"}:
            raise FixtureBootstrapError(f"fixture manifest row {index} has a wrong schema")
        relative = _validated_relative_path(row["path"], label=f"manifest row {index}")
        size = row["size"]
        digest = row["sha256"]
        if type(size) is not int or size <= 0:
            raise FixtureBootstrapError(f"fixture manifest row {index} has a wrong size")
        if (
            type(digest) is not str
            or len(digest) != 71
            or not digest.startswith("sha256:")
            or any(character not in "0123456789abcdef" for character in digest[7:])
        ):
            raise FixtureBootstrapError(f"fixture manifest row {index} has a wrong hash")
        files.append(FixtureFile(relative, size, digest))
    paths = tuple(item.path.as_posix() for item in files)
    if paths != tuple(sorted(set(paths))):
        raise FixtureBootstrapError("fixture manifest paths must be sorted and unique")
    if tuple(item.path for item in files).count(WORKSPACE_ARCHIVE_RELATIVE) != 1:
        raise FixtureBootstrapError("fixture manifest must bind one workspace archive")
    staged = tuple(item for item in files if item.path != WORKSPACE_ARCHIVE_RELATIVE)
    if len(staged) != EXPECTED_STAGED_FILE_COUNT:
        raise FixtureBootstrapError("fixture manifest staged-file count drifted")
    for item in staged:
        if item.path.parts[0] not in {"checkers", "runtime"}:
            raise FixtureBootstrapError(f"fixture manifest path is out of scope: {item.path}")
    return FixtureManifest(tuple(files))


def load_and_verify_fixture_manifest(
    fixture_root: Path = FIXTURE_ROOT,
    manifest_path: Path | None = None,
) -> FixtureManifest:
    """Load the canonical manifest and verify the complete stored byte tree."""

    selected_manifest = fixture_root / "manifest.json" if manifest_path is None else manifest_path
    payload = _read_regular_file(
        selected_manifest, maximum=MAX_MANIFEST_BYTES, label="fixture manifest"
    )
    manifest = _decode_manifest(payload)
    actual_paths = tuple(
        PurePosixPath(path.relative_to(fixture_root).as_posix())
        for path in _walk_regular_tree(fixture_root, omit_manifest=True)
    )
    expected_paths = tuple(item.path for item in manifest.files)
    if actual_paths != expected_paths:
        raise FixtureBootstrapError("fixture tree differs from the canonical manifest")
    for item in manifest.files:
        path = fixture_root.joinpath(*item.path.parts)
        payload = _read_regular_file(
            path,
            maximum=MAX_ARCHIVE_BYTES
            if item.path == WORKSPACE_ARCHIVE_RELATIVE
            else 1024 * 1024,
            label="fixture payload",
        )
        if len(payload) != item.size or _sha256(payload) != item.sha256:
            raise FixtureBootstrapError(f"fixture payload drifted: {item.path}")
    return manifest


def _ensure_real_directory_chain(anchor: Path, directory: Path) -> None:
    try:
        anchor_metadata = anchor.lstat()
    except OSError as exc:
        raise FixtureBootstrapError(f"destination anchor is unavailable: {anchor}") from exc
    if anchor.is_symlink() or not stat.S_ISDIR(anchor_metadata.st_mode):
        raise FixtureBootstrapError(f"destination anchor is not a real directory: {anchor}")
    try:
        relative = directory.relative_to(anchor)
    except ValueError as exc:
        raise FixtureBootstrapError("destination escaped its approved anchor") from exc
    cursor = anchor
    for part in relative.parts:
        if part in ("", ".", ".."):
            raise FixtureBootstrapError("destination contains an unsafe component")
        cursor = cursor / part
        try:
            metadata = cursor.lstat()
        except FileNotFoundError:
            try:
                cursor.mkdir(mode=0o755)
            except FileExistsError:
                metadata = cursor.lstat()
                if cursor.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
                    raise FixtureBootstrapError(
                        f"destination component is not a directory: {cursor}"
                    )
            continue
        except OSError as exc:
            raise FixtureBootstrapError(
                f"destination component cannot be inspected: {cursor}"
            ) from exc
        if cursor.is_symlink() or not stat.S_ISDIR(metadata.st_mode):
            raise FixtureBootstrapError(
                f"destination component is not a real directory: {cursor}"
            )


def _stage_exact_payload(
    destination: Path,
    payload: bytes,
    *,
    anchor: Path,
) -> None:
    _ensure_real_directory_chain(anchor, destination.parent)
    try:
        metadata = destination.lstat()
    except FileNotFoundError:
        metadata = None
    except OSError as exc:
        raise FixtureBootstrapError(f"destination cannot be inspected: {destination}") from exc
    if metadata is not None:
        if destination.is_symlink() or not stat.S_ISREG(metadata.st_mode):
            raise FixtureBootstrapError(f"destination is not a regular file: {destination}")
        existing = _read_regular_file(
            destination,
            maximum=max(len(payload), 1),
            label="existing staged fixture",
        )
        if existing != payload:
            raise FixtureBootstrapError(
                f"destination differs from the reviewed fixture: {destination}"
            )
        return

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".spider-fixture.", suffix=".tmp", dir=destination.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        try:
            os.link(temporary, destination)
        except FileExistsError:
            existing = _read_regular_file(
                destination,
                maximum=max(len(payload), 1),
                label="concurrently staged fixture",
            )
            if existing != payload:
                raise FixtureBootstrapError(
                    f"destination changed during fixture staging: {destination}"
                )
    finally:
        if temporary.exists():
            temporary.unlink()


def stage_fixture_sources(
    manifest: FixtureManifest,
    *,
    fixture_root: Path = FIXTURE_ROOT,
    repository_root: Path = REPOSITORY_ROOT,
    checker_root: Path = Path("/tmp"),
) -> tuple[Path, ...]:
    """Stage all reviewed source/checker bytes at their legacy locations."""

    try:
        resolved_checker_root = checker_root.resolve(strict=True)
    except OSError as exc:
        raise FixtureBootstrapError(
            f"checker staging root is unavailable: {checker_root}"
        ) from exc
    if not resolved_checker_root.is_dir():
        raise FixtureBootstrapError(
            f"checker staging root is not a directory: {checker_root}"
        )

    staged: list[Path] = []
    for item in manifest.files:
        if item.path == WORKSPACE_ARCHIVE_RELATIVE:
            continue
        source = fixture_root.joinpath(*item.path.parts)
        payload = _read_regular_file(source, maximum=1024 * 1024, label="fixture source")
        if len(payload) != item.size or _sha256(payload) != item.sha256:
            raise FixtureBootstrapError(f"fixture source drifted before staging: {item.path}")
        if item.path.parts[0] == "runtime":
            destination = repository_root.joinpath(*item.path.parts)
            anchor = repository_root
        elif item.path.parts[0] == "checkers" and len(item.path.parts) == 2:
            destination = resolved_checker_root / item.path.name
            anchor = resolved_checker_root
        else:
            raise FixtureBootstrapError(f"fixture source has no legacy mapping: {item.path}")
        _stage_exact_payload(destination, payload, anchor=anchor)
        staged.append(destination)
    if len(staged) != EXPECTED_STAGED_FILE_COUNT:
        raise FixtureBootstrapError("staged fixture count drifted")
    return tuple(staged)


def _canonical_tar_member_path(member: tarfile.TarInfo) -> PurePosixPath:
    raw = member.name
    normalized_raw = raw[:-1] if member.isdir() and raw.endswith("/") else raw
    path = _validated_relative_path(normalized_raw, label="workspace archive member")
    if member.isdir():
        if raw not in {path.as_posix(), f"{path.as_posix()}/"}:
            raise FixtureBootstrapError("workspace archive directory name is not canonical")
    elif raw != path.as_posix():
        raise FixtureBootstrapError("workspace archive file name is not canonical")
    if path != ELEVENTH_WORKSPACE_RELATIVE and (
        len(path.parts) <= len(ELEVENTH_WORKSPACE_RELATIVE.parts)
        or path.parts[: len(ELEVENTH_WORKSPACE_RELATIVE.parts)]
        != ELEVENTH_WORKSPACE_RELATIVE.parts
    ):
        raise FixtureBootstrapError("workspace archive member escaped its exact root")
    return path


def _expected_workspace_directories(
    files: Iterable[PurePosixPath],
) -> frozenset[PurePosixPath]:
    directories = {
        ELEVENTH_WORKSPACE_RELATIVE,
        ELEVENTH_WORKSPACE_RELATIVE / "content/v1/quarantine",
        ELEVENTH_WORKSPACE_RELATIVE / "content/v1/quarantine/sha256",
    }
    for path in files:
        parent = path.parent
        while parent != PurePosixPath("runtime"):
            directories.add(parent)
            parent = parent.parent
    return frozenset(directories)


def _validate_archive_workspace(workspace: ArchiveWorkspace) -> None:
    files = dict(workspace.files)
    if len(files) != ELEVENTH_ARCHIVE_FILE_COUNT:
        raise FixtureBootstrapError("round-eleven archive file count drifted")
    if set(workspace.directories) != _expected_workspace_directories(files):
        raise FixtureBootstrapError("round-eleven archive directory inventory drifted")

    snapshot = files.get(ELEVENTH_SNAPSHOT_RELATIVE)
    if (
        snapshot is None
        or len(snapshot) != ELEVENTH_SNAPSHOT_SIZE
        or _sha256(snapshot) != ELEVENTH_SNAPSHOT_DIGEST
    ):
        raise FixtureBootstrapError("round-eleven snapshot drifted in the archive")
    try:
        decoded_snapshot = json.loads(snapshot.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FixtureBootstrapError("round-eleven snapshot is not JSON") from exc
    if _canonical_json_bytes(decoded_snapshot) != snapshot:
        raise FixtureBootstrapError("round-eleven snapshot is not canonical JSON")

    ledger = files.get(ELEVENTH_LEDGER_RELATIVE)
    if (
        ledger is None
        or len(ledger) != ELEVENTH_LEDGER_SIZE
        or _sha256(ledger) != ELEVENTH_LEDGER_DIGEST
        or not ledger.startswith(SQLITE3_HEADER)
    ):
        raise FixtureBootstrapError("round-eleven ledger drifted in the archive")

    cas_prefix = ELEVENTH_WORKSPACE_RELATIVE / "content/v1/objects/sha256"
    cas_count = 0
    allowed_non_cas = {ELEVENTH_SNAPSHOT_RELATIVE, ELEVENTH_LEDGER_RELATIVE}
    for path, payload in files.items():
        if path in allowed_non_cas:
            continue
        try:
            relative = path.relative_to(cas_prefix)
        except ValueError as exc:
            raise FixtureBootstrapError(
                f"unexpected round-eleven archive file: {path}"
            ) from exc
        if len(relative.parts) != 2:
            raise FixtureBootstrapError(f"malformed round-eleven CAS path: {path}")
        prefix, suffix = relative.parts
        digest_hex = f"{prefix}{suffix}"
        if (
            len(prefix) != 2
            or len(digest_hex) != 64
            or any(character not in "0123456789abcdef" for character in digest_hex)
            or hashlib.sha256(payload).hexdigest() != digest_hex
        ):
            raise FixtureBootstrapError(f"round-eleven CAS object drifted: {path}")
        cas_count += 1
    if cas_count != ELEVENTH_CAS_OBJECT_COUNT:
        raise FixtureBootstrapError("round-eleven CAS object count drifted")


def read_and_verify_eleventh_archive(
    archive_path: Path,
    *,
    expected: FixtureFile | None = None,
) -> ArchiveWorkspace:
    """Read the frozen archive without invoking an unsafe tar extractor."""

    archive_payload = _read_regular_file(
        archive_path, maximum=MAX_ARCHIVE_BYTES, label="round-eleven workspace archive"
    )
    if expected is not None and (
        len(archive_payload) != expected.size or _sha256(archive_payload) != expected.sha256
    ):
        raise FixtureBootstrapError("round-eleven workspace archive drifted")

    directories: list[PurePosixPath] = []
    files: list[tuple[PurePosixPath, bytes]] = []
    names: set[PurePosixPath] = set()
    total_size = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_payload), mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) != ELEVENTH_ARCHIVE_MEMBER_COUNT:
                raise FixtureBootstrapError("round-eleven archive member count drifted")
            for member in members:
                path = _canonical_tar_member_path(member)
                if path in names:
                    raise FixtureBootstrapError("round-eleven archive has duplicate members")
                names.add(path)
                if member.isdir():
                    directories.append(path)
                    continue
                if not member.isreg():
                    raise FixtureBootstrapError(
                        f"round-eleven archive contains a link or special file: {path}"
                    )
                if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                    raise FixtureBootstrapError(
                        f"round-eleven archive member exceeds its byte boundary: {path}"
                    )
                total_size += member.size
                if total_size > MAX_ARCHIVE_TOTAL_BYTES:
                    raise FixtureBootstrapError("round-eleven archive expands beyond its limit")
                stream = archive.extractfile(member)
                if stream is None:
                    raise FixtureBootstrapError(
                        f"round-eleven archive member cannot be read: {path}"
                    )
                payload = stream.read(MAX_ARCHIVE_MEMBER_BYTES + 1)
                if len(payload) != member.size:
                    raise FixtureBootstrapError(
                        f"round-eleven archive member size drifted: {path}"
                    )
                files.append((path, payload))
    except (tarfile.TarError, OSError) as exc:
        raise FixtureBootstrapError("round-eleven workspace archive is malformed") from exc

    workspace = ArchiveWorkspace(tuple(directories), tuple(files))
    _validate_archive_workspace(workspace)
    return workspace


def extract_and_verify_eleventh_workspace(
    workspace: ArchiveWorkspace,
    *,
    repository_root: Path = REPOSITORY_ROOT,
) -> Path:
    """Install the validated archive file-by-file and verify the exact result."""

    if repository_root != REPOSITORY_ROOT:
        # The walker below deliberately uses an absolute, fixed anchor.  Tests
        # and callers may select another real root by temporarily supplying it
        # only through the isolated helper below.
        anchor = repository_root
    else:
        anchor = REPOSITORY_ROOT
    for directory in sorted(workspace.directories, key=lambda item: len(item.parts)):
        _ensure_real_directory_chain(anchor, anchor.joinpath(*directory.parts))
    for relative, payload in workspace.files:
        _stage_exact_payload(
            anchor.joinpath(*relative.parts), payload, anchor=anchor
        )

    workspace_root = anchor.joinpath(*ELEVENTH_WORKSPACE_RELATIVE.parts)
    expected_directories = frozenset(workspace.directories)
    expected_files = dict(workspace.files)

    directories: set[PurePosixPath] = set()
    actual_files: dict[PurePosixPath, bytes] = {}
    pending = [workspace_root]
    while pending:
        directory = pending.pop()
        directories.add(PurePosixPath(directory.relative_to(anchor).as_posix()))
        for child in sorted(directory.iterdir(), key=lambda item: item.name):
            metadata = child.lstat()
            relative = PurePosixPath(child.relative_to(anchor).as_posix())
            if child.is_symlink():
                raise FixtureBootstrapError(
                    f"installed round-eleven workspace contains a symlink: {relative}"
                )
            if stat.S_ISDIR(metadata.st_mode):
                pending.append(child)
            elif stat.S_ISREG(metadata.st_mode):
                actual_files[relative] = _read_regular_file(
                    child,
                    maximum=MAX_ARCHIVE_MEMBER_BYTES,
                    label="installed round-eleven file",
                )
            else:
                raise FixtureBootstrapError(
                    f"installed round-eleven workspace contains a special file: {relative}"
                )
    if frozenset(directories) != expected_directories or actual_files != expected_files:
        raise FixtureBootstrapError(
            "installed round-eleven workspace differs from the frozen archive"
        )
    return workspace_root


def verify_external_input(path: Path, expected: ExternalInput) -> bytes:
    payload = _read_regular_file(
        path, maximum=max(expected.size, 1), label=expected.label
    )
    if len(payload) != expected.size or _sha256(payload) != expected.sha256:
        raise FixtureBootstrapError(
            f"{expected.label} must be exactly {expected.size} bytes with {expected.sha256}"
        )
    return payload


def verify_pdftotext_derivation(pdf_path: Path, text_payload: bytes) -> None:
    """Require the exact frozen path to reproduce the reviewed layout text."""

    try:
        metadata = PDFTOTEXT_PATH.lstat()
    except OSError as exc:
        raise FixtureBootstrapError(
            "round twelve requires /usr/bin/pdftotext"
        ) from exc
    if PDFTOTEXT_PATH.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise FixtureBootstrapError(
            "round-twelve pdftotext must be a regular non-symlink file"
        )
    try:
        completed = subprocess.run(
            (str(PDFTOTEXT_PATH), "-layout", str(pdf_path), "-"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise FixtureBootstrapError(
            "round-twelve pdftotext derivation could not run"
        ) from exc
    if completed.returncode != 0 or completed.stdout != text_payload:
        raise FixtureBootstrapError(
            "round-twelve pdftotext derivation differs from the reviewed text"
        )


def round12_external_inputs_available(
    pdf_path: Path = SHAN_ZHONG_PDF.default_path,
    text_path: Path = SHAN_ZHONG_TEXT.default_path,
) -> bool:
    try:
        verify_external_input(pdf_path, SHAN_ZHONG_PDF)
        text_payload = verify_external_input(text_path, SHAN_ZHONG_TEXT)
        verify_pdftotext_derivation(pdf_path, text_payload)
    except FixtureBootstrapError:
        return False
    return True


def _runner_environment(repository_root: Path) -> dict[str, str]:
    environment = dict(os.environ)
    python_paths = (str(repository_root / "src"), str(repository_root))
    existing = environment.get("PYTHONPATH")
    if existing:
        python_paths = (*python_paths, existing)
    environment["PYTHONPATH"] = os.pathsep.join(python_paths)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def _archive_cas_payload(workspace: ArchiveWorkspace, digest: str) -> bytes:
    digest_hex = digest.removeprefix("sha256:")
    relative = (
        ELEVENTH_WORKSPACE_RELATIVE
        / "content/v1/objects/sha256"
        / digest_hex[:2]
        / digest_hex[2:]
    )
    try:
        payload = dict(workspace.files)[relative]
    except KeyError as exc:
        raise FixtureBootstrapError(
            f"round-eleven archive omits inherited CAS object {digest}"
        ) from exc
    if _sha256(payload) != digest:
        raise FixtureBootstrapError(f"inherited CAS object drifted: {digest}")
    return payload


def _rebuild_round_one(
    workspace_archive: ArchiveWorkspace,
    *,
    repository_root: Path,
) -> str:
    """Replay round one with its inherited pre-append research-node note."""

    import tools.run_spider_universal_research as round_one

    note_payload = _archive_cas_payload(
        workspace_archive, HISTORICAL_HUB_ZERO_NOTE_DIGEST
    )
    if len(note_payload) != HISTORICAL_HUB_ZERO_NOTE_SIZE:
        raise FixtureBootstrapError("historical round-one hub-zero note size drifted")
    with tempfile.TemporaryDirectory(prefix="proofgraph-spider-round1-source-") as raw:
        note_path = Path(raw) / "RESEARCH_NODE.md"
        _stage_exact_payload(note_path, note_payload, anchor=Path(raw))
        original_note = round_one.HUB_ZERO_NOTE_PATH
        round_one.HUB_ZERO_NOTE_PATH = note_path
        try:
            result = round_one.start_universal_spider_research_campaign(
                repository_root / "runtime" / "spider_universal_first_campaign",
                safe_zone_followup_path=(
                    repository_root
                    / "runtime"
                    / "spider_universal_first_campaign"
                    / "safe_zone_followup.md"
                ),
                hub_zero_followup_path=(
                    repository_root
                    / "runtime"
                    / "spider_universal_first_campaign"
                    / "five_arm_hub_zero_followup.md"
                ),
            )
        finally:
            round_one.HUB_ZERO_NOTE_PATH = original_note
    return _verify_rebuilt_result(result, round_number=1)


def _verify_rebuilt_result(result: object, *, round_number: int) -> str:
    workspace_root = getattr(result, "workspace_root", None)
    snapshot_digest = getattr(result, "snapshot_digest", None)
    if type(workspace_root) is not type(Path()) or type(snapshot_digest) is not str:
        raise FixtureBootstrapError(
            f"round {round_number} runner returned a malformed result"
        )
    snapshot_path = workspace_root / "campaign.snapshot.json"
    snapshot_payload = _read_regular_file(
        snapshot_path,
        maximum=1024 * 1024,
        label=f"rebuilt round-{round_number} snapshot",
    )
    if _sha256(snapshot_payload) != snapshot_digest:
        raise FixtureBootstrapError(
            f"round {round_number} returned a mismatched snapshot digest"
        )
    return snapshot_digest


def rebuild_rounds_one_through_ten(
    *,
    workspace_archive: ArchiveWorkspace | None = None,
    repository_root: Path = REPOSITORY_ROOT,
    timeout_seconds: int = 180,
) -> tuple[str, ...]:
    """Replay the ten frozen materializers; no discovery process is launched."""

    if repository_root.resolve(strict=True) != REPOSITORY_ROOT.resolve(strict=True):
        raise FixtureBootstrapError(
            "existing frozen runners can only rebuild their own repository root"
        )
    if workspace_archive is None:
        manifest = load_and_verify_fixture_manifest()
        workspace_archive = read_and_verify_eleventh_archive(
            FIXTURE_ROOT / WORKSPACE_ARCHIVE_RELATIVE.as_posix(),
            expected=manifest.by_path[WORKSPACE_ARCHIVE_RELATIVE],
        )
    snapshot_digests = [
        _rebuild_round_one(workspace_archive, repository_root=repository_root)
    ]
    for spec in ROUND_RUNNERS[1:]:
        script = repository_root.joinpath(*spec.script.parts)
        workspace = repository_root.joinpath(*spec.workspace.parts)
        command = [
            sys.executable,
            "-B",
            str(script),
            "--workspace",
            str(workspace),
            *spec.extra_arguments,
        ]
        try:
            completed = subprocess.run(
                command,
                cwd=repository_root,
                env=_runner_environment(repository_root),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=timeout_seconds,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise FixtureBootstrapError(
                f"round {spec.round_number} frozen materializer could not run"
            ) from exc
        if completed.returncode != 0:
            stderr = completed.stderr.decode("utf-8", errors="replace").strip()
            raise FixtureBootstrapError(
                f"round {spec.round_number} frozen materializer failed: {stderr}"
            )
        emitted = completed.stdout.rstrip(b"\n")
        try:
            snapshot = json.loads(emitted.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FixtureBootstrapError(
                f"round {spec.round_number} emitted a malformed snapshot"
            ) from exc
        if _canonical_json_bytes(snapshot) != emitted:
            raise FixtureBootstrapError(
                f"round {spec.round_number} emitted a noncanonical snapshot"
            )
        snapshot_path = workspace / "campaign.snapshot.json"
        snapshot_payload = _read_regular_file(
            snapshot_path, maximum=1024 * 1024, label="rebuilt campaign snapshot"
        )
        if snapshot_payload != emitted:
            raise FixtureBootstrapError(
                f"round {spec.round_number} emitted snapshot differs from its workspace"
            )
        snapshot_digests.append(_sha256(snapshot_payload))
    return tuple(snapshot_digests)


def build_round_twelve(
    pdf_path: Path,
    text_path: Path,
    *,
    repository_root: Path = REPOSITORY_ROOT,
) -> str:
    """Build round twelve from exact external inputs without copying the PDF."""

    verify_external_input(pdf_path, SHAN_ZHONG_PDF)
    text_payload = verify_external_input(text_path, SHAN_ZHONG_TEXT)
    verify_pdftotext_derivation(pdf_path, text_payload)
    if repository_root.resolve(strict=True) != REPOSITORY_ROOT.resolve(strict=True):
        raise FixtureBootstrapError(
            "the frozen round-twelve runner can only build its own repository root"
        )

    import tools.run_spider_universal_research_round12 as round12

    external_pdf = round12._FrozenFile(
        pdf_path, SHAN_ZHONG_PDF.size, SHAN_ZHONG_PDF.sha256
    )
    external_text = round12._FrozenFile(
        text_path, SHAN_ZHONG_TEXT.size, SHAN_ZHONG_TEXT.sha256
    )
    original_pdf = round12.SHAN_ZHONG_PDF
    original_text = round12.SHAN_ZHONG_TEXT
    original_contexts = round12.STATIC_CONTEXTS
    round12.SHAN_ZHONG_PDF = external_pdf
    round12.SHAN_ZHONG_TEXT = external_text
    round12.STATIC_CONTEXTS = (*original_contexts[:5], external_pdf, external_text)
    try:
        result = round12.start_universal_spider_research_round12(
            repository_root / "runtime" / "spider_universal_twelfth_campaign",
            hub_zero_recenter_outputs=round12._default_hub_zero_recenter_outputs(),
        )
    finally:
        round12.SHAN_ZHONG_PDF = original_pdf
        round12.SHAN_ZHONG_TEXT = original_text
        round12.STATIC_CONTEXTS = original_contexts
    return result.snapshot_digest


def bootstrap(
    *,
    verify_only: bool = False,
    stage_only: bool = False,
    pdf_path: Path | None = None,
    text_path: Path | None = None,
) -> dict[str, Any]:
    manifest = load_and_verify_fixture_manifest()
    archive_entry = manifest.by_path[WORKSPACE_ARCHIVE_RELATIVE]
    archive = read_and_verify_eleventh_archive(
        FIXTURE_ROOT / WORKSPACE_ARCHIVE_RELATIVE.as_posix(), expected=archive_entry
    )
    report: dict[str, Any] = {
        "authority": False,
        "external_round12_built": False,
        "fixture_file_count": len(manifest.files),
        "rounds_rebuilt": 0,
        "schema_version": 1,
        "staged_file_count": 0,
        "status": "verified",
    }
    if verify_only:
        if stage_only or pdf_path is not None or text_path is not None:
            raise FixtureBootstrapError(
                "--verify-only cannot be combined with staging or round-twelve inputs"
            )
        return report

    staged = stage_fixture_sources(manifest)
    report["staged_file_count"] = len(staged)
    if not stage_only:
        snapshot_digests = rebuild_rounds_one_through_ten(workspace_archive=archive)
        report["rounds_rebuilt"] = len(snapshot_digests)
        report["round10_snapshot_digest"] = snapshot_digests[-1]
    eleventh = extract_and_verify_eleventh_workspace(archive)
    report["round11_workspace"] = str(eleventh.relative_to(REPOSITORY_ROOT))
    report["round11_snapshot_digest"] = ELEVENTH_SNAPSHOT_DIGEST
    report["status"] = "staged" if stage_only else "bootstrapped"

    if (pdf_path is None) != (text_path is None):
        raise FixtureBootstrapError(
            "round twelve requires both --shan-zhong-pdf and --shan-zhong-text"
        )
    if pdf_path is not None and text_path is not None:
        if stage_only:
            raise FixtureBootstrapError(
                "round-twelve inputs cannot be combined with --stage-only"
            )
        report["round12_snapshot_digest"] = build_round_twelve(pdf_path, text_path)
        report["external_round12_built"] = True
    return report


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--verify-only",
        action="store_true",
        help="verify the manifest and safe archive shape without writing legacy paths",
    )
    modes.add_argument(
        "--stage-only",
        action="store_true",
        help="stage exact sources/checkers and round eleven without rebuilding rounds 1-10",
    )
    modes.add_argument(
        "--write-manifest",
        action="store_true",
        help="mechanically regenerate manifest.json and exit",
    )
    parser.add_argument(
        "--shan-zhong-pdf",
        type=Path,
        help="exact 381044-byte external PDF; read in place and never copied",
    )
    parser.add_argument(
        "--shan-zhong-text",
        type=Path,
        help="exact 48543-byte pdftotext -layout output paired with the PDF",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.write_manifest:
            if args.shan_zhong_pdf is not None or args.shan_zhong_text is not None:
                raise FixtureBootstrapError(
                    "--write-manifest cannot be combined with external round-twelve inputs"
                )
            manifest = write_fixture_manifest()
            report: dict[str, Any] = {
                "authority": False,
                "fixture_file_count": len(manifest.files),
                "schema_version": 1,
                "status": "manifest-written",
            }
        else:
            report = bootstrap(
                verify_only=args.verify_only,
                stage_only=args.stage_only,
                pdf_path=args.shan_zhong_pdf,
                text_path=args.shan_zhong_text,
            )
    except FixtureBootstrapError as exc:
        print(f"fixture bootstrap rejected: {exc}", file=sys.stderr)
        return 2
    print(_canonical_json_bytes(report).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
