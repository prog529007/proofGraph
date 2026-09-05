"""Deterministic, offline reproduction bundles.

The bundle format is intentionally small and hostile-input oriented:

* the wire manifest is canonical UTF-8 JSON with a verified record digest;
* the container is an uncompressed, normalized USTAR archive;
* every non-manifest member is an exact byte-addressed regular file; and
* commands are canonical records selected by both digest and reproduction
  level before they can reach an executor.

``manifest.json`` never contains the digest of the surrounding tar stream.
That outer identity is :func:`bundle_digest`, SHA-256 over the exact archive
bytes.  This avoids a circular identity and makes non-canonical padding,
headers, member order, or trailing data change the bundle identity and fail
verification.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hmac
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import stat
import tarfile
import tempfile
from types import MappingProxyType
from typing import Any, ClassVar, Protocol, runtime_checkable

from .canonical import (
    SCHEMA_VERSION,
    DigestValidationError,
    SchemaValidationError,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError, IsolationError, SchemaError
from .executor import LocalExecutor
from .interfaces import ExecutionRequest, ExecutionResult, Executor
from .models import ReproductionLevel, StrictModel


MANIFEST_PATH = "manifest.json"
MANIFEST_MEDIA_TYPE = "application/vnd.proofgraph.reproduction-manifest+json"
_USTAR_BLOCK_SIZE = 512
_FILE_MODE = 0o644
_EXECUTABLE_MODE = 0o755
_DIRECTORY_MODE = 0o755
_SUPPORTED_PLATFORM_KEYS = frozenset(
    {"system", "machine", "python_implementation", "python_version"}
)


class BundleVerificationError(IntegrityError):
    """The supplied bytes are not one exact canonical ProofGraph bundle."""


class BundleExtractionError(IntegrityError):
    """A bundle could not be extracted without overwriting or path ambiguity."""


class BundleExecutionError(IntegrityError):
    """A verified reproduction command did not produce its declared result."""

    def __init__(self, message: str, *, result: ExecutionResult | None = None) -> None:
        super().__init__(message)
        self.result = result


def _require_nonempty_string(value: str, field: str) -> None:
    if not value or value.strip() != value or "\x00" in value:
        raise SchemaValidationError(f"{field} must be a non-empty, trimmed safe string")


def _validate_relative_posix_path(
    value: str, *, field: str, allow_dot: bool = False
) -> str:
    """Validate the canonical spelling of a relative POSIX path.

    Backslashes are rejected even on POSIX so an archive cannot acquire a
    different meaning when copied to a Windows-oriented tool.  Empty, dot,
    and dot-dot components are rejected rather than normalized.
    """

    if not isinstance(value, str):
        raise SchemaValidationError(f"{field} must be a string")
    if value == "." and allow_dot:
        return value
    if not value or value != value.strip():
        raise SchemaValidationError(f"{field} must be a non-empty canonical path")
    if "\\" in value or "\x00" in value:
        raise SchemaValidationError(f"{field} contains a forbidden character")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise SchemaValidationError(f"{field} contains a control character")
    if value.startswith("/") or value.endswith("/"):
        raise SchemaValidationError(f"{field} must be a relative file path")
    components = value.split("/")
    if any(component in {"", ".", ".."} for component in components):
        raise SchemaValidationError(f"{field} contains an unsafe path component")
    parsed = PurePosixPath(value)
    if parsed.is_absolute() or parsed.as_posix() != value:
        raise SchemaValidationError(f"{field} is not canonical relative POSIX syntax")
    # USTAR has a 100-byte name field plus an optional 155-byte prefix.  Let
    # the stdlib's own USTAR encoder decide whether the exact UTF-8 name fits.
    try:
        probe = tarfile.TarInfo(value)
        probe.size = 0
        probe.tobuf(
            format=tarfile.USTAR_FORMAT, encoding="utf-8", errors="strict"
        )
    except (UnicodeError, ValueError) as exc:
        raise SchemaValidationError(
            f"{field} cannot be represented exactly in USTAR"
        ) from exc
    return value


def _validate_media_type(value: str) -> None:
    _require_nonempty_string(value, "BundleFile.media_type")
    if "/" not in value or any(character.isspace() for character in value):
        raise SchemaValidationError(
            "BundleFile.media_type must be a non-whitespace type/subtype string"
        )


def _draft_or_valid_digest(value: str, field: str) -> None:
    if value == "":
        return
    try:
        validate_digest(value)
    except DigestValidationError as exc:
        raise SchemaValidationError(f"{field} is not a canonical digest") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class BundleFile(StrictModel):
    """One exact regular-file payload in a reproduction bundle."""

    schema_version: int = SCHEMA_VERSION
    path: str
    payload_digest: str
    size_bytes: int
    media_type: str
    executable: bool

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _validate_relative_posix_path(self.path, field="BundleFile.path")
        if self.path == MANIFEST_PATH:
            raise SchemaValidationError(
                f"BundleFile.path reserves {MANIFEST_PATH!r} for the bundle manifest"
            )
        validate_digest(self.payload_digest)
        if self.size_bytes < 0:
            raise SchemaValidationError("BundleFile.size_bytes must be nonnegative")
        _validate_media_type(self.media_type)

    @classmethod
    def from_bytes(
        cls,
        *,
        path: str,
        payload: bytes,
        media_type: str,
        executable: bool = False,
    ) -> "BundleFile":
        """Describe *payload* without retaining or normalizing its bytes."""

        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        return cls(
            path=path,
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
            media_type=media_type,
            executable=executable,
        )

    @property
    def byte_digest(self) -> str:
        """Readable alias emphasizing that ``payload_digest`` covers bytes."""

        return self.payload_digest


@dataclass(frozen=True, slots=True, kw_only=True)
class BundleCommand(StrictModel):
    """A pinned argv invocation and the limits under which it may run."""

    IDENTITY_FIELD: ClassVar[str] = "command_digest"

    schema_version: int = SCHEMA_VERSION
    command_digest: str = ""
    level: ReproductionLevel
    argv: tuple[str, ...]
    executable_digest: str
    cwd: str
    expected_exit_code: int
    timeout_seconds: int = 300
    memory_bytes: int = 1_073_741_824
    process_limit: int = 1

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _draft_or_valid_digest(self.command_digest, "BundleCommand.command_digest")
        try:
            validate_digest(self.executable_digest)
        except DigestValidationError as exc:
            raise SchemaValidationError(
                "BundleCommand.executable_digest is not a canonical digest"
            ) from exc
        if not self.argv:
            raise SchemaValidationError("BundleCommand.argv must not be empty")
        for index, argument in enumerate(self.argv):
            if not argument or "\x00" in argument:
                raise SchemaValidationError(
                    f"BundleCommand.argv[{index}] must be a non-empty safe string"
                )
        _validate_relative_posix_path(
            self.cwd, field="BundleCommand.cwd", allow_dot=True
        )
        if type(self.expected_exit_code) is not int or not 0 <= self.expected_exit_code <= 255:
            raise SchemaValidationError(
                "BundleCommand.expected_exit_code must be between 0 and 255"
            )
        if type(self.timeout_seconds) is not int or self.timeout_seconds <= 0:
            raise SchemaValidationError(
                "BundleCommand.timeout_seconds must be a positive integer"
            )
        if type(self.memory_bytes) is not int or self.memory_bytes <= 0:
            raise SchemaValidationError(
                "BundleCommand.memory_bytes must be a positive integer"
            )
        if type(self.process_limit) is not int or self.process_limit <= 0:
            raise SchemaValidationError(
                "BundleCommand.process_limit must be a positive integer"
            )

    @classmethod
    def create(
        cls,
        *,
        level: ReproductionLevel,
        argv: tuple[str, ...],
        executable_digest: str,
        cwd: str = ".",
        expected_exit_code: int = 0,
        timeout_seconds: int = 300,
        memory_bytes: int = 1_073_741_824,
        process_limit: int = 1,
    ) -> "BundleCommand":
        """Construct a command and fill its canonical command identity."""

        return cls(
            level=level,
            argv=argv,
            executable_digest=executable_digest,
            cwd=cwd,
            expected_exit_code=expected_exit_code,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=process_limit,
        ).with_digest()

    @property
    def expected_exit(self) -> int:
        """Short alias for callers that describe an expected exit status."""

        return self.expected_exit_code


def current_platform_constraints() -> Mapping[str, str]:
    """Return the exact host fields understood by the offline runner."""

    return MappingProxyType(
        {
            "machine": platform.machine(),
            "python_implementation": platform.python_implementation(),
            "python_version": platform.python_version(),
            "system": platform.system(),
        }
    )


def _validate_platform_constraints(required: Mapping[str, str]) -> None:
    keys = set(required)
    unknown = keys - _SUPPORTED_PLATFORM_KEYS
    if unknown:
        raise SchemaValidationError(
            "ReproductionBundleManifest.required_platform has unsupported keys: "
            + ", ".join(sorted(unknown))
        )
    missing = {"system", "machine"} - keys
    if missing:
        raise SchemaValidationError(
            "ReproductionBundleManifest.required_platform is missing keys: "
            + ", ".join(sorted(missing))
        )
    for key, value in required.items():
        _require_nonempty_string(
            value, f"ReproductionBundleManifest.required_platform.{key}"
        )


def _path_parent_set(paths: tuple[str, ...]) -> set[str]:
    parents = {"."}
    for value in paths:
        parts = value.split("/")
        for count in range(1, len(parts)):
            parents.add("/".join(parts[:count]))
    return parents


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproductionBundleManifest(StrictModel):
    """Canonical identity and complete inventory for one offline capsule."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    subject_digest: str
    problem_id: str
    problem_version: str
    problem_manifest_digest: str
    problem_specification_hash: str
    acceptance_policy_digest: str
    toolchain_digest: str
    required_platform: Mapping[str, str]
    files: tuple[BundleFile, ...]
    commands: tuple[BundleCommand, ...]
    provenance: Mapping[str, Any]
    citation: Mapping[str, Any]
    license: Mapping[str, Any]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _draft_or_valid_digest(self.digest, "ReproductionBundleManifest.digest")
        for field, value in (
            ("subject_digest", self.subject_digest),
            ("problem_manifest_digest", self.problem_manifest_digest),
            ("problem_specification_hash", self.problem_specification_hash),
            ("acceptance_policy_digest", self.acceptance_policy_digest),
            ("toolchain_digest", self.toolchain_digest),
        ):
            try:
                validate_digest(value)
            except DigestValidationError as exc:
                raise SchemaValidationError(
                    f"ReproductionBundleManifest.{field} is not a canonical digest"
                ) from exc
        _require_nonempty_string(self.problem_id, "ReproductionBundleManifest.problem_id")
        _require_nonempty_string(
            self.problem_version, "ReproductionBundleManifest.problem_version"
        )
        _validate_platform_constraints(self.required_platform)

        file_paths = tuple(item.path for item in self.files)
        if file_paths != tuple(sorted(file_paths)):
            raise SchemaValidationError(
                "ReproductionBundleManifest.files must be sorted by path"
            )
        if len(file_paths) != len(set(file_paths)):
            raise SchemaValidationError(
                "ReproductionBundleManifest.files contains duplicate paths"
            )
        # A file cannot also be a directory needed by another file.
        file_path_set = set(file_paths)
        for path in file_paths:
            parent = PurePosixPath(path).parent
            while parent.as_posix() != ".":
                if parent.as_posix() in file_path_set:
                    raise SchemaValidationError(
                        "ReproductionBundleManifest.files contains a file/directory "
                        f"prefix collision at {parent.as_posix()!r}"
                    )
                parent = parent.parent

        command_ids = tuple(item.command_digest for item in self.commands)
        if not command_ids:
            raise SchemaValidationError(
                "ReproductionBundleManifest.commands must not be empty"
            )
        if command_ids != tuple(sorted(command_ids)):
            raise SchemaValidationError(
                "ReproductionBundleManifest.commands must be sorted by command_digest"
            )
        if len(command_ids) != len(set(command_ids)):
            raise SchemaValidationError(
                "ReproductionBundleManifest.commands contains duplicate identities"
            )
        available_directories = _path_parent_set(file_paths)
        for command in self.commands:
            if not command.command_digest:
                raise SchemaValidationError(
                    "ReproductionBundleManifest.commands cannot contain draft commands"
                )
            command.require_valid_digest()
            if command.cwd not in available_directories:
                raise SchemaValidationError(
                    f"BundleCommand.cwd {command.cwd!r} is not materialized by a file"
                )

    @property
    def problem_digest(self) -> str:
        """Alias for the semantic specification identity of the problem."""

        return self.problem_specification_hash


def bundle_digest(bundle_bytes: bytes) -> str:
    """Return SHA-256 over the exact uncompressed USTAR bytes."""

    if not isinstance(bundle_bytes, bytes):
        raise TypeError("bundle_bytes must be bytes")
    return sha256_digest(bundle_bytes)


def _normalized_tar_info(name: str, payload: bytes, *, executable: bool) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.size = len(payload)
    info.mode = _EXECUTABLE_MODE if executable else _FILE_MODE
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.type = tarfile.REGTYPE
    info.linkname = ""
    info.devmajor = 0
    info.devminor = 0
    info.pax_headers = {}
    return info


def _canonical_bundle_bytes(
    manifest: ReproductionBundleManifest, payloads: Mapping[str, bytes]
) -> bytes:
    manifest_bytes = canonical_json_bytes(manifest.to_dict())
    stream = io.BytesIO()
    with tarfile.open(
        fileobj=stream,
        mode="w:",
        format=tarfile.USTAR_FORMAT,
        encoding="utf-8",
        errors="strict",
    ) as archive:
        archive.addfile(
            _normalized_tar_info(MANIFEST_PATH, manifest_bytes, executable=False),
            io.BytesIO(manifest_bytes),
        )
        for declared in manifest.files:
            payload = payloads[declared.path]
            archive.addfile(
                _normalized_tar_info(
                    declared.path, payload, executable=declared.executable
                ),
                io.BytesIO(payload),
            )
    return stream.getvalue()


def _validate_manifest_for_use(manifest: ReproductionBundleManifest) -> None:
    if not isinstance(manifest, ReproductionBundleManifest):
        raise TypeError("manifest must be a ReproductionBundleManifest")
    if not manifest.digest:
        raise SchemaValidationError("bundle manifest is still a digestless draft")
    manifest.require_valid_digest()
    # Round-trip through strict parsing so nested direct-construction instances
    # cannot bypass any identity check performed by ``from_dict``.
    ReproductionBundleManifest.from_dict(manifest.to_dict())


def build_reproduction_bundle(
    manifest: ReproductionBundleManifest, payloads: Mapping[str, bytes]
) -> bytes:
    """Build the unique normalized USTAR representation of *manifest*.

    ``payloads`` must name every declared file exactly once and no undeclared
    file.  No byte normalization is performed.
    """

    _validate_manifest_for_use(manifest)
    if not isinstance(payloads, Mapping):
        raise TypeError("payloads must be a mapping from bundle paths to bytes")
    supplied_paths = set(payloads)
    if any(not isinstance(path, str) for path in supplied_paths):
        raise SchemaValidationError("payload mapping keys must be strings")
    expected_paths = {item.path for item in manifest.files}
    if supplied_paths != expected_paths:
        missing = sorted(expected_paths - supplied_paths)
        extra = sorted(supplied_paths - expected_paths)
        raise SchemaValidationError(
            f"bundle payload inventory mismatch; missing={missing!r}, extra={extra!r}"
        )
    copied: dict[str, bytes] = {}
    for declared in manifest.files:
        payload = payloads[declared.path]
        if not isinstance(payload, bytes):
            raise TypeError(f"payload for {declared.path!r} must be bytes")
        if len(payload) != declared.size_bytes:
            raise DigestValidationError(
                f"payload size mismatch for {declared.path!r}: expected "
                f"{declared.size_bytes}, got {len(payload)}"
            )
        actual_digest = sha256_digest(payload)
        if not hmac.compare_digest(actual_digest, declared.payload_digest):
            raise DigestValidationError(
                f"payload digest mismatch for {declared.path!r}"
            )
        copied[declared.path] = payload
    result = _canonical_bundle_bytes(manifest, copied)
    # The builder and verifier deliberately share no trust shortcut.
    verify_reproduction_bundle(result)
    return result


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number {value!r} is forbidden")


def _parse_canonical_manifest(payload: bytes) -> ReproductionBundleManifest:
    try:
        text = payload.decode("utf-8", errors="strict")
        decoded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise BundleVerificationError(f"manifest JSON is invalid: {exc}") from exc
    if not isinstance(decoded, Mapping):
        raise BundleVerificationError("manifest JSON must be an object")
    try:
        canonical = canonical_json_bytes(decoded)
    except (SchemaError, ValueError) as exc:
        raise BundleVerificationError(f"manifest cannot be canonicalized: {exc}") from exc
    if not hmac.compare_digest(canonical, payload):
        raise BundleVerificationError(
            "manifest.json is not exact ProofGraph canonical JSON"
        )
    try:
        manifest = ReproductionBundleManifest.from_dict(decoded)
    except (SchemaError, ValueError) as exc:
        raise BundleVerificationError(f"manifest schema or digest is invalid: {exc}") from exc
    return manifest


def _validate_tar_member(
    member: tarfile.TarInfo,
    *,
    expected_name: str,
    expected_size: int,
    executable: bool,
) -> None:
    try:
        _validate_relative_posix_path(member.name, field="tar member name")
    except SchemaValidationError as exc:
        raise BundleVerificationError(str(exc)) from exc
    if member.name != expected_name:
        raise BundleVerificationError(
            f"non-canonical tar member order/name: expected {expected_name!r}, "
            f"got {member.name!r}"
        )
    expected_mode = _EXECUTABLE_MODE if executable else _FILE_MODE
    checks = (
        (member.type == tarfile.REGTYPE, "regular-file type"),
        (member.mode == expected_mode, f"mode {expected_mode:o}"),
        (member.uid == 0, "uid 0"),
        (member.gid == 0, "gid 0"),
        (member.uname == "", "empty uname"),
        (member.gname == "", "empty gname"),
        (member.mtime == 0, "mtime 0"),
        (member.linkname == "", "empty linkname"),
        (member.devmajor == 0, "device major 0"),
        (member.devminor == 0, "device minor 0"),
        (not member.pax_headers, "no extended/PAX metadata"),
        (member.size == expected_size, f"size {expected_size}"),
    )
    for passed, description in checks:
        if not passed:
            raise BundleVerificationError(
                f"tar metadata for {member.name!r} is not normalized: expected "
                f"{description}"
            )


@dataclass(frozen=True, slots=True)
class VerifiedReproductionBundle:
    """An exact verified archive plus its immutable payload inventory."""

    manifest: ReproductionBundleManifest
    bundle_digest: str
    archive_bytes: bytes
    _payload_items: tuple[tuple[str, bytes], ...]

    @property
    def payloads(self) -> Mapping[str, bytes]:
        return MappingProxyType(dict(self._payload_items))

    def read_file(self, path: str) -> bytes:
        _validate_relative_posix_path(path, field="bundle file path")
        for candidate, payload in self._payload_items:
            if candidate == path:
                return payload
        raise KeyError(path)

    def reverify(self) -> "VerifiedReproductionBundle":
        current = verify_reproduction_bundle(self.archive_bytes)
        if current != self:
            raise BundleVerificationError("verified bundle snapshot drifted")
        return current

    def extract_to(self, destination: Path | str) -> tuple[Path, ...]:
        return extract_reproduction_bundle(self, destination)


@dataclass(frozen=True, slots=True)
class ReproductionCommandRun:
    """Exact in-memory facts captured around one bundle command execution.

    This is deliberately not a persistent authority record.  The trusted-core
    issuer in :mod:`proofgraph.reproduction` turns an exact LocalExecutor run
    into digest-bearing records after independently checking these bytes.
    """

    verified_bundle: VerifiedReproductionBundle
    command: BundleCommand
    result: ExecutionResult
    resolved_executable_path: str
    executable_bytes: bytes
    environment_items: tuple[tuple[str, str], ...]
    output_items: tuple[tuple[str, bytes], ...]


def verify_reproduction_bundle(bundle_bytes: bytes) -> VerifiedReproductionBundle:
    """Parse and fully verify one exact canonical bundle.

    Verification finishes by rebuilding the archive and comparing every byte.
    That final equality closes over USTAR header spelling, checksum, padding,
    end markers, and data after the canonical end-of-archive blocks.
    """

    if not isinstance(bundle_bytes, bytes):
        raise TypeError("bundle_bytes must be bytes")
    if len(bundle_bytes) < 3 * _USTAR_BLOCK_SIZE:
        raise BundleVerificationError("bundle is too short to be a USTAR archive")
    try:
        with tarfile.open(
            fileobj=io.BytesIO(bundle_bytes),
            mode="r:",
            encoding="utf-8",
            errors="strict",
        ) as archive:
            members = archive.getmembers()
            if not members:
                raise BundleVerificationError("bundle has no manifest member")
            names = [member.name for member in members]
            if len(names) != len(set(names)):
                raise BundleVerificationError("tar archive contains duplicate member names")
            if names[0] != MANIFEST_PATH:
                raise BundleVerificationError("manifest.json must be the first tar member")
            manifest_member = members[0]
            _validate_tar_member(
                manifest_member,
                expected_name=MANIFEST_PATH,
                expected_size=manifest_member.size,
                executable=False,
            )
            extracted_manifest = archive.extractfile(manifest_member)
            if extracted_manifest is None:
                raise BundleVerificationError("manifest member has no regular-file payload")
            manifest_bytes = extracted_manifest.read()
            if len(manifest_bytes) != manifest_member.size:
                raise BundleVerificationError("manifest member is truncated")
            manifest = _parse_canonical_manifest(manifest_bytes)
            expected_names = [MANIFEST_PATH, *(item.path for item in manifest.files)]
            if names != expected_names:
                raise BundleVerificationError(
                    "tar member inventory/order does not exactly match manifest files"
                )
            payloads: dict[str, bytes] = {}
            for member, declared in zip(members[1:], manifest.files, strict=True):
                _validate_tar_member(
                    member,
                    expected_name=declared.path,
                    expected_size=declared.size_bytes,
                    executable=declared.executable,
                )
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise BundleVerificationError(
                        f"tar member {member.name!r} has no regular-file payload"
                    )
                payload = extracted.read()
                if len(payload) != declared.size_bytes:
                    raise BundleVerificationError(
                        f"payload size mismatch for {declared.path!r}"
                    )
                actual = sha256_digest(payload)
                if not hmac.compare_digest(actual, declared.payload_digest):
                    raise BundleVerificationError(
                        f"payload digest mismatch for {declared.path!r}"
                    )
                payloads[declared.path] = payload
    except BundleVerificationError:
        raise
    except (tarfile.TarError, UnicodeError, ValueError, OSError) as exc:
        raise BundleVerificationError(f"invalid uncompressed USTAR archive: {exc}") from exc

    rebuilt = _canonical_bundle_bytes(manifest, payloads)
    if not hmac.compare_digest(rebuilt, bundle_bytes):
        raise BundleVerificationError(
            "archive bytes are not the unique normalized USTAR representation"
        )
    return VerifiedReproductionBundle(
        manifest=manifest,
        bundle_digest=bundle_digest(bundle_bytes),
        archive_bytes=bundle_bytes,
        _payload_items=tuple((item.path, payloads[item.path]) for item in manifest.files),
    )


def _coerce_verified(
    bundle: bytes | VerifiedReproductionBundle,
) -> VerifiedReproductionBundle:
    if isinstance(bundle, bytes):
        return verify_reproduction_bundle(bundle)
    if not isinstance(bundle, VerifiedReproductionBundle):
        raise TypeError("bundle must be bytes or a VerifiedReproductionBundle")
    return bundle.reverify()


def _walk_extracted(root: Path) -> tuple[set[str], set[str]]:
    files: set[str] = set()
    directories: set[str] = {"."}
    for current, child_dirs, child_files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in tuple(child_dirs):
            child = current_path / name
            metadata = child.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                raise BundleExtractionError(
                    f"extracted tree contains a non-directory component: {child}"
                )
            relative = child.relative_to(root).as_posix()
            _validate_relative_posix_path(relative, field="extracted directory")
            directories.add(relative)
        for name in child_files:
            child = current_path / name
            metadata = child.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                raise BundleExtractionError(
                    f"extracted tree contains a symlink or special file: {child}"
                )
            relative = child.relative_to(root).as_posix()
            _validate_relative_posix_path(relative, field="extracted file")
            files.add(relative)
    return files, directories


def verify_extracted_bundle(
    bundle: bytes | VerifiedReproductionBundle, root: Path | str
) -> None:
    """Verify an extracted tree exactly, including modes and extra paths."""

    verified = _coerce_verified(bundle)
    root_path = Path(root)
    try:
        root_metadata = root_path.lstat()
    except FileNotFoundError as exc:
        raise BundleExtractionError(f"extraction root does not exist: {root_path}") from exc
    if stat.S_ISLNK(root_metadata.st_mode) or not stat.S_ISDIR(root_metadata.st_mode):
        raise BundleExtractionError("extraction root must be a real directory")
    actual_files, actual_directories = _walk_extracted(root_path)
    declared_paths = tuple(item.path for item in verified.manifest.files)
    expected_files = {MANIFEST_PATH, *declared_paths}
    expected_directories = _path_parent_set((MANIFEST_PATH, *declared_paths))
    if actual_files != expected_files:
        raise BundleExtractionError(
            "extracted file inventory mismatch; "
            f"missing={sorted(expected_files - actual_files)!r}, "
            f"extra={sorted(actual_files - expected_files)!r}"
        )
    if actual_directories != expected_directories:
        raise BundleExtractionError(
            "extracted directory inventory mismatch; "
            f"missing={sorted(expected_directories - actual_directories)!r}, "
            f"extra={sorted(actual_directories - expected_directories)!r}"
        )
    manifest_bytes = canonical_json_bytes(verified.manifest.to_dict())
    expected_payloads = {MANIFEST_PATH: manifest_bytes, **dict(verified._payload_items)}
    declared_by_path = {item.path: item for item in verified.manifest.files}
    for relative in sorted(expected_files):
        path = root_path.joinpath(*relative.split("/"))
        payload = path.read_bytes()
        if not hmac.compare_digest(payload, expected_payloads[relative]):
            raise BundleExtractionError(f"extracted bytes drifted for {relative!r}")
        expected_mode = (
            _EXECUTABLE_MODE
            if relative != MANIFEST_PATH and declared_by_path[relative].executable
            else _FILE_MODE
        )
        actual_mode = stat.S_IMODE(path.stat().st_mode)
        if actual_mode != expected_mode:
            raise BundleExtractionError(
                f"extracted mode mismatch for {relative!r}: expected "
                f"{expected_mode:o}, got {actual_mode:o}"
            )


def extract_reproduction_bundle(
    bundle: bytes | VerifiedReproductionBundle, destination: Path | str
) -> tuple[Path, ...]:
    """Safely extract into an absent or completely empty real directory.

    Every file is opened with exclusive creation, so no existing file is ever
    replaced.  The complete materialized tree is re-read and verified before
    this function returns.
    """

    verified = _coerce_verified(bundle)
    destination_path = Path(destination)
    if destination_path.name in {"", ".", ".."}:
        raise BundleExtractionError("destination must be a narrow directory path")
    if destination_path.exists() or destination_path.is_symlink():
        try:
            metadata = destination_path.lstat()
        except FileNotFoundError:
            metadata = None
        if metadata is None or stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(
            metadata.st_mode
        ):
            raise BundleExtractionError(
                "destination must be absent or a real empty directory"
            )
        if any(destination_path.iterdir()):
            raise BundleExtractionError(
                "refusing to extract over a non-empty destination"
            )
    else:
        try:
            destination_path.mkdir(mode=_DIRECTORY_MODE, parents=False, exist_ok=False)
        except (FileNotFoundError, FileExistsError, OSError) as exc:
            raise BundleExtractionError(f"cannot create extraction destination: {exc}") from exc
    os.chmod(destination_path, _DIRECTORY_MODE, follow_symlinks=False)

    manifest_bytes = canonical_json_bytes(verified.manifest.to_dict())
    archive_items: tuple[tuple[str, bytes, bool], ...] = (
        (MANIFEST_PATH, manifest_bytes, False),
        *(
            (declared.path, verified.read_file(declared.path), declared.executable)
            for declared in verified.manifest.files
        ),
    )
    written: list[Path] = []
    try:
        for relative, payload, executable in archive_items:
            components = relative.split("/")
            parent = destination_path
            for component in components[:-1]:
                parent = parent / component
                if parent.exists() or parent.is_symlink():
                    metadata = parent.lstat()
                    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(
                        metadata.st_mode
                    ):
                        raise BundleExtractionError(
                            f"unsafe existing extraction component: {parent}"
                        )
                else:
                    parent.mkdir(mode=_DIRECTORY_MODE, exist_ok=False)
                    os.chmod(parent, _DIRECTORY_MODE, follow_symlinks=False)
            target = parent / components[-1]
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(
                target,
                flags,
                _EXECUTABLE_MODE if executable else _FILE_MODE,
            )
            try:
                view = memoryview(payload)
                while view:
                    count = os.write(descriptor, view)
                    if count <= 0:
                        raise BundleExtractionError(
                            f"short write while extracting {relative!r}"
                        )
                    view = view[count:]
                os.fchmod(
                    descriptor, _EXECUTABLE_MODE if executable else _FILE_MODE
                )
            finally:
                os.close(descriptor)
            written.append(target)
    except (BundleExtractionError, FileExistsError, OSError) as exc:
        if isinstance(exc, BundleExtractionError):
            raise
        raise BundleExtractionError(f"safe extraction failed: {exc}") from exc
    verify_extracted_bundle(verified, destination_path)
    return tuple(written)


def _require_compatible_platform(manifest: ReproductionBundleManifest) -> None:
    actual = current_platform_constraints()
    for key, expected in manifest.required_platform.items():
        observed = actual[key]
        if observed != expected:
            raise IsolationError(
                f"bundle requires platform {key}={expected!r}, observed {observed!r}"
            )


@runtime_checkable
class LimitEnforcingExecutor(Protocol):
    """Explicit capability hook required for non-reference executors.

    Returning true asserts that ``execute`` enforces every isolation and
    resource field in the exact supplied request, including disabled network
    and ``process_limit``.  Merely implementing ``Executor.execute`` is not
    sufficient at this trust boundary.
    """

    interface_version: str

    def can_enforce(self, request: ExecutionRequest) -> bool: ...

    def execute(self, request: ExecutionRequest) -> ExecutionResult: ...


def _require_executor_capability(executor: Executor, request: ExecutionRequest) -> None:
    # Only the exact audited reference class receives an intrinsic capability
    # grant.  A subclass may replace ``execute`` and therefore has to make the
    # same explicit assertion as every other custom executor.
    if type(executor) is LocalExecutor:
        if request.network_policy != "disabled" or request.process_limit != 1:
            raise IsolationError(
                "LocalExecutor can enforce bundle commands only with disabled "
                "network and process_limit=1; provide an explicitly "
                "limit-enforcing executor for declared child processes"
            )
        return
    hook = getattr(executor, "can_enforce", None)
    if not callable(hook):
        raise IsolationError(
            "custom bundle executors must implement can_enforce(request)"
        )
    try:
        supported = hook(request)
    except Exception as exc:
        raise IsolationError("custom executor capability check failed") from exc
    if supported is not True:
        raise IsolationError(
            "custom executor did not affirm enforcement of the declared limits"
        )


def _select_command(
    manifest: ReproductionBundleManifest,
    *,
    command_digest: str,
    level: ReproductionLevel,
) -> BundleCommand:
    try:
        validate_digest(command_digest)
    except DigestValidationError as exc:
        raise BundleExecutionError("requested command digest is malformed") from exc
    if not isinstance(level, ReproductionLevel):
        try:
            level = ReproductionLevel(level)
        except (TypeError, ValueError) as exc:
            raise BundleExecutionError("requested reproduction level is invalid") from exc
    matches = [
        command
        for command in manifest.commands
        if command.command_digest == command_digest and command.level is level
    ]
    if len(matches) != 1:
        raise BundleExecutionError(
            "requested command digest and reproduction level do not identify "
            "exactly one verified manifest command"
        )
    command = matches[0]
    command.require_valid_digest()
    return command


def _materialize_command_argv(
    command: BundleCommand,
    cwd: Path,
    bundle_root: Path,
    executor: Executor,
) -> tuple[tuple[str, ...], Path, bytes]:
    """Resolve and byte-pin argv[0] before it reaches an executor.

    Slash-containing relative names are resolved only inside the extracted
    bundle.  Aliases and absolute names use LocalExecutor's frozen ambient
    resolver.  A custom executor receives the resulting absolute path rather
    than being allowed to reinterpret an alias.
    """

    executable = command.argv[0]
    if "/" in executable and not executable.startswith("/"):
        candidate = cwd.joinpath(*executable.split("/"))
        try:
            metadata = candidate.lstat()
        except FileNotFoundError as exc:
            raise BundleExecutionError(
                f"bundle-relative executable does not exist: {executable!r}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise BundleExecutionError(
                f"bundle-relative executable is not a regular file: {executable!r}"
            )
        resolved_candidate = candidate.resolve(strict=True)
        resolved_root = bundle_root.resolve(strict=True)
        if (
            resolved_candidate != resolved_root
            and resolved_root not in resolved_candidate.parents
        ):
            raise BundleExecutionError(
                f"bundle-relative executable escapes the bundle root: {executable!r}"
            )
        if not os.access(candidate, os.X_OK):
            raise BundleExecutionError(
                f"bundle-relative executable is not executable: {executable!r}"
            )
        resolved = resolved_candidate
    else:
        # Only the exact reference executor may contribute an explicit alias
        # override.  Other executors receive a path selected by the audited
        # frozen ambient resolver, which prevents executor-specific PATH drift.
        resolver = executor if type(executor) is LocalExecutor else LocalExecutor()
        try:
            resolved, resolved_digest = resolver.resolved_executable_identity(
                executable
            )
        except (OSError, RuntimeError, SchemaError) as exc:
            raise BundleExecutionError(
                f"cannot resolve declared executable {executable!r}"
            ) from exc
        if not hmac.compare_digest(resolved_digest, command.executable_digest):
            raise BundleExecutionError(
                f"executable digest mismatch for {executable!r}"
            )

    try:
        executable_bytes = resolved.read_bytes()
    except OSError as exc:
        raise BundleExecutionError(
            f"cannot read resolved executable bytes for {executable!r}"
        ) from exc
    actual_digest = sha256_digest(executable_bytes)
    if not hmac.compare_digest(actual_digest, command.executable_digest):
        raise BundleExecutionError(
            f"executable digest mismatch for {executable!r}"
        )
    return (
        (resolved.as_posix(), *command.argv[1:]),
        resolved,
        executable_bytes,
    )


def _capture_output_items(
    result: ExecutionResult, output_directory: Path
) -> tuple[tuple[str, bytes], ...]:
    """Copy regular output files into canonical path order before returning."""

    if not result.output_paths:
        return ()
    try:
        output_root = output_directory.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise BundleExecutionError(
            "executor reported outputs without a real output directory",
            result=result,
        ) from exc
    captured: list[tuple[str, bytes]] = []
    for raw_path in result.output_paths:
        if not isinstance(raw_path, Path):
            raise BundleExecutionError(
                "executor output paths must be pathlib.Path instances", result=result
            )
        try:
            metadata = raw_path.lstat()
            resolved = raw_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise BundleExecutionError(
                "executor reported an unreadable output path", result=result
            ) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise BundleExecutionError(
                "executor reported a symlink or non-regular output", result=result
            )
        if output_root not in resolved.parents:
            raise BundleExecutionError(
                "executor reported an output outside its writable directory",
                result=result,
            )
        relative = resolved.relative_to(output_root).as_posix()
        _validate_relative_posix_path(relative, field="executor output path")
        try:
            payload = resolved.read_bytes()
        except OSError as exc:
            raise BundleExecutionError(
                "executor output became unreadable", result=result
            ) from exc
        captured.append((relative, payload))
    ordered = tuple(sorted(captured, key=lambda item: item[0]))
    paths = tuple(path for path, _payload in ordered)
    if len(paths) != len(set(paths)):
        raise BundleExecutionError(
            "executor reported duplicate output paths", result=result
        )
    return ordered


def run_reproduction_command_with_evidence(
    bundle: bytes | VerifiedReproductionBundle,
    *,
    command_digest: str,
    level: ReproductionLevel,
    output_directory: Path | str,
    executor: Executor | None = None,
    environment: Mapping[str, str] | None = None,
    extraction_directory: Path | str | None = None,
) -> ReproductionCommandRun:
    """Run one command and retain all bytes needed by the core issuer."""

    verified = _coerce_verified(bundle)
    _require_compatible_platform(verified.manifest)
    command = _select_command(
        verified.manifest, command_digest=command_digest, level=level
    )
    selected_executor: Executor = executor if executor is not None else LocalExecutor()
    output_path = Path(output_directory)
    supplied_environment: Mapping[str, str] = (
        {} if environment is None else environment
    )
    if not isinstance(supplied_environment, Mapping):
        raise TypeError("environment must be a mapping")
    environment_items: list[tuple[str, str]] = []
    for key, value in supplied_environment.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise SchemaError("execution environment must map strings to strings")
        environment_items.append((key, value))
    frozen_environment = dict(sorted(environment_items))

    if extraction_directory is None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-bundle-")
        root = Path(temporary.name) / "contents"
        cleanup = temporary
    else:
        root = Path(extraction_directory)
        cleanup = None
    try:
        if root.exists() and not root.is_symlink() and root.is_dir() and any(root.iterdir()):
            verify_extracted_bundle(verified, root)
        else:
            extract_reproduction_bundle(verified, root)
        cwd = root if command.cwd == "." else root.joinpath(*command.cwd.split("/"))
        metadata = cwd.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise BundleExecutionError("declared command cwd is not a real directory")
        argv, resolved_executable, executable_bytes = _materialize_command_argv(
            command, cwd, root, selected_executor
        )
        root_resolved = root.resolve(strict=True)
        output_resolved = output_path.resolve(strict=False)
        if (
            output_resolved == root_resolved
            or output_resolved in root_resolved.parents
            or root_resolved in output_resolved.parents
        ):
            raise IsolationError(
                "bundle input tree and writable output directory must be disjoint"
            )
        request = ExecutionRequest(
            attempt_id=f"reproduce-{command.command_digest.removeprefix('sha256:')}",
            node_spec_digest=command.command_digest,
            command=argv,
            input_paths=(root,),
            output_directory=output_path,
            working_directory=cwd,
            environment=frozen_environment,
            timeout_seconds=float(command.timeout_seconds),
            memory_bytes=command.memory_bytes,
            process_limit=command.process_limit,
            network_policy="disabled",
        )
        _require_executor_capability(selected_executor, request)
        result = selected_executor.execute(request)
        if not isinstance(result, ExecutionResult):
            raise BundleExecutionError("executor returned an invalid result object")
        expected_status = "succeeded" if command.expected_exit_code == 0 else "failed"
        if (
            result.timed_out
            or result.exit_status != expected_status
            or result.exit_code != command.expected_exit_code
        ):
            raise BundleExecutionError(
                f"command exited {result.exit_code!r}; expected "
                f"{command.expected_exit_code}",
                result=result,
            )
        try:
            executable_after = resolved_executable.read_bytes()
        except OSError as exc:
            raise BundleExecutionError(
                "resolved executable became unreadable after execution", result=result
            ) from exc
        if not hmac.compare_digest(executable_bytes, executable_after):
            raise BundleExecutionError(
                "resolved executable bytes changed during execution", result=result
            )
        output_items = _capture_output_items(result, output_path)
        return ReproductionCommandRun(
            verified_bundle=verified,
            command=command,
            result=result,
            resolved_executable_path=resolved_executable.as_posix(),
            executable_bytes=executable_bytes,
            environment_items=tuple(sorted(environment_items)),
            output_items=output_items,
        )
    finally:
        if cleanup is not None:
            cleanup.cleanup()


def run_reproduction_command(
    bundle: bytes | VerifiedReproductionBundle,
    *,
    command_digest: str,
    level: ReproductionLevel,
    output_directory: Path | str,
    executor: Executor | None = None,
    environment: Mapping[str, str] | None = None,
    extraction_directory: Path | str | None = None,
) -> ExecutionResult:
    """Run exactly one declared command under an enforcing offline executor.

    The default reference executor supports the particularly narrow and useful
    result-verification profile ``process_limit=1``.  A build that declares
    child processes must supply a custom executor whose ``can_enforce`` hook
    explicitly accepts the complete request.  The request always disables
    network access; there is no downgrade path.
    """

    return run_reproduction_command_with_evidence(
        bundle,
        command_digest=command_digest,
        level=level,
        output_directory=output_directory,
        executor=executor,
        environment=environment,
        extraction_directory=extraction_directory,
    ).result


class OfflineBundleRunner:
    """Small stateful facade around :func:`run_reproduction_command`."""

    def __init__(self, executor: Executor | None = None) -> None:
        self._executor = executor

    def run(
        self,
        bundle: bytes | VerifiedReproductionBundle,
        *,
        command_digest: str,
        level: ReproductionLevel,
        output_directory: Path | str,
        environment: Mapping[str, str] | None = None,
        extraction_directory: Path | str | None = None,
    ) -> ExecutionResult:
        return run_reproduction_command(
            bundle,
            command_digest=command_digest,
            level=level,
            output_directory=output_directory,
            executor=self._executor,
            environment=environment,
            extraction_directory=extraction_directory,
        )


# Concise aliases for callers that already operate in the bundle namespace.
build_bundle = build_reproduction_bundle
verify_bundle = verify_reproduction_bundle
extract_bundle = extract_reproduction_bundle
run_bundle_command = run_reproduction_command


__all__ = [
    "BundleCommand",
    "BundleExecutionError",
    "BundleExtractionError",
    "BundleFile",
    "BundleVerificationError",
    "LimitEnforcingExecutor",
    "MANIFEST_MEDIA_TYPE",
    "MANIFEST_PATH",
    "OfflineBundleRunner",
    "ReproductionBundleManifest",
    "ReproductionCommandRun",
    "VerifiedReproductionBundle",
    "build_bundle",
    "build_reproduction_bundle",
    "bundle_digest",
    "current_platform_constraints",
    "extract_bundle",
    "extract_reproduction_bundle",
    "run_bundle_command",
    "run_reproduction_command",
    "run_reproduction_command_with_evidence",
    "verify_bundle",
    "verify_extracted_bundle",
    "verify_reproduction_bundle",
]
