"""Knowledge-controlled live Codex composition for the Spider campaign.

The generic Codex worker owns process execution and output capture.  This
module supplies the narrower deployment boundary used by the end-to-end
Spider experiment:

* only bubblewrap isolation is constructible;
* the exact model and canonical Spider action are recovered from ordinary
  CAS bytes before an executor is returned;
* the visible runtime roots, exact read-only Codex authentication file, and
  per-invocation in-memory Codex state mount are explicit and fail closed; and
* a credential-free canonical manifest is content-addressed and exposed as
  the boundary profile bound by the campaign backend manifest.

Authentication bytes are intentionally neither read nor hashed here.  The
only accepted host Codex-home surface is one private, regular ``auth.json``
file.  That exact file is mounted read-only over a fresh writable tmpfs used
by the outer Codex process.  Model-launched commands cannot read or write the
tmpfs, and the tmpfs disappears with the invocation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CODEX_BUBBLEWRAP_AUTH_MOUNT,
    CODEX_BUBBLEWRAP_FILESYSTEM_POLICY,
    CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
    CODEX_BUBBLEWRAP_RIPGREP_MOUNT,
    CODEX_BUBBLEWRAP_STATE_MOUNT,
    CODEX_DISABLED_HOSTED_FEATURES,
    CODEX_DEFAULT_COMMAND_SEARCH_PATHS,
    CODEX_WORKER_PROFILE,
    CodexCliResearchWorker,
    CodexFilesystemIsolation,
    CodexWorkerConfig,
    CodexWorkerConfigurationError,
    codex_bubblewrap_filesystem_policy,
)
from proofgraph_research.models import ProposedResearchAction
from proofgraph_research.native_resources import tool_environment
from proofgraph_research.runtime_activity import ResearchRuntimeActivitySink

from .end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    SPIDER_CODEX_LEAN_MAX_BYTES,
    SPIDER_CODEX_MAX_WALL_TIME_MS,
    SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE,
    SpiderCodexRoleChecker,
    SpiderCodexRoleTask,
    build_spider_codex_role_action,
    spider_codex_checker_identity,
    spider_codex_output_role_specs,
)
from .end_to_end_lean import (
    PINNED_LEAN_PRODUCTION_COMMAND,
    resolved_lean_toolchain_digest,
)
from .lean_role_runtime import (
    LEAN_ROLE_RUNTIME_PROFILE,
    SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
    SPIDER_LEAN_ROLE_RUNTIME_ROOT,
    LeanRoleRuntimeError,
    inspect_lean_role_runtime,
)


class SpiderLiveCodexBoundaryError(ValueError):
    """The live Spider Codex deployment or action binding is unsafe."""


SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderLiveCodexBoundaryManifest@7"
)
SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE: Final[str] = (
    "proofgraph.spiders.research.live-codex-boundary/7"
)
SPIDER_LIVE_CODEX_LEAN_ROLES: Final[tuple[str, ...]] = (
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
)
SPIDER_LIVE_CODEX_AUTH_ENTRIES: Final[tuple[str, ...]] = ("auth.json",)
SPIDER_LIVE_CODEX_CONFIG_OVERRIDES: Final[tuple[tuple[str, str], ...]] = ()
SPIDER_LIVE_CODEX_INHERITED_ENVIRONMENT_NAMES: Final[tuple[str, ...]] = ()
SPIDER_LIVE_CODEX_TOOL_THREADS: Final[int] = 4
SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG: Final[tuple[tuple[str, str], ...]] = tuple(
    sorted(
        (
            ("agents.enabled", "false"),
            ("approval_policy", '"never"'),
            (
                "default_permissions",
                f'"{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}"',
            ),
            *(
                (f"features.{name}", "false")
                for name in CODEX_DISABLED_HOSTED_FEATURES
            ),
            (
                f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem",
                CODEX_BUBBLEWRAP_FILESYSTEM_POLICY,
            ),
            (
                f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.network.enabled",
                "true",
            ),
            ("orchestrator.mcp.enabled", "false"),
            ("orchestrator.skills.enabled", "false"),
            ("shell_environment_policy.inherit", '"none"'),
            ("shell_environment_policy.set.HOME", '"/workspace/home"'),
            ("shell_environment_policy.set.PATH", '"/usr/local/bin:/usr/bin:/bin"'),
            ("shell_environment_policy.set.TMPDIR", '"/workspace/tmp"'),
            *((f"shell_environment_policy.set.{name}", json.dumps(value))
              for name, value in tool_environment(SPIDER_LIVE_CODEX_TOOL_THREADS).items()),
            ("skills.bundled.enabled", "false"),
            ("skills.include_instructions", "false"),
            ("web_search", '"live"'),
        )
    )
)


def _effective_config_with_command_path(
    command_search_paths: tuple[Path, ...],
    model_read_only_paths: tuple[Path, ...],
) -> tuple[tuple[str, str], ...]:
    value = json.dumps(":".join(path.as_posix() for path in command_search_paths))
    configured = tuple(
        sorted(
            (
                key,
                (
                    value
                    if key == "shell_environment_policy.set.PATH"
                    else codex_bubblewrap_filesystem_policy(
                        model_read_only_paths,
                    )
                    if key
                    == f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
                    else current
                ),
            )
            for key, current in SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG
        )
    )
    return configured
SPIDER_LIVE_CODEX_LIMITS: Final[tuple[tuple[str, int], ...]] = (
    ("max_event_bytes", 1024 * 1024),
    ("max_event_count", 20_000),
    ("max_last_message_bytes", 2 * 1024 * 1024),
    ("max_output_entries", 32),
    ("max_output_file_bytes", SPIDER_CODEX_LEAN_MAX_BYTES),
    ("max_prompt_bytes", 512 * 1024),
    ("max_stderr_bytes", 2 * 1024 * 1024),
    ("max_stdout_bytes", 8 * 1024 * 1024),
    ("max_total_input_bytes", 128 * 1024 * 1024),
    ("max_total_output_bytes", 2 * SPIDER_CODEX_LEAN_MAX_BYTES),
    ("max_wall_time_ms", SPIDER_CODEX_MAX_WALL_TIME_MS),
)

_MODEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,127}\Z")
_MAX_MANIFEST_BYTES = 128 * 1024
_MAX_EXECUTABLE_BYTES = 1 << 30
_MAX_AUTH_BYTES = 1024 * 1024
_MAX_RUNTIME_ROOTS = 256
_MAX_RUNTIME_ROOT_ENTRIES = 4096
_MAX_RUNTIME_ROOT_BYTES = 128 * 1024 * 1024
_MAX_RUNTIME_TOTAL_ENTRIES = 16_384
_MAX_RUNTIME_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT: Final[Path] = Path(
    "/root/.elan/toolchains/leanprover--lean4---v4.32.2"
)
_PINNED_LEAN_IDENTITY_PROFILE: Final[str] = (
    "proofgraph.spiders.research.pinned-lean-toolchain-runtime/1"
)
_FIXTURE_LEAN_IDENTITY_PROFILE: Final[str] = (
    "proofgraph.spiders.research.fixture-lean-toolchain-runtime/1"
)
_RUNTIME_ROOT_IDENTITY_FIELDS: Final[frozenset[str]] = frozenset(
    {"entry_count", "kind", "mode", "path", "payload_digest", "total_bytes"}
)
_MANIFEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authority_effect",
        "bubblewrap_executable",
        "codex_executable",
        "codex_home_surface",
        "executor_profile",
        "filesystem_isolation",
        "hosted_web_search",
        "inherited_environment_names",
        "limits",
        "lean_role_runtime",
        "model",
        "model_command_aliases",
        "model_command_network",
        "read_only_runtime_roots",
        "read_only_runtime_root_identities",
        "runner_effective_config",
        "sandbox",
        "schema_version",
        "scratch_root",
        "type",
        "worker_profile",
    }
)


def _fail(message: str) -> None:
    raise SpiderLiveCodexBoundaryError(message)


def _canonical_directory(path: object, label: str) -> Path:
    if type(path) is not type(Path()) or not path.is_absolute():
        _fail(f"{label} must be an absolute Path")
    assert isinstance(path, Path)
    if path.is_symlink():
        _fail(f"{label} must not be a symbolic link")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLiveCodexBoundaryError(f"{label} does not resolve") from exc
    if resolved != path or not path.is_dir():
        _fail(f"{label} must be a canonical directory")
    return path


def _paths_overlap(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _canonical_executable(path: object, label: str) -> Path:
    if type(path) is not type(Path()) or not path.is_absolute():
        _fail(f"{label} must be an absolute Path")
    assert isinstance(path, Path)
    if path.is_symlink():
        _fail(f"{label} must not be a symbolic link")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLiveCodexBoundaryError(f"{label} does not resolve") from exc
    if resolved != path or not path.is_file():
        _fail(f"{label} must be a canonical regular file")
    if not os.access(path, os.X_OK):
        _fail(f"{label} must be executable")
    return path


def _regular_file_identity(
    path: object,
    label: str,
) -> tuple[str, int]:
    path = _canonical_executable(path, label)

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
        try:
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_size <= 0
                or before.st_size > _MAX_EXECUTABLE_BYTES
            ):
                _fail(f"{label} is outside its regular-file byte bound")
            digest = hashlib.sha256()
            observed = 0
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                observed += len(chunk)
                if observed > _MAX_EXECUTABLE_BYTES:
                    _fail(f"{label} exceeds its byte bound")
                digest.update(chunk)
            after = os.fstat(descriptor)
            if (
                before.st_dev != after.st_dev
                or before.st_ino != after.st_ino
                or before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or observed != before.st_size
            ):
                _fail(f"{label} changed while its identity was captured")
            return f"sha256:{digest.hexdigest()}", observed
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise SpiderLiveCodexBoundaryError(
            f"{label} could not be read safely"
        ) from exc


def _manifest_path(value: object, label: str) -> str:
    if type(value) is not str or not value or "\x00" in value:
        _fail(f"{label} must be a bounded absolute path")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise SpiderLiveCodexBoundaryError(
            f"{label} must be valid UTF-8"
        ) from exc
    path = PurePosixPath(value)
    if (
        len(encoded) > 4096
        or not path.is_absolute()
        or path == PurePosixPath("/")
        or path.as_posix() != value
        or any(part in {"", ".", ".."} for part in path.parts[1:])
    ):
        _fail(f"{label} must be a normalized non-root absolute path")
    return value


def _limits_dict() -> dict[str, int]:
    return dict(SPIDER_LIVE_CODEX_LIMITS)


def _runtime_tree_file_digest(
    path: Path,
    expected: os.stat_result,
) -> tuple[str, int]:
    """Hash one already-inventoried regular file without following a swap."""

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        before = os.fstat(descriptor)
        expected_identity = (
            expected.st_mode,
            expected.st_dev,
            expected.st_ino,
            expected.st_nlink,
            expected.st_size,
            expected.st_mtime_ns,
            expected.st_ctime_ns,
        )
        before_identity = (
            before.st_mode,
            before.st_dev,
            before.st_ino,
            before.st_nlink,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        if not stat.S_ISREG(before.st_mode) or before_identity != expected_identity:
            _fail("live Codex runtime tree changed before a file was captured")
        digest = hashlib.sha256()
        observed = 0
        while observed < before.st_size:
            chunk = os.read(
                descriptor,
                min(1024 * 1024, before.st_size - observed),
            )
            if not chunk:
                _fail("live Codex runtime tree file ended during capture")
            observed += len(chunk)
            digest.update(chunk)
        if os.read(descriptor, 1):
            _fail("live Codex runtime tree file grew during capture")
        after = os.fstat(descriptor)
        after_identity = (
            after.st_mode,
            after.st_dev,
            after.st_ino,
            after.st_nlink,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if observed != before.st_size or after_identity != before_identity:
            _fail("live Codex runtime tree changed while a file was captured")
        return f"sha256:{digest.hexdigest()}", observed
    except OSError as exc:
        raise SpiderLiveCodexBoundaryError(
            "live Codex runtime tree file could not be captured safely"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _bounded_runtime_root_identity_dict(
    path: Path,
    *,
    max_directory_entries: int,
    max_directory_bytes: int,
    max_identity_bytes: int | None,
) -> dict[str, object]:
    """Capture all bytes in one read-only tree under caller-owned bounds.

    This raw form lets another fail-closed boundary reuse the exact same tree
    scanner with its own explicit inventory limits.  Directory file payloads
    and the canonical identity are hashed incrementally, so the byte caps are
    real allocation bounds rather than post-allocation checks.  Standalone
    file roots intentionally retain the pre-existing executable-file limit.
    The Spider manifest wrapper below retains the original, narrower Spider
    limits and schema.
    """

    if (
        type(max_directory_entries) is not int
        or max_directory_entries < 1
        or type(max_directory_bytes) is not int
        or max_directory_bytes < 1
        or (
            max_identity_bytes is not None
            and (
                type(max_identity_bytes) is not int
                or max_identity_bytes < 1
            )
        )
    ):
        _fail("live Codex runtime capture bounds are invalid")

    if type(path) is not type(Path()) or not path.is_absolute():
        _fail("live Codex runtime root must be an absolute Path")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderLiveCodexBoundaryError(
            "live Codex runtime root does not resolve"
        ) from exc
    if resolved.is_file():
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor: int | None = None
        try:
            descriptor = os.open(resolved, flags)
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                _fail("live Codex runtime file is not regular")
            if not 0 < metadata.st_size <= _MAX_EXECUTABLE_BYTES:
                _fail("live Codex runtime file is outside its byte bound")
            digest = hashlib.sha256()
            observed = 0
            while observed < metadata.st_size:
                chunk = os.read(
                    descriptor,
                    min(1024 * 1024, metadata.st_size - observed),
                )
                if not chunk:
                    _fail("live Codex runtime file ended during capture")
                observed += len(chunk)
                digest.update(chunk)
            if os.read(descriptor, 1):
                _fail("live Codex runtime file grew during capture")
            after = os.fstat(descriptor)
        except OSError as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex runtime file could not be captured"
            ) from exc
        finally:
            if descriptor is not None:
                os.close(descriptor)
        if (
            observed != metadata.st_size
            or metadata.st_dev != after.st_dev
            or metadata.st_ino != after.st_ino
            or metadata.st_mode != after.st_mode
            or metadata.st_size != after.st_size
            or metadata.st_mtime_ns != after.st_mtime_ns
            or metadata.st_ctime_ns != after.st_ctime_ns
        ):
            _fail("live Codex runtime file changed while it was captured")
        return {
            "entry_count": 1,
            "kind": "file",
            "mode": stat.S_IMODE(metadata.st_mode),
            "path": path.as_posix(),
            "payload_digest": f"sha256:{digest.hexdigest()}",
            "total_bytes": observed,
        }
    if not resolved.is_dir():
        _fail("live Codex runtime root must resolve to a file or directory")

    root_before = resolved.stat()
    identity_digest = hashlib.sha256()
    identity_digest.update(b"[")
    identity_bytes = 1
    entry_count = 0
    total_bytes = 0

    def retain(entry: dict[str, object]) -> None:
        nonlocal entry_count, identity_bytes
        entry_count += 1
        if entry_count > max_directory_entries:
            _fail(
                f"live Codex runtime directory {path} exceeds its entry bound: "
                f"{entry_count} > {max_directory_entries}"
            )
        encoded = canonical_json_bytes(entry)
        separator = b"" if entry_count == 1 else b","
        projected = identity_bytes + len(separator) + len(encoded) + 1
        if max_identity_bytes is not None and projected > max_identity_bytes:
            _fail(
                f"live Codex runtime directory {path} identity exceeds its "
                f"byte bound: {projected} > {max_identity_bytes}"
            )
        identity_digest.update(separator)
        identity_digest.update(encoded)
        identity_bytes += len(separator) + len(encoded)

    for current, directory_names, file_names in os.walk(
        resolved,
        topdown=True,
        followlinks=False,
    ):
        directory_names.sort()
        file_names.sort()
        current_path = Path(current)
        retained_directories: list[str] = []
        for name in directory_names:
            child = current_path / name
            child_metadata = child.lstat()
            relative = child.relative_to(resolved).as_posix()
            if stat.S_ISLNK(child_metadata.st_mode):
                retain(
                    {
                        "kind": "symlink",
                        "mode": stat.S_IMODE(child_metadata.st_mode),
                        "path": relative,
                        "target": os.readlink(child),
                    }
                )
            elif stat.S_ISDIR(child_metadata.st_mode):
                retained_directories.append(name)
                retain(
                    {
                        "kind": "directory",
                        "mode": stat.S_IMODE(child_metadata.st_mode),
                        "path": relative,
                    }
                )
            else:
                _fail("live Codex runtime tree has an unsafe directory entry")
        directory_names[:] = retained_directories
        for name in file_names:
            child = current_path / name
            child_metadata = child.lstat()
            relative = child.relative_to(resolved).as_posix()
            if stat.S_ISLNK(child_metadata.st_mode):
                entry: dict[str, object] = {
                    "kind": "symlink",
                    "mode": stat.S_IMODE(child_metadata.st_mode),
                    "path": relative,
                    "target": os.readlink(child),
                }
            elif stat.S_ISREG(child_metadata.st_mode):
                total_bytes += child_metadata.st_size
                if total_bytes > max_directory_bytes:
                    _fail(
                        f"live Codex runtime directory {path} exceeds its byte "
                        f"bound: {total_bytes} > {max_directory_bytes}"
                    )
                payload_digest, observed = _runtime_tree_file_digest(
                    child,
                    child_metadata,
                )
                entry = {
                    "kind": "file",
                    "mode": stat.S_IMODE(child_metadata.st_mode),
                    "path": relative,
                    "payload_digest": payload_digest,
                    "size_bytes": observed,
                }
            else:
                _fail("live Codex runtime tree has an unsafe file entry")
            retain(entry)
    root_after = resolved.stat()
    if (
        root_before.st_dev != root_after.st_dev
        or root_before.st_ino != root_after.st_ino
        or root_before.st_mode != root_after.st_mode
        or root_before.st_mtime_ns != root_after.st_mtime_ns
        or root_before.st_ctime_ns != root_after.st_ctime_ns
    ):
        _fail("live Codex runtime directory changed while it was captured")
    if max_identity_bytes is not None and identity_bytes + 1 > max_identity_bytes:
        _fail(
            f"live Codex runtime directory {path} identity exceeds its byte "
            f"bound: {identity_bytes + 1} > {max_identity_bytes}"
        )
    identity_digest.update(b"]")
    return {
        "entry_count": entry_count,
        "kind": "directory",
        "mode": stat.S_IMODE(root_after.st_mode),
        "path": path.as_posix(),
        "payload_digest": f"sha256:{identity_digest.hexdigest()}",
        "total_bytes": total_bytes,
    }


def _runtime_root_identity(path: Path) -> "SpiderLiveRuntimeRootIdentity":
    """Capture one root under the unchanged Spider manifest limits."""

    return SpiderLiveRuntimeRootIdentity.from_dict(
        _bounded_runtime_root_identity_dict(
            path,
            max_directory_entries=_MAX_RUNTIME_ROOT_ENTRIES,
            max_directory_bytes=_MAX_RUNTIME_ROOT_BYTES,
            max_identity_bytes=None,
        )
    )


def _lean_toolchain_identity(root: Path) -> tuple[str, str]:
    """Capture the Lean-role toolchain without treating it as Codex runtime.

    The production root reuses the checker boundary's complete pinned-tree
    identity.  Small alternate roots exist only for isolated boundary tests
    and receive a visibly different profile plus the ordinary bounded tree
    identity.
    """

    _canonical_directory(root, "live Codex Lean toolchain root")
    for command in ("lake", "lean"):
        _canonical_executable(
            root / "bin" / command,
            f"live Codex Lean toolchain {command}",
        )
    if root == SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT:
        return (
            _PINNED_LEAN_IDENTITY_PROFILE,
            resolved_lean_toolchain_digest(PINNED_LEAN_PRODUCTION_COMMAND),
        )
    identity = _runtime_root_identity(root)
    return (
        _FIXTURE_LEAN_IDENTITY_PROFILE,
        sha256_digest(
            canonical_json_bytes(
                {
                    "profile": _FIXTURE_LEAN_IDENTITY_PROFILE,
                    "root_identity": identity.to_dict(),
                }
            )
        ),
    )


def _lean_launcher_identity(
    root: Path,
    *,
    toolchain_root: Path,
    toolchain_digest: str,
    toolchain_identity_profile: str,
) -> tuple[str, str, "SpiderLiveRuntimeRootIdentity"]:
    """Validate and capture the dedicated wrapper/interposer runtime."""

    try:
        profile, manifest_digest = inspect_lean_role_runtime(
            root,
            toolchain_root=toolchain_root,
            toolchain_digest=toolchain_digest,
            toolchain_identity_profile=toolchain_identity_profile,
            compiler=SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
        )
    except LeanRoleRuntimeError as exc:
        raise SpiderLiveCodexBoundaryError(
            "live Codex Lean launcher runtime is invalid"
        ) from exc
    if profile != LEAN_ROLE_RUNTIME_PROFILE:
        _fail("live Codex Lean launcher profile changed")
    return profile, manifest_digest, _runtime_root_identity(root)


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderLiveRuntimeRootIdentity:
    """Credential-free content identity of one exposed runtime root."""

    path: str
    kind: str
    mode: int
    payload_digest: str
    entry_count: int
    total_bytes: int

    def __post_init__(self) -> None:
        _manifest_path(self.path, "live Codex runtime identity path")
        if self.kind not in {"directory", "file"}:
            _fail("live Codex runtime identity kind is invalid")
        if type(self.mode) is not int or not 0 <= self.mode <= 0o7777:
            _fail("live Codex runtime identity mode is invalid")
        try:
            validate_digest(self.payload_digest)
        except (TypeError, ValueError) as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex runtime identity digest is invalid"
            ) from exc
        if (
            type(self.entry_count) is not int
            or not 1 <= self.entry_count <= _MAX_RUNTIME_ROOT_ENTRIES
            or type(self.total_bytes) is not int
            or not 0
            <= self.total_bytes
            <= (
                _MAX_RUNTIME_ROOT_BYTES
                if self.kind == "directory"
                else _MAX_EXECUTABLE_BYTES
            )
        ):
            _fail("live Codex runtime identity counts are outside their bounds")
        if self.kind == "file" and self.entry_count != 1:
            _fail("live Codex runtime file identity must contain one entry")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "entry_count": self.entry_count,
            "kind": self.kind,
            "mode": self.mode,
            "path": self.path,
            "payload_digest": self.payload_digest,
            "total_bytes": self.total_bytes,
        }

    @classmethod
    def from_dict(cls, value: object) -> "SpiderLiveRuntimeRootIdentity":
        if type(value) is not dict or frozenset(value) != _RUNTIME_ROOT_IDENTITY_FIELDS:
            _fail("live Codex runtime identity fields changed")
        result = cls(
            path=value["path"],
            kind=value["kind"],
            mode=value["mode"],
            payload_digest=value["payload_digest"],
            entry_count=value["entry_count"],
            total_bytes=value["total_bytes"],
        )
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderLiveCodexBoundaryManifest:
    """Credential-free identity of one live Codex deployment boundary."""

    model: str
    codex_executable_path: str
    codex_executable_digest: str
    codex_executable_size_bytes: int
    bubblewrap_executable_path: str
    bubblewrap_executable_digest: str
    bubblewrap_executable_size_bytes: int
    ripgrep_executable_path: str
    read_only_runtime_roots: tuple[str, ...]
    read_only_runtime_root_identities: tuple[SpiderLiveRuntimeRootIdentity, ...]
    lean_toolchain_root_path: str | None
    lean_toolchain_digest: str | None
    lean_toolchain_identity_profile: str | None
    lean_launcher_root_path: str | None
    lean_launcher_root_identity: SpiderLiveRuntimeRootIdentity | None
    lean_launcher_manifest_digest: str | None
    lean_launcher_identity_profile: str | None
    codex_home_path: str
    scratch_root_path: str
    schema_version: int = 7

    def __post_init__(self) -> None:
        if type(self.model) is not str or _MODEL.fullmatch(self.model) is None:
            _fail("live Codex manifest model is invalid")
        executable = _manifest_path(
            self.codex_executable_path,
            "live Codex manifest executable path",
        )
        ripgrep = _manifest_path(
            self.ripgrep_executable_path,
            "live Codex manifest ripgrep path",
        )
        _manifest_path(
            self.bubblewrap_executable_path,
            "live Codex manifest bubblewrap path",
        )
        home = _manifest_path(
            self.codex_home_path,
            "live Codex manifest home path",
        )
        scratch = _manifest_path(
            self.scratch_root_path,
            "live Codex manifest scratch path",
        )
        for value, label in (
            (self.codex_executable_digest, "live Codex executable digest"),
            (self.bubblewrap_executable_digest, "live bubblewrap digest"),
        ):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise SpiderLiveCodexBoundaryError(
                    f"{label} must be canonical"
                ) from exc
        for value, label in (
            (self.codex_executable_size_bytes, "live Codex executable size"),
            (
                self.bubblewrap_executable_size_bytes,
                "live bubblewrap executable size",
            ),
        ):
            if type(value) is not int or not 1 <= value <= _MAX_EXECUTABLE_BYTES:
                _fail(f"{label} is outside its bound")
        if type(self.read_only_runtime_roots) is not tuple:
            _fail("live Codex runtime roots must be a tuple")
        roots = tuple(
            _manifest_path(value, f"live Codex runtime root {index}")
            for index, value in enumerate(self.read_only_runtime_roots)
        )
        if (
            not roots
            or len(roots) > _MAX_RUNTIME_ROOTS
            or roots != tuple(sorted(set(roots)))
        ):
            _fail("live Codex runtime roots must be sorted and unique")
        if (
            type(self.read_only_runtime_root_identities) is not tuple
            or any(
                type(item) is not SpiderLiveRuntimeRootIdentity
                for item in self.read_only_runtime_root_identities
            )
        ):
            _fail("live Codex runtime identities must be an exact tuple")
        for item in self.read_only_runtime_root_identities:
            item.__post_init__()
        if tuple(
            item.path for item in self.read_only_runtime_root_identities
        ) != roots:
            _fail("live Codex runtime identities differ from their roots")
        if (
            sum(
                item.entry_count
                for item in self.read_only_runtime_root_identities
            )
            > _MAX_RUNTIME_TOTAL_ENTRIES
            or sum(
                item.total_bytes
                for item in self.read_only_runtime_root_identities
            )
            > _MAX_RUNTIME_TOTAL_BYTES
        ):
            _fail("live Codex runtime inventory exceeds its aggregate bounds")
        pure_roots = tuple(PurePosixPath(item) for item in roots)
        for index, first in enumerate(pure_roots):
            for second in pure_roots[index + 1 :]:
                if (
                    first == second
                    or first in second.parents
                    or second in first.parents
                ):
                    _fail("live Codex runtime roots must not overlap")
        executable_path = PurePosixPath(executable)
        if not any(
            root == executable_path or root in executable_path.parents
            for root in pure_roots
        ):
            _fail("live Codex runtime roots do not expose its executable")
        ripgrep_path = PurePosixPath(ripgrep)
        if not any(
            root == ripgrep_path or root in ripgrep_path.parents
            for root in pure_roots
        ):
            _fail("live Codex runtime roots do not expose ripgrep")
        lean_values = (
            self.lean_toolchain_root_path,
            self.lean_toolchain_digest,
            self.lean_toolchain_identity_profile,
            self.lean_launcher_root_path,
            self.lean_launcher_root_identity,
            self.lean_launcher_manifest_digest,
            self.lean_launcher_identity_profile,
        )
        if all(value is None for value in lean_values):
            lean_root_path: PurePosixPath | None = None
            launcher_root_path: PurePosixPath | None = None
        elif any(value is None for value in lean_values):
            _fail("live Codex Lean runtime identity must be wholly present or absent")
        else:
            assert self.lean_toolchain_root_path is not None
            assert self.lean_toolchain_digest is not None
            assert self.lean_toolchain_identity_profile is not None
            assert self.lean_launcher_root_path is not None
            assert self.lean_launcher_root_identity is not None
            assert self.lean_launcher_manifest_digest is not None
            assert self.lean_launcher_identity_profile is not None
            lean_root = _manifest_path(
                self.lean_toolchain_root_path,
                "live Codex Lean toolchain root",
            )
            try:
                validate_digest(self.lean_toolchain_digest)
            except (TypeError, ValueError) as exc:
                raise SpiderLiveCodexBoundaryError(
                    "live Codex Lean toolchain digest must be canonical"
                ) from exc
            if self.lean_toolchain_identity_profile not in {
                _PINNED_LEAN_IDENTITY_PROFILE,
                _FIXTURE_LEAN_IDENTITY_PROFILE,
            }:
                _fail("live Codex Lean toolchain identity profile is invalid")
            lean_root_path = PurePosixPath(lean_root)
            pinned_root = PurePosixPath(SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT)
            if (
                self.lean_toolchain_identity_profile
                == _PINNED_LEAN_IDENTITY_PROFILE
            ) != (lean_root_path == pinned_root):
                _fail("live Codex Lean toolchain path and profile disagree")
            launcher_root = _manifest_path(
                self.lean_launcher_root_path,
                "live Codex Lean launcher root",
            )
            launcher_root_path = PurePosixPath(launcher_root)
            self.lean_launcher_root_identity.__post_init__()
            if self.lean_launcher_root_identity.path != launcher_root:
                _fail("live Codex Lean launcher identity path changed")
            try:
                validate_digest(self.lean_launcher_manifest_digest)
            except (TypeError, ValueError) as exc:
                raise SpiderLiveCodexBoundaryError(
                    "live Codex Lean launcher manifest digest is malformed"
                ) from exc
            if self.lean_launcher_identity_profile != LEAN_ROLE_RUNTIME_PROFILE:
                _fail("live Codex Lean launcher identity profile changed")
            if (
                self.lean_toolchain_identity_profile
                == _PINNED_LEAN_IDENTITY_PROFILE
            ) != (
                launcher_root_path
                == PurePosixPath(SPIDER_LEAN_ROLE_RUNTIME_ROOT)
            ):
                _fail("live Codex Lean launcher path and toolchain profile disagree")
            if (
                lean_root_path == launcher_root_path
                or lean_root_path in launcher_root_path.parents
                or launcher_root_path in lean_root_path.parents
            ):
                _fail("live Codex Lean launcher and toolchain roots overlap")
            if any(
                root == lean_root_path
                or root in lean_root_path.parents
                or lean_root_path in root.parents
                for root in pure_roots
            ):
                _fail("live Codex Lean toolchain overlaps the common runtime")
            if any(
                root == launcher_root_path
                or root in launcher_root_path.parents
                or launcher_root_path in root.parents
                for root in pure_roots
            ):
                _fail("live Codex Lean launcher overlaps the common runtime")
        home_path = PurePosixPath(home)
        scratch_path = PurePosixPath(scratch)
        if (
            home_path == scratch_path
            or home_path in scratch_path.parents
            or scratch_path in home_path.parents
            or any(
                root == home_path
                or root in home_path.parents
                or home_path in root.parents
                or root == scratch_path
                or root in scratch_path.parents
                or scratch_path in root.parents
                for root in pure_roots
            )
            or (
                lean_root_path is not None
                and (
                    lean_root_path == home_path
                    or lean_root_path in home_path.parents
                    or home_path in lean_root_path.parents
                    or lean_root_path == scratch_path
                    or lean_root_path in scratch_path.parents
                    or scratch_path in lean_root_path.parents
                )
            )
            or (
                launcher_root_path is not None
                and (
                    launcher_root_path == home_path
                    or launcher_root_path in home_path.parents
                    or home_path in launcher_root_path.parents
                    or launcher_root_path == scratch_path
                    or launcher_root_path in scratch_path.parents
                    or scratch_path in launcher_root_path.parents
                )
            )
        ):
            _fail("live Codex manifest runtime, home, and scratch roots overlap")
        if type(self.schema_version) is not int or self.schema_version != 7:
            _fail("live Codex manifest schema version is unsupported")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        lean_role_runtime: dict[str, object] | None
        if self.lean_toolchain_root_path is None:
            lean_role_runtime = None
        else:
            assert self.lean_toolchain_digest is not None
            assert self.lean_toolchain_identity_profile is not None
            assert self.lean_launcher_root_path is not None
            assert self.lean_launcher_root_identity is not None
            assert self.lean_launcher_manifest_digest is not None
            assert self.lean_launcher_identity_profile is not None
            search_paths = (
                Path(self.lean_launcher_root_path) / "bin",
                *CODEX_DEFAULT_COMMAND_SEARCH_PATHS,
            )
            role_roots = tuple(
                sorted(
                    (
                        Path(self.lean_launcher_root_path),
                        Path(self.lean_toolchain_root_path),
                    ),
                    key=lambda item: item.as_posix(),
                )
            )
            lean_role_runtime = {
                "command_search_paths": [
                    path.as_posix() for path in search_paths
                ],
                "launcher_identity_profile": (
                    self.lean_launcher_identity_profile
                ),
                "launcher_manifest_digest": (
                    self.lean_launcher_manifest_digest
                ),
                "launcher_root": self.lean_launcher_root_path,
                "launcher_root_identity": (
                    self.lean_launcher_root_identity.to_dict()
                ),
                "proc_access": "denied",
                "read_only_roots": [path.as_posix() for path in role_roots],
                "roles": list(SPIDER_LIVE_CODEX_LEAN_ROLES),
                "runner_effective_config": [
                    {"key": key, "value": value}
                    for key, value in _effective_config_with_command_path(
                        search_paths,
                        role_roots,
                    )
                ],
                "toolchain_root": self.lean_toolchain_root_path,
                "toolchain_digest": self.lean_toolchain_digest,
                "toolchain_identity_profile": (
                    self.lean_toolchain_identity_profile
                ),
                "workspace_retention": "none",
            }
        return {
            "authority_effect": "none",
            "bubblewrap_executable": {
                "path": self.bubblewrap_executable_path,
                "payload_digest": self.bubblewrap_executable_digest,
                "size_bytes": self.bubblewrap_executable_size_bytes,
            },
            "codex_executable": {
                "path": self.codex_executable_path,
                "payload_digest": self.codex_executable_digest,
                "size_bytes": self.codex_executable_size_bytes,
            },
            "codex_home_surface": {
                "auth_mount_path": CODEX_BUBBLEWRAP_AUTH_MOUNT,
                "auth_source_path": str(
                    PurePosixPath(self.codex_home_path) / "auth.json"
                ),
                "credential_contents_hashed": False,
                "credential_contents_retained": False,
                "entries": list(SPIDER_LIVE_CODEX_AUTH_ENTRIES),
                "source_path": self.codex_home_path,
                "state_mount_path": CODEX_BUBBLEWRAP_STATE_MOUNT,
                "state_retained": False,
                "state_storage": "per-invocation-tmpfs",
            },
            "executor_profile": CodexCliResearchExecutor.interface_version,
            "filesystem_isolation": "bubblewrap",
            "hosted_web_search": "live",
            "inherited_environment_names": list(
                SPIDER_LIVE_CODEX_INHERITED_ENVIRONMENT_NAMES
            ),
            "limits": _limits_dict(),
            "lean_role_runtime": lean_role_runtime,
            "model": self.model,
            "model_command_aliases": [
                {
                    "command": "rg",
                    "source_path": self.ripgrep_executable_path,
                    "target_path": CODEX_BUBBLEWRAP_RIPGREP_MOUNT,
                }
            ],
            "model_command_network": "enabled-unrestricted",
            "read_only_runtime_roots": list(self.read_only_runtime_roots),
            "read_only_runtime_root_identities": [
                item.to_dict()
                for item in self.read_only_runtime_root_identities
            ],
            "runner_effective_config": [
                {"key": key, "value": value}
                for key, value in SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG
            ],
            "sandbox": (
                f"permission-profile:{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}"
            ),
            "schema_version": self.schema_version,
            "scratch_root": self.scratch_root_path,
            "type": SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_TYPE,
            "worker_profile": CODEX_WORKER_PROFILE,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if not 0 < len(payload) <= _MAX_MANIFEST_BYTES:
            _fail("live Codex boundary manifest exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @property
    def boundary_profile(self) -> str:
        return f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{self.payload_digest}"

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderLiveCodexBoundaryManifest":
        if type(payload) is not bytes or not 0 < len(payload) <= _MAX_MANIFEST_BYTES:
            _fail("live Codex boundary manifest bytes are outside their bound")
        try:
            value = decode_canonical_object(
                payload,
                label="live Codex boundary manifest",
            )
            require_exact_keys(
                value,
                _MANIFEST_FIELDS,
                label="live Codex boundary manifest",
            )
        except ValueError as exc:
            raise SpiderLiveCodexBoundaryError(str(exc)) from exc
        assert type(value) is dict
        codex = value.get("codex_executable")
        bwrap = value.get("bubblewrap_executable")
        home = value.get("codex_home_surface")
        roots = value.get("read_only_runtime_roots")
        root_identities = value.get("read_only_runtime_root_identities")
        command_aliases = value.get("model_command_aliases")
        inherited = value.get("inherited_environment_names")
        runner_config = value.get("runner_effective_config")
        lean_runtime = value.get("lean_role_runtime")
        if (
            value.get("authority_effect") != "none"
            or value.get("executor_profile")
            != CodexCliResearchExecutor.interface_version
            or value.get("filesystem_isolation") != "bubblewrap"
            or value.get("hosted_web_search") != "live"
            or inherited != list(SPIDER_LIVE_CODEX_INHERITED_ENVIRONMENT_NAMES)
            or value.get("limits") != _limits_dict()
            or value.get("model_command_network") != "enabled-unrestricted"
            or type(command_aliases) is not list
            or len(command_aliases) != 1
            or type(command_aliases[0]) is not dict
            or command_aliases[0].get("command") != "rg"
            or command_aliases[0].get("target_path")
            != CODEX_BUBBLEWRAP_RIPGREP_MOUNT
            or frozenset(command_aliases[0])
            != {"command", "source_path", "target_path"}
            or runner_config
            != [
                {"key": key, "value": config_value}
                for key, config_value in SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG
            ]
            or value.get("sandbox")
            != f"permission-profile:{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}"
            or value.get("type") != SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_TYPE
            or value.get("worker_profile") != CODEX_WORKER_PROFILE
            or type(codex) is not dict
            or frozenset(codex) != {"path", "payload_digest", "size_bytes"}
            or type(bwrap) is not dict
            or frozenset(bwrap) != {"path", "payload_digest", "size_bytes"}
            or type(home) is not dict
            or home
            != {
                "auth_mount_path": CODEX_BUBBLEWRAP_AUTH_MOUNT,
                "auth_source_path": (
                    str(PurePosixPath(home.get("source_path")) / "auth.json")
                    if type(home) is dict and type(home.get("source_path")) is str
                    else None
                ),
                "credential_contents_hashed": False,
                "credential_contents_retained": False,
                "entries": list(SPIDER_LIVE_CODEX_AUTH_ENTRIES),
                "source_path": home.get("source_path") if type(home) is dict else None,
                "state_mount_path": CODEX_BUBBLEWRAP_STATE_MOUNT,
                "state_retained": False,
                "state_storage": "per-invocation-tmpfs",
            }
            or type(roots) is not list
            or any(type(item) is not str for item in roots)
            or type(root_identities) is not list
        ):
            _fail("live Codex boundary manifest constants or fields changed")
        if lean_runtime is not None:
            if type(lean_runtime) is not dict or frozenset(lean_runtime) != {
                "command_search_paths",
                "launcher_identity_profile",
                "launcher_manifest_digest",
                "launcher_root",
                "launcher_root_identity",
                "proc_access",
                "read_only_roots",
                "roles",
                "runner_effective_config",
                "toolchain_digest",
                "toolchain_identity_profile",
                "toolchain_root",
                "workspace_retention",
            }:
                _fail("live Codex Lean-role runtime fields changed")
            lean_root = lean_runtime.get("toolchain_root")
            launcher_root = lean_runtime.get("launcher_root")
            lean_profile = lean_runtime.get("toolchain_identity_profile")
            launcher_profile = lean_runtime.get("launcher_identity_profile")
            launcher_identity_value = lean_runtime.get("launcher_root_identity")
            if (
                type(lean_root) is not str
                or type(launcher_root) is not str
                or type(lean_profile) is not str
                or type(launcher_profile) is not str
                or type(launcher_identity_value) is not dict
            ):
                _fail("live Codex Lean-role runtime identity is malformed")
            launcher_identity = SpiderLiveRuntimeRootIdentity.from_dict(
                launcher_identity_value
            )
            search_paths = (
                Path(launcher_root) / "bin",
                *CODEX_DEFAULT_COMMAND_SEARCH_PATHS,
            )
            role_roots = tuple(
                sorted(
                    (Path(launcher_root), Path(lean_root)),
                    key=lambda item: item.as_posix(),
                )
            )
            if lean_runtime != {
                "command_search_paths": [
                    path.as_posix() for path in search_paths
                ],
                "launcher_identity_profile": launcher_profile,
                "launcher_manifest_digest": lean_runtime.get(
                    "launcher_manifest_digest"
                ),
                "launcher_root": launcher_root,
                "launcher_root_identity": launcher_identity.to_dict(),
                "proc_access": "denied",
                "read_only_roots": [path.as_posix() for path in role_roots],
                "roles": list(SPIDER_LIVE_CODEX_LEAN_ROLES),
                "runner_effective_config": [
                    {"key": key, "value": config_value}
                    for key, config_value in _effective_config_with_command_path(
                        search_paths,
                        role_roots,
                    )
                ],
                "toolchain_digest": lean_runtime.get("toolchain_digest"),
                "toolchain_identity_profile": lean_profile,
                "toolchain_root": lean_root,
                "workspace_retention": "none",
            }:
                _fail("live Codex Lean-role runtime constants changed")
        result = cls(
            model=value["model"],
            codex_executable_path=codex["path"],
            codex_executable_digest=codex["payload_digest"],
            codex_executable_size_bytes=codex["size_bytes"],
            bubblewrap_executable_path=bwrap["path"],
            bubblewrap_executable_digest=bwrap["payload_digest"],
            bubblewrap_executable_size_bytes=bwrap["size_bytes"],
            ripgrep_executable_path=command_aliases[0]["source_path"],
            read_only_runtime_roots=tuple(roots),
            read_only_runtime_root_identities=tuple(
                SpiderLiveRuntimeRootIdentity.from_dict(item)
                for item in root_identities
            ),
            lean_toolchain_root_path=(
                None if lean_runtime is None else lean_runtime["toolchain_root"]
            ),
            lean_toolchain_digest=(
                None if lean_runtime is None else lean_runtime["toolchain_digest"]
            ),
            lean_toolchain_identity_profile=(
                None
                if lean_runtime is None
                else lean_runtime["toolchain_identity_profile"]
            ),
            lean_launcher_root_path=(
                None if lean_runtime is None else lean_runtime["launcher_root"]
            ),
            lean_launcher_root_identity=(
                None
                if lean_runtime is None
                else SpiderLiveRuntimeRootIdentity.from_dict(
                    lean_runtime["launcher_root_identity"]
                )
            ),
            lean_launcher_manifest_digest=(
                None
                if lean_runtime is None
                else lean_runtime["launcher_manifest_digest"]
            ),
            lean_launcher_identity_profile=(
                None
                if lean_runtime is None
                else lean_runtime["launcher_identity_profile"]
            ),
            codex_home_path=home["source_path"],
            scratch_root_path=value["scratch_root"],
            schema_version=value["schema_version"],
        )
        if result.to_bytes() != payload:
            _fail("live Codex boundary manifest is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderLiveCodexBoundaryConfig:
    """Local paths and exact model for a knowledge-controlled Codex run."""

    model: str
    codex_executable: Path
    bubblewrap_executable: Path
    ripgrep_executable: Path
    read_only_runtime_roots: tuple[Path, ...]
    codex_home: Path
    scratch_root: Path
    lean_toolchain_root: Path | None = None
    lean_launcher_root: Path | None = None

    def __post_init__(self) -> None:
        if type(self.model) is not str or _MODEL.fullmatch(self.model) is None:
            _fail("live Codex model must be a bounded identifier")
        _canonical_executable(
            self.codex_executable,
            "live Codex executable",
        )
        _canonical_executable(
            self.bubblewrap_executable,
            "live bubblewrap executable",
        )
        _canonical_executable(
            self.ripgrep_executable,
            "live ripgrep executable",
        )
        _canonical_directory(self.codex_home, "live Codex home")
        _canonical_directory(self.scratch_root, "live Codex scratch root")
        if (self.lean_toolchain_root is None) != (self.lean_launcher_root is None):
            _fail("live Codex Lean toolchain and launcher must be paired")
        if self.lean_toolchain_root is not None:
            assert self.lean_launcher_root is not None
            lean_profile, lean_digest = _lean_toolchain_identity(
                self.lean_toolchain_root
            )
            _lean_launcher_identity(
                self.lean_launcher_root,
                toolchain_root=self.lean_toolchain_root,
                toolchain_digest=lean_digest,
                toolchain_identity_profile=lean_profile,
            )
            if _paths_overlap(self.lean_toolchain_root, self.lean_launcher_root):
                _fail("live Codex Lean toolchain and launcher overlap")
            for role_root in (
                self.lean_toolchain_root,
                self.lean_launcher_root,
            ):
                if any(
                    _paths_overlap(role_root, path)
                    for path in self.read_only_runtime_roots
                ):
                    _fail("live Codex Lean role runtime overlaps the common runtime")
                if _paths_overlap(role_root, self.codex_home) or _paths_overlap(
                    role_root, self.scratch_root
                ):
                    _fail("live Codex Lean role runtime overlaps private mutable state")
        self._validate_codex_home_surface()
        try:
            isolation = CodexFilesystemIsolation(
                mode="bubblewrap",
                bubblewrap_executable=self.bubblewrap_executable,
                read_only_paths=self.read_only_runtime_roots,
                codex_home=self.codex_home,
                ripgrep_executable=self.ripgrep_executable,
            )
            config = self._worker_config(
                CODEX_ROLE_CONSTRUCTOR,
                isolation=isolation,
            )
            lean_config = (
                self._worker_config(CODEX_ROLE_FORMALIZER)
                if self.lean_launcher_root is not None
                else None
            )
        except CodexWorkerConfigurationError as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex filesystem or worker configuration is unsafe"
            ) from exc
        if config.effective_config != SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG:
            _fail("generic Codex runner effective configuration changed")
        if (
            lean_config is not None
            and lean_config.effective_config
            != _effective_config_with_command_path(
                self._command_search_paths(CODEX_ROLE_FORMALIZER),
                self._lean_role_roots(),
            )
        ):
            _fail("generic Lean-role Codex runner configuration changed")

    def _read_only_paths(self, role: str) -> tuple[Path, ...]:
        spider_codex_output_role_specs(role)
        if role not in SPIDER_LIVE_CODEX_LEAN_ROLES:
            return self.read_only_runtime_roots
        if self.lean_toolchain_root is None:
            return self.read_only_runtime_roots
        return tuple(
            sorted(
                (*self.read_only_runtime_roots, *self._lean_role_roots()),
                key=lambda item: item.as_posix(),
            )
        )

    def _lean_role_roots(self) -> tuple[Path, ...]:
        if self.lean_toolchain_root is None or self.lean_launcher_root is None:
            return ()
        return tuple(
            sorted(
                (self.lean_toolchain_root, self.lean_launcher_root),
                key=lambda item: item.as_posix(),
            )
        )

    def _command_search_paths(self, role: str) -> tuple[Path, ...]:
        spider_codex_output_role_specs(role)
        if role not in SPIDER_LIVE_CODEX_LEAN_ROLES:
            return CODEX_DEFAULT_COMMAND_SEARCH_PATHS
        if self.lean_launcher_root is None:
            return CODEX_DEFAULT_COMMAND_SEARCH_PATHS
        return (
            self.lean_launcher_root / "bin",
            *CODEX_DEFAULT_COMMAND_SEARCH_PATHS,
        )

    def _validate_codex_home_surface(self) -> None:
        try:
            root_metadata = self.codex_home.stat(follow_symlinks=False)
            with os.scandir(self.codex_home) as iterator:
                entries = sorted(iterator, key=lambda item: item.name)
        except OSError as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex home could not be inspected safely"
            ) from exc
        if (
            root_metadata.st_uid != os.geteuid()
            or root_metadata.st_mode & 0o077
            or tuple(item.name for item in entries) != SPIDER_LIVE_CODEX_AUTH_ENTRIES
        ):
            _fail("live Codex home is not the exact private auth-only surface")
        auth = entries[0]
        try:
            metadata = auth.stat(follow_symlinks=False)
        except OSError as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex auth entry could not be inspected safely"
            ) from exc
        if (
            auth.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o077
            or not 1 <= metadata.st_size <= _MAX_AUTH_BYTES
        ):
            _fail("live Codex auth entry must be one private bounded regular file")

    def _worker_config(
        self,
        role: str,
        *,
        isolation: CodexFilesystemIsolation | None = None,
    ) -> CodexWorkerConfig:
        limits = _limits_dict()
        selected_isolation = isolation or CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=self.bubblewrap_executable,
            read_only_paths=self._read_only_paths(role),
            codex_home=self.codex_home,
            ripgrep_executable=self.ripgrep_executable,
        )
        return CodexWorkerConfig(
            codex_executable=self.codex_executable,
            model=self.model,
            scratch_root=self.scratch_root,
            output_role_specs=spider_codex_output_role_specs(role),
            filesystem_isolation=selected_isolation,
            command_search_paths=self._command_search_paths(role),
            model_read_only_paths=(
                self._lean_role_roots()
                if role in SPIDER_LIVE_CODEX_LEAN_ROLES
                and self.lean_toolchain_root is not None
                else ()
            ),
            config_overrides=SPIDER_LIVE_CODEX_CONFIG_OVERRIDES,
            native_tool_threads=SPIDER_LIVE_CODEX_TOOL_THREADS,
            inherited_environment_names=(
                SPIDER_LIVE_CODEX_INHERITED_ENVIRONMENT_NAMES
            ),
            internet_access=True,
            max_wall_time_ms=limits["max_wall_time_ms"],
            max_total_input_bytes=limits["max_total_input_bytes"],
            max_prompt_bytes=limits["max_prompt_bytes"],
            max_stdout_bytes=limits["max_stdout_bytes"],
            max_stderr_bytes=limits["max_stderr_bytes"],
            max_event_count=limits["max_event_count"],
            max_event_bytes=limits["max_event_bytes"],
            max_last_message_bytes=limits["max_last_message_bytes"],
            max_output_file_bytes=limits["max_output_file_bytes"],
            max_total_output_bytes=limits["max_total_output_bytes"],
            max_output_entries=limits["max_output_entries"],
            retain_scratch=False,
        )

    def worker_config_for_role(self, role: str) -> CodexWorkerConfig:
        """Return the fixed generic worker configuration for one Spider role."""

        self.__post_init__()
        return self._worker_config(role)

    def manifest(self) -> SpiderLiveCodexBoundaryManifest:
        """Capture a credential-free canonical identity of this boundary."""

        self.__post_init__()
        codex_digest, codex_size = _regular_file_identity(
            self.codex_executable,
            "live Codex executable",
        )
        bwrap_digest, bwrap_size = _regular_file_identity(
            self.bubblewrap_executable,
            "live bubblewrap executable",
        )
        identities: list[SpiderLiveRuntimeRootIdentity] = []
        total_entries = 0
        total_bytes = 0
        for path in self.read_only_runtime_roots:
            if len(identities) >= _MAX_RUNTIME_ROOTS:
                _fail("live Codex runtime root count exceeds its bound")
            identity = _runtime_root_identity(path)
            total_entries += identity.entry_count
            total_bytes += identity.total_bytes
            if (
                total_entries > _MAX_RUNTIME_TOTAL_ENTRIES
                or total_bytes > _MAX_RUNTIME_TOTAL_BYTES
            ):
                _fail("live Codex runtime inventory exceeds its aggregate bounds")
            identities.append(identity)
        if self.lean_toolchain_root is None:
            lean_profile = None
            lean_digest = None
            launcher_profile = None
            launcher_manifest_digest = None
            launcher_identity = None
        else:
            assert self.lean_launcher_root is not None
            lean_profile, lean_digest = _lean_toolchain_identity(
                self.lean_toolchain_root
            )
            (
                launcher_profile,
                launcher_manifest_digest,
                launcher_identity,
            ) = _lean_launcher_identity(
                self.lean_launcher_root,
                toolchain_root=self.lean_toolchain_root,
                toolchain_digest=lean_digest,
                toolchain_identity_profile=lean_profile,
            )
        return SpiderLiveCodexBoundaryManifest(
            model=self.model,
            codex_executable_path=self.codex_executable.as_posix(),
            codex_executable_digest=codex_digest,
            codex_executable_size_bytes=codex_size,
            bubblewrap_executable_path=self.bubblewrap_executable.as_posix(),
            bubblewrap_executable_digest=bwrap_digest,
            bubblewrap_executable_size_bytes=bwrap_size,
            ripgrep_executable_path=self.ripgrep_executable.as_posix(),
            read_only_runtime_roots=tuple(
                path.as_posix() for path in self.read_only_runtime_roots
            ),
            read_only_runtime_root_identities=tuple(identities),
            lean_toolchain_root_path=(
                None
                if self.lean_toolchain_root is None
                else self.lean_toolchain_root.as_posix()
            ),
            lean_toolchain_digest=lean_digest,
            lean_toolchain_identity_profile=lean_profile,
            lean_launcher_root_path=(
                None
                if self.lean_launcher_root is None
                else self.lean_launcher_root.as_posix()
            ),
            lean_launcher_root_identity=launcher_identity,
            lean_launcher_manifest_digest=launcher_manifest_digest,
            lean_launcher_identity_profile=launcher_profile,
            codex_home_path=self.codex_home.as_posix(),
            scratch_root_path=self.scratch_root.as_posix(),
        )


class SpiderLiveCodexExecutorFactory:
    """Build an action-specific live executor from exact action and CAS bytes."""

    __slots__ = (
        "campaign_digest",
        "config",
        "manifest",
        "runtime_activity_path",
    )

    def __init__(
        self,
        config: SpiderLiveCodexBoundaryConfig,
        *,
        expected_boundary_profile: str,
        campaign_digest: str | None = None,
        runtime_activity_path: Path | None = None,
    ) -> None:
        if type(config) is not SpiderLiveCodexBoundaryConfig:
            _fail("live Codex factory requires an exact boundary config")
        config.__post_init__()
        manifest = config.manifest()
        if (
            type(expected_boundary_profile) is not str
            or expected_boundary_profile != manifest.boundary_profile
        ):
            _fail("live Codex boundary profile differs from its canonical manifest")
        self.config = config
        self.manifest = manifest
        if (campaign_digest is None) != (runtime_activity_path is None):
            _fail(
                "live Codex runtime activity requires both campaign and sidecar path"
            )
        if campaign_digest is not None:
            try:
                self.campaign_digest = validate_digest(campaign_digest)
            except (TypeError, ValueError) as exc:
                raise SpiderLiveCodexBoundaryError(
                    "live Codex runtime activity campaign is invalid"
                ) from exc
            if type(runtime_activity_path) is not type(Path()):
                _fail("live Codex runtime activity path must be an exact Path")
            self.runtime_activity_path = runtime_activity_path
        else:
            self.campaign_digest = None
            self.runtime_activity_path = None

    @property
    def boundary_profile(self) -> str:
        return self.manifest.boundary_profile

    def _require_current_boundary(self) -> None:
        self.config.__post_init__()
        if self.config.manifest() != self.manifest:
            _fail("live Codex executable or deployment boundary changed")

    def _progress_sink(
        self,
        action: ProposedResearchAction,
    ) -> ResearchRuntimeActivitySink | None:
        """Return disposable progress plumbing outside every action identity."""

        if self.runtime_activity_path is None:
            return None
        assert self.campaign_digest is not None
        try:
            return ResearchRuntimeActivitySink(
                self.runtime_activity_path,
                campaign_digest=self.campaign_digest,
                action_digest=action.binding.action_digest,
            )
        except (OSError, ValueError):
            # Sidecar configuration or filesystem drift is observational only.
            # The asynchronous emitter will make an absent record visibly stale.
            return None

    def _install_manifest(self, store: ContentAddressedStore) -> None:
        payload = self.manifest.to_bytes()
        try:
            stored = store.put(payload, expected_id=self.manifest.payload_digest)
            reopened = store.get(self.manifest.payload_digest)
        except Exception as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex boundary manifest could not be retained in the CAS"
            ) from exc
        if stored != self.manifest.payload_digest or reopened != payload:
            _fail("content store changed the live Codex boundary manifest")

    @staticmethod
    def _store_inputs(
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> dict[str, bytes]:
        required = {
            action.envelope.target_digest,
            *action.envelope.context_digests,
        }
        result: dict[str, bytes] = {}
        for digest in sorted(required):
            try:
                payload = store.get(digest)
            except Exception as exc:
                raise SpiderLiveCodexBoundaryError(
                    "live Codex action input is absent from the ordinary CAS"
                ) from exc
            if type(payload) is not bytes or sha256_digest(payload) != digest:
                _fail("live Codex CAS input bytes differ from their digest")
            result[digest] = payload
        return result

    @staticmethod
    def _task_for_action(
        action: ProposedResearchAction,
        inputs: dict[str, bytes],
    ) -> SpiderCodexRoleTask:
        try:
            task = SpiderCodexRoleTask.from_bytes(
                inputs[action.envelope.target_digest]
            )
            expected = build_spider_codex_role_action(
                adapter_id=task.adapter_id,
                role=task.role,
                model=task.model,
                frontier_digest=action.envelope.frontier_digest,
                snapshot_payload_digest=task.snapshot_payload_digest,
                subject_payload_digest=task.subject_payload_digest,
                context_payload_digests=task.context_payload_digests,
                source_path=task.source_path,
                audit_path=task.audit_path,
                repair_round=task.repair_round,
                max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
                max_tool_calls=action.envelope.budget.max_tool_calls,
                max_network_requests=(
                    action.envelope.budget.max_network_requests
                ),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex action target is not a canonical Spider role task"
            ) from exc
        if (
            action.binding != expected.binding
            or action.envelope != expected.envelope
            or action.new_input_blobs not in ((), expected.new_input_blobs)
            or len(expected.new_input_blobs) != 1
            or expected.new_input_blobs[0].media_type
            != SPIDER_CODEX_ROLE_TASK_MEDIA_TYPE
        ):
            _fail("live Codex action differs from its canonical role binding")
        return task

    def __call__(
        self,
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> CodexCliResearchExecutor:
        if type(action) is not ProposedResearchAction:
            _fail("live Codex factory action has the wrong type")
        try:
            action.__post_init__()
        except (TypeError, ValueError) as exc:
            raise SpiderLiveCodexBoundaryError(
                "live Codex factory action is malformed"
            ) from exc
        if not isinstance(store, ContentAddressedStore):
            _fail("live Codex factory requires a content-addressed store")
        self._require_current_boundary()
        self._install_manifest(store)
        inputs = self._store_inputs(action, store)
        task = self._task_for_action(action, inputs)
        if task.model != self.config.model:
            _fail("live Codex action model differs from the deployment model")
        checker_identity = spider_codex_checker_identity(task.role)
        if action.binding.checker_identity_digest != checker_identity:
            _fail("live Codex action checker identity changed")
        worker = CodexCliResearchWorker(
            self.config.worker_config_for_role(task.role),
            environment={},
            progress_sink=self._progress_sink(action),
        )
        checker = SpiderCodexRoleChecker(task.role)
        return CodexCliResearchExecutor(
            worker,
            worker_identity_digest=action.binding.worker_identity_digest,
            store=store,
            checkers={checker_identity: checker},
        )


__all__ = [
    "SPIDER_LIVE_CODEX_AUTH_ENTRIES",
    "SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE",
    "SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_TYPE",
    "SPIDER_LIVE_CODEX_CONFIG_OVERRIDES",
    "SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG",
    "SPIDER_LIVE_CODEX_INHERITED_ENVIRONMENT_NAMES",
    "SPIDER_LIVE_CODEX_LIMITS",
    "SPIDER_LIVE_CODEX_LEAN_ROLES",
    "SPIDER_LIVE_PINNED_LEAN_TOOLCHAIN_ROOT",
    "SpiderLiveCodexBoundaryConfig",
    "SpiderLiveCodexBoundaryError",
    "SpiderLiveCodexBoundaryManifest",
    "SpiderLiveCodexExecutorFactory",
    "SpiderLiveRuntimeRootIdentity",
]
