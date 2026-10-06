"""Strong, bounded Codex inputs and continuation state for adaptive research.

This module composes the existing :mod:`proofgraph_research.codex_worker`
boundary.  It deliberately does not change that boundary: Codex remains an
ephemeral, authority-inert process inside the runner-owned bubblewrap mount
namespace.  The helpers here add three things needed by adaptive exploration:

* one explicit frontier-model/maximum-reasoning/live-internet worker profile;
* a canonical graph-context manifest which binds every input byte and every
  declared local research executable; and
* a bounded, content-addressed workspace checkpoint which can be restored
  into a fresh child workspace without exposing a parent scratch directory.

The checkpoint is research memory, not proof evidence.  Likewise, naming a
tool or a result in a graph-context manifest creates no ProofGraph authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any, ClassVar

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchResourceBudget,
    ResearchToolPolicy,
)

from .codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_DEFAULT_COMMAND_SEARCH_PATHS,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexFilesystemIsolation,
    CodexOutputRoleSpec,
    CodexSystemdScopeConfig,
    CodexWorkerConfig,
    CodexWorkerConfigurationError,
)
from .model_client import (
    CLAUDE_CLIENT,
    CLAUDE_COMMAND_TOOL,
    CLAUDE_FILE_CHANGE_TOOL,
    CLAUDE_FILE_READ_TOOL,
    CLAUDE_WEB_SEARCH_TOOL,
    CODEX_CLIENT,
    MODEL_CLIENTS,
)
from .native_resources import DEFAULT_NODE_TASKS


ADAPTIVE_CODEX_PROFILE = "proofgraph.research.adaptive-codex/1"
ADAPTIVE_CODEX_RESTRICTED_PROFILE = "proofgraph.research.adaptive-codex-restricted-research/1"
ADAPTIVE_CLAUDE_PROFILE = "proofgraph.research.adaptive-claude-code/1"
ADAPTIVE_CLAUDE_RESTRICTED_PROFILE = "proofgraph.research.adaptive-claude-code-restricted-research/1"
ADAPTIVE_CODEX_FRONTIER_MODEL = "gpt-6.1-sol"
ADAPTIVE_CODEX_DEFAULT_EFFORT = "xhigh"
ADAPTIVE_CLAUDE_FRONTIER_MODEL = "claude-opus-5-5"
ADAPTIVE_CLAUDE_DEFAULT_EFFORT = "xhigh"
ADAPTIVE_DEFAULT_MODEL_PROFILE = "gpt-6.1-sol-xhigh"
ADAPTIVE_CLAUDE_DEFAULT_MODEL_PROFILE = "claude-opus-5-5-xhigh"
# profile name -> (model client, model, reasoning effort).  Codex applies the
# effort through its config overrides; Claude Code through ``--effort``.  The
# two low-effort profiles exist for deterministic tests and short calibration
# runs; they are never selected by default.
ADAPTIVE_MODEL_PROFILES: dict[str, tuple[str, str, str]] = {
    ADAPTIVE_DEFAULT_MODEL_PROFILE: (CODEX_CLIENT, ADAPTIVE_CODEX_FRONTIER_MODEL, ADAPTIVE_CODEX_DEFAULT_EFFORT),
    "gpt-6.1-sol-high": (CODEX_CLIENT, "gpt-6.1-sol", "high"),
    "gpt-6-astra-high": (CODEX_CLIENT, "gpt-6-astra", "high"),
    "gpt-6-astra-xhigh": (CODEX_CLIENT, "gpt-6-astra", "xhigh"),
    "gpt-5.6-sol-max": (CODEX_CLIENT, "gpt-5.6-sol", "max"),
    "gpt-5.6-sol-low": (CODEX_CLIENT, "gpt-5.6-sol", "low"),
    ADAPTIVE_CLAUDE_DEFAULT_MODEL_PROFILE: (CLAUDE_CLIENT, ADAPTIVE_CLAUDE_FRONTIER_MODEL, ADAPTIVE_CLAUDE_DEFAULT_EFFORT),
    "claude-opus-5-5-high": (CLAUDE_CLIENT, "claude-opus-5-5", "high"),
    "claude-fable-5-1-medium": (CLAUDE_CLIENT, "claude-fable-5-1", "medium"),
    "claude-fable-5-1-xhigh": (CLAUDE_CLIENT, "claude-fable-5-1", "xhigh"),
    "claude-opus-5-xhigh": (CLAUDE_CLIENT, "claude-opus-5", "xhigh"),
    "claude-opus-5-low": (CLAUDE_CLIENT, "claude-opus-5", "low"),
}


def adaptive_model_profile_fields(profile: str) -> tuple[str, str, str]:
    """Return ``(model client, model, effort)`` for one declared profile."""

    if type(profile) is not str or profile not in ADAPTIVE_MODEL_PROFILES:
        _fail("unsupported adaptive model profile")
    return ADAPTIVE_MODEL_PROFILES[profile]


def adaptive_model_client(profile: str) -> str:
    return adaptive_model_profile_fields(profile)[0]
ADAPTIVE_GRAPH_CONTEXT_PROFILE = "proofgraph.research.adaptive-graph-context/1"
ADAPTIVE_WORKSPACE_CHECKPOINT_PROFILE = (
    "proofgraph.research.adaptive-workspace-checkpoint/1"
)
ADAPTIVE_SCHEMA_VERSION = 1
NO_AUTHORITY = "none"

ADAPTIVE_CODEX_CONFIG_OVERRIDES: tuple[tuple[str, str], ...] = (
    ("model_reasoning_effort", json.dumps(ADAPTIVE_CODEX_DEFAULT_EFFORT)),
    ("model_reasoning_summary", '"detailed"'),
    ("model_verbosity", '"high"'),
)
ADAPTIVE_CODEX_ALLOWED_TOOL_IDS: tuple[str, ...] = tuple(
    sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
)
ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS: tuple[str, ...] = tuple(
    sorted((CLAUDE_COMMAND_TOOL, CLAUDE_FILE_CHANGE_TOOL, CLAUDE_FILE_READ_TOOL, CLAUDE_WEB_SEARCH_TOOL))
)
ADAPTIVE_CODEX_OUTPUT_ROLE_SPECS: tuple[CodexOutputRoleSpec, ...] = (
    CodexOutputRoleSpec(
        role="computation",
        min_count=0,
        max_count=16,
    ),
    CodexOutputRoleSpec(
        role="critique",
        min_count=0,
        max_count=8,
    ),
    CodexOutputRoleSpec(
        role="formalization",
        min_count=0,
        max_count=16,
    ),
    CodexOutputRoleSpec(
        role="literature_note",
        min_count=0,
        max_count=8,
    ),
    CodexOutputRoleSpec(
        role="research_report",
        min_count=1,
        max_count=8,
    ),
    CodexOutputRoleSpec(
        role="successor_proposal",
        min_count=0,
        max_count=16,
        media_types=("application/json",),
    ),
)

# These defaults are intentionally large enough for an actual mathematical
# research turn while remaining below the hard authority-inert envelope caps.
ADAPTIVE_CODEX_MAX_WALL_TIME_MS = 90 * 60 * 1000
# The live local launcher enforces these over Codex, bubblewrap, and every
# overlapping Lean/compiler descendant.  Its managed 32 GiB profile admits one
# such node at a time, leaving explicit coordinator/OS headroom.  MemoryHigh
# starts reclaim before MemoryMax; OOMPolicy=continue lets Codex observe and
# adapt when one oversized Lean descendant is killed at the hard ceiling.
ADAPTIVE_CODEX_MEMORY_HIGH_BYTES = 20 * 1024 * 1024 * 1024
ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES = 24 * 1024 * 1024 * 1024
ADAPTIVE_CODEX_MAX_SWAP_BYTES = 8 * 1024 * 1024 * 1024

ADAPTIVE_CODEX_MAX_PROCESSES = DEFAULT_NODE_TASKS
ADAPTIVE_CODEX_MAX_TOOL_CALLS = 256
ADAPTIVE_CODEX_MAX_NETWORK_REQUESTS = 128

MAX_GRAPH_CONTEXT_BYTES = 4 * 1024 * 1024
# One worker context slot is always occupied by the manifest itself.  Keeping
# this at 255 guarantees that the returned envelope inventory stays below the
# research boundary's 256-context hard cap.
MAX_GRAPH_CONTEXT_BINDINGS = 255
MAX_GRAPH_CONTEXT_TOOLS = 16
MAX_MEDIA_TYPE_BYTES = 255
MAX_SEMANTIC_ROLE_BYTES = 64

MAX_CHECKPOINT_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_CHECKPOINT_FILES_HARD = 1024
MAX_CHECKPOINT_DIRECTORIES_HARD = 2048
MAX_CHECKPOINT_FILE_BYTES_HARD = 64 * 1024 * 1024
MAX_CHECKPOINT_TOTAL_BYTES_HARD = 512 * 1024 * 1024
MAX_CHECKPOINT_PATH_BYTES = 1024
MAX_CHECKPOINT_PART_BYTES = 255

_TOKEN = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")
_MEDIA_TYPE = re.compile(r"\A[^\x00\r\n]{1,255}\Z")
_CHECKPOINT_PART = re.compile(r"\A[A-Za-z0-9._-]+\Z")
_GRAPH_RELATIONS = frozenset(
    {
        "checkpoint",
        "critique",
        "dependency",
        "lineage",
        "reference",
        "result",
        "source",
        "target",
    }
)
_ADAPTIVE_TOOL_NAMES = ("cadical", "lean", "python", "shell")


class AdaptiveCodexError(ValueError):
    """An adaptive Codex profile, context, or checkpoint is malformed."""


class AdaptiveCheckpointCapacityError(AdaptiveCodexError):
    """A safe checkpoint cannot fit inside its declared continuation bounds."""


def _fail(message: str) -> None:
    raise AdaptiveCodexError(message)


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise AdaptiveCodexError(f"{label} must be a canonical digest") from exc


def _optional_digest(value: object, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label)


def _digest_tuple(value: object, label: str, maximum: int) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > maximum:
        _fail(f"{label} must be a bounded tuple")
    result = tuple(_digest(item, f"{label}[{index}]") for index, item in enumerate(value))
    if result != tuple(sorted(set(result))):
        _fail(f"{label} must be sorted and duplicate-free")
    return result


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must match [a-z][a-z0-9_]{{0,63}}")
    return value


def _media_type(value: object, label: str) -> str:
    if type(value) is not str or _MEDIA_TYPE.fullmatch(value) is None:
        _fail(f"{label} must be a bounded media type")
    return value


def _exact_fields(
    value: object,
    fields: frozenset[str],
    label: str,
) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != fields:
        _fail(f"{label} has inexact fields")
    return value


def _strict_canonical_object(payload: bytes, label: str, maximum: int) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        _fail(f"{label} bytes are outside their bound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def reject_number(value: str) -> Any:
        raise ValueError(f"non-integer number {value!r}")

    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=reject_number,
            parse_constant=reject_number,
            parse_int=lambda value: int(value) if len(value) <= 32 else reject_number(value),
        )
    except (UnicodeError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise AdaptiveCodexError(f"{label} is not strict JSON") from exc
    if type(decoded) is not dict:
        _fail(f"{label} must be a JSON object")
    try:
        encoded = canonical_json_bytes(decoded)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise AdaptiveCodexError(f"{label} is not canonical JSON") from exc
    if encoded != payload:
        _fail(f"{label} bytes are not canonical JSON")
    return decoded


def _canonical_existing_directory(path: Path, label: str) -> None:
    if type(path) is not type(Path()) or not path.is_absolute() or path.is_symlink():
        _fail(f"{label} must be an absolute canonical directory")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise AdaptiveCodexError(f"{label} does not resolve") from exc
    if resolved != path or not path.is_dir():
        _fail(f"{label} must be an absolute canonical directory")


def _canonical_executable(path: Path, label: str) -> None:
    if type(path) is not type(Path()) or not path.is_absolute() or path.is_symlink():
        _fail(f"{label} must be an absolute canonical executable")
    try:
        resolved = path.resolve(strict=True)
        metadata = path.stat(follow_symlinks=False)
    except (OSError, RuntimeError) as exc:
        raise AdaptiveCodexError(f"{label} does not resolve") from exc
    if (
        resolved != path
        or not stat.S_ISREG(metadata.st_mode)
        or not os.access(path, os.X_OK)
    ):
        _fail(f"{label} must be an absolute canonical executable")


def _declared_absolute_path(path: Path, label: str) -> None:
    """Validate portable path syntax without consulting the current host."""

    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or Path(os.path.normpath(path.as_posix())) != path
        or path == Path("/")
    ):
        _fail(f"{label} must be a normalized absolute path")


def _contains(root: Path, path: Path) -> bool:
    return path == root or root in path.parents


def _overlaps(first: Path, second: Path) -> bool:
    return first == second or first in second.parents or second in first.parents


def _file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with path.open("rb") as handle:
            while True:
                block = handle.read(1024 * 1024)
                if not block:
                    break
                digest.update(block)
                size += len(block)
    except OSError as exc:
        raise AdaptiveCodexError(f"could not digest declared tool {path}") from exc
    return f"sha256:{digest.hexdigest()}", size


@dataclass(frozen=True, slots=True)
class AdaptiveCodexToolBinding:
    """Exact identity and invocation path for one model-visible executable."""

    name: str
    executable_path: Path
    executable_digest: str
    executable_size_bytes: int

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"executable_digest", "executable_path", "executable_size_bytes", "name"}
    )

    @classmethod
    def capture(cls, name: str, executable_path: Path) -> "AdaptiveCodexToolBinding":
        _token(name, "tool name")
        _canonical_executable(executable_path, f"{name} executable")
        digest, size = _file_digest(executable_path)
        return cls(name, executable_path, digest, size)

    def __post_init__(self) -> None:
        if self.name not in _ADAPTIVE_TOOL_NAMES:
            _fail("adaptive tool name is unsupported")
        # A persisted graph-context packet remains decodable on another host.
        # Toolchain construction separately checks that the declared bytes are
        # present immediately before composing a live worker configuration.
        _declared_absolute_path(self.executable_path, f"{self.name} executable")
        _digest(self.executable_digest, "tool executable_digest")
        if type(self.executable_size_bytes) is not int or self.executable_size_bytes < 1:
            _fail("tool executable_size_bytes must be positive")

    def require_current_identity(self) -> None:
        self.__post_init__()
        _canonical_executable(self.executable_path, f"{self.name} executable")
        digest, size = _file_digest(self.executable_path)
        if digest != self.executable_digest or size != self.executable_size_bytes:
            _fail(f"declared {self.name} executable identity changed")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "executable_digest": self.executable_digest,
            "executable_path": self.executable_path.as_posix(),
            "executable_size_bytes": self.executable_size_bytes,
            "name": self.name,
        }


@dataclass(frozen=True, slots=True)
class AdaptiveCodexToolchain:
    """The complete declared local research-tool surface for one node.

    Runtime roots are caller-selected outer bubblewrap mounts.  The inner
    Codex permission profile receives exactly these roots as read-only paths;
    merely mounting a Codex client runtime does not make it model-visible.
    """

    tools: tuple[AdaptiveCodexToolBinding, ...]
    read_only_runtime_roots: tuple[Path, ...]

    @classmethod
    def capture(
        cls,
        *,
        python_executable: Path,
        shell_executable: Path,
        lean_executable: Path,
        cadical_executable: Path,
        read_only_runtime_roots: tuple[Path, ...],
    ) -> "AdaptiveCodexToolchain":
        bindings = tuple(
            sorted(
                (
                    AdaptiveCodexToolBinding.capture("python", python_executable),
                    AdaptiveCodexToolBinding.capture("shell", shell_executable),
                    AdaptiveCodexToolBinding.capture("lean", lean_executable),
                    AdaptiveCodexToolBinding.capture("cadical", cadical_executable),
                ),
                key=lambda item: item.name,
            )
        )
        return cls(bindings, read_only_runtime_roots)

    def __post_init__(self) -> None:
        if type(self.tools) is not tuple:
            _fail("adaptive tools must be a tuple")
        names = tuple(tool.name for tool in self.tools if type(tool) is AdaptiveCodexToolBinding)
        if len(names) != len(self.tools) or names != _ADAPTIVE_TOOL_NAMES:
            _fail("adaptive toolchain must bind cadical, lean, python, and shell once")
        if type(self.read_only_runtime_roots) is not tuple or not self.read_only_runtime_roots:
            _fail("adaptive toolchain needs declared read-only runtime roots")
        if self.read_only_runtime_roots != tuple(
            sorted(set(self.read_only_runtime_roots), key=lambda item: item.as_posix())
        ):
            _fail("tool runtime roots must be path-sorted and duplicate-free")
        for index, root in enumerate(self.read_only_runtime_roots):
            _canonical_existing_directory(root, f"tool runtime root {index}")
            if root == Path("/") or root in {
                Path("/proc"),
                Path("/workspace"),
            }:
                _fail("tool runtime root is too broad or private")
        for index, first in enumerate(self.read_only_runtime_roots):
            for second in self.read_only_runtime_roots[index + 1 :]:
                if _overlaps(first, second):
                    _fail("tool runtime roots cannot overlap")
        for tool in self.tools:
            tool.require_current_identity()
            if not any(
                _contains(root, tool.executable_path)
                for root in self.read_only_runtime_roots
            ):
                _fail(f"{tool.name} executable is outside declared runtime roots")

    @property
    def command_search_paths(self) -> tuple[Path, ...]:
        self.__post_init__()
        # Invocation paths are also recorded in graph context.  PATH is only a
        # convenience for Codex's shell and uses no undeclared directory.
        # Dedicated launchers must precede system directories: otherwise a
        # host shim such as /usr/bin/lean silently shadows the identity-bound
        # executable declared in this toolchain.
        result: list[Path] = []
        for tool in self.tools:
            parent = tool.executable_path.parent
            if parent not in result:
                result.append(parent)
        return tuple(
            path
            for path in result
            if path not in CODEX_DEFAULT_COMMAND_SEARCH_PATHS
        ) + tuple(
            path
            for path in result
            if path in CODEX_DEFAULT_COMMAND_SEARCH_PATHS
        )

    def to_dicts(self) -> list[dict[str, Any]]:
        self.__post_init__()
        return [tool.to_dict() for tool in self.tools]


def adaptive_codex_resource_budget() -> ResearchResourceBudget:
    """Return the standard generous-but-finite budget for one adaptive node."""

    return ResearchResourceBudget(
        max_output_blobs=64,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=4 * 1024 * 1024,
        max_wall_time_ms=ADAPTIVE_CODEX_MAX_WALL_TIME_MS,
        max_peak_memory_bytes=ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES,
        max_tool_calls=ADAPTIVE_CODEX_MAX_TOOL_CALLS,
        max_network_requests=ADAPTIVE_CODEX_MAX_NETWORK_REQUESTS,
    )


@dataclass(frozen=True, slots=True)
class AdaptiveDeclaredToolchain:
    """Coordinator-only declarations, never installed-runtime qualification.

    This type cannot construct a live worker. It allows a coordinator on a
    different OS to materialize envelopes pinned to a separately qualified
    worker's tools without weakening AdaptiveCodexToolchain's local checks.
    """

    tools: tuple[AdaptiveCodexToolBinding, ...]
    read_only_runtime_roots: tuple[Path, ...]

    def __post_init__(self) -> None:
        if type(self.tools) is not tuple or len(self.tools) != len(_ADAPTIVE_TOOL_NAMES):
            _fail("declared toolchain must bind the four exact research tools")
        if tuple(tool.name for tool in self.tools if type(tool) is AdaptiveCodexToolBinding) != _ADAPTIVE_TOOL_NAMES:
            _fail("declared toolchain has an invalid tool binding")
        roots = self.read_only_runtime_roots
        if type(roots) is not tuple or not roots or roots != tuple(sorted(set(roots), key=lambda path: path.as_posix())):
            _fail("declared runtime roots must be sorted and unique")
        for index, root in enumerate(roots):
            _declared_absolute_path(root, "declared runtime root")
            if root in {Path('/'), Path('/proc'), Path('/workspace')}:
                _fail("declared runtime root is too broad or private")
            if any(_overlaps(root, other) for other in roots[index + 1:]):
                _fail("declared runtime roots overlap")
        for tool in self.tools:
            tool.__post_init__()
            if not any(_contains(root, tool.executable_path) for root in roots):
                _fail("declared executable is outside runtime roots")

    def to_dicts(self) -> list[dict[str, Any]]:
        self.__post_init__()
        return [tool.to_dict() for tool in self.tools]


def adaptive_codex_tool_policy(
    sandbox_policy_digest: str,
    research_network: str = "open",
    model_client: str = CODEX_CLIENT,
) -> ResearchToolPolicy:
    """Bind the selected client's command/file/search channels for adaptive work."""

    _digest(sandbox_policy_digest, "sandbox_policy_digest")
    return ResearchToolPolicy(
        sandbox_policy_digest=sandbox_policy_digest,
        allowed_tool_ids=adaptive_codex_allowed_tools(research_network, model_client),
    )


def adaptive_codex_allowed_tools(
    research_network: str = "open",
    model_client: str = CODEX_CLIENT,
) -> tuple[str, ...]:
    if research_network not in {"open", "disabled"}:
        _fail("unsupported adaptive research network profile")
    if model_client not in MODEL_CLIENTS:
        _fail("unsupported adaptive model client")
    if model_client == CLAUDE_CLIENT:
        return tuple(tool for tool in ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS
                     if research_network == "open" or tool != CLAUDE_WEB_SEARCH_TOOL)
    return tuple(tool for tool in ADAPTIVE_CODEX_ALLOWED_TOOL_IDS
                 if research_network == "open" or tool != CODEX_WEB_SEARCH_TOOL)


def adaptive_client_profile(research_network: str, model_client: str = CODEX_CLIENT) -> str:
    """Return the fixed worker profile name recorded in campaign declarations."""

    adaptive_codex_allowed_tools(research_network, model_client)
    if model_client == CLAUDE_CLIENT:
        return ADAPTIVE_CLAUDE_PROFILE if research_network == "open" else ADAPTIVE_CLAUDE_RESTRICTED_PROFILE
    return ADAPTIVE_CODEX_PROFILE if research_network == "open" else ADAPTIVE_CODEX_RESTRICTED_PROFILE


def adaptive_codex_network_policy(research_network: str = "open") -> ResearchNetworkPolicy:
    """Research access policy; the trusted client still needs model transport."""
    adaptive_codex_allowed_tools(research_network)
    return ResearchNetworkPolicy(mode="unrestricted" if research_network == "open" else "disabled")


def adaptive_codex_restricted_worker_config(**kwargs) -> CodexWorkerConfig:
    """Separate fixed profile: no hosted search or model-command networking.

    Preserves the original model, reasoning, filesystem and authentication
    boundaries. This restricts research tools, not the trusted model service.
    """
    from dataclasses import replace
    return replace(adaptive_codex_worker_config(**kwargs), internet_access=False)


def adaptive_model_config(config: CodexWorkerConfig, profile: str) -> CodexWorkerConfig:
    """Select an explicit model/reasoning pair without changing tool permissions."""
    from dataclasses import replace
    model_client, model, effort = adaptive_model_profile_fields(profile)
    if model_client != config.model_client:
        _fail("adaptive model profile belongs to another model client")
    if model_client == CLAUDE_CLIENT:
        return replace(config, model=model, model_effort=effort)
    return replace(config, model=model, config_overrides=tuple(
        (key, json.dumps(effort) if key == "model_reasoning_effort" else value)
        for key, value in config.config_overrides))


def adaptive_codex_worker_config(
    *,
    codex_executable: Path,
    scratch_root: Path,
    filesystem_isolation: CodexFilesystemIsolation,
    toolchain: AdaptiveCodexToolchain,
    process_scope: CodexSystemdScopeConfig | None = None,
    output_role_specs: tuple[CodexOutputRoleSpec, ...] = (
        ADAPTIVE_CODEX_OUTPUT_ROLE_SPECS
    ),
    model_client: str = CODEX_CLIENT,
) -> CodexWorkerConfig:
    """Compose the fixed Adaptive v1 worker configuration for the selected client.

    The profile intentionally accepts no model, network, reasoning, inherited
    environment, or scratch-retention override.  Authentication remains the
    runner's exact credential file: Codex's ``auth.json`` is mounted read-only
    and unreadable to model commands; Claude Code's ``credentials.json`` is
    read on the trusted side and reaches only the client environment.
    """

    return _adaptive_worker_config(codex_executable=codex_executable, scratch_root=scratch_root,
        filesystem_isolation=filesystem_isolation, toolchain=toolchain,
        process_scope=process_scope, output_role_specs=output_role_specs,
        model_client=model_client)


def adaptive_darwin_worker_config(*, darwin_limits, research_network="open",
                                  model_client=CODEX_CLIENT, claude_denied_read_roots=(),
                                  claude_link_read_paths=(), **kwargs):
    adaptive_codex_allowed_tools(research_network, model_client)
    return _adaptive_worker_config(**kwargs, process_scope=None,
        output_role_specs=ADAPTIVE_CODEX_OUTPUT_ROLE_SPECS,
        isolation_mode="darwin-seatbelt", darwin_limits=darwin_limits,
        internet_access=research_network == "open", model_client=model_client,
        claude_denied_read_roots=claude_denied_read_roots,
        claude_link_read_paths=claude_link_read_paths)


def _adaptive_worker_config(*, codex_executable, scratch_root, filesystem_isolation,
                            toolchain, process_scope, output_role_specs,
                            isolation_mode="bubblewrap", darwin_limits=None,
                            internet_access=True, darwin_sdk_root=None,
                            model_client=CODEX_CLIENT,
                            claude_denied_read_roots=(), claude_link_read_paths=()):
    if model_client not in MODEL_CLIENTS:
        _fail("unsupported adaptive model client")
    claude = model_client == CLAUDE_CLIENT
    if type(filesystem_isolation) is not CodexFilesystemIsolation:
        _fail("adaptive workers require a CodexFilesystemIsolation")
    filesystem_isolation.__post_init__()
    if filesystem_isolation.mode != isolation_mode:
        _fail(f"adaptive workers require the {isolation_mode} isolation boundary")
    if filesystem_isolation.model_client != model_client:
        _fail("adaptive isolation was declared for another model client")
    if type(toolchain) is not AdaptiveCodexToolchain:
        _fail("adaptive workers require an exact toolchain")
    toolchain.__post_init__()
    for root in toolchain.read_only_runtime_roots:
        if not any(
            _contains(outer_root, root)
            for outer_root in filesystem_isolation.read_only_paths
        ):
            _fail("adaptive tool runtime root is absent from outer isolation")
    if any(
        _contains(root, codex_executable)
        for root in toolchain.read_only_runtime_roots
    ):
        _fail("the Codex client or Claude Code client cannot be exposed to model-launched commands")
    try:
        return CodexWorkerConfig(
            codex_executable=codex_executable,
            model=ADAPTIVE_CLAUDE_FRONTIER_MODEL if claude else ADAPTIVE_CODEX_FRONTIER_MODEL,
            scratch_root=scratch_root,
            output_role_specs=output_role_specs,
            filesystem_isolation=filesystem_isolation,
            process_scope=process_scope,
            darwin_limits=darwin_limits,
            darwin_sdk_root=darwin_sdk_root,
            model_client=model_client,
            model_effort=ADAPTIVE_CLAUDE_DEFAULT_EFFORT if claude else None,
            claude_denied_read_roots=tuple(claude_denied_read_roots) if claude else (),
            claude_link_read_paths=tuple(claude_link_read_paths) if claude else (),
            command_search_paths=toolchain.command_search_paths,
            model_read_only_paths=toolchain.read_only_runtime_roots,
            config_overrides=() if claude else ADAPTIVE_CODEX_CONFIG_OVERRIDES,
            inherited_environment_names=(),
            internet_access=internet_access,
            max_wall_time_ms=ADAPTIVE_CODEX_MAX_WALL_TIME_MS,
            max_total_input_bytes=256 * 1024 * 1024,
            max_prompt_bytes=2 * 1024 * 1024,
            max_stdout_bytes=32 * 1024 * 1024,
            max_stderr_bytes=8 * 1024 * 1024,
            max_event_count=100_000,
            max_event_bytes=2 * 1024 * 1024,
            max_last_message_bytes=8 * 1024 * 1024,
            max_output_file_bytes=1024 * 1024,
            max_total_output_bytes=4 * 1024 * 1024,
            max_output_entries=64,
            retain_scratch=False,
        )
    except CodexWorkerConfigurationError as exc:
        raise AdaptiveCodexError("adaptive worker configuration is unsafe") from exc


@dataclass(frozen=True, slots=True)
class AdaptiveGraphPayloadBinding:
    """A semantic graph relation bound to one exact payload."""

    semantic_role: str
    relation: str
    media_type: str
    payload_digest: str
    size_bytes: int
    source_node_digest: str | None = None
    result_digest: str | None = None

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "media_type",
            "payload_digest",
            "relation",
            "result_digest",
            "semantic_role",
            "size_bytes",
            "source_node_digest",
        }
    )

    @classmethod
    def capture(
        cls,
        *,
        semantic_role: str,
        relation: str,
        media_type: str,
        payload: bytes,
        source_node_digest: str | None = None,
        result_digest: str | None = None,
    ) -> "AdaptiveGraphPayloadBinding":
        if type(payload) is not bytes:
            _fail("graph context payload must be exact bytes")
        return cls(
            semantic_role=semantic_role,
            relation=relation,
            media_type=media_type,
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
            source_node_digest=source_node_digest,
            result_digest=result_digest,
        )

    def __post_init__(self) -> None:
        _token(self.semantic_role, "payload semantic_role")
        if self.relation not in _GRAPH_RELATIONS:
            _fail("graph payload relation is unsupported")
        _media_type(self.media_type, "payload media_type")
        _digest(self.payload_digest, "payload_digest")
        if type(self.size_bytes) is not int or not 0 <= self.size_bytes <= (1 << 30):
            _fail("payload size_bytes is outside its bound")
        _optional_digest(self.source_node_digest, "payload source_node_digest")
        _optional_digest(self.result_digest, "payload result_digest")
        if self.relation == "target":
            if self.source_node_digest is not None or self.result_digest is not None:
                _fail("target payload cannot claim a source node or result")
        elif self.relation == "result" and self.result_digest is None:
            _fail("result payload requires its result_digest")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveGraphPayloadBinding":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveGraphPayloadBinding")
        return cls(**raw)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "media_type": self.media_type,
            "payload_digest": self.payload_digest,
            "relation": self.relation,
            "result_digest": self.result_digest,
            "semantic_role": self.semantic_role,
            "size_bytes": self.size_bytes,
            "source_node_digest": self.source_node_digest,
        }

    @property
    def sort_key(self) -> tuple[str, str, str]:
        return (self.relation, self.semantic_role, self.payload_digest)


@dataclass(frozen=True, slots=True)
class AdaptiveGraphContextManifest:
    """Canonical graph-native research context for one adaptive node."""

    node_digest: str
    source_proposal_digest: str | None
    lineage_node_digests: tuple[str, ...]
    dependency_node_digests: tuple[str, ...]
    result_digests: tuple[str, ...]
    target: AdaptiveGraphPayloadBinding
    contexts: tuple[AdaptiveGraphPayloadBinding, ...]
    tools: tuple[AdaptiveCodexToolBinding, ...]
    checkpoint_manifest_digest: str | None = None
    schema_version: int = ADAPTIVE_SCHEMA_VERSION
    profile: str = ADAPTIVE_GRAPH_CONTEXT_PROFILE
    authority: str = NO_AUTHORITY

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "checkpoint_manifest_digest",
            "contexts",
            "dependency_node_digests",
            "lineage_node_digests",
            "node_digest",
            "profile",
            "result_digests",
            "schema_version",
            "source_proposal_digest",
            "target",
            "tools",
        }
    )

    def __post_init__(self) -> None:
        _digest(self.node_digest, "context node_digest")
        _optional_digest(self.source_proposal_digest, "context source_proposal_digest")
        _digest_tuple(
            self.lineage_node_digests,
            "context lineage_node_digests",
            MAX_GRAPH_CONTEXT_BINDINGS,
        )
        _digest_tuple(
            self.dependency_node_digests,
            "context dependency_node_digests",
            MAX_GRAPH_CONTEXT_BINDINGS,
        )
        _digest_tuple(
            self.result_digests,
            "context result_digests",
            MAX_GRAPH_CONTEXT_BINDINGS,
        )
        _optional_digest(
            self.checkpoint_manifest_digest,
            "context checkpoint_manifest_digest",
        )
        if type(self.target) is not AdaptiveGraphPayloadBinding:
            _fail("graph context target has wrong type")
        self.target.__post_init__()
        if self.target.relation != "target":
            _fail("graph context target binding must use target relation")
        if type(self.contexts) is not tuple or len(self.contexts) > MAX_GRAPH_CONTEXT_BINDINGS:
            _fail("graph context bindings must be a bounded tuple")
        for context in self.contexts:
            if type(context) is not AdaptiveGraphPayloadBinding:
                _fail("graph context binding has wrong type")
            context.__post_init__()
            if context.relation == "target":
                _fail("only the target binding may use target relation")
        if self.contexts != tuple(sorted(self.contexts, key=lambda item: item.sort_key)):
            _fail("graph context bindings must be canonically sorted")
        payload_digests = (self.target.payload_digest,) + tuple(
            context.payload_digest for context in self.contexts
        )
        if len(payload_digests) != len(set(payload_digests)):
            _fail("graph target/context payload digests must be duplicate-free")
        if type(self.tools) is not tuple or len(self.tools) > MAX_GRAPH_CONTEXT_TOOLS:
            _fail("graph context tools must be a bounded tuple")
        names: list[str] = []
        for tool in self.tools:
            if type(tool) is not AdaptiveCodexToolBinding:
                _fail("graph context tool has wrong type")
            tool.__post_init__()
            names.append(tool.name)
        if tuple(names) != _ADAPTIVE_TOOL_NAMES:
            _fail("graph context must bind cadical, lean, python, and shell once")
        if self.checkpoint_manifest_digest is None and any(
            item.relation == "checkpoint" for item in self.contexts
        ):
            _fail("checkpoint context requires checkpoint_manifest_digest")
        if self.checkpoint_manifest_digest is not None and not any(
            item.payload_digest == self.checkpoint_manifest_digest
            and item.relation == "checkpoint"
            for item in self.contexts
        ):
            _fail("checkpoint manifest digest must bind a checkpoint context payload")
        if (
            type(self.schema_version) is not int
            or self.schema_version != ADAPTIVE_SCHEMA_VERSION
            or self.profile != ADAPTIVE_GRAPH_CONTEXT_PROFILE
            or self.authority != NO_AUTHORITY
        ):
            _fail("graph context profile/authority constants changed")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveGraphContextManifest":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveGraphContextManifest")
        contexts = raw["contexts"]
        tools = raw["tools"]
        if type(contexts) is not list or type(tools) is not list:
            _fail("graph context bindings and tools must be arrays")
        tool_bindings: list[AdaptiveCodexToolBinding] = []
        for value in tools:
            tool_raw = _exact_fields(value, AdaptiveCodexToolBinding._FIELDS, "tool binding")
            try:
                tool_bindings.append(
                    AdaptiveCodexToolBinding(
                        name=tool_raw["name"],
                        executable_path=Path(tool_raw["executable_path"]),
                        executable_digest=tool_raw["executable_digest"],
                        executable_size_bytes=tool_raw["executable_size_bytes"],
                    )
                )
            except (TypeError, ValueError) as exc:
                raise AdaptiveCodexError("graph context tool binding is invalid") from exc
        lineage = raw["lineage_node_digests"]
        dependencies = raw["dependency_node_digests"]
        results = raw["result_digests"]
        if type(lineage) is not list or type(dependencies) is not list or type(results) is not list:
            _fail("graph digest inventories must be arrays")
        return cls(
            node_digest=raw["node_digest"],
            source_proposal_digest=raw["source_proposal_digest"],
            lineage_node_digests=tuple(lineage),
            dependency_node_digests=tuple(dependencies),
            result_digests=tuple(results),
            target=AdaptiveGraphPayloadBinding.from_dict(raw["target"]),
            contexts=tuple(
                AdaptiveGraphPayloadBinding.from_dict(context) for context in contexts
            ),
            tools=tuple(tool_bindings),
            checkpoint_manifest_digest=raw["checkpoint_manifest_digest"],
            schema_version=raw["schema_version"],
            profile=raw["profile"],
            authority=raw["authority"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveGraphContextManifest":
        return cls.from_dict(
            _strict_canonical_object(
                payload,
                "AdaptiveGraphContextManifest",
                MAX_GRAPH_CONTEXT_BYTES,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "checkpoint_manifest_digest": self.checkpoint_manifest_digest,
            "contexts": [context.to_dict() for context in self.contexts],
            "dependency_node_digests": list(self.dependency_node_digests),
            "lineage_node_digests": list(self.lineage_node_digests),
            "node_digest": self.node_digest,
            "profile": self.profile,
            "result_digests": list(self.result_digests),
            "schema_version": self.schema_version,
            "source_proposal_digest": self.source_proposal_digest,
            "target": self.target.to_dict(),
            "tools": [tool.to_dict() for tool in self.tools],
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_GRAPH_CONTEXT_BYTES:
            _fail("graph context manifest exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def worker_inputs(
        self,
        payloads: Mapping[str, bytes],
    ) -> tuple[str, tuple[str, ...], dict[str, bytes]]:
        """Return target/context digests and exact bytes for a node envelope.

        The manifest itself is an additional context input.  Callers can pass
        the returned fields directly to ``ResearchNodeEnvelope`` and
        ``CodexCliResearchWorker.run``.
        """

        self.__post_init__()
        if not isinstance(payloads, Mapping):
            _fail("graph payload inventory must be a mapping")
        bindings = (self.target, *self.contexts)
        expected = {binding.payload_digest for binding in bindings}
        if set(payloads) != expected or any(type(key) is not str for key in payloads):
            _fail("graph payload inventory differs from manifest")
        resolved: dict[str, bytes] = {}
        for binding in bindings:
            payload = payloads[binding.payload_digest]
            if (
                type(payload) is not bytes
                or len(payload) != binding.size_bytes
                or sha256_digest(payload) != binding.payload_digest
            ):
                _fail("graph payload bytes differ from manifest binding")
            resolved[binding.payload_digest] = payload
        manifest_bytes = self.to_bytes()
        manifest_digest = sha256_digest(manifest_bytes)
        if manifest_digest in resolved:
            _fail("graph context manifest collides with a bound payload")
        resolved[manifest_digest] = manifest_bytes
        context_digests = tuple(
            sorted(
                {
                    manifest_digest,
                    *(context.payload_digest for context in self.contexts),
                }
            )
        )
        return self.target.payload_digest, context_digests, resolved


@dataclass(frozen=True, slots=True)
class AdaptiveCheckpointLimits:
    """Independent filesystem-walk bounds recorded in each checkpoint."""

    max_files: int = 256
    max_directories: int = 512
    max_file_bytes: int = 8 * 1024 * 1024
    max_total_bytes: int = 128 * 1024 * 1024

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"max_directories", "max_file_bytes", "max_files", "max_total_bytes"}
    )

    def __post_init__(self) -> None:
        for value, label, maximum in (
            (self.max_files, "max_files", MAX_CHECKPOINT_FILES_HARD),
            (
                self.max_directories,
                "max_directories",
                MAX_CHECKPOINT_DIRECTORIES_HARD,
            ),
            (self.max_file_bytes, "max_file_bytes", MAX_CHECKPOINT_FILE_BYTES_HARD),
            (self.max_total_bytes, "max_total_bytes", MAX_CHECKPOINT_TOTAL_BYTES_HARD),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                _fail(f"checkpoint {label} is outside its hard bound")
        if self.max_file_bytes > self.max_total_bytes:
            _fail("checkpoint per-file cap exceeds aggregate cap")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveCheckpointLimits":
        return cls(**_exact_fields(value, cls._FIELDS, "AdaptiveCheckpointLimits"))

    def to_dict(self) -> dict[str, int]:
        self.__post_init__()
        return {
            "max_directories": self.max_directories,
            "max_file_bytes": self.max_file_bytes,
            "max_files": self.max_files,
            "max_total_bytes": self.max_total_bytes,
        }


def _checkpoint_relative_path(value: object, label: str = "checkpoint path") -> str:
    if type(value) is not str:
        _fail(f"{label} must be text")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AdaptiveCodexError(f"{label} is not UTF-8") from exc
    if not 1 <= len(encoded) <= MAX_CHECKPOINT_PATH_BYTES or value.startswith("/"):
        _fail(f"{label} is outside its bound")
    if "\\" in value:
        _fail(f"{label} contains a backslash")
    path = PurePosixPath(value)
    parts = path.parts
    if not parts or path.as_posix() != value:
        _fail(f"{label} is not canonical relative POSIX syntax")
    for part in parts:
        if (
            part in {"", ".", ".."}
            or len(part.encode("utf-8")) > MAX_CHECKPOINT_PART_BYTES
            or _CHECKPOINT_PART.fullmatch(part) is None
        ):
            _fail(f"{label} contains an unsafe component")
    return value


@dataclass(frozen=True, slots=True)
class AdaptiveCheckpointFile:
    path: str
    payload_digest: str
    size_bytes: int
    executable: bool

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"executable", "path", "payload_digest", "size_bytes"}
    )

    def __post_init__(self) -> None:
        _checkpoint_relative_path(self.path)
        _digest(self.payload_digest, "checkpoint file payload_digest")
        if type(self.size_bytes) is not int or not 0 <= self.size_bytes <= MAX_CHECKPOINT_FILE_BYTES_HARD:
            _fail("checkpoint file size is outside its hard bound")
        if type(self.executable) is not bool:
            _fail("checkpoint file executable must be boolean")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveCheckpointFile":
        return cls(**_exact_fields(value, cls._FIELDS, "AdaptiveCheckpointFile"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "executable": self.executable,
            "path": self.path,
            "payload_digest": self.payload_digest,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True)
class AdaptiveWorkspaceCheckpointManifest:
    source_node_digest: str
    files: tuple[AdaptiveCheckpointFile, ...]
    limits: AdaptiveCheckpointLimits
    directory_count: int
    total_size_bytes: int
    source_result_digest: str | None = None
    parent_checkpoint_digest: str | None = None
    schema_version: int = ADAPTIVE_SCHEMA_VERSION
    profile: str = ADAPTIVE_WORKSPACE_CHECKPOINT_PROFILE
    authority: str = NO_AUTHORITY

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority",
            "directory_count",
            "files",
            "limits",
            "parent_checkpoint_digest",
            "profile",
            "schema_version",
            "source_node_digest",
            "source_result_digest",
            "total_size_bytes",
        }
    )

    def __post_init__(self) -> None:
        _digest(self.source_node_digest, "checkpoint source_node_digest")
        _optional_digest(self.source_result_digest, "checkpoint source_result_digest")
        _optional_digest(
            self.parent_checkpoint_digest,
            "checkpoint parent_checkpoint_digest",
        )
        if type(self.limits) is not AdaptiveCheckpointLimits:
            _fail("checkpoint limits have wrong type")
        self.limits.__post_init__()
        if type(self.files) is not tuple or len(self.files) > self.limits.max_files:
            _fail("checkpoint file inventory exceeds its bound")
        for item in self.files:
            if type(item) is not AdaptiveCheckpointFile:
                _fail("checkpoint file has wrong type")
            item.__post_init__()
            if item.size_bytes > self.limits.max_file_bytes:
                _fail("checkpoint file exceeds recorded per-file cap")
        paths = tuple(item.path for item in self.files)
        if paths != tuple(sorted(set(paths))):
            _fail("checkpoint paths must be sorted and duplicate-free")
        for index, path in enumerate(paths):
            prefix = path + "/"
            if any(other.startswith(prefix) for other in paths[index + 1 :]):
                _fail("checkpoint file paths contain a file/directory conflict")
        if (
            type(self.directory_count) is not int
            or not 0 <= self.directory_count <= self.limits.max_directories
        ):
            _fail("checkpoint directory count exceeds its bound")
        summed_size = sum(item.size_bytes for item in self.files)
        if (
            type(self.total_size_bytes) is not int
            or self.total_size_bytes != summed_size
            or summed_size > self.limits.max_total_bytes
        ):
            _fail("checkpoint aggregate byte count differs or exceeds its cap")
        if (
            type(self.schema_version) is not int
            or self.schema_version != ADAPTIVE_SCHEMA_VERSION
            or self.profile != ADAPTIVE_WORKSPACE_CHECKPOINT_PROFILE
            or self.authority != NO_AUTHORITY
        ):
            _fail("checkpoint profile/authority constants changed")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveWorkspaceCheckpointManifest":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveWorkspaceCheckpointManifest")
        files = raw["files"]
        if type(files) is not list:
            _fail("checkpoint files must be an array")
        return cls(
            source_node_digest=raw["source_node_digest"],
            files=tuple(AdaptiveCheckpointFile.from_dict(item) for item in files),
            limits=AdaptiveCheckpointLimits.from_dict(raw["limits"]),
            directory_count=raw["directory_count"],
            total_size_bytes=raw["total_size_bytes"],
            source_result_digest=raw["source_result_digest"],
            parent_checkpoint_digest=raw["parent_checkpoint_digest"],
            schema_version=raw["schema_version"],
            profile=raw["profile"],
            authority=raw["authority"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveWorkspaceCheckpointManifest":
        return cls.from_dict(
            _strict_canonical_object(
                payload,
                "AdaptiveWorkspaceCheckpointManifest",
                MAX_CHECKPOINT_MANIFEST_BYTES,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority,
            "directory_count": self.directory_count,
            "files": [item.to_dict() for item in self.files],
            "limits": self.limits.to_dict(),
            "parent_checkpoint_digest": self.parent_checkpoint_digest,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "source_node_digest": self.source_node_digest,
            "source_result_digest": self.source_result_digest,
            "total_size_bytes": self.total_size_bytes,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_CHECKPOINT_MANIFEST_BYTES:
            _fail("checkpoint manifest exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class AdaptiveCheckpointBlob:
    payload_digest: str
    payload: bytes

    def __post_init__(self) -> None:
        _digest(self.payload_digest, "checkpoint blob payload_digest")
        if type(self.payload) is not bytes or sha256_digest(self.payload) != self.payload_digest:
            _fail("checkpoint blob bytes differ from their digest")


@dataclass(frozen=True, slots=True)
class AdaptiveWorkspaceCheckpoint:
    """A manifest plus a duplicate-free content-addressed blob inventory."""

    manifest: AdaptiveWorkspaceCheckpointManifest
    blobs: tuple[AdaptiveCheckpointBlob, ...]

    def __post_init__(self) -> None:
        if type(self.manifest) is not AdaptiveWorkspaceCheckpointManifest:
            _fail("checkpoint manifest has wrong type")
        self.manifest.__post_init__()
        if type(self.blobs) is not tuple:
            _fail("checkpoint blobs must be a tuple")
        digests: list[str] = []
        for blob in self.blobs:
            if type(blob) is not AdaptiveCheckpointBlob:
                _fail("checkpoint blob has wrong type")
            blob.__post_init__()
            digests.append(blob.payload_digest)
        expected = sorted({item.payload_digest for item in self.manifest.files})
        if digests != expected:
            _fail("checkpoint content-addressed blob inventory differs")

    @classmethod
    def capture(
        cls,
        workspace: Path,
        *,
        source_node_digest: str,
        source_result_digest: str | None = None,
        parent_checkpoint_digest: str | None = None,
        limits: AdaptiveCheckpointLimits = AdaptiveCheckpointLimits(),
        excluded_directories: tuple[str, ...] = (),
    ) -> "AdaptiveWorkspaceCheckpoint":
        _canonical_existing_directory(workspace, "checkpoint workspace")
        _digest(source_node_digest, "checkpoint source_node_digest")
        _optional_digest(source_result_digest, "checkpoint source_result_digest")
        _optional_digest(parent_checkpoint_digest, "checkpoint parent_checkpoint_digest")
        if type(limits) is not AdaptiveCheckpointLimits:
            _fail("checkpoint limits have wrong type")
        limits.__post_init__()
        if (type(excluded_directories) is not tuple or excluded_directories != tuple(sorted(set(excluded_directories)))):
            _fail("checkpoint excluded directories must be sorted unique names")
        for name in excluded_directories:
            _checkpoint_relative_path(name)
            if "/" in name:
                _fail("checkpoint exclusions must be direct child directories")

        captured: list[tuple[AdaptiveCheckpointFile, bytes]] = []
        directory_count = 0
        total_size = 0

        def visit(directory: Path, relative_parts: tuple[str, ...]) -> None:
            nonlocal directory_count, total_size
            try:
                with os.scandir(directory) as iterator:
                    entries = sorted(iterator, key=lambda item: item.name)
            except OSError as exc:
                raise AdaptiveCodexError("checkpoint directory could not be scanned") from exc
            for entry in entries:
                relative = "/".join((*relative_parts, entry.name))
                _checkpoint_relative_path(relative)
                try:
                    metadata = entry.stat(follow_symlinks=False)
                except OSError as exc:
                    raise AdaptiveCodexError(
                        "checkpoint entry could not be inspected"
                    ) from exc
                if stat.S_ISLNK(metadata.st_mode):
                    _fail("checkpoint workspace contains a symbolic link")
                if stat.S_ISDIR(metadata.st_mode):
                    if not relative_parts and entry.name in excluded_directories:
                        continue
                    directory_count += 1
                    if directory_count > limits.max_directories:
                        raise AdaptiveCheckpointCapacityError(
                            "checkpoint workspace exceeds its directory cap"
                        )
                    visit(Path(entry.path), (*relative_parts, entry.name))
                    continue
                if not stat.S_ISREG(metadata.st_mode):
                    _fail("checkpoint workspace contains a special file")
                if metadata.st_nlink != 1:
                    _fail("checkpoint workspace contains a multiply-linked file")
                if len(captured) >= limits.max_files:
                    raise AdaptiveCheckpointCapacityError(
                        "checkpoint workspace exceeds its file cap"
                    )
                if metadata.st_size > limits.max_file_bytes:
                    raise AdaptiveCheckpointCapacityError(
                        "checkpoint workspace contains an oversized file"
                    )
                flags = os.O_RDONLY
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    descriptor = os.open(entry.path, flags)
                except OSError as exc:
                    raise AdaptiveCodexError(
                        "checkpoint file could not be opened safely"
                    ) from exc
                try:
                    opened = os.fstat(descriptor)
                    identity = (
                        metadata.st_dev,
                        metadata.st_ino,
                        metadata.st_mode,
                        metadata.st_size,
                        metadata.st_mtime_ns,
                        metadata.st_ctime_ns,
                    )
                    opened_identity = (
                        opened.st_dev,
                        opened.st_ino,
                        opened.st_mode,
                        opened.st_size,
                        opened.st_mtime_ns,
                        opened.st_ctime_ns,
                    )
                    if identity != opened_identity or not stat.S_ISREG(opened.st_mode):
                        _fail("checkpoint file changed while being opened")
                    with os.fdopen(descriptor, "rb", closefd=False) as handle:
                        payload = handle.read(limits.max_file_bytes + 1)
                    after = os.fstat(descriptor)
                    after_identity = (
                        after.st_dev,
                        after.st_ino,
                        after.st_mode,
                        after.st_size,
                        after.st_mtime_ns,
                        after.st_ctime_ns,
                    )
                    if after_identity != opened_identity or len(payload) != opened.st_size:
                        _fail("checkpoint file changed while being captured")
                finally:
                    os.close(descriptor)
                total_size += len(payload)
                if total_size > limits.max_total_bytes:
                    raise AdaptiveCheckpointCapacityError(
                        "checkpoint workspace exceeds its aggregate byte cap"
                    )
                captured.append(
                    (
                        AdaptiveCheckpointFile(
                            path=relative,
                            payload_digest=sha256_digest(payload),
                            size_bytes=len(payload),
                            executable=bool(metadata.st_mode & 0o111),
                        ),
                        payload,
                    )
                )

        visit(workspace, ())
        captured.sort(key=lambda item: item[0].path)
        files = tuple(item for item, _payload in captured)
        payload_by_digest: dict[str, bytes] = {}
        for item, payload in captured:
            previous = payload_by_digest.setdefault(item.payload_digest, payload)
            if previous != payload:
                _fail("checkpoint digest collision")
        blobs = tuple(
            AdaptiveCheckpointBlob(digest, payload_by_digest[digest])
            for digest in sorted(payload_by_digest)
        )
        manifest = AdaptiveWorkspaceCheckpointManifest(
            source_node_digest=source_node_digest,
            files=files,
            limits=limits,
            directory_count=directory_count,
            total_size_bytes=total_size,
            source_result_digest=source_result_digest,
            parent_checkpoint_digest=parent_checkpoint_digest,
        )
        return cls(manifest, blobs)

    @classmethod
    def from_manifest_bytes(
        cls,
        manifest_payload: bytes,
        blobs: Mapping[str, bytes],
    ) -> "AdaptiveWorkspaceCheckpoint":
        manifest = AdaptiveWorkspaceCheckpointManifest.from_bytes(manifest_payload)
        if not isinstance(blobs, Mapping) or any(type(key) is not str for key in blobs):
            _fail("checkpoint blob inventory must be a digest mapping")
        expected = {item.payload_digest for item in manifest.files}
        if set(blobs) != expected:
            _fail("checkpoint blob inventory differs from its manifest")
        bound = tuple(
            AdaptiveCheckpointBlob(digest, blobs[digest]) for digest in sorted(blobs)
        )
        return cls(manifest, bound)

    @property
    def manifest_bytes(self) -> bytes:
        return self.manifest.to_bytes()

    @property
    def manifest_digest(self) -> str:
        return sha256_digest(self.manifest_bytes)

    def blob_payloads(self) -> dict[str, bytes]:
        self.__post_init__()
        return {blob.payload_digest: blob.payload for blob in self.blobs}

    def restore_into(self, destination: Path) -> None:
        """Reconstruct into a new directory without following existing links."""

        self.__post_init__()
        if type(destination) is not type(Path()) or not destination.is_absolute():
            _fail("checkpoint restore destination must be an absolute Path")
        if destination.exists() or destination.is_symlink():
            _fail("checkpoint restore destination must not exist")
        parent = destination.parent
        _canonical_existing_directory(parent, "checkpoint restore parent")
        if destination != parent / destination.name or destination.name in {"", ".", ".."}:
            _fail("checkpoint restore destination is not canonical")
        try:
            destination.mkdir(mode=0o700)
        except OSError as exc:
            raise AdaptiveCodexError("checkpoint restore directory could not be created") from exc
        blob_map = self.blob_payloads()
        made_directories: set[Path] = {destination}
        for item in self.manifest.files:
            relative = PurePosixPath(item.path)
            target = destination.joinpath(*relative.parts)
            current = destination
            for part in relative.parts[:-1]:
                current = current / part
                if current not in made_directories:
                    try:
                        current.mkdir(mode=0o700)
                    except FileExistsError as exc:
                        raise AdaptiveCodexError(
                            "checkpoint restore encountered an existing path"
                        ) from exc
                    except OSError as exc:
                        raise AdaptiveCodexError(
                            "checkpoint restore directory creation failed"
                        ) from exc
                    made_directories.add(current)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                descriptor = os.open(target, flags, 0o600)
            except OSError as exc:
                raise AdaptiveCodexError("checkpoint restore file creation failed") from exc
            payload = blob_map[item.payload_digest]
            try:
                view = memoryview(payload)
                written = 0
                while written < len(view):
                    count = os.write(descriptor, view[written:])
                    if count <= 0:
                        _fail("checkpoint restore made no write progress")
                    written += count
                os.fchmod(descriptor, 0o700 if item.executable else 0o600)
            finally:
                os.close(descriptor)
            if target.read_bytes() != payload:
                _fail("checkpoint restore verification failed")


__all__ = [
    "ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS",
    "ADAPTIVE_CLAUDE_DEFAULT_EFFORT",
    "ADAPTIVE_CLAUDE_DEFAULT_MODEL_PROFILE",
    "ADAPTIVE_CODEX_DEFAULT_EFFORT",
    "ADAPTIVE_CLAUDE_FRONTIER_MODEL",
    "ADAPTIVE_CLAUDE_PROFILE",
    "ADAPTIVE_CLAUDE_RESTRICTED_PROFILE",
    "ADAPTIVE_CODEX_ALLOWED_TOOL_IDS",
    "ADAPTIVE_CODEX_CONFIG_OVERRIDES",
    "ADAPTIVE_DEFAULT_MODEL_PROFILE",
    "ADAPTIVE_MODEL_PROFILES",
    "adaptive_client_profile",
    "adaptive_model_client",
    "adaptive_model_config",
    "adaptive_model_profile_fields",
    "ADAPTIVE_CODEX_FRONTIER_MODEL",
    "ADAPTIVE_CODEX_MEMORY_HIGH_BYTES",
    "ADAPTIVE_CODEX_MAX_PEAK_MEMORY_BYTES",
    "ADAPTIVE_CODEX_MAX_PROCESSES",
    "ADAPTIVE_CODEX_MAX_SWAP_BYTES",
    "ADAPTIVE_CODEX_OUTPUT_ROLE_SPECS",
    "ADAPTIVE_CODEX_PROFILE",
    "ADAPTIVE_CODEX_RESTRICTED_PROFILE",
    "adaptive_codex_allowed_tools",
    "adaptive_codex_restricted_worker_config",
    "ADAPTIVE_GRAPH_CONTEXT_PROFILE",
    "ADAPTIVE_WORKSPACE_CHECKPOINT_PROFILE",
    "AdaptiveCheckpointBlob",
    "AdaptiveCheckpointCapacityError",
    "AdaptiveCheckpointFile",
    "AdaptiveCheckpointLimits",
    "AdaptiveCodexError",
    "AdaptiveCodexToolBinding",
    "AdaptiveCodexToolchain",
    "AdaptiveGraphContextManifest",
    "AdaptiveGraphPayloadBinding",
    "AdaptiveWorkspaceCheckpoint",
    "AdaptiveWorkspaceCheckpointManifest",
    "adaptive_codex_network_policy",
    "adaptive_codex_resource_budget",
    "adaptive_codex_tool_policy",
    "adaptive_codex_worker_config",
]
