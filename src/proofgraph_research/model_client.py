"""Model-client contracts shared by the Codex and Claude Code research workers.

:mod:`proofgraph_research.codex_worker` owns the untrusted process boundary:
scratch materialization, byte channels, deadlines, manifest checking, and
retention.  This module holds only what differs between the two supported
clients: the client argv, the client-owned per-command sandbox configuration,
credential handling, and the JSONL event vocabulary used for tool and usage
accounting.  Both clients follow one structure.  A trusted, unsandboxed client
process talks to its model service; it applies its own sandbox to every
model-launched command; and it returns a schema-constrained final manifest for
regular files below ``outputs/``.  Nothing here creates ProofGraph authority.

Claude Code is driven through its headless print mode.  ``--bare`` keeps the
host's hooks, plugins, MCP servers, memory, and ``CLAUDE.md`` out of the run,
so the only context is the runner's prompt and the scratch tree.  The client's
built-in Bash sandbox (Seatbelt on macOS, bubblewrap on Linux) is enabled from
runner-owned ``--settings`` and mirrors the named Codex permission profiles:
the workspace is writable, control inputs and runner state are frozen or
hidden, declared runtime roots are readable, and command network follows the
explicit ``internet_access`` bit.  The model credential reaches only the
client process through its environment and is unset inside that sandbox.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from proofgraph.canonical import canonical_json_bytes


MODEL_CLIENTS: tuple[str, ...] = ("codex", "claude-code")
CODEX_CLIENT = "codex"
CLAUDE_CLIENT = "claude-code"

CLAUDE_COMMAND_TOOL = "claude.command_execution"
CLAUDE_FILE_CHANGE_TOOL = "claude.file_change"
CLAUDE_FILE_READ_TOOL = "claude.file_read"
CLAUDE_WEB_SEARCH_TOOL = "claude.web_search"
SUPPORTED_CLAUDE_TOOL_IDS = frozenset(
    {
        CLAUDE_COMMAND_TOOL,
        CLAUDE_FILE_CHANGE_TOOL,
        CLAUDE_FILE_READ_TOOL,
        CLAUDE_WEB_SEARCH_TOOL,
    }
)
# Claude Code tool names as they appear in ``tool_use`` content blocks.  Every
# other name (Agent, Skill, MCP, TodoWrite, AskUserQuestion, ...) is an
# unknown tool and fails the run exactly like an unknown Codex item type.
CLAUDE_TOOL_NAMES: dict[str, str] = {
    "Bash": CLAUDE_COMMAND_TOOL,
    "Edit": CLAUDE_FILE_CHANGE_TOOL,
    "MultiEdit": CLAUDE_FILE_CHANGE_TOOL,
    "NotebookEdit": CLAUDE_FILE_CHANGE_TOOL,
    "Write": CLAUDE_FILE_CHANGE_TOOL,
    "Glob": CLAUDE_FILE_READ_TOOL,
    "Grep": CLAUDE_FILE_READ_TOOL,
    "Read": CLAUDE_FILE_READ_TOOL,
    "WebFetch": CLAUDE_WEB_SEARCH_TOOL,
    "WebSearch": CLAUDE_WEB_SEARCH_TOOL,
}
# The schema-constrained final manifest is delivered through this tool; it is
# not a research tool and is never counted against the tool-call budget.
CLAUDE_MANIFEST_TOOL = "StructuredOutput"
# Requested research tools.  Bare mode exposes only its built-in file and
# shell tools; hosted web tools are absent there, so network research runs
# through sandboxed shell commands when the network bit is set.
CLAUDE_REQUESTED_TOOLS: tuple[str, ...] = ("Bash", "Edit", "Glob", "Grep", "Read", "Write")
CLAUDE_ITEM_TYPES: dict[str, str] = {
    CLAUDE_COMMAND_TOOL: "command_execution",
    CLAUDE_FILE_CHANGE_TOOL: "file_change",
    CLAUDE_FILE_READ_TOOL: "file_read",
    CLAUDE_WEB_SEARCH_TOOL: "web_search",
}
CLAUDE_EFFORT_LEVELS: tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")
CLAUDE_CREDENTIAL_FILE = "credentials.json"
CLAUDE_CREDENTIAL_ENVIRONMENT: dict[str, str] = {
    "api_key": "ANTHROPIC_API_KEY",
    "oauth_token": "CLAUDE_CODE_OAUTH_TOKEN",
}
CLAUDE_STATE_DIRECTORY = ".claude-state"
CLAUDE_BUBBLEWRAP_STATE_MOUNT = "/proofgraph-state"
# HTTP 529 is the Anthropic API's overloaded status; the client reports it in
# the terminal result as ``api_error_status`` after its own retries.
CLAUDE_CAPACITY_STATUS = 529
CLAUDE_MINIMUM_VERSION = (2, 1, 259)
CLAUDE_RUNNER_ENVIRONMENT: dict[str, str] = {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1",
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_BUG_COMMAND": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_TELEMETRY": "1",
}
CLAUDE_RUNNER_ENVIRONMENT_KEYS = frozenset(
    {"CLAUDE_CONFIG_DIR", *CLAUDE_RUNNER_ENVIRONMENT, *CLAUDE_CREDENTIAL_ENVIRONMENT.values()}
)
# Settings are part of the worker identity, but the scratch directory is
# chosen per run.  Identity-bound settings carry this placeholder and the
# worker substitutes the exact workspace path immediately before launch.
WORKSPACE_PLACEHOLDER = "${WORKSPACE}"

_SECRET = re.compile(r"\A[\x21-\x7e]{1,4096}\Z")
_MAX_CREDENTIAL_BYTES = 64 * 1024
_MONEY = re.compile(r"\A[0-9]{1,6}(?:\.[0-9]{1,2})?\Z")


class ModelClientError(ValueError):
    """A model-client selection, credential, or event is malformed."""


def require_model_client(value: object) -> str:
    if type(value) is not str or value not in MODEL_CLIENTS:
        raise ModelClientError("unsupported model client")
    return value


def require_claude_effort(value: object) -> str:
    if type(value) is not str or value not in CLAUDE_EFFORT_LEVELS:
        raise ModelClientError("unsupported Claude effort level")
    return value


def require_max_budget_usd(value: object) -> str:
    if type(value) is not str or _MONEY.fullmatch(value) is None or float(value) <= 0:
        raise ModelClientError("max budget must be a positive decimal dollar amount")
    return value


def credential_file_name(model_client: str) -> str:
    return "auth.json" if require_model_client(model_client) == CODEX_CLIENT else CLAUDE_CREDENTIAL_FILE


def read_claude_credential(path: Path) -> tuple[str, str]:
    """Return the environment variable name and secret bound in ``credentials.json``."""

    payload = path.read_bytes()
    if len(payload) > _MAX_CREDENTIAL_BYTES:
        raise ModelClientError("Claude credential file exceeds its byte cap")
    try:
        decoded = json.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError) as exc:
        raise ModelClientError("Claude credential file is not strict JSON") from exc
    if type(decoded) is not dict or set(decoded) != {"kind", "secret"}:
        raise ModelClientError("Claude credential file must bind exactly kind and secret")
    kind = decoded["kind"]
    secret = decoded["secret"]
    if type(kind) is not str or kind not in CLAUDE_CREDENTIAL_ENVIRONMENT:
        raise ModelClientError("Claude credential kind must be api_key or oauth_token")
    if type(secret) is not str or _SECRET.fullmatch(secret) is None:
        raise ModelClientError("Claude credential secret is malformed")
    return CLAUDE_CREDENTIAL_ENVIRONMENT[kind], secret


def claude_state_directory(isolation_mode: str, workspace: str = WORKSPACE_PLACEHOLDER) -> str:
    if isolation_mode == "bubblewrap":
        return CLAUDE_BUBBLEWRAP_STATE_MOUNT
    return f"{workspace}/{CLAUDE_STATE_DIRECTORY}"


def claude_settings(
    *,
    isolation_mode: str,
    internet_access: bool,
    model_read_only_paths: tuple[Path, ...],
    credential_environment: str,
    denied_read_roots: tuple[Path, ...] = (),
    nested_sandbox: bool = False,
    workspace: str = WORKSPACE_PLACEHOLDER,
) -> dict[str, Any]:
    """Build the runner-owned Claude Code settings for one worker profile.

    The result mirrors the Codex permission profiles.  File tools and
    sandboxed commands may write only the workspace; ``control/`` and
    ``inputs/`` stay frozen; ``raw/``, the client state directory, and the
    Darwin monitor receipt stay unreadable; declared runtime roots are
    readable and never writable.  ``denied_read_roots`` closes broad host
    regions (the operator home directory on macOS) that the client's sandbox
    would otherwise leave readable; the workspace and declared roots re-open
    their own paths inside those regions.
    """

    if credential_environment not in CLAUDE_CREDENTIAL_ENVIRONMENT.values():
        raise ModelClientError("unsupported Claude credential environment name")
    roots = [path.as_posix() for path in model_read_only_paths]
    state = claude_state_directory(isolation_mode, workspace)
    hidden = [f"{workspace}/.darwin-monitor.json", f"{workspace}/raw"]
    if isolation_mode != "bubblewrap":
        hidden.append(state)
    frozen = [f"{workspace}/control", f"{workspace}/inputs"]
    deny_rules: set[str] = set()
    for path in (*hidden, *frozen, *roots):
        for tool in ("Edit", "MultiEdit", "NotebookEdit", "Write"):
            deny_rules.add(f"{tool}(//{path.lstrip('/')}/**)")
    for path in hidden:
        for tool in ("Glob", "Grep", "Read"):
            deny_rules.add(f"{tool}(//{path.lstrip('/')}/**)")
    deny_read = [*hidden, *(path.as_posix() for path in denied_read_roots)]
    if isolation_mode == "bubblewrap":
        deny_read.extend(("/proc", CLAUDE_BUBBLEWRAP_STATE_MOUNT))
    sandbox: dict[str, Any] = {
        "allowUnsandboxedCommands": False,
        "autoAllowBashIfSandboxed": True,
        "credentials": {"envVars": {credential_environment: {"mode": "unset"}}},
        "enabled": True,
        "excludedCommands": [],
        "failIfUnavailable": True,
        "filesystem": {
            "allowRead": sorted({workspace, *roots}),
            "allowWrite": [workspace],
            "denyRead": sorted(set(deny_read)),
            "denyWrite": sorted({*hidden, *frozen, *roots}),
        },
        "network": {
            "allowAllUnixSockets": False,
            "allowLocalBinding": False,
            "allowedDomains": ["*"] if internet_access else [],
            "strictAllowlist": True,
        },
    }
    if isolation_mode == "bubblewrap":
        sandbox["enableWeakerNestedSandbox"] = nested_sandbox
    return {
        "disableAllHooks": True,
        "includeCoAuthoredBy": False,
        "permissions": {
            "additionalDirectories": roots,
            "blockReadsOutsideWorkingDirectories": True,
            "deny": sorted(deny_rules),
            "disableBypassPermissionsMode": True,
        },
        "sandbox": sandbox,
    }


def settings_to_config(settings: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    """Flatten settings into the sorted key/value pairs recorded in identities."""

    pairs: list[tuple[str, str]] = []

    def visit(value: Any, prefix: str) -> None:
        if type(value) is dict and value and all(type(key) is str for key in value):
            for key in sorted(value):
                visit(value[key], f"{prefix}.{key}" if prefix else key)
            return
        pairs.append((prefix, canonical_json_bytes(value).decode("utf-8")))

    visit(settings, "")
    return tuple(sorted(pairs))


def config_to_settings(pairs: tuple[tuple[str, str], ...]) -> dict[str, Any]:
    """Rebuild the nested settings object from its flattened identity pairs."""

    settings: dict[str, Any] = {}
    for key, value in pairs:
        parts = key.split(".")
        target = settings
        for part in parts[:-1]:
            target = target.setdefault(part, {})
            if type(target) is not dict:
                raise ModelClientError("flattened settings key conflicts with a value")
        if parts[-1] in target:
            raise ModelClientError("flattened settings contain a duplicate key")
        target[parts[-1]] = json.loads(value)
    return settings


def substitute_workspace(value: Any, workspace: Path) -> Any:
    if type(value) is str:
        return value.replace(WORKSPACE_PLACEHOLDER, workspace.as_posix())
    if type(value) is list:
        return [substitute_workspace(item, workspace) for item in value]
    if type(value) is dict:
        return {key: substitute_workspace(item, workspace) for key, item in value.items()}
    return value


def claude_argv(
    *,
    executable: Path,
    model: str,
    effort: str | None,
    schema: dict[str, Any],
    settings: dict[str, Any],
    max_budget_usd: str | None,
) -> tuple[str, ...]:
    """Return the exact headless Claude Code invocation; the prompt arrives on stdin."""

    argv: list[str] = [
        executable.as_posix(),
        "--bare",
        "-p",
        "--input-format",
        "text",
        "--output-format",
        "stream-json",
        "--verbose",
        "--no-session-persistence",
        "--strict-mcp-config",
        "--disable-slash-commands",
        # bypassPermissions is refused for root, which the Linux launcher
        # requires.  Allow rules plus the sandbox's auto-allow mode approve
        # every research tool; anything else is denied without a prompt.
        "--permission-mode",
        "acceptEdits",
        "--permission-prompts",
        "none",
        "--tools",
        *CLAUDE_REQUESTED_TOOLS,
        "--allowedTools",
        *CLAUDE_REQUESTED_TOOLS,
        "--model",
        model,
    ]
    if effort is not None:
        argv.extend(("--effort", require_claude_effort(effort)))
    if max_budget_usd is not None:
        argv.extend(("--max-budget-usd", require_max_budget_usd(max_budget_usd)))
    argv.extend(
        (
            "--json-schema",
            canonical_json_bytes(schema).decode("utf-8"),
            "--settings",
            canonical_json_bytes(settings).decode("utf-8"),
        )
    )
    return tuple(argv)


def parse_claude_version(text: str) -> tuple[int, int, int]:
    match = re.search(r"\b([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,5})\b", text)
    if match is None:
        raise ModelClientError("Claude Code version is unreadable")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def claude_tool_use_blocks(event: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``(tool_use_id, tool_name)`` for each tool call in an assistant event."""

    if event.get("type") != "assistant":
        return []
    message = event.get("message")
    if type(message) is not dict:
        raise ModelClientError("Claude assistant event has no message")
    content = message.get("content")
    if type(content) is not list:
        raise ModelClientError("Claude assistant message has no content array")
    result: list[tuple[str, str]] = []
    for block in content:
        if type(block) is not dict:
            raise ModelClientError("Claude content block is malformed")
        if block.get("type") != "tool_use":
            continue
        identity = block.get("id")
        name = block.get("name")
        if type(name) is not str or not name:
            raise ModelClientError("Claude tool_use block has no name")
        result.append((identity if type(identity) is str and identity else "", name))
    return result


def claude_tool_result_ids(event: dict[str, Any]) -> list[str]:
    if event.get("type") != "user":
        return []
    message = event.get("message")
    content = message.get("content") if type(message) is dict else None
    if type(content) is not list:
        return []
    return [
        block["tool_use_id"]
        for block in content
        if type(block) is dict
        and block.get("type") == "tool_result"
        and type(block.get("tool_use_id")) is str
    ]


def claude_usage_counters(result_event: dict[str, Any]) -> dict[str, int | None]:
    """Map the terminal result usage onto the shared telemetry token fields."""

    usage = result_event.get("usage")
    counters: dict[str, int | None] = {
        "input_tokens": None,
        "cached_input_tokens": None,
        "output_tokens": None,
        "reasoning_output_tokens": None,
    }
    if usage is None:
        return counters
    if type(usage) is not dict:
        raise ModelClientError("Claude result usage is malformed")

    def counter(value: Any) -> int | None:
        if value is None:
            return None
        if type(value) is not int or value < 0:
            raise ModelClientError("Claude usage counter is malformed")
        return value

    counters["input_tokens"] = counter(usage.get("input_tokens"))
    counters["cached_input_tokens"] = counter(usage.get("cache_read_input_tokens"))
    counters["output_tokens"] = counter(usage.get("output_tokens"))
    details = usage.get("output_tokens_details")
    if type(details) is dict:
        counters["reasoning_output_tokens"] = counter(details.get("thinking_tokens"))
    return counters


def claude_result_cost_usd(result_event: dict[str, Any]) -> str | None:
    value = result_event.get("total_cost_usd")
    if value is None:
        return None
    if type(value) not in (int, float) or value < 0:
        raise ModelClientError("Claude result cost is malformed")
    return f"{value:.6f}"


__all__ = [
    "CLAUDE_BUBBLEWRAP_STATE_MOUNT",
    "CLAUDE_CAPACITY_STATUS",
    "CLAUDE_CLIENT",
    "CLAUDE_COMMAND_TOOL",
    "CLAUDE_CREDENTIAL_ENVIRONMENT",
    "CLAUDE_CREDENTIAL_FILE",
    "CLAUDE_EFFORT_LEVELS",
    "CLAUDE_FILE_CHANGE_TOOL",
    "CLAUDE_FILE_READ_TOOL",
    "CLAUDE_ITEM_TYPES",
    "CLAUDE_MANIFEST_TOOL",
    "CLAUDE_MINIMUM_VERSION",
    "CLAUDE_REQUESTED_TOOLS",
    "CLAUDE_RUNNER_ENVIRONMENT",
    "CLAUDE_RUNNER_ENVIRONMENT_KEYS",
    "CLAUDE_STATE_DIRECTORY",
    "CLAUDE_TOOL_NAMES",
    "CLAUDE_WEB_SEARCH_TOOL",
    "CODEX_CLIENT",
    "MODEL_CLIENTS",
    "ModelClientError",
    "SUPPORTED_CLAUDE_TOOL_IDS",
    "WORKSPACE_PLACEHOLDER",
    "claude_argv",
    "claude_result_cost_usd",
    "claude_settings",
    "claude_state_directory",
    "claude_tool_result_ids",
    "claude_tool_use_blocks",
    "claude_usage_counters",
    "config_to_settings",
    "credential_file_name",
    "parse_claude_version",
    "read_claude_credential",
    "require_claude_effort",
    "require_max_budget_usd",
    "require_model_client",
    "settings_to_config",
    "substitute_workspace",
]
