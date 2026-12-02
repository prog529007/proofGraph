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

Claude Code is driven through its headless print mode with a private,
per-attempt configuration directory and no host setting sources, so the only
context is the runner's prompt and the scratch tree.  The client's built-in
Bash sandbox (Seatbelt on macOS, bubblewrap on Linux) is enabled from
runner-owned ``--settings`` and mirrors the named Codex permission profiles:
the workspace is writable, control inputs and runner state are frozen or
hidden, declared runtime roots are readable, and command network follows the
explicit ``internet_access`` bit.  The existing Claude Code sign-in is reused
the way Codex reuses ``auth.json``: the client's own login file is copied into
the private configuration directory, which model commands cannot read.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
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
CLAUDE_RESEARCH_TOOLS: tuple[str, ...] = ("Bash", "Edit", "Glob", "Grep", "Read", "Write")
CLAUDE_WEB_TOOLS: tuple[str, ...] = ("WebFetch", "WebSearch")
CLAUDE_ITEM_TYPES: dict[str, str] = {
    CLAUDE_COMMAND_TOOL: "command_execution",
    CLAUDE_FILE_CHANGE_TOOL: "file_change",
    CLAUDE_FILE_READ_TOOL: "file_read",
    CLAUDE_WEB_SEARCH_TOOL: "web_search",
}
CLAUDE_EFFORT_LEVELS: tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")
# ``credentials.json`` is a runner-owned explicit secret; ``.credentials.json``
# is the client's own file-backed sign-in, the analogue of Codex ``auth.json``.
CLAUDE_CREDENTIAL_FILE = "credentials.json"
CLAUDE_LOGIN_FILE = ".credentials.json"
CLAUDE_KEYCHAIN_SERVICE = "Claude Code-credentials"
CLAUDE_CREDENTIAL_ENVIRONMENT: dict[str, str] = {
    "api_key": "ANTHROPIC_API_KEY",
    "oauth_token": "CLAUDE_CODE_OAUTH_TOKEN",
}
CLAUDE_STATE_DIRECTORY = ".claude-state"
# HTTP 529 is the Anthropic API's overloaded status; the client reports it in
# the terminal result as ``api_error_status`` after its own retries.
CLAUDE_CAPACITY_STATUS = 529
CLAUDE_MINIMUM_VERSION = (2, 1, 259)
# Exact client versions whose command sandbox has been qualified by the live
# preflight on a real host.  A campaign refuses any other version; a new
# version is admitted by running the live preflight against it and adding it.
CLAUDE_QUALIFIED_VERSIONS = ((2, 1, 280),)
# Exact Codex CLI versions whose sandbox passed the preflight and whose event
# stream passed a calibration on a real host.  0.154 through 0.159 generate a
# Seatbelt policy that macOS 13 and 14 reject (openai/codex#49028).
CODEX_QUALIFIED_VERSIONS = ((0, 153, 4), (0, 160, 0))
# The client records the accepted permission rules at this debug level when it
# applies the runner's ``--settings`` document; a rejected document leaves no
# trace at all, so this line is the acceptance signal the preflight looks for.
CLAUDE_SETTINGS_ACCEPTED_MARKER = "Applying permission update: Adding "
CLAUDE_RUNNER_ENVIRONMENT: dict[str, str] = {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1",
    "DISABLE_AUTOUPDATER": "1",
    "DISABLE_BUG_COMMAND": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_TELEMETRY": "1",
}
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


@dataclass(frozen=True, slots=True)
class ClaudeCredential:
    """One resolved Claude credential: an environment secret or a login file."""

    environment: str | None = None
    secret: str | None = None
    login: bytes | None = None
    source: Path | None = None

    def __post_init__(self) -> None:
        if (self.login is None) == (self.secret is None):
            raise ModelClientError("Claude credential must be exactly a secret or a login file")
        if self.secret is not None and self.environment not in CLAUDE_CREDENTIAL_ENVIRONMENT.values():
            raise ModelClientError("Claude credential secret requires its environment name")
        if self.login is not None and (self.environment is not None or type(self.login) is not bytes):
            raise ModelClientError("Claude login credential carries no environment name")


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


def validate_claude_login(payload: bytes) -> dict[str, Any]:
    """Check the shape of the client's own login file without keeping its secrets."""

    if type(payload) is not bytes or not 0 < len(payload) <= _MAX_CREDENTIAL_BYTES:
        raise ModelClientError("Claude login file is outside its byte bound")
    try:
        decoded = json.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError) as exc:
        raise ModelClientError("Claude login file is not JSON") from exc
    oauth = decoded.get("claudeAiOauth") if type(decoded) is dict else None
    if type(oauth) is not dict or type(oauth.get("accessToken")) is not str or not oauth["accessToken"]:
        raise ModelClientError("Claude login file carries no OAuth access token")
    expires = oauth.get("expiresAt")
    return {"expires_at_unix_ms": expires if type(expires) is int else None,
            "subscription": oauth.get("subscriptionType") if type(oauth.get("subscriptionType")) is str else None}


def _keychain_login() -> bytes | None:
    if sys.platform != "darwin":
        return None
    try:
        completed = subprocess.run(
            ("/usr/bin/security", "find-generic-password", "-s", CLAUDE_KEYCHAIN_SERVICE, "-w"),
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0 or not completed.stdout.strip():
        return None
    return completed.stdout.strip() + b"\n"


def load_claude_credential(home: Path) -> ClaudeCredential:
    """Resolve the credential under ``home`` the way Codex resolves ``auth.json``.

    A runner-owned ``credentials.json`` wins.  Otherwise the client's own
    file-backed sign-in ``.credentials.json`` is used, and on macOS a Keychain
    sign-in under the same configuration directory is exported.  The login
    bytes are validated for shape only and are never logged or bound into an
    identity.
    """

    explicit = home / CLAUDE_CREDENTIAL_FILE
    if explicit.is_file() and not explicit.is_symlink():
        environment, secret = read_claude_credential(explicit)
        return ClaudeCredential(environment=environment, secret=secret, source=explicit)
    login = home / CLAUDE_LOGIN_FILE
    if login.is_file() and not login.is_symlink():
        payload = login.read_bytes()
        validate_claude_login(payload)
        return ClaudeCredential(login=payload, source=login)
    payload = _keychain_login()
    if payload is not None:
        validate_claude_login(payload)
        return ClaudeCredential(login=payload)
    raise ModelClientError(
        f"no Claude credential under {home}: expected {CLAUDE_CREDENTIAL_FILE} or a {CLAUDE_LOGIN_FILE} sign-in"
    )


def sync_claude_login(credential: ClaudeCredential, private_copy: Path) -> bool:
    """Write a refreshed login back to its source; return whether anything changed.

    The client refreshes an expiring OAuth pair inside its private copy.  If
    the source file still holds the bytes copied at launch, the refreshed pair
    replaces it atomically so later attempts and the operator's own sessions
    keep a working sign-in.  A source that changed meanwhile is left alone.
    """

    if credential.login is None or credential.source is None:
        return False
    try:
        refreshed = private_copy.read_bytes()
    except OSError:
        return False
    if refreshed == credential.login:
        return False
    try:
        validate_claude_login(refreshed)
        if credential.source.read_bytes() != credential.login:
            return False
        temporary = credential.source.with_name(credential.source.name + ".proofgraph-tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, refreshed)
        finally:
            os.close(descriptor)
        os.replace(temporary, credential.source)
    except (OSError, ModelClientError):
        return False
    return True


def claude_state_directory(workspace: str = WORKSPACE_PLACEHOLDER) -> str:
    return f"{workspace}/{CLAUDE_STATE_DIRECTORY}"


def claude_requested_tools(internet_access: bool) -> tuple[str, ...]:
    return CLAUDE_RESEARCH_TOOLS + (CLAUDE_WEB_TOOLS if internet_access else ())


def claude_settings(
    *,
    isolation_mode: str,
    internet_access: bool,
    model_read_only_paths: tuple[Path, ...],
    credential_environment: str | None = None,
    denied_read_roots: tuple[Path, ...] = (),
    link_read_paths: tuple[Path, ...] = (),
    workspace: str = WORKSPACE_PLACEHOLDER,
) -> dict[str, Any]:
    """Build the runner-owned Claude Code settings for one worker profile.

    The result mirrors the Codex permission profiles.  File tools and
    sandboxed commands may write only the workspace; ``control/`` and
    ``inputs/`` stay frozen; ``raw/``, the client state directory (which holds
    the copied sign-in), and the Darwin monitor receipt stay unreadable;
    declared runtime roots are readable and never writable.
    ``denied_read_roots`` closes broad host regions (the operator home
    directory on macOS) that the client's sandbox would otherwise leave
    readable; the workspace and declared roots re-open their own paths inside
    those regions.  ``link_read_paths`` are the unresolved symbolic links
    (Homebrew ``opt`` links) through which declared tools load their
    libraries; they are re-opened read-only by their link path because the
    sandbox cannot otherwise follow a link that sits inside a denied region.
    """

    if credential_environment is not None and credential_environment not in CLAUDE_CREDENTIAL_ENVIRONMENT.values():
        raise ModelClientError("unsupported Claude credential environment name")
    roots = [path.as_posix() for path in model_read_only_paths]
    links = [path.as_posix() for path in link_read_paths]
    hidden = [f"{workspace}/.darwin-monitor.json", f"{workspace}/raw", claude_state_directory(workspace)]
    frozen = [f"{workspace}/control", f"{workspace}/inputs"]
    # File permission checks match only ``Read(path)`` and ``Edit(path)``
    # rules; ``Edit`` covers every editing tool and ``Read`` covers Glob and
    # Grep.  Rules under other tool names are ignored with a warning.
    deny_rules: set[str] = set()
    for path in (*hidden, *frozen, *roots):
        deny_rules.add(f"Edit(//{path.lstrip('/')}/**)")
    for path in hidden:
        deny_rules.add(f"Read(//{path.lstrip('/')}/**)")
    deny_read = [*hidden, *(path.as_posix() for path in denied_read_roots)]
    if isolation_mode == "bubblewrap":
        deny_read.append("/proc")
    sandbox: dict[str, Any] = {
        "allowUnsandboxedCommands": False,
        "autoAllowBashIfSandboxed": True,
        "enabled": True,
        "excludedCommands": [],
        "failIfUnavailable": True,
        "filesystem": {
            "allowRead": sorted({workspace, *roots, *links}),
            "allowWrite": [workspace],
            "denyRead": sorted(set(deny_read)),
            "denyWrite": sorted({*hidden, *frozen, *roots, *links}),
        },
        "network": {
            "allowAllUnixSockets": False,
            "allowLocalBinding": False,
            "allowedDomains": ["*"] if internet_access else [],
            "strictAllowlist": True,
        },
    }
    if credential_environment is not None:
        # The secret is unset before each sandboxed command; the documented
        # entry shape is a list of name/mode records.
        sandbox["credentials"] = {"envVars": [{"name": credential_environment, "mode": "deny"}]}
    if isolation_mode == "bubblewrap":
        # Inside the outer namespace the nested sandbox cannot mount a fresh
        # /proc; the client's weaker nested mode binds the outer one instead,
        # and the outer namespace remains the containment boundary.
        sandbox["enableWeakerNestedSandbox"] = True
    return {
        "disableAllHooks": True,
        "includeCoAuthoredBy": False,
        "permissions": {
            "additionalDirectories": roots,
            "blockReadsOutsideWorkingDirectories": True,
            "deny": sorted(deny_rules),
            # The schema takes the string "disable"; a boolean here fails
            # validation and the client silently drops the whole document,
            # sandbox included.
            "disableBypassPermissionsMode": "disable",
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
    internet_access: bool = False,
) -> tuple[str, ...]:
    """Return the exact headless Claude Code invocation; the prompt arrives on stdin.

    Bare mode would drop every host setting source, but it also refuses the
    client's stored sign-in.  The equivalent isolation is assembled explicitly:
    an empty setting-source list, a private configuration directory, no MCP
    servers, no slash commands, and the runner's settings document.
    """

    tools = claude_requested_tools(internet_access)
    argv: list[str] = [
        executable.as_posix(),
        "-p",
        "--input-format",
        "text",
        "--output-format",
        "stream-json",
        "--verbose",
        "--no-session-persistence",
        "--setting-sources",
        "",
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
        *tools,
        "--allowedTools",
        *tools,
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


def require_qualified_claude_version(text: str, *, admit_unqualified: bool = False) -> tuple[int, int, int]:
    """Parse the client's version line and refuse versions outside the qualified set.

    ``admit_unqualified`` lets the live preflight run against a newer client
    so that it can be qualified; campaigns never pass it.
    """

    version = parse_claude_version(text)
    if version < CLAUDE_MINIMUM_VERSION:
        raise ModelClientError(f"Claude Code {text.strip()} is older than the required "
                               + ".".join(map(str, CLAUDE_MINIMUM_VERSION)))
    if version not in CLAUDE_QUALIFIED_VERSIONS and not admit_unqualified:
        raise ModelClientError(
            f"Claude Code {text.strip()} is not a qualified version; qualified: "
            + ", ".join(".".join(map(str, item)) for item in CLAUDE_QUALIFIED_VERSIONS)
            + " (run the live preflight against it and add it to CLAUDE_QUALIFIED_VERSIONS)")
    return version


def require_qualified_codex_version(text: str, *, admit_unqualified: bool = False) -> tuple[int, int, int]:
    """Parse ``codex --version`` and refuse versions outside the qualified set.

    ``admit_unqualified`` lets a preflight-only run qualify a newer client;
    campaigns never pass it.
    """

    match = re.fullmatch(r"codex-cli ([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,5})\s*", text)
    if match is None:
        raise ModelClientError("Codex CLI version is unreadable")
    version = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if version not in CODEX_QUALIFIED_VERSIONS and not admit_unqualified:
        raise ModelClientError(
            f"Codex CLI {text.strip()} is not a qualified version; qualified: "
            + ", ".join(".".join(map(str, item)) for item in CODEX_QUALIFIED_VERSIONS)
            + " (run --preflight-only and a calibration against it, then add it to CODEX_QUALIFIED_VERSIONS)")
    return version


def _npm_codex_binaries(wrapper: Path, operating_system: str) -> tuple[Path, ...]:
    """Find native binaries beside a resolved npm Codex wrapper."""

    package = wrapper.parent.parent
    pattern = f"codex-{operating_system}-*/vendor/*/bin/codex"
    # npm can nest the platform dependency inside @openai/codex or hoist it
    # to the surrounding @openai scope. Prefer the nearest install.
    for scope in (package / "node_modules" / "@openai", package.parent):
        matches = tuple(sorted(scope.glob(pattern)))
        if matches:
            return matches
    return ()


def qualify_codex_cli(executable: Path, *, admit_unqualified: bool = False) -> tuple[str, bool]:
    """Run ``codex --version``; return the version and whether it is qualified."""

    try:
        text = subprocess.run((executable.as_posix(), "--version"), capture_output=True, timeout=30, check=True,
                              env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"}).stdout.decode()
    except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
        raise ModelClientError(f"Codex CLI version could not be read: {exc}") from exc
    version = require_qualified_codex_version(text, admit_unqualified=admit_unqualified)
    return ".".join(map(str, version)), version in CODEX_QUALIFIED_VERSIONS


def probe_claude_settings_acceptance(argv: tuple[str, ...], *, cwd: Path, environment: dict[str, str],
                                     debug_log: Path) -> None:
    """Start the client once with the campaign argv and require the settings to be accepted.

    The client validates ``--settings`` against its schema and silently drops
    a document that fails, sandbox included.  The probe points the client at
    an unreachable API endpoint with retries disabled, so it exits within
    seconds without a model call, after it has loaded the settings and, when
    the document was accepted, logged the permission rules it applied.
    """

    probe_argv = list(argv)
    probe_argv[probe_argv.index("--settings"):probe_argv.index("--settings")] = ["--max-turns", "1", "--debug-file", debug_log.as_posix()]
    probe_environment = {**environment, "ANTHROPIC_BASE_URL": "http://127.0.0.1:1", "CLAUDE_CODE_MAX_RETRIES": "0"}
    try:
        subprocess.run(probe_argv, input=b"settings acceptance probe\n", cwd=cwd, env=probe_environment,
                       capture_output=True, timeout=60, check=False)
        log = debug_log.read_text(errors="replace")
    except (OSError, subprocess.SubprocessError) as exc:
        raise ModelClientError("Claude Code settings acceptance probe could not run") from exc
    if CLAUDE_SETTINGS_ACCEPTED_MARKER not in log:
        raise ModelClientError("Claude Code rejected the runner settings document; no permission rules were applied: "
                               + log[-1500:])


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


__all__ = [
    "CLAUDE_CAPACITY_STATUS",
    "CLAUDE_CLIENT",
    "CLAUDE_COMMAND_TOOL",
    "CLAUDE_CREDENTIAL_ENVIRONMENT",
    "CLAUDE_CREDENTIAL_FILE",
    "CLAUDE_EFFORT_LEVELS",
    "CLAUDE_FILE_CHANGE_TOOL",
    "CLAUDE_FILE_READ_TOOL",
    "CLAUDE_ITEM_TYPES",
    "CLAUDE_KEYCHAIN_SERVICE",
    "CLAUDE_LOGIN_FILE",
    "CLAUDE_MANIFEST_TOOL",
    "CLAUDE_MINIMUM_VERSION",
    "CLAUDE_QUALIFIED_VERSIONS",
    "CODEX_QUALIFIED_VERSIONS",
    "CLAUDE_SETTINGS_ACCEPTED_MARKER",
    "CLAUDE_RESEARCH_TOOLS",
    "CLAUDE_RUNNER_ENVIRONMENT",
    "CLAUDE_STATE_DIRECTORY",
    "CLAUDE_TOOL_NAMES",
    "CLAUDE_WEB_SEARCH_TOOL",
    "CLAUDE_WEB_TOOLS",
    "CODEX_CLIENT",
    "ClaudeCredential",
    "MODEL_CLIENTS",
    "ModelClientError",
    "SUPPORTED_CLAUDE_TOOL_IDS",
    "WORKSPACE_PLACEHOLDER",
    "claude_argv",
    "claude_requested_tools",
    "claude_settings",
    "claude_state_directory",
    "claude_tool_result_ids",
    "claude_tool_use_blocks",
    "claude_usage_counters",
    "config_to_settings",
    "load_claude_credential",
    "probe_claude_settings_acceptance",
    "parse_claude_version",
    "require_qualified_claude_version",
    "require_qualified_codex_version",
    "qualify_codex_cli",
    "read_claude_credential",
    "require_claude_effort",
    "require_max_budget_usd",
    "require_model_client",
    "settings_to_config",
    "substitute_workspace",
    "sync_claude_login",
    "validate_claude_login",
]
