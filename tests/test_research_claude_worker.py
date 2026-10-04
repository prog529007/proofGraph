from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchResourceBudget,
    ResearchToolPolicy,
)
from proofgraph_research.adaptive_codex import (
    ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS,
    ADAPTIVE_CLAUDE_DEFAULT_MODEL_PROFILE,
    ADAPTIVE_CODEX_ALLOWED_TOOL_IDS,
    ADAPTIVE_DEFAULT_MODEL_PROFILE,
    ADAPTIVE_MODEL_PROFILES,
    AdaptiveCodexError,
    AdaptiveCodexToolchain,
    adaptive_client_profile,
    adaptive_codex_allowed_tools,
    adaptive_codex_worker_config,
    adaptive_model_client,
    adaptive_model_config,
)
from proofgraph_research.codex_worker import (
    CLAUDE_CLIENT,
    CODEX_CLIENT,
    CodexCliResearchWorker,
    CodexFilesystemIsolation,
    CodexOutputRoleSpec,
    CodexWorkerConfig,
    CodexWorkerConfigurationError,
    _LiveEventProgress,
)
from proofgraph_research.model_client import (
    CLAUDE_COMMAND_TOOL,
    CLAUDE_FILE_CHANGE_TOOL,
    CLAUDE_FILE_READ_TOOL,
    CLAUDE_LOGIN_FILE,
    CLAUDE_RESEARCH_TOOLS,
    CLAUDE_STATE_DIRECTORY,
    CLAUDE_WEB_SEARCH_TOOL,
    CLAUDE_WEB_TOOLS,
    WORKSPACE_PLACEHOLDER,
    ModelClientError,
    claude_settings,
    config_to_settings,
    load_claude_credential,
    read_claude_credential,
    settings_to_config,
)


# A stand-in for the headless Claude Code client.  It speaks the stream-json
# event vocabulary the worker folds: a system init, assistant tool_use blocks,
# user tool_result blocks, the StructuredOutput manifest call, and one terminal
# result carrying usage, cost, and the structured manifest.
FAKE_CLAUDE = r'''#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys


argv = sys.argv[1:]
prompt = sys.stdin.buffer.read()
match = re.search(rb"SCENARIO=([a-z_]+)", prompt)
scenario = match.group(1).decode("ascii") if match else "success"


def option(name: str) -> str:
    return argv[argv.index(name) + 1]


def emit(event: dict) -> None:
    print(json.dumps(event, sort_keys=True), flush=True)


def request() -> dict:
    return json.loads(Path("control/request.json").read_text(encoding="utf-8"))


def manifest(*, role: str = "proof_memo") -> dict:
    specification = request()
    target = specification["target"]
    settings = json.loads(option("--settings"))
    config_dir = Path(os.environ.get("CLAUDE_CONFIG_DIR", "/nonexistent"))
    tools_index = argv.index("--tools") + 1
    tools = []
    while tools_index < len(argv) and not argv[tools_index].startswith("--"):
        tools.append(argv[tools_index])
        tools_index += 1
    observed = {
        "argv_has_bare": "--bare" in argv,
        "argv_has_print": "-p" in argv,
        "setting_sources": option("--setting-sources"),
        "permission_mode": option("--permission-mode"),
        "permission_prompts": option("--permission-prompts"),
        "effort": option("--effort") if "--effort" in argv else None,
        "model": option("--model"),
        "tools": tools,
        "schema_has_dollar_schema": "$schema" in json.loads(option("--json-schema")),
        "sandbox_enabled": settings["sandbox"]["enabled"],
        "allowed_domains": settings["sandbox"]["network"]["allowedDomains"],
        "settings_workspace_substituted": "${WORKSPACE}" not in option("--settings"),
        "config_dir": str(config_dir),
        "config_dir_exists": config_dir.is_dir(),
        "login_copy": (config_dir / ".credentials.json").read_text() if (config_dir / ".credentials.json").is_file() else None,
        "credential": os.environ.get("ANTHROPIC_API_KEY"),
        "codex_home": os.environ.get("CODEX_HOME"),
        "telemetry_disabled": os.environ.get("DISABLE_TELEMETRY"),
        "prompt_on_stdin": b"SCENARIO=" in prompt,
        "target_digest": "sha256:" + hashlib.sha256(Path(target["path"]).read_bytes()).hexdigest(),
    }
    payload = json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()
    output = Path("outputs") / "candidate.json"
    output.write_bytes(payload)
    return {
        "execution_metadata_digest": specification["execution_metadata_digest"],
        "outputs": [{
            "media_type": "application/json",
            "path": "candidate.json",
            "role": role,
            "sha256": "sha256:" + hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
        }],
        "schema_version": specification["schema_version"],
        "status": "completed",
        "summary": "fake completed",
    }


def usage() -> dict:
    return {
        "input_tokens": 17,
        "cache_creation_input_tokens": 2,
        "cache_read_input_tokens": 3,
        "output_tokens": 11,
        "output_tokens_details": {"thinking_tokens": 5},
        "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0},
    }


def assistant(*blocks: dict, error: str | None = None) -> dict:
    event = {
        "type": "assistant",
        "message": {"role": "assistant", "content": list(blocks)},
        "parent_tool_use_id": None,
        "session_id": "fake-session",
    }
    if error is not None:
        event["error"] = error
    return event


def tool_use(identity: str, name: str, **fields: object) -> dict:
    return {"type": "tool_use", "id": identity, "name": name, "input": dict(fields)}


def tool_result(identity: str) -> dict:
    return {
        "type": "user",
        "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": identity, "content": "ok"}]},
        "parent_tool_use_id": None,
        "session_id": "fake-session",
    }


def result(*, structured: dict | None, is_error: bool = False, subtype: str = "success", **extra: object) -> dict:
    event = {
        "type": "result",
        "subtype": subtype,
        "is_error": is_error,
        "duration_ms": 12,
        "duration_api_ms": 10,
        "num_turns": 2,
        "session_id": "fake-session",
        "total_cost_usd": 0.0123,
        "usage": usage(),
        "modelUsage": {},
        "permission_denials": [],
    }
    if structured is not None:
        event["structured_output"] = structured
    event.update(extra)
    return event


emit({"type": "system", "subtype": "init", "session_id": "fake-session", "tools": ["Bash", "Read", "StructuredOutput"]})
if scenario == "success":
    emit(assistant(tool_use("toolu_1", "Bash", command="ls")))
    emit(tool_result("toolu_1"))
    document = manifest()
    emit(assistant(tool_use("toolu_2", "StructuredOutput", **document)))
    emit(result(structured=document))
elif scenario == "refresh_login":
    login = Path(os.environ["CLAUDE_CONFIG_DIR"]) / ".credentials.json"
    login.write_text(json.dumps({"claudeAiOauth": {"accessToken": "refreshed-access", "refreshToken": "refreshed-refresh",
                                                    "expiresAt": 2000000000000}}))
    emit(assistant(tool_use("toolu_1", "Bash", command="ls")))
    emit(tool_result("toolu_1"))
    document = manifest()
    emit(result(structured=document))
elif scenario == "file_tools":
    emit(assistant(tool_use("toolu_1", "Read", file_path="inputs/target.bin"), tool_use("toolu_2", "Write", file_path="outputs/x")))
    emit(tool_result("toolu_1"))
    emit(tool_result("toolu_2"))
    document = manifest()
    emit(result(structured=document))
elif scenario == "web_tool":
    emit(assistant(tool_use("toolu_1", "WebSearch", query="x")))
    emit(tool_result("toolu_1"))
    document = manifest()
    emit(result(structured=document))
elif scenario == "unknown_tool":
    emit(assistant(tool_use("toolu_1", "Agent", prompt="delegate")))
    emit(tool_result("toolu_1"))
    document = manifest()
    emit(result(structured=document))
elif scenario == "overloaded":
    emit({"type": "system", "subtype": "api_retry", "attempt": 1, "max_retries": 10, "error_status": 529, "error": "overloaded"})
    emit(assistant({"type": "text", "text": "API Error: 529 Overloaded"}, error="overloaded"))
    emit(result(structured=None, is_error=True, api_error_status=529, terminal_reason="api_error"))
    sys.exit(1)
elif scenario == "process_failure":
    emit(assistant({"type": "text", "text": "API Error: 401"}, error="authentication_failed"))
    emit(result(structured=None, is_error=True, api_error_status=401))
    print("fake-process-stderr", file=sys.stderr, flush=True)
    sys.exit(7)
elif scenario == "missing_structured":
    emit(assistant({"type": "text", "text": "done"}))
    emit(result(structured=None))
elif scenario == "malformed_schema":
    emit(result(structured={}))
elif scenario == "live_progress":
    import time
    emit(assistant(tool_use("toolu_1", "Bash", command="sleep")))
    time.sleep(1.2)
    emit(tool_result("toolu_1"))
    document = manifest()
    emit(result(structured=document))
else:
    raise SystemExit("unknown scenario " + scenario)
'''

LOGIN_FIXTURE = json.dumps({"claudeAiOauth": {
    "accessToken": "fixture-access", "refreshToken": "fixture-refresh", "expiresAt": 1900000000000,
    "scopes": ["user:inference"], "subscriptionType": "max"}}) + "\n"


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def install(path: Path, payload: str) -> Path:
    path.write_text(payload, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class ClaudeWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-claude-worker-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.bin_root = self.root / "bin"
        self.scratch_root = self.root / "scratch"
        self.bin_root.mkdir()
        self.scratch_root.mkdir()
        self.fake_claude = install(self.bin_root / "claude", FAKE_CLAUDE)
        self.claude_home = self.root / "claude-home"
        self.claude_home.mkdir(mode=0o700)
        (self.claude_home / "credentials.json").write_text(
            json.dumps({"kind": "api_key", "secret": "sk-ant-fixture"}), encoding="utf-8",
        )
        self.login_home = self.root / "login-home"
        self.login_home.mkdir(mode=0o700)
        (self.login_home / CLAUDE_LOGIN_FILE).write_text(LOGIN_FIXTURE, encoding="utf-8")
        self.target = b"exact target bytes"
        self.context = b"exact context bytes"
        self.inputs = {
            sha256_digest(self.target): self.target,
            sha256_digest(self.context): self.context,
        }

    def envelope(self, scenario: str, *, tools=(CLAUDE_COMMAND_TOOL,), internet_access=False,
                 max_network_requests=0) -> ResearchNodeEnvelope:
        return ResearchNodeEnvelope(
            node_id="claude-test-node",
            frontier_digest=digest("frontier"),
            target_digest=sha256_digest(self.target),
            context_digests=(sha256_digest(self.context),),
            instruction=f"SCENARIO={scenario}\nPerform the bounded fake task.",
            budget=ResearchResourceBudget(
                max_output_blobs=4, max_output_blob_bytes=4_096, max_total_output_bytes=8_192,
                max_wall_time_ms=5_000, max_peak_memory_bytes=1 << 30,
                max_tool_calls=2 if tools else 0, max_network_requests=max_network_requests,
            ),
            tool_policy=ResearchToolPolicy(sandbox_policy_digest=digest("claude-sandbox-policy"),
                                           allowed_tool_ids=tools),
            network_policy=ResearchNetworkPolicy(mode="unrestricted" if internet_access else "disabled"),
        )

    def config(self, **changes: object) -> CodexWorkerConfig:
        values: dict[str, object] = {
            "codex_executable": self.fake_claude,
            "model": "claude-opus-5",
            "model_client": CLAUDE_CLIENT,
            "model_effort": "low",
            "scratch_root": self.scratch_root,
            "filesystem_isolation": CodexFilesystemIsolation(mode="scratch_cwd", codex_home=self.claude_home,
                                                             model_client=CLAUDE_CLIENT),
            "output_role_specs": (
                CodexOutputRoleSpec(role="proof_memo", min_count=1, max_count=2,
                                    media_types=("application/json",)),
            ),
            "max_wall_time_ms": 5_000,
            "max_total_input_bytes": 64 * 1024,
            "max_prompt_bytes": 256 * 1024,
            "max_stdout_bytes": 64 * 1024,
            "max_stderr_bytes": 64 * 1024,
            "max_event_count": 128,
            "max_event_bytes": 16 * 1024,
            "max_last_message_bytes": 64 * 1024,
            "max_output_file_bytes": 4_096,
            "max_total_output_bytes": 8_192,
            "max_output_entries": 16,
        }
        values.update(changes)
        return CodexWorkerConfig(**values)  # type: ignore[arg-type]

    def run_scenario(self, scenario: str, *, envelope=None, **config: object):
        worker = CodexCliResearchWorker(self.config(**config), environment={})
        return worker.run(self.envelope(scenario) if envelope is None else envelope, self.inputs)

    def test_qualified_version_pin_admits_only_listed_versions(self) -> None:
        from proofgraph_research.model_client import CLAUDE_QUALIFIED_VERSIONS, require_qualified_claude_version
        qualified = ".".join(map(str, CLAUDE_QUALIFIED_VERSIONS[0]))
        self.assertEqual(require_qualified_claude_version(f"{qualified} (Claude Code)"), CLAUDE_QUALIFIED_VERSIONS[0])
        with self.assertRaisesRegex(ModelClientError, "not a qualified version"):
            require_qualified_claude_version("9.9.9 (Claude Code)")
        # The live preflight admits an unqualified version so that it can be qualified.
        self.assertEqual(require_qualified_claude_version("9.9.9 (Claude Code)", admit_unqualified=True), (9, 9, 9))
        with self.assertRaisesRegex(ModelClientError, "older than the required"):
            require_qualified_claude_version("2.0.0 (Claude Code)", admit_unqualified=True)

    def test_settings_acceptance_probe_requires_the_applied_rules_marker(self) -> None:
        from proofgraph_research.model_client import (
            CLAUDE_SETTINGS_ACCEPTED_MARKER, claude_argv, probe_claude_settings_acceptance)
        # A stand-in client that writes the marker only when the settings it
        # was handed carry the documented string value, the way the real client
        # applies an accepted document and silently drops a rejected one.
        client = install(self.bin_root / "claude-settings", '''#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
settings = json.loads(argv[argv.index("--settings") + 1])
log = argv[argv.index("--debug-file") + 1]
assert argv[argv.index("--max-turns") + 1] == "1"
with open(log, "w") as handle:
    if settings["permissions"]["disableBypassPermissionsMode"] == "disable":
        handle.write(MARKER + "3 deny rule(s)\\n")
'''.replace("MARKER", repr(CLAUDE_SETTINGS_ACCEPTED_MARKER)))
        settings = claude_settings(isolation_mode="darwin-seatbelt", internet_access=False,
                                  model_read_only_paths=(), workspace=self.scratch_root.as_posix())
        argv = claude_argv(executable=client, model="claude-opus-5", effort="low", schema={"type": "object"},
                           settings=settings, max_budget_usd=None)
        log = self.root / "probe.log"
        probe_claude_settings_acceptance(argv, cwd=self.scratch_root, environment={"PATH": "/usr/bin:/bin"}, debug_log=log)
        settings["permissions"]["disableBypassPermissionsMode"] = True
        argv = claude_argv(executable=client, model="claude-opus-5", effort="low", schema={"type": "object"},
                           settings=settings, max_budget_usd=None)
        log.unlink()
        with self.assertRaisesRegex(ModelClientError, "rejected the runner settings document"):
            probe_claude_settings_acceptance(argv, cwd=self.scratch_root, environment={"PATH": "/usr/bin:/bin"}, debug_log=log)

    def test_credentials_resolve_like_codex_auth(self) -> None:
        self.assertEqual(read_claude_credential(self.claude_home / "credentials.json"),
                         ("ANTHROPIC_API_KEY", "sk-ant-fixture"))
        explicit = load_claude_credential(self.claude_home)
        self.assertEqual((explicit.environment, explicit.secret, explicit.login),
                         ("ANTHROPIC_API_KEY", "sk-ant-fixture", None))
        login = load_claude_credential(self.login_home)
        self.assertIsNone(login.environment)
        self.assertEqual(login.login, LOGIN_FIXTURE.encode())
        self.assertEqual(login.source, self.login_home / CLAUDE_LOGIN_FILE)
        # An explicit runner-owned secret wins over the client's own sign-in.
        (self.login_home / "credentials.json").write_text(json.dumps({"kind": "oauth_token", "secret": "sk-ant-oat01-x"}))
        self.assertEqual(load_claude_credential(self.login_home).environment, "CLAUDE_CODE_OAUTH_TOKEN")
        empty = self.root / "empty-home"
        empty.mkdir()
        with self.assertRaisesRegex(ModelClientError, "no Claude credential"):
            with mock.patch("proofgraph_research.model_client._keychain_login", return_value=None):
                load_claude_credential(empty)
        (empty / CLAUDE_LOGIN_FILE).write_text('{"claudeAiOauth":{}}')
        with self.assertRaisesRegex(ModelClientError, "access token"):
            load_claude_credential(empty)
        for payload in ('{"kind":"password","secret":"x"}', '{"secret":"x"}', '{"kind":"api_key","secret":"has space"}',
                        '{"kind":"api_key","secret":""}', "[]"):
            (empty / "credentials.json").write_text(payload)
            with self.subTest(payload=payload), self.assertRaises(ModelClientError):
                load_claude_credential(empty)

    def test_configuration_binds_client_options_to_the_selected_client(self) -> None:
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "another model client"):
            self.config(filesystem_isolation=CodexFilesystemIsolation(mode="scratch_cwd", codex_home=self.claude_home))
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "no Codex config overrides"):
            self.config(config_overrides=(("model_reasoning_effort", '"max"'),))
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "effort"):
            self.config(model_effort="ultracode")
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "budget"):
            self.config(max_budget_usd="-1")
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "require the Claude client"):
            self.config(model_client=CODEX_CLIENT,
                        filesystem_isolation=CodexFilesystemIsolation(mode="scratch_cwd"))
        from proofgraph_research import codex_worker as boundary
        canonical_file = boundary._canonical_file

        def declared_seatbelt(path, label, **options):
            # This is a portable credential-contract test, not a live macOS
            # sandbox qualification. Keep every credential-file check real.
            if label != "sandbox_executable":
                return canonical_file(path, label, **options)

        with mock.patch.object(boundary, "_canonical_file", side_effect=declared_seatbelt):
            with self.assertRaisesRegex(CodexWorkerConfigurationError, "auth.json"):
                CodexFilesystemIsolation(mode="darwin-seatbelt", sandbox_executable=Path("/usr/bin/sandbox-exec"),
                                         read_only_paths=(self.bin_root,), codex_home=self.claude_home)
            with self.assertRaisesRegex(CodexWorkerConfigurationError, "usable Claude credential"):
                empty = self.root / "empty-home"
                empty.mkdir()
                with mock.patch("proofgraph_research.model_client._keychain_login", return_value=None):
                    CodexFilesystemIsolation(mode="darwin-seatbelt", sandbox_executable=Path("/usr/bin/sandbox-exec"),
                                             read_only_paths=(self.bin_root,), codex_home=empty, model_client=CLAUDE_CLIENT)
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "Codex client only"):
            self.config(model_client=CLAUDE_CLIENT, model_gateway_url="http://127.0.0.1:1/v1/" + "a" * 32)

    def test_settings_document_mirrors_the_codex_permission_profile(self) -> None:
        roots = (Path("/opt/research"), Path("/usr/local/lean"))
        settings = claude_settings(isolation_mode="darwin-seatbelt", internet_access=False,
                                  model_read_only_paths=roots, credential_environment="ANTHROPIC_API_KEY",
                                  denied_read_roots=(Path("/Users/operator"),),
                                  link_read_paths=(Path("/Users/operator/homebrew/opt/openssl@3"),))
        sandbox = settings["sandbox"]
        self.assertTrue(sandbox["enabled"])
        self.assertIn("/Users/operator/homebrew/opt/openssl@3", sandbox["filesystem"]["allowRead"])
        self.assertIn("/Users/operator/homebrew/opt/openssl@3", sandbox["filesystem"]["denyWrite"])
        self.assertTrue(sandbox["failIfUnavailable"])
        self.assertFalse(sandbox["allowUnsandboxedCommands"])
        self.assertTrue(sandbox["autoAllowBashIfSandboxed"])
        self.assertEqual(sandbox["network"]["allowedDomains"], [])
        self.assertTrue(sandbox["network"]["strictAllowlist"])
        self.assertEqual(sandbox["credentials"]["envVars"], [{"name": "ANTHROPIC_API_KEY", "mode": "deny"}])
        workspace = WORKSPACE_PLACEHOLDER
        self.assertIn(f"{workspace}/{CLAUDE_STATE_DIRECTORY}", sandbox["filesystem"]["denyRead"])
        self.assertIn("/Users/operator", sandbox["filesystem"]["denyRead"])
        self.assertIn(f"{workspace}/control", sandbox["filesystem"]["denyWrite"])
        self.assertIn("/opt/research", sandbox["filesystem"]["denyWrite"])
        self.assertIn("/opt/research", sandbox["filesystem"]["allowRead"])
        self.assertNotIn("enableWeakerNestedSandbox", sandbox)
        permissions = settings["permissions"]
        self.assertEqual(permissions["additionalDirectories"], ["/opt/research", "/usr/local/lean"])
        self.assertTrue(permissions["blockReadsOutsideWorkingDirectories"])
        self.assertIn(f"Read(//{workspace}/raw/**)", permissions["deny"])
        self.assertIn(f"Read(//{workspace}/{CLAUDE_STATE_DIRECTORY}/**)", permissions["deny"])
        self.assertIn(f"Edit(//{workspace}/inputs/**)", permissions["deny"])
        self.assertIn("Edit(//opt/research/**)", permissions["deny"])
        # Only Read(path) and Edit(path) rules take part in file permission
        # checks; the schema takes the string "disable", and a boolean makes
        # the client drop the whole settings document, sandbox included.
        self.assertTrue(all(rule.startswith(("Read(", "Edit(")) for rule in permissions["deny"]))
        self.assertEqual(permissions["disableBypassPermissionsMode"], "disable")
        self.assertTrue(settings["disableAllHooks"])

        online = claude_settings(isolation_mode="bubblewrap", internet_access=True, model_read_only_paths=roots)
        self.assertEqual(online["sandbox"]["network"]["allowedDomains"], ["*"])
        self.assertNotIn("credentials", online["sandbox"])
        self.assertIn("/proc", online["sandbox"]["filesystem"]["denyRead"])
        self.assertIn(f"{workspace}/{CLAUDE_STATE_DIRECTORY}", online["sandbox"]["filesystem"]["denyRead"])
        self.assertTrue(online["sandbox"]["enableWeakerNestedSandbox"])
        flattened = settings_to_config(online)
        self.assertEqual(config_to_settings(flattened), online)
        self.assertEqual(flattened, tuple(sorted(flattened)))
        with self.assertRaises(ModelClientError):
            claude_settings(isolation_mode="scratch_cwd", internet_access=False, model_read_only_paths=(),
                            credential_environment="OPENAI_API_KEY")

    def test_effective_config_and_execution_metadata_are_claude_specific(self) -> None:
        config = self.config()
        effective = dict(config.effective_config)
        self.assertEqual(effective["sandbox.enabled"], "true")
        self.assertEqual(effective["sandbox.credentials.envVars"], '[{"mode":"deny","name":"ANTHROPIC_API_KEY"}]')
        self.assertNotIn("approval_policy", effective)
        login_config = self.config(filesystem_isolation=CodexFilesystemIsolation(
            mode="scratch_cwd", codex_home=self.login_home, model_client=CLAUDE_CLIENT))
        self.assertNotIn("sandbox.credentials.envVars", dict(login_config.effective_config))
        worker = CodexCliResearchWorker(config, environment={})
        metadata = worker._execution_metadata(self.envelope("success"))
        self.assertEqual(metadata["model_client"], CLAUDE_CLIENT)
        self.assertEqual(metadata["model_effort"], "low")
        self.assertEqual(metadata["claude_executable_digest"], sha256_digest(self.fake_claude.read_bytes()))
        self.assertNotIn("codex_executable_digest", metadata)
        self.assertEqual(metadata["requested_tools"], list(CLAUDE_RESEARCH_TOOLS))
        self.assertEqual(metadata["hosted_web_search"], "disabled")
        online = CodexCliResearchWorker(self.config(internet_access=True), environment={})
        online_metadata = online._execution_metadata(self.envelope("success", internet_access=True, max_network_requests=1))
        self.assertEqual(online_metadata["requested_tools"], list(CLAUDE_RESEARCH_TOOLS + CLAUDE_WEB_TOOLS))
        self.assertEqual(online_metadata["hosted_web_search"], "live")

    def test_argv_is_headless_print_with_no_host_setting_sources(self) -> None:
        worker = CodexCliResearchWorker(self.config(max_budget_usd="12.50"), environment={})
        scratch = self.scratch_root / "workspace"
        scratch.mkdir()
        argv = worker.build_argv(scratch)
        self.assertEqual(argv[:2], (self.fake_claude.as_posix(), "-p"))
        self.assertNotIn("--bare", argv)
        self.assertEqual(argv[argv.index("--setting-sources") + 1], "")
        self.assertIn("--no-session-persistence", argv)
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "acceptEdits")
        self.assertEqual(argv[argv.index("--permission-prompts") + 1], "none")
        self.assertNotIn("bypassPermissions", argv)
        tools_index = argv.index("--tools")
        self.assertEqual(argv[tools_index + 1: tools_index + 1 + len(CLAUDE_RESEARCH_TOOLS)], CLAUDE_RESEARCH_TOOLS)
        self.assertEqual(argv[tools_index + 1 + len(CLAUDE_RESEARCH_TOOLS)], "--allowedTools")
        self.assertEqual(argv[argv.index("--effort") + 1], "low")
        self.assertEqual(argv[argv.index("--max-budget-usd") + 1], "12.50")
        schema = json.loads(argv[argv.index("--json-schema") + 1])
        self.assertNotIn("$schema", schema)
        self.assertEqual(schema["properties"]["schema_version"]["const"], 2)
        settings = json.loads(argv[argv.index("--settings") + 1])
        self.assertIn(f"{scratch.as_posix()}/raw", settings["sandbox"]["filesystem"]["denyRead"])
        self.assertNotIn(WORKSPACE_PLACEHOLDER, argv[argv.index("--settings") + 1])
        self.assertEqual(argv[-1], argv[argv.index("--settings") + 1])
        online = CodexCliResearchWorker(self.config(internet_access=True), environment={}).build_argv(scratch)
        online_tools = online.index("--tools")
        self.assertEqual(online[online_tools + 1: online_tools + 1 + 8], CLAUDE_RESEARCH_TOOLS + CLAUDE_WEB_TOOLS)

    def test_success_folds_stream_json_and_materializes_the_structured_manifest(self) -> None:
        result = self.run_scenario("success")
        self.assertTrue(result.succeeded, result.telemetry)
        media_type, payload = result.outputs[0]
        self.assertEqual(media_type, "application/json")
        observed = json.loads(payload)
        self.assertFalse(observed["argv_has_bare"])
        self.assertTrue(observed["argv_has_print"])
        self.assertEqual(observed["setting_sources"], "")
        self.assertTrue(observed["prompt_on_stdin"])
        self.assertTrue(observed["sandbox_enabled"])
        self.assertTrue(observed["settings_workspace_substituted"])
        self.assertFalse(observed["schema_has_dollar_schema"])
        self.assertEqual(observed["allowed_domains"], [])
        self.assertEqual(observed["tools"], list(CLAUDE_RESEARCH_TOOLS))
        self.assertEqual(observed["effort"], "low")
        self.assertEqual(observed["model"], "claude-opus-5")
        self.assertEqual(observed["credential"], "sk-ant-fixture")
        self.assertIsNone(observed["login_copy"])
        self.assertIsNone(observed["codex_home"])
        self.assertEqual(observed["telemetry_disabled"], "1")
        self.assertTrue(observed["config_dir"].endswith(CLAUDE_STATE_DIRECTORY))
        self.assertTrue(observed["config_dir_exists"])
        self.assertEqual(observed["target_digest"], sha256_digest(self.target))
        telemetry = result.telemetry
        self.assertEqual((telemetry.input_tokens, telemetry.cached_input_tokens, telemetry.output_tokens,
                          telemetry.reasoning_output_tokens), (17, 3, 11, 5))
        self.assertEqual(telemetry.tool_calls, 1)
        self.assertEqual(telemetry.network_requests, 0)
        self.assertEqual(telemetry.event_count, 5)
        retained = {item.path: item for item in result.retained_artifacts}
        self.assertEqual(retained["raw/events.jsonl"].role, "claude_events")
        self.assertEqual(retained["raw/stderr.bin"].role, "claude_stderr")
        events = [json.loads(line) for line in retained["raw/events.jsonl"].payload.splitlines()]
        structured = [event for event in events if event["type"] == "result"][0]["structured_output"]
        self.assertEqual(retained["raw/last-message.json"].payload, canonical_json_bytes(structured))
        self.assertEqual(result.invocation_argv[:2], (self.fake_claude.as_posix(), "-p"))

    def test_existing_sign_in_is_copied_privately_and_refreshes_write_back(self) -> None:
        isolation = CodexFilesystemIsolation(mode="scratch_cwd", codex_home=self.login_home, model_client=CLAUDE_CLIENT)
        result = self.run_scenario("success", filesystem_isolation=isolation)
        self.assertTrue(result.succeeded, result.telemetry)
        observed = json.loads(result.outputs[0][1])
        self.assertIsNone(observed["credential"])
        self.assertEqual(observed["login_copy"], LOGIN_FIXTURE)
        self.assertEqual((self.login_home / CLAUDE_LOGIN_FILE).read_text(), LOGIN_FIXTURE)
        refreshed = self.run_scenario("refresh_login", filesystem_isolation=isolation)
        self.assertTrue(refreshed.succeeded, refreshed.telemetry)
        written = json.loads((self.login_home / CLAUDE_LOGIN_FILE).read_text())
        self.assertEqual(written["claudeAiOauth"]["accessToken"], "refreshed-access")
        self.assertEqual(stat.S_IMODE((self.login_home / CLAUDE_LOGIN_FILE).stat().st_mode), 0o600)
        # A source that changed under the run is never overwritten.
        (self.login_home / CLAUDE_LOGIN_FILE).write_text(LOGIN_FIXTURE)
        worker = CodexCliResearchWorker(self.config(filesystem_isolation=isolation), environment={})
        (self.login_home / CLAUDE_LOGIN_FILE).write_text(LOGIN_FIXTURE.replace("fixture-access", "other-session"))
        again = worker.run(self.envelope("refresh_login"), self.inputs)
        self.assertTrue(again.succeeded, again.telemetry)
        self.assertIn("other-session", (self.login_home / CLAUDE_LOGIN_FILE).read_text())

    def test_file_tools_count_as_tool_calls_and_web_tools_need_network(self) -> None:
        both = self.run_scenario("file_tools", envelope=self.envelope(
            "file_tools", tools=(CLAUDE_COMMAND_TOOL, CLAUDE_FILE_CHANGE_TOOL, CLAUDE_FILE_READ_TOOL)))
        self.assertTrue(both.succeeded, both.telemetry)
        self.assertEqual(both.telemetry.tool_calls, 2)
        denied = self.run_scenario("file_tools")
        self.assertEqual(denied.telemetry.status, "tool_policy_violated")
        self.assertIn(CLAUDE_FILE_READ_TOOL, denied.telemetry.diagnostic)
        offline_web = self.run_scenario("web_tool", envelope=self.envelope(
            "web_tool", tools=(CLAUDE_COMMAND_TOOL, CLAUDE_WEB_SEARCH_TOOL)))
        self.assertEqual(offline_web.telemetry.status, "tool_policy_violated")
        online_web = self.run_scenario("web_tool", internet_access=True, envelope=self.envelope(
            "web_tool", tools=(CLAUDE_COMMAND_TOOL, CLAUDE_WEB_SEARCH_TOOL), internet_access=True,
            max_network_requests=2))
        self.assertTrue(online_web.succeeded, online_web.telemetry)
        self.assertEqual(online_web.telemetry.network_requests, 1)
        self.assertEqual(json.loads(online_web.outputs[0][1])["tools"], list(CLAUDE_RESEARCH_TOOLS + CLAUDE_WEB_TOOLS))

    def test_unknown_tools_failures_and_missing_manifest_are_nonthrowing(self) -> None:
        self.assertEqual(self.run_scenario("unknown_tool").telemetry.status, "invalid_events")
        failure = self.run_scenario("process_failure")
        self.assertEqual(failure.telemetry.status, "process_failed")
        self.assertEqual(failure.telemetry.diagnostic, "claude-exit:7")
        self.assertEqual(self.run_scenario("missing_structured").telemetry.status, "invalid_events")
        self.assertEqual(self.run_scenario("malformed_schema").telemetry.status, "invalid_schema")

    def test_overloaded_result_is_the_only_transient_capacity_failure(self) -> None:
        overloaded = self.run_scenario("overloaded")
        self.assertEqual(overloaded.telemetry.status, "process_failed")
        self.assertEqual(overloaded.telemetry.diagnostic, "claude-exit:1")
        worker = CodexCliResearchWorker(self.config(), environment={})
        events = {item.path: item.payload for item in overloaded.retained_artifacts}["raw/events.jsonl"]
        fold = worker._fold_events(events)
        self.assertTrue(fold.failed)
        self.assertIsNone(fold.completed)
        self.assertEqual(fold.exact_capacity_error_count, 1)
        self.assertFalse(fold.other_failure_seen)
        from proofgraph_research.codex_worker import _ProcessCapture
        capture = _ProcessCapture(1, events, b"", 5, False, (), "")
        self.assertTrue(worker._is_transient_model_capacity_failure(capture))
        self.assertFalse(worker._is_transient_model_capacity_failure(
            _ProcessCapture(0, events, b"", 5, False, (), "")))
        failed = {item.path: item.payload for item in self.run_scenario("process_failure").retained_artifacts}
        self.assertFalse(worker._is_transient_model_capacity_failure(
            _ProcessCapture(7, failed["raw/events.jsonl"], b"", 5, False, (), "")))

    def test_live_progress_tracks_claude_tool_calls(self) -> None:
        worker = CodexCliResearchWorker(self.config(), environment={})
        live = _LiveEventProgress(worker._strict_event_object, max_event_bytes=16 * 1024,
                                  model_client=CLAUDE_CLIENT)
        live.feed(json.dumps({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {}},
            {"type": "tool_use", "id": "toolu_2", "name": "StructuredOutput", "input": {}},
        ]}}).encode() + b"\n")
        count, tools, network, active, last_event, last_item = live.snapshot()
        self.assertEqual((count, tools, network, active, last_event, last_item),
                         (1, 1, 0, ("command_execution",), "assistant", "command_execution"))
        live.feed(json.dumps({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": "toolu_1"}]}}).encode() + b"\n")
        self.assertEqual(live.snapshot()[3], ())
        progress = []
        observed = CodexCliResearchWorker(self.config(), environment={}, progress_sink=progress.append).run(
            self.envelope("live_progress"), self.inputs)
        self.assertTrue(observed.succeeded, observed.telemetry)
        import time
        deadline = time.monotonic() + 2
        while (not progress or progress[-1].phase != "finished") and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(any(item.active_tool_types == ("command_execution",) for item in progress
                            if item.phase == "model_running"))

    def test_scratch_cwd_without_credential_home_inherits_exactly_one_variable(self) -> None:
        isolation = CodexFilesystemIsolation(mode="scratch_cwd", model_client=CLAUDE_CLIENT)
        with self.assertRaisesRegex(CodexWorkerConfigurationError, "exactly one credential"):
            self.config(filesystem_isolation=isolation).effective_config
        config = self.config(filesystem_isolation=isolation, inherited_environment_names=("ANTHROPIC_API_KEY",))
        worker = CodexCliResearchWorker(config, environment={"ANTHROPIC_API_KEY": "sk-ant-inherited"})
        result = worker.run(self.envelope("success"), self.inputs)
        self.assertTrue(result.succeeded, result.telemetry)
        self.assertEqual(json.loads(result.outputs[0][1])["credential"], "sk-ant-inherited")


class ClaudeAdaptiveProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-claude-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.client_runtime = self.root / "client-runtime"
        self.client_runtime.mkdir()
        self.claude = self._executable(self.client_runtime / "claude", b"#!/bin/sh\nexit 0\n")
        tools = self.root / "research-tools"
        (tools / "bin").mkdir(parents=True)
        self.tools_runtime = tools
        self.toolchain = AdaptiveCodexToolchain.capture(
            python_executable=self._executable(tools / "bin" / "python3", b"synthetic-python"),
            shell_executable=self._executable(tools / "bin" / "bash", b"synthetic-shell"),
            lean_executable=self._executable(tools / "bin" / "lean", b"synthetic-lean"),
            cadical_executable=self._executable(tools / "bin" / "cadical", b"synthetic-cadical"),
            read_only_runtime_roots=(tools,),
        )
        self.bwrap = self._executable(self.root / "bwrap", b"synthetic-bwrap")
        self.claude_home = self.root / "claude-home"
        self.claude_home.mkdir(mode=0o700)
        (self.claude_home / CLAUDE_LOGIN_FILE).write_text(LOGIN_FIXTURE)
        self.isolation = CodexFilesystemIsolation(
            mode="bubblewrap", bubblewrap_executable=self.bwrap,
            read_only_paths=tuple(sorted((self.client_runtime, tools), key=lambda item: item.as_posix())),
            codex_home=self.claude_home, model_client=CLAUDE_CLIENT,
        )

    @staticmethod
    def _executable(path: Path, payload: bytes) -> Path:
        path.write_bytes(payload)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def test_profiles_name_their_client_and_select_model_and_effort(self) -> None:
        self.assertEqual(ADAPTIVE_DEFAULT_MODEL_PROFILE, "gpt-6.1-sol-xhigh")
        self.assertEqual(ADAPTIVE_CLAUDE_DEFAULT_MODEL_PROFILE, "claude-opus-5-5-xhigh")
        self.assertEqual(ADAPTIVE_MODEL_PROFILES["gpt-6.1-sol-xhigh"], (CODEX_CLIENT, "gpt-6.1-sol", "xhigh"))
        self.assertEqual(ADAPTIVE_MODEL_PROFILES["claude-opus-5-5-xhigh"], (CLAUDE_CLIENT, "claude-opus-5-5", "xhigh"))
        self.assertEqual(adaptive_model_client("gpt-6-astra-high"), CODEX_CLIENT)
        self.assertEqual(adaptive_model_client("claude-opus-5-low"), CLAUDE_CLIENT)
        self.assertEqual(ADAPTIVE_MODEL_PROFILES["gpt-5.6-sol-low"], (CODEX_CLIENT, "gpt-5.6-sol", "low"))
        self.assertEqual(ADAPTIVE_MODEL_PROFILES["claude-fable-5-1-medium"], (CLAUDE_CLIENT, "claude-fable-5-1", "medium"))
        config = adaptive_codex_worker_config(codex_executable=self.claude, scratch_root=self.scratch,
                                              filesystem_isolation=self.isolation, toolchain=self.toolchain,
                                              model_client=CLAUDE_CLIENT)
        self.assertEqual((config.model_client, config.model, config.model_effort),
                         (CLAUDE_CLIENT, "claude-opus-5-5", "xhigh"))
        self.assertEqual(config.config_overrides, ())
        self.assertEqual(dict(config.effective_config)["sandbox.enableWeakerNestedSandbox"], "true")
        selected = adaptive_model_config(config, "claude-opus-5-low")
        self.assertEqual((selected.model, selected.model_effort), ("claude-opus-5", "low"))
        self.assertEqual(selected.filesystem_isolation, config.filesystem_isolation)
        self.assertEqual(adaptive_model_config(selected, ADAPTIVE_CLAUDE_DEFAULT_MODEL_PROFILE), config)
        with self.assertRaisesRegex(AdaptiveCodexError, "another model client"):
            adaptive_model_config(config, "gpt-6-astra-high")
        with self.assertRaisesRegex(AdaptiveCodexError, "another model client"):
            adaptive_codex_worker_config(codex_executable=self.claude, scratch_root=self.scratch,
                                         filesystem_isolation=self.isolation, toolchain=self.toolchain)
        effective = dict(config.effective_config)
        self.assertEqual(effective["sandbox.network.allowedDomains"], '["*"]')
        self.assertEqual(effective["sandbox.enableWeakerNestedSandbox"], "true")
        self.assertNotIn("sandbox.credentials.envVars", effective)
        self.assertIn(self.tools_runtime.as_posix(), effective["permissions.additionalDirectories"])

    def test_claude_tool_policy_and_campaign_profile_names(self) -> None:
        self.assertEqual(adaptive_codex_allowed_tools("open", CLAUDE_CLIENT), ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS)
        self.assertEqual(adaptive_codex_allowed_tools("disabled", CLAUDE_CLIENT),
                         tuple(tool for tool in ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS if tool != CLAUDE_WEB_SEARCH_TOOL))
        self.assertEqual(adaptive_codex_allowed_tools("open"), ADAPTIVE_CODEX_ALLOWED_TOOL_IDS)
        self.assertTrue(set(ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS).isdisjoint(ADAPTIVE_CODEX_ALLOWED_TOOL_IDS))
        self.assertEqual(adaptive_client_profile("open", CLAUDE_CLIENT), "proofgraph.research.adaptive-claude-code/1")
        self.assertEqual(adaptive_client_profile("disabled"), "proofgraph.research.adaptive-codex-restricted-research/1")
        with self.assertRaises(AdaptiveCodexError):
            adaptive_codex_allowed_tools("open", "gemini")

    def test_execution_profile_declarations_distinguish_clients(self) -> None:
        from proofgraph_research.adaptive_node_campaign import AdaptiveNodeExecutionProfile
        base = dict(execution_implementation_identity_digest=digest("execution"),
                    worker_identity_digest=digest("worker"),
                    checker_implementation_identity_digest=digest("checker-implementation"),
                    checker_identity_digest=digest("checker"), sandbox_policy_digest=digest("sandbox"),
                    packet_contract_digest=digest("contract"), packet_emitter_digest=digest("emitter"),
                    toolchain=self.toolchain)
        codex = AdaptiveNodeExecutionProfile(**base).to_dict()
        self.assertNotIn("model_client", codex)
        self.assertEqual(codex["model"], "gpt-6.1-sol")
        self.assertEqual(codex["allowed_tool_ids"], list(ADAPTIVE_CODEX_ALLOWED_TOOL_IDS))
        claude = AdaptiveNodeExecutionProfile(**base, model_client=CLAUDE_CLIENT, model="claude-opus-5",
                                              model_effort="low").to_dict()
        self.assertEqual(claude["model_client"], CLAUDE_CLIENT)
        self.assertEqual(claude["model_effort"], "low")
        self.assertEqual(claude["codex_config_overrides"], [])
        self.assertEqual(claude["codex_profile"], "proofgraph.research.adaptive-claude-code/1")
        self.assertEqual(claude["allowed_tool_ids"], list(ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS))
        self.assertEqual(claude["tool_policy"]["allowed_tool_ids"], list(ADAPTIVE_CLAUDE_ALLOWED_TOOL_IDS))
        with self.assertRaises(ValueError):
            AdaptiveNodeExecutionProfile(**base, model_client=CLAUDE_CLIENT, model="claude-opus-5")
        with self.assertRaises(ValueError):
            AdaptiveNodeExecutionProfile(**base, model_effort="max")

    def test_network_declaration_round_trips_claude_fields(self) -> None:
        from proofgraph_research.adaptive_codex import AdaptiveDeclaredToolchain
        from proofgraph_research.network_runtime import NetworkExecutionProfile
        declared = AdaptiveDeclaredToolchain(self.toolchain.tools, self.toolchain.read_only_runtime_roots)
        fields = dict(worker_identity_digest=digest("worker"), checker_identity_digest=digest("checker"),
                      checker_implementation_identity_digest=digest("checker-implementation"),
                      sandbox_policy_digest=digest("sandbox"),
                      execution_implementation_identity_digest=digest("execution"),
                      max_peak_memory_bytes=1 << 30)
        codex = NetworkExecutionProfile(declared, **fields)
        self.assertNotIn("model_client", codex.to_dict())
        claude = NetworkExecutionProfile(declared, **fields, model_client=CLAUDE_CLIENT, model="claude-opus-5",
                                         model_effort="low", platform="linux-x86_64")
        encoded = claude.to_dict()
        self.assertEqual(encoded["model_client"], CLAUDE_CLIENT)
        self.assertEqual(NetworkExecutionProfile.from_dict(encoded), claude)
        self.assertEqual(claude.campaign_model_fields(),
                         {"model_client": CLAUDE_CLIENT, "model": "claude-opus-5", "model_effort": "low"})
        self.assertEqual(codex.campaign_model_fields()["model"], "gpt-6.1-sol")
        with self.assertRaises(ValueError):
            NetworkExecutionProfile(declared, **fields, model_client=CLAUDE_CLIENT)
        with self.assertRaises(ValueError):
            NetworkExecutionProfile(declared, **fields, model="claude-opus-5")

    def test_experiment_arm_profile_must_match_the_declared_model(self) -> None:
        from proofgraph_research.experiment_adapters import adaptive_model_profile
        from proofgraph_research.experiment_spec import ExperimentError
        arm = {"model": "claude-opus-5", "options": ["--model-profile", "claude-opus-5-low"]}
        self.assertEqual(adaptive_model_profile(arm), "claude-opus-5-low")
        self.assertEqual(adaptive_model_profile({"model": "gpt-6.1-sol", "options": []}), "gpt-6.1-sol-xhigh")
        with self.assertRaises(ExperimentError):
            adaptive_model_profile({"model": "gpt-6-astra", "options": ["--model-profile", "claude-opus-5-low"]})


if __name__ == "__main__":
    unittest.main()
