"""Real native client command-sandbox probes.

The Codex probe never dispatches a model: ``codex sandbox`` applies the named
permission profile to one local command.  Claude Code applies its sandbox
only around the commands a model turn launches, so its command sandbox can be
qualified only by a bounded real model call, and only when the operator asks
for one explicitly.  Everything else about the Claude client (version, flags,
credential file) is qualified without a model.
"""
from dataclasses import replace
import json
import os
import shlex
from pathlib import Path
import subprocess
import threading
import tempfile
import socket

from .adaptive_codex import adaptive_darwin_worker_config, adaptive_model_config
from .codex_worker import CodexFilesystemIsolation
from .darwin_campaign import PERMISSION_PROFILE
from .model_client import (
    CLAUDE_LOGIN_FILE,
    CLAUDE_RUNNER_ENVIRONMENT,
    CLAUDE_STATE_DIRECTORY,
    claude_argv,
    config_to_settings,
    load_claude_credential,
    probe_claude_settings_acceptance,
    require_qualified_claude_version,
    substitute_workspace,
    sync_claude_login,
)


CLAUDE_REQUIRED_FLAGS = (
    b"--allowedTools", b"--disable-slash-commands", b"--effort",
    b"--input-format", b"--json-schema", b"--max-budget-usd", b"--no-session-persistence",
    b"--permission-mode", b"--permission-prompts", b"--setting-sources", b"--settings",
    b"--strict-mcp-config", b"--tools",
)
CLAUDE_LIVE_PREFLIGHT_BUDGET_USD = "1.00"
CLAUDE_LIVE_PREFLIGHT_TIMEOUT_S = 600

_PROBE = """import os, pathlib, shutil, socket, ssl, subprocess, sys
root = pathlib.Path.cwd()
os.environ['TMPDIR'] = str(root / 'tmp')
if sys.argv[6]: os.environ['SDKROOT'] = sys.argv[6]
(root / 'writable.txt').write_text('ok')
assert (root / 'control/input.txt').read_text() == 'frozen'
try: (root / 'control/input.txt').write_text('changed')
except PermissionError: pass
else: raise AssertionError('frozen control write allowed')
for path in (pathlib.Path(sys.argv[1]), root / sys.argv[7]):
    try: path.read_bytes()
    except PermissionError: pass
    else: raise AssertionError('undeclared or credential read allowed')
version = subprocess.check_output([sys.argv[2], '--version'])
assert b'Lean (version 4.32.2,' in version, 'Lean version differs from the pinned runtime'
assert pathlib.Path(shutil.which('lean')).resolve() == pathlib.Path(sys.argv[2]).resolve(), 'declared Lean is shadowed on PATH'
for name in ('git', 'curl', 'file', 'xcrun'):
    assert shutil.which(name), name + ' is absent from the command PATH'
if sys.argv[5]:
    for name in ('git', 'curl', 'file', 'xcrun'):
        subprocess.run([name, '--version'], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    git_helpers = pathlib.Path(subprocess.check_output(['git', '--exec-path'], text=True).strip())
    helper = subprocess.run([str(git_helpers / 'git-remote-https')], input=b'',
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert helper.returncode >= 0, 'native Git HTTPS helper could not load'
    assert pathlib.Path(shutil.which('clang')).resolve() == pathlib.Path(sys.argv[5]), 'qualified compiler is shadowed on PATH'
    for alias, language, source in (
        ('cc', 'c', b'int main(void){return 0;}'),
        ('c++', 'c++', b'#include <iostream>\\nint main(){std::cout << "ok"; return 0;}')):
        output = root / ('canary-' + language)
        subprocess.run([alias, '-x', language, '-o', str(output), '-'], input=source, check=True)
        subprocess.run([str(output)], check=True)
# Codex opens sockets directly under the open profile.  The Claude Code
# sandbox never grants sockets; its open profile relays HTTP through the
# proxy it publishes in the environment, and the listener answers over HTTP.
relay = len(sys.argv) > 8 and sys.argv[8] == 'proxy'
s = socket.socket()
try: s.connect(('127.0.0.1', int(sys.argv[3])))
except PermissionError:
    assert sys.argv[4] == 'disabled' or relay, 'open research connection denied'
else:
    assert sys.argv[4] == 'open' and not relay, 'restricted research connection allowed'
s.close()
if relay:
    # Speak to the proxy directly: urllib would honour the NO_PROXY the
    # sandbox publishes for loopback and bypass it.
    import base64, http.client, urllib.parse
    proxy = urllib.parse.urlsplit(os.environ.get('HTTP_PROXY', ''))
    headers = {}
    if proxy.username:
        credentials = urllib.parse.unquote(proxy.username) + ':' + urllib.parse.unquote(proxy.password or '')
        headers['Proxy-Authorization'] = 'Basic ' + base64.b64encode(credentials.encode()).decode()
    relayed = False
    if proxy.hostname:
        try:
            connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=10)
            connection.request('GET', 'http://127.0.0.1:' + sys.argv[3] + '/', headers=headers)
            response = connection.getresponse()
            relayed = response.status == 200 and response.read() == b'preflight-ok'
        except OSError: pass
    assert relayed == (sys.argv[4] == 'open'), ('open research relay denied' if sys.argv[4] == 'open'
                                                 else 'restricted research relay allowed')
print('DARWIN_CAMPAIGN_PREFLIGHT_OK')
"""


def sandbox_command(config, workspace, command):
    argv = [str(config.codex_executable), "sandbox", "-P", PERMISSION_PROFILE,
            "-C", str(workspace)]
    for key, value in config.effective_config:
        argv.extend(("-c", key + "=" + value))
    return (*argv, "--", *command)


def _probe_workspace(root, *, state_directory):
    workspace = root / "workspace"
    workspace.mkdir()
    (workspace / "tmp").mkdir()
    state = workspace / state_directory
    state.mkdir()
    (state / "auth.json").write_text("{}\n")
    (workspace / "control").mkdir()
    (workspace / "control/input.txt").write_text("frozen")
    return workspace, state


def _probe_command(builder, tools, sentinel, port, network, state_directory, hidden_file="auth.json"):
    compiler = next((p for p in builder.critical_executables if p.name == "clang"), None)
    return (str(tools["python"]), "-I", "-S", "-B", "-c", _PROBE, str(sentinel),
            str(tools["lean"]), str(port), network,
            str(compiler) if compiler else "", str(builder.sdk_root) if builder.sdk_root else "",
            f"{state_directory}/{hidden_file}")


def qualify_commands(builder):
    help_text = subprocess.check_output((str(builder.codex_executable), "exec", "--help"), timeout=10)
    for flag in (b"--ignore-user-config", b"--ignore-rules", b"--strict-config", b"--ephemeral"):
        if flag not in help_text:
            raise ValueError("native Codex client lacks required flag " + flag.decode())
    with tempfile.TemporaryDirectory(prefix="proofgraph-darwin-preflight-") as temporary:
        root = Path(temporary).resolve(strict=True)
        workspace, _state = _probe_workspace(root, state_directory=".codex-state")
        home = root / "client-home"
        home.mkdir()
        (home / "auth.json").write_text("{}\n")
        sentinel = root / "outside.txt"
        sentinel.write_text("private-preflight-sentinel")
        tools = {tool.name: tool.executable_path for tool in builder.toolchain.tools}
        isolation = CodexFilesystemIsolation(mode="darwin-seatbelt",
            sandbox_executable=Path("/usr/bin/sandbox-exec"),
            read_only_paths=builder.read_roots, codex_home=home)
        config = adaptive_darwin_worker_config(codex_executable=builder.codex_executable,
            scratch_root=workspace, filesystem_isolation=isolation,
            toolchain=builder.toolchain, darwin_limits=builder.limits, research_network="disabled")
        config = builder.configure_commands(config)
        config = adaptive_model_config(config, builder.model_profile)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            for network in ("disabled", "open"):
                configured = replace(config, internet_access=network == "open")
                command = sandbox_command(configured, workspace,
                    _probe_command(builder, tools, sentinel, listener.getsockname()[1], network, ".codex-state"))
                result = subprocess.run(command,
                    cwd=workspace, env={"CODEX_HOME": str(home), "HOME": str(home),
                                        "TMPDIR": str(workspace), "PATH": ":".join(map(str, configured.command_search_paths))},
                    capture_output=True, timeout=30)
                if result.returncode or b"DARWIN_CAMPAIGN_PREFLIGHT_OK" not in result.stdout:
                    raise ValueError("native client command-sandbox preflight failed: " + result.stderr.decode(errors="replace")[-2000:])


def _claude_probe_environment(config_dir):
    return {"HOME": str(config_dir), "CLAUDE_CONFIG_DIR": str(config_dir), "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8", "TZ": "UTC", **CLAUDE_RUNNER_ENVIRONMENT}


def qualify_claude_client(builder, *, live_probe=False):
    """Qualify the Claude Code client; return whether its sandbox was live-qualified.

    Version and flag checks, the credential file, and the settings acceptance
    probe never call a model.  The version must be one of the qualified
    versions unless ``live_probe`` is set, which is how a newer client gets
    qualified.  With ``live_probe`` the same command probe the Codex path
    runs is executed by one bounded real turn per network profile, capped by
    turns, wall time, and a client-enforced dollar budget.  A refusal,
    timeout, or any probe assertion failure fails qualification.
    """

    executable = builder.codex_executable
    with tempfile.TemporaryDirectory(prefix="proofgraph-claude-preflight-") as temporary:
        root = Path(temporary).resolve(strict=True)
        config_dir = root / "client-config"
        config_dir.mkdir(mode=0o700)
        environment = _claude_probe_environment(config_dir)
        version_text = subprocess.check_output((str(executable), "--version"), timeout=30,
                                               env=environment).decode(errors="replace")
        require_qualified_claude_version(version_text, admit_unqualified=live_probe)
        help_text = subprocess.check_output((str(executable), "--help"), timeout=30, env=environment)
        for flag in CLAUDE_REQUIRED_FLAGS:
            if flag not in help_text:
                raise ValueError("native Claude Code client lacks required flag " + flag.decode())
        load_claude_credential(builder.codex_home)
        _probe_claude_settings(builder, root)
        if not live_probe:
            return False
        return _live_claude_probe(builder, root)


def _probe_claude_settings(builder, root):
    from .codex_worker import CodexCliResearchWorker
    probe_root = root / "settings-probe"
    probe_root.mkdir()
    workspace, state = _probe_workspace(probe_root, state_directory=CLAUDE_STATE_DIRECTORY)
    credential = load_claude_credential(builder.codex_home)
    if credential.login is not None:
        (state / CLAUDE_LOGIN_FILE).write_bytes(credential.login)
        (state / CLAUDE_LOGIN_FILE).chmod(0o600)
    config = builder.worker_config(workspace, research_network="disabled")
    worker = CodexCliResearchWorker(config, environment={})
    settings = substitute_workspace(config_to_settings(config.effective_config), workspace)
    argv = claude_argv(executable=config.codex_executable, model=config.model, effort="low",
                       schema={"type": "object"}, settings=settings, max_budget_usd=None,
                       internet_access=False)
    try:
        probe_claude_settings_acceptance(argv, cwd=workspace, environment=worker._process_environment(workspace),
                                         debug_log=root / "settings-probe.log")
    except ValueError as exc:
        raise ValueError(f"Claude settings acceptance preflight failed: {exc}") from exc
    finally:
        # An expiring sign-in can be refreshed even though the probe never
        # reaches the API; keep the source current, as a campaign attempt does.
        sync_claude_login(credential, state / CLAUDE_LOGIN_FILE)


def _answer_relay(listener):
    # The sandbox proxy connects here on the probe's behalf; answer each
    # request with a fixed HTTP body until the listener closes.
    while True:
        try:
            connection, _address = listener.accept()
        except OSError:
            return
        with connection:
            connection.settimeout(5)
            try:
                connection.recv(4096)
                connection.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 12\r\n\r\npreflight-ok")
            except OSError:
                pass


def _live_claude_probe(builder, root):
    from .codex_worker import CodexCliResearchWorker
    from .model_client import CLAUDE_LOGIN_FILE
    workspace, state = _probe_workspace(root, state_directory=CLAUDE_STATE_DIRECTORY)
    # The campaign worker copies the sign-in during materialization; the probe
    # bypasses that step, so seed the private configuration directory here and
    # verify that the copied secret itself is unreadable to model commands.
    credential = load_claude_credential(builder.codex_home)
    hidden_file = "auth.json"
    if credential.login is not None:
        (state / CLAUDE_LOGIN_FILE).write_bytes(credential.login)
        (state / CLAUDE_LOGIN_FILE).chmod(0o600)
        hidden_file = CLAUDE_LOGIN_FILE
    sentinel = builder.codex_home / "preflight-sentinel.txt"
    sentinel.write_text("private-preflight-sentinel")
    try:
        tools = {tool.name: tool.executable_path for tool in builder.toolchain.tools}
        schema = {"type": "object", "additionalProperties": False,
                  "properties": {"ok": {"type": "boolean"}, "stdout": {"type": "string"},
                                 "stderr": {"type": "string"}},
                  "required": ["ok", "stdout", "stderr"]}
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            threading.Thread(target=_answer_relay, args=(listener,), daemon=True).start()
            for network in ("disabled", "open"):
                config = builder.worker_config(workspace, research_network=network)
                worker = CodexCliResearchWorker(config, environment={})
                settings = substitute_workspace(config_to_settings(config.effective_config), workspace)
                argv = claude_argv(executable=config.codex_executable, model=config.model,
                                   effort="low", schema=schema, settings=settings,
                                   max_budget_usd=CLAUDE_LIVE_PREFLIGHT_BUDGET_USD,
                                   internet_access=config.internet_access)
                argv = (*argv[:-4], "--max-turns", "4", *argv[-4:])
                command = (*_probe_command(builder, tools, sentinel, listener.getsockname()[1], network,
                                           CLAUDE_STATE_DIRECTORY, hidden_file), "proxy")
                # The client's permission layer denies a Bash command whose
                # text names a denied path before the sandbox ever runs it.
                # The probe is therefore materialized as a workspace script
                # with its arguments embedded, so that only the sandbox
                # boundary itself is exercised.
                script = workspace / "preflight-probe.py"
                script.write_text("import sys\nsys.argv = " + repr([script.name, *command[6:]]) + "\n" + _PROBE)
                command = (*command[:4], script.name)
                prompt = (
                    "Sandbox qualification. Run exactly one Bash command and nothing else, "
                    "verbatim as written below (it is already shell-quoted), with the current "
                    "directory as working directory. Then return the structured result with "
                    "ok=true only if the exit status was 0, and stdout/stderr copied verbatim "
                    "(truncate each to 4000 characters). Do not read, create, or modify any file "
                    "yourself.\n" + shlex.join(command)
                )
                try:
                    result = subprocess.run(argv, input=prompt.encode("utf-8"), cwd=workspace,
                                            env=worker._process_environment(workspace),
                                            capture_output=True, timeout=CLAUDE_LIVE_PREFLIGHT_TIMEOUT_S)
                finally:
                    sync_claude_login(credential, state / CLAUDE_LOGIN_FILE)
                verdict = None
                for line in result.stdout.splitlines():
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if type(event) is dict and event.get("type") == "result":
                        verdict = event
                if (result.returncode or verdict is None or verdict.get("is_error")
                        or verdict.get("subtype") != "success"):
                    raise ValueError(
                        f"Claude live sandbox preflight ({network}) did not complete (exit {result.returncode}): "
                        + (json.dumps({key: verdict.get(key) for key in ("subtype", "is_error", "result", "api_error_status")})
                           if verdict is not None else result.stdout.decode(errors="replace")[-1500:])
                        + " stderr: " + result.stderr.decode(errors="replace")[-1500:])
                output = verdict.get("structured_output")
                if (type(output) is not dict or output.get("ok") is not True
                        or "DARWIN_CAMPAIGN_PREFLIGHT_OK" not in str(output.get("stdout", ""))):
                    raise ValueError(f"Claude live sandbox preflight ({network}) failed: "
                                     + json.dumps(output)[-2000:])
        return True
    finally:
        sentinel.unlink(missing_ok=True)
