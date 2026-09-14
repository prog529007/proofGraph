"""Real native client command-sandbox probes; never dispatches a model."""
from dataclasses import replace
from pathlib import Path
import subprocess
import tempfile
import socket

from .adaptive_codex import adaptive_darwin_worker_config
from .codex_worker import CodexFilesystemIsolation
from .darwin_campaign import PERMISSION_PROFILE


def sandbox_command(config, workspace, command):
    argv = [str(config.codex_executable), "sandbox", "-P", PERMISSION_PROFILE,
            "-C", str(workspace)]
    for key, value in config.effective_config:
        argv.extend(("-c", key + "=" + value))
    return (*argv, "--", *command)


def qualify_commands(builder):
    help_text = subprocess.check_output((str(builder.codex_executable), "exec", "--help"), timeout=10)
    for flag in (b"--ignore-user-config", b"--ignore-rules", b"--strict-config", b"--ephemeral"):
        if flag not in help_text:
            raise ValueError("native Codex client lacks required flag " + flag.decode())
    with tempfile.TemporaryDirectory(prefix="proofgraph-darwin-preflight-") as temporary:
        root = Path(temporary).resolve(strict=True)
        workspace = root / "workspace"
        workspace.mkdir()
        (workspace / "tmp").mkdir()
        state = workspace / ".codex-state"
        state.mkdir()
        (state / "auth.json").write_text("{}\n")
        (workspace / "control").mkdir()
        (workspace / "control/input.txt").write_text("frozen")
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
        config = replace(config, darwin_sdk_root=builder.sdk_root)
        compiler = next((p for p in builder.critical_executables if p.name == "clang"), None)
        probe = """import os, pathlib, socket, ssl, subprocess, sys
root = pathlib.Path.cwd()
os.environ['TMPDIR'] = str(root / 'tmp')
if sys.argv[6]: os.environ['SDKROOT'] = sys.argv[6]
(root / 'writable.txt').write_text('ok')
assert (root / 'control/input.txt').read_text() == 'frozen'
try: (root / 'control/input.txt').write_text('changed')
except PermissionError: pass
else: raise AssertionError('frozen control write allowed')
for path in (pathlib.Path(sys.argv[1]), root / '.codex-state/auth.json'):
    try: path.read_bytes()
    except PermissionError: pass
    else: raise AssertionError('undeclared or credential read allowed')
version = subprocess.check_output([sys.argv[2], '--version'])
assert b'Lean (version 4.32.2,' in version, 'Lean version differs from the pinned runtime'
if sys.argv[5]:
    subprocess.run([sys.argv[5], '-x', 'c', '-o', str(root / 'canary'), '-'],
                   input=b'int main(void){return 0;}', check=True)
    subprocess.run([str(root / 'canary')], check=True)
s = socket.socket()
try: s.connect(('127.0.0.1', int(sys.argv[3])))
except PermissionError:
    assert sys.argv[4] == 'disabled', 'open research connection denied'
else:
    assert sys.argv[4] == 'open', 'restricted research connection allowed'
s.close()
print('DARWIN_CAMPAIGN_PREFLIGHT_OK')
"""
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            for network in ("disabled", "open"):
                configured = replace(config, internet_access=network == "open")
                command = sandbox_command(configured, workspace,
                    (str(tools["python"]), "-I", "-S", "-B", "-c", probe, str(sentinel),
                     str(tools["lean"]), str(listener.getsockname()[1]), network,
                     str(compiler) if compiler else "", str(builder.sdk_root) if builder.sdk_root else ""))
                result = subprocess.run(command,
                    cwd=workspace, env={"CODEX_HOME": str(home), "HOME": str(home),
                                        "TMPDIR": str(workspace), "PATH": ":".join(map(str, builder.toolchain.command_search_paths))},
                    capture_output=True, timeout=30)
                if result.returncode or b"DARWIN_CAMPAIGN_PREFLIGHT_OK" not in result.stdout:
                    raise ValueError("native client command-sandbox preflight failed: " + result.stderr.decode(errors="replace")[-2000:])
