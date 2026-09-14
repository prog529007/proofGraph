"""Real native client command-sandbox probes; never dispatches a model."""
from dataclasses import replace
from pathlib import Path
import subprocess
import tempfile
import socket

from .adaptive_codex import adaptive_darwin_worker_config, adaptive_model_config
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
        config = builder.configure_commands(config)
        config = adaptive_model_config(config, builder.model_profile)
        compiler = next((p for p in builder.critical_executables if p.name == "clang"), None)
        probe = """import os, pathlib, shutil, socket, ssl, subprocess, sys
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
                                        "TMPDIR": str(workspace), "PATH": ":".join(map(str, configured.command_search_paths))},
                    capture_output=True, timeout=30)
                if result.returncode or b"DARWIN_CAMPAIGN_PREFLIGHT_OK" not in result.stdout:
                    raise ValueError("native client command-sandbox preflight failed: " + result.stderr.decode(errors="replace")[-2000:])
