#!/usr/bin/env python3
"""Exercise the native adaptive Linux compiler and namespace prerequisites.

This bounded, credential-free gate makes no model calls. It exercises an
independent Bubblewrap namespace, not Codex's inner permissions or a complete
adaptive campaign. Use the launcher's nested canaries for that additional gate.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from proofgraph_research.adaptive_compiler_runtime import AdaptiveStandardCCxxRuntime
from proofgraph_research.adaptive_linux_platform import (
    ADAPTIVE_LINUX_ARM64_PROFILE,
    ADAPTIVE_LINUX_X86_64_PROFILE,
    AdaptiveLinuxPlatformProfile,
    resolve_adaptive_linux_profile,
)
from proofgraph_research.codex_worker import CodexSystemdScopeConfig


REPORT_PROFILE = "proofgraph.research.adaptive-linux-runtime-probe/1"
_ENVIRONMENT = {
    "HOME": "/nonexistent",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PATH": "/usr/bin:/bin",
    "TMPDIR": "/tmp",
    "TZ": "UTC",
}


class AdaptiveLinuxRuntimeProbeError(RuntimeError):
    """A required live prerequisite or negative-control assertion failed."""


@contextmanager
def _gate_deadline() -> Iterator[None]:
    """Bound the entire native gate, including compiler inventory discovery."""

    if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
        raise AdaptiveLinuxRuntimeProbeError("runtime probe requires an unused process alarm")
    previous = signal.getsignal(signal.SIGALRM)

    def expired(_signum: int, _frame: object) -> None:
        raise AdaptiveLinuxRuntimeProbeError("runtime probe exceeded its 270-second deadline")

    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, 270)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _native_program(name: str, profile: AdaptiveLinuxPlatformProfile) -> Path:
    selected = shutil.which(name, path=_ENVIRONMENT["PATH"])
    if selected is None:
        raise AdaptiveLinuxRuntimeProbeError(f"required program {name!r} is absent")
    path = Path(selected).resolve(strict=True)
    profile.require_executable(path)
    return path


def _run(argv: tuple[str, ...], *, timeout: int = 90) -> bytes:
    """Bound process lifetime and retained output, including descendants."""

    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(
            argv,
            cwd="/",
            env=_ENVIRONMENT,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
        )
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
            raise AdaptiveLinuxRuntimeProbeError("runtime probe exceeded its deadline") from exc
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
            raise
        output_size = stdout.tell()
        error_size = stderr.tell()
        if process.returncode != 0 or output_size > 64 * 1024 or error_size > 64 * 1024:
            stderr.seek(max(0, error_size - 8192))
            diagnostic = stderr.read(8192).decode("utf-8", errors="replace")
            raise AdaptiveLinuxRuntimeProbeError(
                f"runtime probe failed (exit {process.returncode}): {diagnostic}"
            )
        stdout.seek(0)
        return stdout.read(64 * 1024)


_NAMESPACE_PROBE = r'''
import errno, json, os, pathlib, socket, subprocess, sys
configuration = json.loads(sys.argv[1])
read_only = pathlib.Path('/declared/input')
assert read_only.read_bytes() == b'declared-readable-input\n'
try:
    read_only.write_bytes(b'changed')
except OSError as error:
    assert error.errno in {errno.EROFS, errno.EACCES, errno.EPERM}, error
else:
    raise AssertionError('read-only declared input was writable')
outside = pathlib.Path(configuration['outside'])
for path in (outside, pathlib.Path('/workspace/outside-link')):
    try:
        path.read_bytes()
    except OSError as error:
        assert error.errno in {errno.ENOENT, errno.EACCES, errno.EPERM}, error
    else:
        raise AssertionError('undeclared host input was readable')
try:
    pathlib.Path('/undeclared-output').write_bytes(b'escape')
except OSError as error:
    assert error.errno in {errno.EROFS, errno.EACCES, errno.EPERM}, error
else:
    raise AssertionError('undeclared namespace root was writable')
pathlib.Path('/workspace/allowed-output').write_bytes(b'allowed\n')
assert os.readlink('/proc/self/ns/net') != configuration['host_net_namespace']
assert all(name == 'lo' for _, name in socket.if_nameindex())
connection = socket.socket()
connection.settimeout(1)
try:
    connection.connect(('127.0.0.1', configuration['host_port']))
except OSError as error:
    assert error.errno in {errno.ECONNREFUSED, errno.ENETUNREACH,
                          errno.EHOSTUNREACH, errno.EACCES, errno.EPERM}, error
else:
    raise AssertionError('isolated process connected to the host listener')
finally:
    connection.close()
for compiler, language, standard, source, output, expected in (
    (configuration['cc'], 'c', 'c17', '/workspace/probe.c', '/workspace/probe-c', b'c:42\n'),
    (configuration['cxx'], 'c++', 'c++17', '/workspace/probe.cc', '/workspace/probe-cxx', b'cxx:7\n'),
):
    subprocess.run((compiler, '-x', language, '-std=' + standard, '-O0', source,
                    '-o', output), check=True, timeout=35)
    result = subprocess.run((output,), check=True, capture_output=True, timeout=5)
    assert result.stdout == expected and not result.stderr, result
print(json.dumps({'declared_read': True, 'read_only_write_denied': True,
    'outside_read_denied': True, 'symlink_escape_denied': True,
    'outside_write_denied': True, 'workspace_write': True,
    'network_namespace_distinct': True, 'host_listener_denied': True,
    'c_compile_execute': True, 'cxx_compile_execute': True}, sort_keys=True))
'''


def _namespace_canary(
    profile: AdaptiveLinuxPlatformProfile,
    runtime: AdaptiveStandardCCxxRuntime,
    bubblewrap: Path,
) -> dict[str, object]:
    python = Path(sys.executable).resolve(strict=True)
    profile.require_executable(python)
    with tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-native-") as temporary:
        root = Path(temporary).resolve(strict=True)
        workspace = root / "workspace"
        declared = root / "declared"
        workspace.mkdir()
        declared.mkdir()
        outside = root / "private-input"
        outside.write_bytes(b"host-private-sentinel\n")
        (declared / "input").write_bytes(b"declared-readable-input\n")
        (workspace / "outside-link").symlink_to(outside)
        (workspace / "probe.c").write_text(
            '#include <stdint.h>\n#include <stdio.h>\n'
            'int main(void) { uint32_t n = UINT32_C(42); '
            'return printf("c:%u\\n", n) == 5 ? 0 : 1; }\n', encoding="ascii"
        )
        (workspace / "probe.cc").write_text(
            '#include <algorithm>\n#include <iostream>\n#include <vector>\n'
            'int main() { std::vector<int> v{6,7,3}; std::sort(v.begin(),v.end()); '
            'std::cout << "cxx:" << v.back() << "\\n"; return v.back()==7 ? 0 : 1; }\n',
            encoding="ascii",
        )
        # These ordinary system runtime mounts are deliberately broader than
        # Codex's inner model policy. They are all read-only; only this private
        # workspace and tmpfs are writable. No repository/auth/run-root mount.
        candidates = {
            Path("/usr"), Path("/bin"), Path("/lib"), Path("/lib64"),
            Path(sys.prefix).resolve(strict=True),
            Path(sys.base_prefix).resolve(strict=True),
            *runtime.model_read_only_roots,
        }
        roots = tuple(sorted(
            (path for path in candidates if path.exists() and path != Path("/")
             and not any(other != path and other in path.parents
                         for other in candidates if other != Path("/"))),
            key=lambda path: (len(path.parts), path.as_posix()),
        ))
        argv = [str(bubblewrap), "--unshare-all", "--die-with-parent", "--new-session",
                "--cap-drop", "ALL", "--proc", "/proc", "--dev", "/dev",
                "--tmpfs", "/tmp"]
        for path in roots:
            argv.extend(("--ro-bind", str(path), str(path)))
        argv.extend(("--ro-bind", str(declared), "/declared", "--bind", str(workspace),
                     "/workspace", "--remount-ro", "/", "--chdir", "/workspace"))
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            port = listener.getsockname()[1]
            # Establish a positive control before attempting the denied path.
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                accepted, _ = listener.accept()
                accepted.close()
            configuration = {
                "outside": str(outside),
                "host_net_namespace": os.readlink("/proc/self/ns/net"),
                "host_port": port,
                "cc": str(runtime.c_compiler), "cxx": str(runtime.cxx_compiler),
            }
            argv.extend(("--", str(python), "-I", "-S", "-B", "-c", _NAMESPACE_PROBE,
                         json.dumps(configuration, sort_keys=True)))
            facts = json.loads(_run(tuple(argv)))
        for executable in (workspace / "probe-c", workspace / "probe-cxx"):
            profile.require_executable(executable)
        if (declared / "input").read_bytes() != b"declared-readable-input\n":
            raise AdaptiveLinuxRuntimeProbeError("read-only input changed on the host")
        if outside.read_bytes() != b"host-private-sentinel\n":
            raise AdaptiveLinuxRuntimeProbeError("private host input changed")
        if (workspace / "allowed-output").read_bytes() != b"allowed\n":
            raise AdaptiveLinuxRuntimeProbeError("writable workspace output was not retained")
        facts["compiled_outputs_native"] = True
        facts["host_inputs_unchanged"] = True
        return facts


_SCOPE_PROBE = r'''
import json, pathlib, subprocess, sys
entries = pathlib.Path('/proc/self/cgroup').read_text().splitlines()
matches = [entry[3:] for entry in entries if entry.startswith('0::')]
assert len(matches) == 1
relative = pathlib.PurePosixPath(matches[0])
assert relative.is_absolute() and '..' not in relative.parts
assert relative.name == sys.argv[1], relative
root = pathlib.Path('/sys/fs/cgroup').joinpath(*relative.parts[1:])
expected = {'memory.high': 96*1024*1024, 'memory.max': 128*1024*1024,
            'memory.swap.max': 0, 'pids.max': 32}
for name, value in expected.items():
    assert int((root / name).read_text().strip()) == value, name
assert int((root / 'memory.current').read_text()) > 0
assert int((root / 'pids.current').read_text()) > 0
child = subprocess.run((sys.executable, '-I', '-S', '-B', '-c',
    "import pathlib; print(pathlib.Path('/proc/self/cgroup').read_text(), end='')"),
    check=True, capture_output=True, text=True, timeout=5)
assert child.stdout.splitlines() == entries
print(json.dumps({'memory_limits': True, 'pids_limit': True,
    'memory_accounting': True, 'pids_accounting': True,
    'descendant_membership': True}, sort_keys=True))
'''


def _systemd_canary(profile: AdaptiveLinuxPlatformProfile) -> dict[str, object]:
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        raise AdaptiveLinuxRuntimeProbeError("--require-systemd needs the root system manager")
    controllers = set(Path("/sys/fs/cgroup/cgroup.controllers").read_text().split())
    if not {"memory", "pids"}.issubset(controllers):
        raise AdaptiveLinuxRuntimeProbeError("cgroup v2 memory/pids controllers are unavailable")
    scope = CodexSystemdScopeConfig(
        systemd_run_executable=_native_program("systemd-run", profile),
        systemctl_executable=_native_program("systemctl", profile),
        memory_high_bytes=96 * 1024 * 1024,
        memory_max_bytes=128 * 1024 * 1024,
        memory_swap_max_bytes=0,
        tasks_max=32,
        unit_prefix="proofgraph-adaptive-probe",
    )
    with tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-scope-") as temporary:
        root = Path(temporary).resolve(strict=True)
        unit = scope.unit_name(root)
        try:
            argv = scope.wrap_argv(
                (str(Path(sys.executable).resolve(strict=True)), "-I", "-S", "-B", "-c",
                 _SCOPE_PROBE, unit), root,
            )
            return json.loads(_run(argv, timeout=25))
        finally:
            # Only this invocation's generated unit is targeted, including on
            # timeout when systemd has moved a descendant out of our group.
            subprocess.run((str(scope.systemctl_executable), "stop", unit),
                           capture_output=True, timeout=10, check=False, env=_ENVIRONMENT)
            subprocess.run((str(scope.systemctl_executable), "reset-failed", unit),
                           capture_output=True, timeout=10, check=False, env=_ENVIRONMENT)


def run_probe(profile_name: str, *, require_systemd: bool = False) -> dict[str, object]:
    started = time.monotonic()
    profile = resolve_adaptive_linux_profile(profile_name)
    profile.require_current_host()
    with _gate_deadline():
        bubblewrap = _native_program("bwrap", profile)
        runtime = AdaptiveStandardCCxxRuntime.capture_host_gcc(architecture=profile.architecture)
        namespace = _namespace_canary(profile, runtime, bubblewrap)
        scope = _systemd_canary(profile) if require_systemd else None
    return {
        "profile": REPORT_PROFILE,
        "authority_effect": "none",
        "requested_platform": profile_name,
        "platform_identity_digest": profile.identity_digest,
        "architecture": profile.architecture,
        "compiler_runtime_identity_digest": runtime.identity_digest,
        "namespace": namespace,
        "systemd": scope,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "ok": True,
        "not_exercised": ["codex-inner-permission-policy", "lean-launcher",
                          "live-model-campaign", "multi-host-runtime"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True,
                        choices=(ADAPTIVE_LINUX_ARM64_PROFILE, ADAPTIVE_LINUX_X86_64_PROFILE))
    parser.add_argument("--require-systemd", action="store_true",
                        help="also require and exercise root-owned cgroup v2 scope limits")
    args = parser.parse_args(argv)
    try:
        report = run_probe(args.profile, require_systemd=args.require_systemd)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"profile": REPORT_PROFILE, "requested_platform": args.profile,
                          "ok": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
