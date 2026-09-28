"""Bounded, offline Linux execution of untrusted held-out research procedures.

Execution is not a proof verdict. The caller independently checks every returned
candidate against its frozen problem. No model credentials or research network
are made available to the submitted program.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import uuid

from proofgraph.canonical import canonical_json_bytes, sha256_digest


MAX_SOURCE_BYTES = 128 * 1024
MAX_RESULT_BYTES = 1024 * 1024


def run_python_procedure(source: bytes, problem: dict, scratch: Path,
                         timeout_seconds: int = 20) -> dict:
    """Run ``solver.py INPUT_JSON OUTPUT_JSON`` on one withheld problem.

    Linux/systemd and Bubblewrap are required; there is no unsandboxed fallback.
    The single writable host file is a size-limited result. Other writes use a
    private tmpfs in the memory-limited scope. Remaining scope processes are
    terminated before the untrusted result is parsed.
    """
    if sys.platform != "linux" or not Path("/run/systemd/system").is_dir():
        raise ValueError("procedure evaluation requires Linux/systemd")
    if type(source) is not bytes or not 0 < len(source) <= MAX_SOURCE_BYTES:
        raise ValueError("procedure source exceeds its fixed size bound")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 60:
        raise ValueError("procedure timeout must be in 1..60 seconds")
    source.decode("utf-8", errors="strict")
    scratch = Path(scratch).resolve(strict=True)
    executable = Path(sys.executable).resolve(strict=True)
    if not executable.is_relative_to("/usr"):
        raise ValueError("procedure evaluation requires a Python runtime under /usr")
    bwrap = Path("/usr/bin/bwrap")
    systemd_run = Path("/usr/bin/systemd-run")
    systemctl = Path("/usr/bin/systemctl")
    for tool in (bwrap, systemd_run, systemctl):
        if not tool.is_file():
            raise ValueError(f"missing procedure containment tool: {tool}")
    scope = f"proofgraph-procedure-{os.getpid()}-{uuid.uuid4().hex}.scope"
    environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}

    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_RESULT_BYTES, MAX_RESULT_BYTES))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))

    with tempfile.TemporaryDirectory(prefix="procedure-", dir=scratch) as temporary:
        root = Path(temporary)
        script, inputs, output = root / "solver.py", root / "problem.json", root / "result.json"
        script.write_bytes(source)
        inputs.write_bytes(canonical_json_bytes(problem))
        output.touch(mode=0o600)
        sandbox = [str(bwrap), "--unshare-all", "--die-with-parent", "--new-session",
                   "--cap-drop", "ALL", "--uid", "65534", "--gid", "65534",
                   "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev",
                   "--tmpfs", "/tmp", "--dir", "/app", "--dir", "/etc"]
        for name in ("/bin", "/lib", "/lib64", "/etc/ld.so.cache"):
            if Path(name).exists():
                sandbox += ["--ro-bind", name, name]
        sandbox += ["--ro-bind", str(script), "/app/solver.py",
                    "--ro-bind", str(inputs), "/app/problem.json",
                    "--bind", str(output), "/app/result.json",
                    "--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp",
                    "--chdir", "/app", "--", str(executable), "-I", "-B",
                    "/app/solver.py", "/app/problem.json", "/app/result.json"]
        argv = [str(systemd_run), "--scope", "--quiet", "--expand-environment=no",
                f"--unit={scope}", "--property=MemoryMax=2147483648",
                "--property=MemorySwapMax=0", "--property=TasksMax=32",
                f"--property=RuntimeMaxSec={timeout_seconds}s",
                "--property=KillMode=control-group", "--property=KillSignal=SIGKILL",
                *sandbox]
        timed_out = False
        with (root / "stdout.log").open("wb") as stdout, (root / "stderr.log").open("wb") as stderr:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                       env=environment, start_new_session=True, preexec_fn=limits)
            try:
                process.wait(timeout=timeout_seconds + 2)
            except subprocess.TimeoutExpired:
                timed_out = True
            finally:
                # Exact fresh scope identity only, never another campaign's jobs.
                subprocess.run([str(systemctl), "kill", "--kill-whom=all", "--signal=SIGKILL", scope],
                               stdin=subprocess.DEVNULL, capture_output=True, env=environment, timeout=5)
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
        # systemctl kill is asynchronous: verify the exact scope's cgroup is empty.
        shown = subprocess.run([str(systemctl), "show", "--property=ControlGroup", "--value", scope],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               env=environment, timeout=5)
        if shown.returncode != 0:
            # A completed transient scope can already have been collected.
            # Any other manager failure means containment cannot be attested.
            missing = f"Unit {scope} could not be found."
            if shown.stderr.strip() != missing:
                raise ValueError("cannot inspect procedure scope after cleanup")
        group = shown.stdout.strip()
        if group:
            if not group.startswith("/") or ".." in Path(group).parts or Path(group).name != scope:
                raise ValueError("unexpected procedure control group")
            events = Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.events"
            import time
            deadline = time.monotonic() + 5
            while events.exists():
                try:
                    populated = dict(line.split() for line in events.read_text().splitlines()).get("populated")
                except FileNotFoundError:
                    break
                if populated == "0":
                    break
                if populated != "1" or time.monotonic() >= deadline:
                    raise ValueError("procedure scope cleanup could not be verified")
                time.sleep(0.02)
        result = {"source_digest": sha256_digest(source), "status": "failed",
                  "returncode": process.returncode, "candidate": None}
        if timed_out:
            result["status"] = "timeout"
        elif process.returncode == 0 and 0 < output.stat().st_size <= MAX_RESULT_BYTES:
            try:
                payload = output.read_bytes()
                def unique(pairs):
                    value = {}
                    for key, item in pairs:
                        if key in value:
                            raise ValueError("duplicate candidate key")
                        value[key] = item
                    return value
                result["candidate"] = json.loads(payload, object_pairs_hook=unique,
                                                 parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
                result["status"] = "completed"
            except (UnicodeError, ValueError, RecursionError):
                result["status"] = "invalid_output"
        result["diagnostic"] = (root / "stderr.log").read_bytes()[:4096].decode("utf-8", errors="replace")
        return result
