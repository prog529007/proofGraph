"""Opt-in native macOS execution for the research Lean worker/checker pair.

This is research acceptance under a separate runtime identity. It does not
select or enable a production verifier deployment.
"""
import os
from pathlib import Path
import subprocess
import time

from proofgraph.interfaces import ExecutionResult
from .darwin_campaign import DarwinCampaignLimits, native_identity, require_native, seatbelt_policy


def execute(executor, request):
    from proofgraph_spider_research.end_to_end_lean import (
        _pinned_toolchain_root, LEAN_TOOL_MAX_STREAM_BYTES, PINNED_LEAN_PRODUCTION_COMMAND)
    host = native_identity(os.environ["PROOFGRAPH_LEAN_EXECUTION_PROFILE"])
    if (request.command != PINNED_LEAN_PRODUCTION_COMMAND or request.network_policy != "disabled" or request.process_limit is not None
            or request.input_paths or request.environment
            or request.timeout_seconds is None or request.timeout_seconds <= 0):
        raise ValueError("Darwin Lean requires the fixed offline research request")
    command = executor._resolve_command(request.command)
    require_native(Path(command[0]), host["machine"])
    working = request.working_directory.resolve(strict=True)
    output = executor._ensure_narrow_output(request.output_directory)
    if working not in output.parents:
        raise ValueError("Lean writable build tree must be below its frozen project")
    root = _pinned_toolchain_root()
    for tool in ("lean", "lake"):
        require_native(root / "bin" / tool, host["machine"])
    profile = seatbelt_policy((working, root), (output,), network=False,
                              denied_paths=(output / ".darwin-monitor.json",))
    limits = DarwinCampaignLimits(request.memory_bytes or 8*1024**3, 512)
    argv = limits.wrap_argv(("/usr/bin/sandbox-exec", "-p", profile, *command),
                            output, int(request.timeout_seconds*1000))
    started = time.monotonic()
    process = subprocess.Popen(argv, cwd=working,
        env={"HOME": "/nonexistent", "PATH": str(root / "bin") + ":/usr/bin:/bin",
             "LANG": "C.UTF-8", "TMPDIR": str(output), "PYTHONDONTWRITEBYTECODE": "1"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True)
    stdout, stderr, timed_out, exceeded = executor._bounded_capture(process,
        stdout_limit=LEAN_TOOL_MAX_STREAM_BYTES, stderr_limit=LEAN_TOOL_MAX_STREAM_BYTES,
        timeout_seconds=request.timeout_seconds)
    import json
    receipt = output / ".darwin-monitor.json"
    facts = json.loads(receipt.read_bytes()) if receipt.is_file() else None
    valid = facts is not None and facts["limit"] is None
    return ExecutionResult(exit_code=process.returncode,
        exit_status="timed_out" if timed_out else "invalid_output" if exceeded else
                    "succeeded" if process.returncode == 0 and valid else "failed",
        stdout=stdout, stderr=stderr, wall_time_seconds=time.monotonic()-started,
        timed_out=timed_out, peak_memory_bytes=facts["peak_memory_bytes"] if facts else None,
        isolation_backend="darwin-seatbelt-research/1", output_paths=())
