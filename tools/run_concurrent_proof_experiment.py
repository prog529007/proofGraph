#!/usr/bin/env python3
"""Run exactly two fresh frozen trials concurrently, without retries.

Each trial gets its own Python process so process supervisors and signal handlers
remain independent. Resource partitions belong in the frozen arm configuration;
this wrapper does not enlarge or divide either trial's frozen time budget.
"""

from __future__ import annotations

import argparse
import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.experiment_adapters import allocation
from proofgraph_research.experiment_runner import report, run_trial, schedule, unseal
from proofgraph_research.experiment_spec import ExperimentError, load, verify_command
from proofgraph_research.experiment_evidence import preflight_disk
from proofgraph_research.experiment_process import defer_termination_signals


def emit(value):
    print(canonical_json_bytes(value).decode(), flush=True)


def stop_reason(result):
    # Same operational stop policy as the sequential guarded runner. Ordinary
    # mathematical non-success and a search reaching its time cap are normal.
    if result["status"] in {"invalid", "checker_failed", "output_limit"}:
        return result["status"]
    producer = result.get("producer", {})
    if (producer.get("status") == "failed"
            and producer.get("elapsed_ms", 60_001) <= 60_000
            and not result.get("proved_count")):
        return "early_producer_failure"
    return None


def validate_pair(root, record):
    rows = schedule(record["spec"])
    if len(rows) != 2:
        raise ExperimentError("concurrent runner requires exactly two trials")
    if any((root / "trials" / row["id"]).exists() for row in rows):
        raise ExperimentError("concurrent runner requires fresh trials; never resumes or retries")
    controls = record["spec"].get("controls", {})
    if controls.get("read_paths"):
        verify_command({"bindings": controls["read_paths"]})
    for arm in record["spec"]["arms"]:
        allocation(arm, record["spec"]["budget"])
        verify_command(arm["command"])
    for task in record["spec"]["tasks"]:
        verify_command(task["checker"])
    preflight_disk(root, record["spec"], trial_count=len(rows))
    return rows


def stop_children(children, *, cleanup_seconds=120):
    """Give each trial supervisor a bounded chance to tear down its own jobs."""
    active = [child for child in children.values() if child.poll() is None]
    for child in active:
        try:
            child.terminate()
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + cleanup_seconds
    while active and time.monotonic() < deadline:
        active = [child for child in active if child.poll() is None]
        if active:
            time.sleep(min(0.1, max(0, deadline - time.monotonic())))
    forced = []
    for child in active:
        if child.poll() is None:
            forced.append(child.pid)
            child.kill()
    for child in children.values():
        child.wait(timeout=5)
    if forced:
        # Do not claim that forcibly interrupted supervisors verified cleanup.
        # The enclosing service's workload slices remain the operator backstop.
        emit({"event": "cleanup_deadline_exceeded", "pids": forced,
              "native_scope_cleanup_verified": False})
    return forced


def run_concurrent(root, *, cleanup_seconds=120):
    root = Path(root).resolve(strict=True)
    with (root / "run.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = load(root)
        rows = validate_pair(root, record)
        (root / "trials").mkdir(mode=0o700, exist_ok=True)
        children = {}
        reason = None
        exit_code = 0
        try:
            for row in rows:
                with defer_termination_signals():
                    child = subprocess.Popen(
                        [sys.executable, "-B", str(Path(__file__).resolve()), str(root),
                         "--trial", row["id"], "--lock-fd", str(lock.fileno())],
                        stdin=subprocess.DEVNULL, pass_fds=(lock.fileno(),))
                    children[row["id"]] = child
                emit({"event": "trial_started", **row, "pid": child.pid})
            pending = set(children)
            while pending:
                for trial_id in sorted(pending):
                    status = children[trial_id].poll()
                    if status is None:
                        continue
                    pending.remove(trial_id)
                    emit({"event": "trial_process_finished", "trial": trial_id,
                          "returncode": status})
                    if status != 0:
                        reason, exit_code = "trial_process_failed", 2
                        break
                    result = unseal(root / "trials" / trial_id / "result.json")
                    if stop_reason(result) is not None:
                        reason, exit_code = stop_reason(result), 2
                        break
                if reason is not None:
                    break
                if pending:
                    time.sleep(0.1)
        except KeyboardInterrupt:
            reason, exit_code = "operator_interrupt", 130
        except (OSError, ValueError, TypeError, KeyError) as exc:
            reason, exit_code = f"{type(exc).__name__}: {exc}", 2
        finally:
            # A second termination must not interrupt the supervisors' cleanup.
            previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)
            previous_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
            try:
                if stop_children(children, cleanup_seconds=cleanup_seconds):
                    reason, exit_code = "cleanup_deadline_exceeded", 2
            finally:
                signal.signal(signal.SIGTERM, previous)
                signal.signal(signal.SIGINT, previous_int)
        # Reporting stays inside the lock so no competing runner can intervene.
        emit({"event": "concurrent_stopped" if reason else "concurrent_finished",
              "reason": reason, "child_exit_codes": {
                  key: child.returncode for key, child in children.items()},
              "report": report(root)})
        return exit_code


def run_child(root, trial_id, lock_fd):
    root = Path(root).resolve(strict=True)
    if lock_fd is None:
        raise ExperimentError("internal trial mode requires the parent's lock descriptor")
    descriptor = os.fstat(lock_fd)
    expected = (root / "run.lock").stat()
    if (descriptor.st_dev, descriptor.st_ino) != (expected.st_dev, expected.st_ino):
        raise ExperimentError("trial lock descriptor does not belong to this experiment")
    record = load(root)
    row = next((row for row in schedule(record["spec"]) if row["id"] == trial_id), None)
    if row is None:
        raise ExperimentError("unknown trial ID")
    result = run_trial(root, record, row)
    reason = stop_reason(result)
    emit({"event": "trial_finished", "trial": trial_id, "status": result["status"],
          "success": result["success"], "reason": reason, "error": result.get("error")})
    return 2 if reason else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--trial", help=argparse.SUPPRESS)
    parser.add_argument("--lock-fd", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()

    def interrupted(signum, frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        if args.trial is not None:
            return run_child(args.root, args.trial, args.lock_fd)
        return run_concurrent(args.root)
    except KeyboardInterrupt:
        emit({"event": "trial_interrupted", "trial": args.trial})
        return 130
    except (OSError, ValueError, TypeError, KeyError) as exc:
        emit({"event": "concurrent_error", "error": f"{type(exc).__name__}: {exc}"})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
