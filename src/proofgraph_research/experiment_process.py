"""Bounded local process supervision, deliberately not an OS sandbox."""

from __future__ import annotations

import os
from pathlib import Path
import signal
import stat
import subprocess
import time

from .experiment_spec import ExperimentError, MAX_FILES


def tree_size(root):
    if root.is_symlink() or not root.is_dir():
        raise ExperimentError("output root is not a real directory")

    def failed(error):
        raise error

    total = count = 0
    for directory, directories, files in os.walk(root, followlinks=False, onerror=failed):
        for name in [*directories, *files]:
            try:
                info = (Path(directory) / name).lstat()
            except FileNotFoundError:
                continue  # Live backends routinely rename/remove temporary files.
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise ExperimentError("output tree contains a symlink or special file")
            count += 1
            if count > MAX_FILES:
                raise ExperimentError("output tree exceeds entry limit")
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total


def kill_group(process):
    # Also clean ordinary children when the launcher exits first. A qualified
    # backend must contain children that detach / launch remote jobs itself.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def supervise(jobs, duration_ms, output_bytes):
    """Run jobs together, with one deadline and aggregate monitored output cap.

    Each job has argv/env/cwd and an output directory (including its logs).
    Output enforcement is sampled, not a filesystem quota. Trial directories
    remain after interruption and are never used to restart an attempt.
    """
    started = time.monotonic_ns()
    deadline = started + duration_ms * 1_000_000
    processes, streams, rows = [], [], []
    cleaned = set()
    status = "completed"
    try:
        for job in jobs:
            stream = (job["output"] / "process.log").open("xb")
            streams.append(stream)
            process = subprocess.Popen(job["argv"], cwd=job["cwd"], env=job["env"],
                                       stdout=stream, stderr=subprocess.STDOUT,
                                       stdin=subprocess.DEVNULL, start_new_session=True)
            processes.append(process)
        finished = {}
        while True:
            now = time.monotonic_ns()
            for index, process in enumerate(processes):
                if index not in finished and process.poll() is not None:
                    finished[index] = now
                    kill_group(process)
                    cleaned.add(index)
            if sum(tree_size(job["output"]) for job in jobs) > output_bytes:
                status = "output_limit"
                break
            if len(finished) == len(processes):
                break
            if now >= deadline:
                status = "timeout"
                break
            time.sleep(min(0.02, (deadline - now) / 1e9))
        for index, process in enumerate(processes):
            elapsed = (finished.get(index, time.monotonic_ns()) - started) // 1_000_000
            rows.append({"returncode": process.poll(), "elapsed_ms": elapsed})
        if status == "completed" and any(row["returncode"] != 0 for row in rows):
            status = "failed"
    finally:
        for index, process in enumerate(processes):
            if index not in cleaned:
                kill_group(process)
        for stream in streams:
            stream.close()
    return {"status": status, "elapsed_ms": (time.monotonic_ns() - started) // 1_000_000,
            "processes": rows}
