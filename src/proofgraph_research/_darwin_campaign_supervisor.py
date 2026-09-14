"""Isolated stdlib-only campaign watchdog. Never imports worker-directory code."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def snapshot():
    result = subprocess.run(("/bin/ps", "-axo", "pid=,ppid=,pgid=,rss=,lstart="),
                            capture_output=True, timeout=2, check=True)
    return {int(p): (int(parent), int(group), int(rss)*1024, born)
            for line in result.stdout.splitlines() for p, parent, group, rss, born in [line.split(None, 4)]}


def descendants(rows, root, previous):
    found = {pid for pid, born in previous.items() if pid in rows and rows[pid][3] == born}
    found.add(root)
    while True:
        new = {pid for pid, (parent, group, _, born) in rows.items()
               if parent in found or group == root}
        if new <= found:
            return {pid: rows[pid][3] for pid in found if pid in rows}
        found.update(new)


def tree_bytes(root):
    total = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in files:
            try:
                total += (Path(directory) / name).lstat().st_size
            except FileNotFoundError:
                continue
    return total


def kill(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def main():
    parent, duration, memory, processes, disk = map(int, sys.argv[1:6])
    scratch = Path(sys.argv[6])
    started = time.monotonic()
    child = subprocess.Popen(sys.argv[7:])  # Inherit the supervisor's process group.
    tracked = {}
    peak = None
    reason = None
    next_disk = 0
    try:
        while child.poll() is None:
            now = time.monotonic()
            rows = snapshot()
            tracked = descendants(rows, os.getpid(), tracked)
            used = sum(rows[pid][2] for pid in tracked if pid in rows)
            peak = max(peak or 0, used)
            if os.getppid() != parent:
                reason = "parent-exited"
            elif (now - started)*1000 >= duration:
                reason = "wall-time"
            elif used > memory:
                reason = "memory"
            elif len(tracked) > processes:
                reason = "processes"
            elif now >= next_disk:
                next_disk = now + .25
                if tree_bytes(scratch) > disk:
                    reason = "workspace-bytes"
            if reason:
                break
            time.sleep(.05)
    except (OSError, ValueError, subprocess.SubprocessError):
        reason = "monitor-failed"
    finally:
        # Rescan after the direct client exits to collect remaining children.
        try:
            tracked = descendants(snapshot(), os.getpid(), tracked)
        except (OSError, ValueError, subprocess.SubprocessError):
            reason = reason or "monitor-failed"
        for pid in tracked.keys() - {os.getpid()}:
            kill(pid)
        if child.poll() is None:
            child.kill()
        child.wait()
    descriptor = os.open(scratch / ".darwin-monitor.json",
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as receipt:
        json.dump({"peak_memory_bytes": peak, "limit": reason,
                   "enforcement": "sampled-descendant-rss-processes-workspace"}, receipt)
    return 124 if reason else (child.returncode if child.returncode >= 0 else 128-child.returncode)


if __name__ == "__main__":
    raise SystemExit(main())
