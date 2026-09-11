"""Opt-in offline process sandbox for protocol producers on macOS.

The system runtime and explicitly bound implementation paths are readable;
only the instance output is writable. No network, fork, IPC, or external
signals: this deliberately supports single-process offline tools only.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

from .experiment_spec import ExperimentError


def offline_argv(argv, command, work, output, read_paths):
    if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        raise ExperimentError("offline-seatbelt requires macOS sandbox-exec; no unsandboxed fallback")
    readable = ["/System", "/usr/lib", "/usr/share", "/dev", "/private/var/db/dyld",
                str(work), str(output), *command["bindings"], *read_paths]
    filters = " ".join(f'(subpath {json.dumps(str(Path(path).resolve()))})' for path in readable)
    ancestors = {parent for path in readable for parent in Path(path).resolve().parents}
    filters += " " + " ".join(f'(literal {json.dumps(str(path))})' for path in sorted(ancestors))
    writable = f'(subpath {json.dumps(str(output.resolve()))}) (literal "/dev/null")'
    profile = ("(version 1) (allow default) (deny network*) (deny process-fork) "
               "(deny mach*) (deny ipc-posix*) (deny iokit*) (deny system-socket) "
               "(deny distributed-notification-post) (deny signal) (deny file-link) (deny file-clone) "
               f"(deny file-read* (require-not (require-any {filters}))) "
               f"(deny file-write* (require-not (require-any {writable})))")
    return ["/usr/bin/sandbox-exec", "-p", profile, *argv]
