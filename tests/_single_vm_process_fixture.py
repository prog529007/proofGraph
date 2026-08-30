"""Tiny executable used by the pinned same-host process lifecycle canary."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", required=True)
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--exit-after-ms", type=int)
    args = parser.parse_args()
    if (args.host is None) != (args.port is None):
        parser.error("host and port must be provided together")

    stopping = False

    def stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    listener: socket.socket | None = None
    if args.host is not None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind((args.host, args.port))
        listener.listen(4)
        listener.settimeout(0.05)
    print(
        json.dumps(
            {
                "affinity": sorted(os.sched_getaffinity(0)),
                "pid": os.getpid(),
                "role": args.role,
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
        flush=True,
    )
    deadline = (
        None
        if args.exit_after_ms is None
        else time.monotonic() + args.exit_after_ms / 1000
    )
    try:
        while not stopping and (deadline is None or time.monotonic() < deadline):
            if listener is None:
                time.sleep(0.02)
                continue
            try:
                connection, _address = listener.accept()
            except TimeoutError:
                continue
            connection.close()
    finally:
        if listener is not None:
            listener.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
