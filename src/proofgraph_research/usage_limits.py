"""Model-account usage observations and the campaign low-usage signal.

Both supported clients report how much of the signed-in account's rolling
usage windows remains.  Claude Code emits a ``rate_limit_event`` in its
stream-json output on every turn, with a utilization per window
(``five_hour``, ``seven_day``).  Codex keeps the same information out of its
``exec --json`` stream; its app-server answers ``account/rateLimits/read``
with a used percentage per window (``primary`` five-hour, ``secondary``
weekly), read with the client's own sign-in on the trusted side.

An observation reduces those windows to the remaining fraction of the most
used one.  A campaign holds one :class:`UsageMonitor`; workers record what
they observe and the runtime asks whether every observed account has fallen
below the wrap-up threshold, at which point it stops starting research and
runs its deadline wrap-up (handoff, accumulators, synthesis) early.  Nothing
here reads or exports credential material.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import time
from typing import Any


USAGE_WRAPUP_REMAINING_FRACTION = 0.05
CODEX_RATE_LIMIT_READ_TIMEOUT_S = 20.0
# A real app-server answers ``initialize`` well within this; anything else is
# abandoned quickly instead of holding up the attempt that asked.
CODEX_APP_SERVER_HANDSHAKE_TIMEOUT_S = 5.0
# Codex usage is read at most this often per account (failed reads included).
CODEX_RATE_LIMIT_READ_INTERVAL_S = 120.0
EARLY_RESEARCH_HANDOFF_MS = 120_000


@dataclass(frozen=True)
class UsageObservation:
    """One account's usage windows at one moment; never carries secrets."""

    account: str
    remaining_fraction: float
    exhausted: bool
    resets_at_unix_s: int | None
    windows: tuple[tuple[str, float, int | None], ...]
    observed_at_unix_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "account": self.account,
            "remaining_fraction": self.remaining_fraction,
            "exhausted": self.exhausted,
            "resets_at_unix_s": self.resets_at_unix_s,
            "windows": [
                {"window": name, "used_fraction": used, "resets_at_unix_s": resets}
                for name, used, resets in self.windows
            ],
            "observed_at_unix_ms": self.observed_at_unix_ms,
        }


def _observation(account: str, windows: list[tuple[str, float, int | None]],
                 exhausted: bool) -> UsageObservation | None:
    if not windows and not exhausted:
        return None
    used = max((item[1] for item in windows), default=1.0)
    binding = [item for item in windows if item[1] == used]
    resets = min((item[2] for item in binding if item[2] is not None), default=None)
    remaining = 0.0 if exhausted else max(0.0, min(1.0, 1.0 - used))
    return UsageObservation(account=account, remaining_fraction=remaining, exhausted=exhausted,
                            resets_at_unix_s=resets, windows=tuple(sorted(windows)),
                            observed_at_unix_ms=time.time_ns() // 1_000_000)


def _unix_seconds(value: object) -> int | None:
    return value if type(value) is int and value > 0 else None


def claude_usage_observation(event: object, account: str) -> UsageObservation | None:
    """Reduce a Claude Code ``rate_limit_event`` to an observation."""

    if type(event) is not dict or event.get("type") != "rate_limit_event":
        return None
    info = event.get("rate_limit_info")
    if type(info) is not dict:
        return None
    windows: list[tuple[str, float, int | None]] = []
    unified = info.get("unifiedWindows")
    if type(unified) is dict:
        for name, window in unified.items():
            if type(name) is not str or type(window) is not dict:
                continue
            utilization = window.get("utilization")
            if type(utilization) in (int, float) and 0 <= utilization:
                windows.append((name, float(min(utilization, 1.0)), _unix_seconds(window.get("resetsAt"))))
    exhausted = info.get("status") == "rejected"
    if exhausted and not windows:
        windows.append((str(info.get("rateLimitType") or "unknown"), 1.0, _unix_seconds(info.get("resetsAt"))))
    return _observation(account, windows, exhausted)


def codex_usage_observation(result: object, account: str) -> UsageObservation | None:
    """Reduce a Codex ``account/rateLimits/read`` result to an observation."""

    if type(result) is not dict:
        return None
    limits = result.get("rateLimits")
    if type(limits) is not dict:
        return None
    windows: list[tuple[str, float, int | None]] = []
    for name in ("primary", "secondary"):
        window = limits.get(name)
        if type(window) is not dict:
            continue
        used = window.get("usedPercent")
        if type(used) in (int, float) and 0 <= used:
            windows.append((name, float(min(used, 100)) / 100, _unix_seconds(window.get("resetsAt"))))
    exhausted = (result.get("ordinaryUsageAllowed") is False
                 or limits.get("rateLimitReachedType") is not None)
    return _observation(account, windows, exhausted)


def read_codex_rate_limits(executable: Path, codex_home: Path, *,
                           timeout_s: float = CODEX_RATE_LIMIT_READ_TIMEOUT_S,
                           handshake_timeout_s: float = CODEX_APP_SERVER_HANDSHAKE_TIMEOUT_S,
                           ) -> dict[str, Any] | None:
    """Ask the Codex app-server for the signed-in account's usage windows.

    The read uses the client's own sign-in under ``codex_home``; the caller
    must hold that home exclusively (an auth-pool lease, or a home no worker
    refreshes concurrently).  The app-server exits on end of input without
    answering, so requests are written and the replies awaited with bounded
    waits.  Any failure returns ``None``: usage is advisory and never fails an
    attempt.
    """

    environment = {"CODEX_HOME": codex_home.as_posix(), "HOME": os.environ.get("HOME", codex_home.as_posix()),
                   "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    try:
        process = subprocess.Popen((executable.as_posix(), "app-server"), stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment)
    except OSError:
        return None
    replies: queue.Queue[dict[str, Any] | None] = queue.Queue()

    def read() -> None:
        assert process.stdout is not None
        try:
            for line in process.stdout:
                try:
                    reply = json.loads(line)
                except ValueError:
                    continue
                if type(reply) is dict and reply.get("id") in (1, 2):
                    replies.put(reply)
        except (OSError, ValueError):
            pass
        replies.put(None)

    reader = threading.Thread(target=read, name="codex-usage-read", daemon=True)
    reader.start()

    def await_reply(identity: int, deadline: float) -> dict[str, Any] | None:
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                reply = replies.get(timeout=remaining)
            except queue.Empty:
                return None
            if reply is None:
                return None
            if reply.get("id") == identity:
                return reply
        return None

    result: dict[str, Any] | None = None
    started = time.monotonic()
    try:
        assert process.stdin is not None
        process.stdin.write(json.dumps({"id": 1, "method": "initialize",
                                        "params": {"clientInfo": {"name": "proofgraph", "version": "1"}}}).encode() + b"\n")
        process.stdin.flush()
        if await_reply(1, started + handshake_timeout_s) is not None:
            for message in ({"method": "initialized"},
                            {"id": 2, "method": "account/rateLimits/read", "params": {"excludeResetCreditDetails": True}}):
                process.stdin.write(json.dumps(message).encode() + b"\n")
            process.stdin.flush()
            reply = await_reply(2, started + timeout_s)
            if reply is not None and type(reply.get("result")) is dict:
                result = reply["result"]
    except (OSError, ValueError):
        result = None
    finally:
        process.kill()
        process.wait()
    return result


class UsageMonitor:
    """Thread-safe latest usage per account, shared by workers and runtime."""

    def __init__(self, threshold: float = USAGE_WRAPUP_REMAINING_FRACTION) -> None:
        if type(threshold) is not float or not 0 < threshold < 1:
            raise ValueError("usage wrap-up threshold must be a fraction in (0, 1)")
        self.threshold = threshold
        self._lock = threading.Lock()
        self._latest: dict[str, UsageObservation] = {}
        self._reads: dict[str, float] = {}
        self._expected: set[str] = set()
        self._handoff_requested = threading.Event()
        self._handoff_deadline_ns: int | None = None

    def require_accounts(self, accounts: tuple[str, ...]) -> None:
        """Register configured accounts before any observations can stop a pool."""
        if type(accounts) is not tuple or any(type(item) is not str or not item for item in accounts):
            raise ValueError("expected usage accounts must be nonempty names")
        with self._lock:
            self._expected.update(accounts)

    def request_research_handoff(self, duration_ms: int = EARLY_RESEARCH_HANDOFF_MS) -> None:
        """Wake research into its existing finalization pass, bounded monotonically."""
        if type(duration_ms) is not int or duration_ms <= 0:
            raise ValueError("early research handoff must have a positive duration")
        with self._lock:
            if self._handoff_deadline_ns is None:
                self._handoff_deadline_ns = time.monotonic_ns() + duration_ms * 1_000_000
                self._handoff_requested.set()

    def research_handoff_remaining_ms(self) -> int | None:
        with self._lock:
            cutoff = self._handoff_deadline_ns
        return None if cutoff is None else max(0, (cutoff - time.monotonic_ns() + 999_999) // 1_000_000)

    def wait_for_research_handoff(self, timeout_s: float) -> bool:
        return self._handoff_requested.wait(timeout_s)

    def observe(self, observation: UsageObservation | None) -> None:
        if observation is None:
            return
        with self._lock:
            previous = self._latest.get(observation.account)
            if previous is None or previous.observed_at_unix_ms <= observation.observed_at_unix_ms:
                self._latest[observation.account] = observation

    def due(self, account: str, interval_s: float) -> bool:
        """Claim the next read slot for ``account``; True at most once per interval."""

        now = time.monotonic()
        with self._lock:
            last = self._reads.get(account)
            if last is not None and now - last < interval_s:
                return False
            self._reads[account] = now
            return True

    def low(self) -> bool:
        """True once every observed account is exhausted or below the threshold.

        A pool of independently signed-in slots keeps researching while any
        slot still has usage; a single sign-in is the one-account case.
        """

        with self._lock:
            accounts = self._expected or set(self._latest)
            return bool(accounts) and accounts <= self._latest.keys() and all(
                self._latest[name].exhausted or self._latest[name].remaining_fraction < self.threshold
                for name in accounts
            )

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "threshold_remaining_fraction": self.threshold,
                "expected_accounts": sorted(self._expected),
                "accounts": [self._latest[key].to_dict() for key in sorted(self._latest)],
            }


class ClaudeUsageLineScanner:
    """Find ``rate_limit_event`` lines in a live stream-json byte stream."""

    _MAX_PENDING = 1024 * 1024

    def __init__(self, monitor: UsageMonitor, account: str) -> None:
        self._monitor = monitor
        self._account = account
        self._pending = bytearray()

    def feed(self, chunk: bytes) -> None:
        self._pending.extend(chunk)
        while True:
            end = self._pending.find(b"\n")
            if end < 0:
                if len(self._pending) > self._MAX_PENDING:
                    # An overlong line is never a rate-limit event; drop it.
                    self._pending.clear()
                return
            line = bytes(self._pending[:end])
            del self._pending[:end + 1]
            if b'"rate_limit_event"' not in line:
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            self._monitor.observe(claude_usage_observation(event, self._account))


__all__ = [
    "CODEX_APP_SERVER_HANDSHAKE_TIMEOUT_S",
    "CODEX_RATE_LIMIT_READ_INTERVAL_S",
    "CODEX_RATE_LIMIT_READ_TIMEOUT_S",
    "ClaudeUsageLineScanner",
    "USAGE_WRAPUP_REMAINING_FRACTION",
    "UsageMonitor",
    "UsageObservation",
    "claude_usage_observation",
    "codex_usage_observation",
    "read_codex_rate_limits",
]
