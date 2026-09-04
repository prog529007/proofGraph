"""Bounded process supervisor for the pinned eight-vCPU ProofGraph launch.

The target package injects six secret-free argv vectors: one coordinator, four
persistent worker agents, and the portfolio UI.  This module owns only their
same-host lifecycle.  It starts them in dependency order, applies the frozen
CPU affinities before ``exec``, checks the two fixed listeners, captures
owner-only logs and lifecycle evidence, and tears down whole process groups in
one deterministic order.

This is intentionally not a daemon manager.  There is no remote API, arbitrary
environment synthesis, restart policy, or background reconciliation loop.
Restart means an operator calls ``start`` again and receives the next retained
generation directory.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import time
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .single_vm_launch import (
    PINNED_COORDINATOR_HOST,
    PINNED_COORDINATOR_PORT,
    PINNED_REPOSITORY_ROOT,
    PINNED_UI_HOST,
    PINNED_UI_PORT,
    PINNED_WORKER_COUNT,
    PinnedSingleVMLaunchError,
    PreparedPinnedSingleVMLaunch,
    cpu_affinity_for_single_vm_role,
)


PINNED_PROCESS_PLAN_PROFILE: Final[str] = (
    "proofgraph.research/pinned-single-vm-process-plan/1"
)
PINNED_PROCESS_EVENT_PROFILE: Final[str] = (
    "proofgraph.research/pinned-single-vm-process-event/1"
)
PINNED_PROCESS_STARTUP_TIMEOUT_SECONDS: Final[float] = 30.0
PINNED_PROCESS_SHUTDOWN_GRACE_SECONDS: Final[float] = 10.0
PINNED_PROCESS_KILL_GRACE_SECONDS: Final[float] = 5.0
PINNED_PROCESS_POLL_SECONDS: Final[float] = 0.05
MAX_PINNED_PROCESS_ARGV_ITEMS: Final[int] = 256
MAX_PINNED_PROCESS_ARGUMENT_BYTES: Final[int] = 4096
MAX_PINNED_PROCESS_GENERATIONS: Final[int] = 9999

PINNED_PROCESS_ROLES: Final[tuple[str, ...]] = (
    "coordinator",
    "worker-000",
    "worker-001",
    "worker-002",
    "worker-003",
    "ui",
)
PINNED_PROCESS_STOP_ORDER: Final[tuple[str, ...]] = (
    "worker-000",
    "worker-001",
    "worker-002",
    "worker-003",
    "ui",
    "coordinator",
)
_GENERATION = re.compile(r"\Ageneration-([0-9]{4})\Z")


class PinnedSingleVMProcessError(PinnedSingleVMLaunchError):
    """The fixed local fleet could not start, remain healthy, or stop safely."""


def _fail(message: str) -> None:
    raise PinnedSingleVMProcessError(message)


def _argv(value: object, label: str) -> tuple[str, ...]:
    if (
        type(value) is not tuple
        or not 1 <= len(value) <= MAX_PINNED_PROCESS_ARGV_ITEMS
    ):
        _fail(f"{label} argv is empty or unbounded")
    result: list[str] = []
    for item in value:
        if (
            type(item) is not str
            or not item
            or "\x00" in item
            or len(item.encode("utf-8")) > MAX_PINNED_PROCESS_ARGUMENT_BYTES
        ):
            _fail(f"{label} argv contains an invalid argument")
        result.append(item)
    executable = Path(result[0])
    if not executable.is_absolute():
        _fail(f"{label} executable must be an absolute path")
    try:
        resolved = executable.resolve(strict=True)
    except OSError as exc:
        raise PinnedSingleVMProcessError(
            f"{label} executable is unavailable"
        ) from exc
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        _fail(f"{label} executable is not executable")
    return tuple(result)


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMProcessCommands:
    """Target-injected commands for exactly one pinned local fleet."""

    coordinator_argv: tuple[str, ...]
    worker_argvs: tuple[tuple[str, ...], ...]
    ui_argv: tuple[str, ...]

    def __post_init__(self) -> None:
        _argv(self.coordinator_argv, "coordinator")
        if type(self.worker_argvs) is not tuple or len(self.worker_argvs) != (
            PINNED_WORKER_COUNT
        ):
            _fail("worker commands do not cover the four pinned slots")
        for slot, command in enumerate(self.worker_argvs):
            _argv(command, f"worker-{slot:03d}")
        _argv(self.ui_argv, "UI")

    def for_role(self, role: str) -> tuple[str, ...]:
        if role == "coordinator":
            return self.coordinator_argv
        if role == "ui":
            return self.ui_argv
        if role.startswith("worker-") and role in PINNED_PROCESS_ROLES:
            return self.worker_argvs[int(role.removeprefix("worker-"))]
        _fail("process command role is outside the pinned fleet")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "authority_effect": "none",
            "commands": [
                {"argv": list(self.for_role(role)), "role": role}
                for role in PINNED_PROCESS_ROLES
            ],
            "profile": PINNED_PROCESS_PLAN_PROFILE,
            "working_directory": PINNED_REPOSITORY_ROOT.as_posix(),
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedSingleVMProcessRun:
    """Terminal retained evidence for one supervisor generation."""

    generation: int
    command_plan_digest: str
    exit_codes: tuple[tuple[str, int], ...]
    forced_roles: tuple[str, ...]
    coordinator_completed_before_teardown: bool
    generation_root: Path
    lifecycle_path: Path

    @property
    def coordinator_exit_code(self) -> int:
        return dict(self.exit_codes)["coordinator"]

    @property
    def completed_successfully(self) -> bool:
        return (
            self.coordinator_completed_before_teardown
            and self.coordinator_exit_code == 0
            and not self.forced_roles
        )


class PinnedSingleVMProcessSupervisor:
    """One foreground owner for a target-specific pinned process fleet."""

    def __init__(
        self,
        launch: PreparedPinnedSingleVMLaunch,
        commands: PinnedSingleVMProcessCommands,
    ) -> None:
        if type(launch) is not PreparedPinnedSingleVMLaunch:
            raise TypeError("process supervisor requires an exact prepared launch")
        if type(commands) is not PinnedSingleVMProcessCommands:
            raise TypeError("process supervisor requires exact pinned commands")
        launch.__post_init__()
        commands.__post_init__()
        command_payload = commands.to_bytes()
        for _principal, token in launch.runtime_secrets.worker_bearer_tokens:
            if token.encode("ascii") in command_payload:
                _fail("worker bearer secret must not appear in process argv")
        if launch.runtime_secrets.operator_bearer_token.encode("ascii") in command_payload:
            _fail("operator bearer secret must not appear in process argv")
        self.launch = launch
        self.commands = commands
        self._processes: dict[str, subprocess.Popen[bytes]] = {}
        self._generation = 0
        self._generation_root: Path | None = None
        self._lifecycle_path: Path | None = None
        self._sequence = 0
        self._forced_roles: list[str] = []
        self._recorded_exits: set[str] = set()
        self._coordinator_completed = False
        self._active = False

    @property
    def active(self) -> bool:
        return self._active

    @property
    def generation(self) -> int:
        return self._generation

    @property
    def generation_root(self) -> Path:
        if self._generation_root is None:
            _fail("process supervisor has no prepared generation")
        return self._generation_root

    @property
    def lifecycle_path(self) -> Path:
        if self._lifecycle_path is None:
            _fail("process supervisor has no lifecycle evidence")
        return self._lifecycle_path

    def process_ids(self) -> tuple[tuple[str, int], ...]:
        return tuple(
            (role, self._processes[role].pid)
            for role in PINNED_PROCESS_ROLES
            if role in self._processes
        )

    def start(self) -> "PinnedSingleVMProcessSupervisor":
        """Start coordinator, workers, and UI after exact readiness checks."""

        if self._active:
            _fail("process supervisor is already active")
        if self._processes:
            _fail("previous process generation was not completely reaped")
        if not _port_available(PINNED_COORDINATOR_HOST, PINNED_COORDINATOR_PORT):
            _fail("pinned coordinator port is occupied before launch")
        if not _port_available(PINNED_UI_HOST, PINNED_UI_PORT):
            _fail("pinned UI port is occupied before launch")
        self._prepare_generation()
        self._active = True
        try:
            self._spawn("coordinator")
            self._wait_for_listener(
                "coordinator",
                PINNED_COORDINATOR_HOST,
                PINNED_COORDINATOR_PORT,
            )
            for slot in range(PINNED_WORKER_COUNT):
                self._spawn(f"worker-{slot:03d}")
            self._spawn("ui")
            self._wait_for_listener("ui", PINNED_UI_HOST, PINNED_UI_PORT)
            for role, process in self._processes.items():
                if process.poll() is not None:
                    _fail(f"{role} exited during pinned fleet startup")
            self._event("fleet-ready", "coordinator")
            return self
        except BaseException:
            self._stop_processes()
            raise

    def restart(self) -> "PinnedSingleVMProcessSupervisor":
        """Start the next retained generation after a complete teardown."""

        if self._active or self._processes:
            _fail("process supervisor must be fully stopped before restart")
        return self.start()

    def wait_for_coordinator_exit(
        self,
        *,
        timeout_seconds: float,
        stop_requested: Callable[[], bool] | None = None,
    ) -> PinnedSingleVMProcessRun:
        """Monitor persistent workers/UI until the target coordinator exits."""

        if not self._active:
            _fail("process supervisor is not active")
        if (
            type(timeout_seconds) not in (int, float)
            or not 0 < float(timeout_seconds) <= 30 * 24 * 60 * 60
        ):
            _fail("coordinator wait timeout is outside its bound")
        if stop_requested is not None and not callable(stop_requested):
            _fail("coordinator stop predicate is not callable")
        deadline = time.monotonic() + float(timeout_seconds)
        while True:
            if stop_requested is not None and stop_requested():
                return self.stop()
            coordinator_code = self._processes["coordinator"].poll()
            if coordinator_code is not None:
                self._coordinator_completed = True
                self._record_exit("coordinator", coordinator_code)
                return self.stop()
            for role in PINNED_PROCESS_ROLES[1:]:
                process = self._processes[role]
                code = process.poll()
                if code is not None:
                    self._record_exit(role, code)
                    self._stop_processes()
                    raise PinnedSingleVMProcessError(
                        f"{role} exited before the coordinator"
                    )
            if time.monotonic() >= deadline:
                self._stop_processes()
                raise PinnedSingleVMProcessError(
                    "coordinator exceeded its pinned process wait timeout"
                )
            time.sleep(PINNED_PROCESS_POLL_SECONDS)

    def stop(self) -> PinnedSingleVMProcessRun:
        """Terminate and reap the current fleet in one fixed role order."""

        if not self._active and not self._processes:
            _fail("process supervisor has no active or completed generation")
        return self._stop_processes()

    def _prepare_generation(self) -> None:
        process_root = self.launch.paths.ui_root / "processes"
        _owner_directory(process_root, create_if_missing=True)
        observed: list[int] = []
        try:
            children = tuple(process_root.iterdir())
        except OSError as exc:
            raise PinnedSingleVMProcessError(
                "cannot inspect process generation root"
            ) from exc
        for child in children:
            matching = _GENERATION.fullmatch(child.name)
            if matching is None or child.is_symlink() or not child.is_dir():
                _fail("process generation root contains an unexpected entry")
            observed.append(int(matching.group(1)))
        expected = list(range(1, len(observed) + 1))
        if sorted(observed) != expected:
            _fail("process generation history is not contiguous")
        generation = len(observed) + 1
        if generation > MAX_PINNED_PROCESS_GENERATIONS:
            _fail("process generation limit is exhausted")
        generation_root = process_root / f"generation-{generation:04d}"
        _owner_directory(generation_root, create_if_missing=False)
        lifecycle = generation_root / "lifecycle.jsonl"
        _write_new_owner_file(lifecycle, b"", allow_empty=True)
        command_plan = self.commands.to_bytes()
        _write_new_owner_file(generation_root / "command-plan.json", command_plan)
        self._generation = generation
        self._generation_root = generation_root
        self._lifecycle_path = lifecycle
        self._sequence = 0
        self._forced_roles = []
        self._recorded_exits = set()
        self._coordinator_completed = False
        self._event("generation-prepared", "coordinator")

    def _spawn(self, role: str) -> None:
        argv = self.commands.for_role(role)
        log_path = self.generation_root / f"{role}.log"
        descriptor = _new_owner_descriptor(log_path)

        def set_child_affinity() -> None:
            os.sched_setaffinity(0, set(cpu_affinity_for_single_vm_role(role)))

        try:
            with os.fdopen(descriptor, "wb", buffering=0) as log:
                process = subprocess.Popen(
                    argv,
                    cwd=PINNED_REPOSITORY_ROOT,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    close_fds=True,
                    start_new_session=True,
                    preexec_fn=set_child_affinity,
                )
        except BaseException as exc:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise PinnedSingleVMProcessError(f"cannot spawn {role}") from exc
        self._processes[role] = process
        self._event("spawned", role, pid=process.pid)

    def _wait_for_listener(self, role: str, host: str, port: int) -> None:
        deadline = time.monotonic() + PINNED_PROCESS_STARTUP_TIMEOUT_SECONDS
        process = self._processes[role]
        while time.monotonic() < deadline:
            code = process.poll()
            if code is not None:
                self._record_exit(role, code)
                _fail(f"{role} exited before opening its pinned listener")
            if not _port_available(host, port):
                self._event("listener-ready", role, pid=process.pid)
                return
            time.sleep(PINNED_PROCESS_POLL_SECONDS)
        _fail(f"{role} did not open its pinned listener")

    def _stop_processes(self) -> PinnedSingleVMProcessRun:
        coordinator = self._processes.get("coordinator")
        if coordinator is not None:
            coordinator_code = coordinator.poll()
            if coordinator_code is not None:
                self._coordinator_completed = True
                self._record_exit("coordinator", coordinator_code)
        for role in PINNED_PROCESS_STOP_ORDER:
            process = self._processes.get(role)
            if process is not None and process.poll() is None:
                self._signal_group(role, process, signal.SIGTERM, "terminate-sent")
        deadline = time.monotonic() + PINNED_PROCESS_SHUTDOWN_GRACE_SECONDS
        while time.monotonic() < deadline and any(
            process.poll() is None for process in self._processes.values()
        ):
            time.sleep(PINNED_PROCESS_POLL_SECONDS)
        for role in PINNED_PROCESS_STOP_ORDER:
            process = self._processes.get(role)
            if process is not None and process.poll() is None:
                self._forced_roles.append(role)
                self._signal_group(role, process, signal.SIGKILL, "kill-sent")
        kill_deadline = time.monotonic() + PINNED_PROCESS_KILL_GRACE_SECONDS
        for role in PINNED_PROCESS_ROLES:
            process = self._processes.get(role)
            if process is None:
                continue
            remaining = max(0.0, kill_deadline - time.monotonic())
            try:
                code = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired as exc:
                self._active = False
                raise PinnedSingleVMProcessError(
                    f"{role} could not be reaped after SIGKILL"
                ) from exc
            self._record_exit(role, code)
        exit_codes = tuple(
            (role, self._processes[role].returncode)
            for role in PINNED_PROCESS_ROLES
            if role in self._processes
        )
        if len(exit_codes) != len(self._processes):
            _fail("process exit inventory is incomplete")
        self._event("fleet-stopped", "coordinator")
        result = PinnedSingleVMProcessRun(
            generation=self._generation,
            command_plan_digest=self.commands.payload_digest,
            exit_codes=exit_codes,  # type: ignore[arg-type]
            forced_roles=tuple(self._forced_roles),
            coordinator_completed_before_teardown=(
                self._coordinator_completed
            ),
            generation_root=self.generation_root,
            lifecycle_path=self.lifecycle_path,
        )
        self._active = False
        self._processes = {}
        return result

    def _signal_group(
        self,
        role: str,
        process: subprocess.Popen[bytes],
        selected_signal: signal.Signals,
        event: str,
    ) -> None:
        try:
            process_group = os.getpgid(process.pid)
            if process_group != process.pid:
                _fail(f"{role} no longer owns its expected process group")
            os.killpg(process_group, selected_signal)
        except ProcessLookupError:
            return
        except OSError as exc:
            raise PinnedSingleVMProcessError(f"cannot signal {role}") from exc
        self._event(event, role, pid=process.pid)

    def _record_exit(self, role: str, exit_code: int) -> None:
        if role in self._recorded_exits:
            return
        self._recorded_exits.add(role)
        self._event("exited", role, exit_code=exit_code)

    def _event(
        self,
        event: str,
        role: str,
        *,
        pid: int | None = None,
        exit_code: int | None = None,
    ) -> None:
        if role not in PINNED_PROCESS_ROLES:
            _fail("process lifecycle event has an invalid role")
        self._sequence += 1
        payload = canonical_json_bytes(
            {
                "authority_effect": "none",
                "event": event,
                "exit_code": exit_code,
                "generation": self._generation,
                "pid": pid,
                "profile": PINNED_PROCESS_EVENT_PROFILE,
                "role": role,
                "sequence": self._sequence,
            }
        ) + b"\n"
        _append_owner_file(self.lifecycle_path, payload)


def _port_available(host: str, port: int) -> bool:
    candidate = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        candidate.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
        candidate.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        candidate.close()


def _owner_directory(path: Path, *, create_if_missing: bool) -> None:
    try:
        if create_if_missing:
            path.mkdir(mode=0o700, exist_ok=True)
        else:
            path.mkdir(mode=0o700)
        metadata = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise PinnedSingleVMProcessError(
            "cannot create or inspect process evidence directory"
        ) from exc
    if (
        path.is_symlink()
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
        or path.resolve(strict=True) != path
    ):
        _fail("process evidence directory is not canonical and owner-only")


def _new_owner_descriptor(path: Path) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
        os.fchmod(descriptor, 0o600)
        return descriptor
    except OSError as exc:
        raise PinnedSingleVMProcessError("cannot create owner-only process file") from exc


def _write_new_owner_file(path: Path, payload: bytes, *, allow_empty: bool = False) -> None:
    if type(payload) is not bytes or (not payload and not allow_empty):
        _fail("process evidence payload is empty")
    descriptor = _new_owner_descriptor(path)
    try:
        remaining = memoryview(payload)
        while remaining:
            count = os.write(descriptor, remaining)
            if count <= 0:
                raise OSError("short process evidence write")
            remaining = remaining[count:]
        os.fsync(descriptor)
    except OSError as exc:
        raise PinnedSingleVMProcessError("cannot write process evidence") from exc
    finally:
        os.close(descriptor)


def _append_owner_file(path: Path, payload: bytes) -> None:
    if type(payload) is not bytes or not payload:
        _fail("process lifecycle event payload is empty")
    descriptor = -1
    try:
        metadata = path.stat(follow_symlinks=False)
        if (
            path.is_symlink()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            _fail("process lifecycle file is not owner-only")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if opened.st_dev != metadata.st_dev or opened.st_ino != metadata.st_ino:
            _fail("process lifecycle file changed while opening")
        remaining = memoryview(payload)
        while remaining:
            count = os.write(descriptor, remaining)
            if count <= 0:
                raise OSError("short lifecycle append")
            remaining = remaining[count:]
        os.fsync(descriptor)
    except PinnedSingleVMProcessError:
        raise
    except OSError as exc:
        raise PinnedSingleVMProcessError("cannot append process lifecycle event") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def read_pinned_process_events(path: str | Path) -> tuple[dict[str, object], ...]:
    """Read retained canonical JSONL evidence for tests and operator reports."""

    configured = Path(path)
    try:
        payload = configured.read_bytes()
    except OSError as exc:
        raise PinnedSingleVMProcessError("cannot read process lifecycle evidence") from exc
    events: list[dict[str, object]] = []
    for sequence, line in enumerate(payload.splitlines(), start=1):
        try:
            value = json.loads(line.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise PinnedSingleVMProcessError(
                "process lifecycle evidence is not JSONL"
            ) from exc
        if type(value) is not dict or canonical_json_bytes(value) != line:
            _fail("process lifecycle evidence is not canonical")
        if value.get("sequence") != sequence:
            _fail("process lifecycle sequence is not contiguous")
        events.append(value)
    return tuple(events)


__all__ = [
    "MAX_PINNED_PROCESS_ARGUMENT_BYTES",
    "MAX_PINNED_PROCESS_ARGV_ITEMS",
    "PINNED_PROCESS_PLAN_PROFILE",
    "PINNED_PROCESS_ROLES",
    "PINNED_PROCESS_STARTUP_TIMEOUT_SECONDS",
    "PINNED_PROCESS_STOP_ORDER",
    "PinnedSingleVMProcessCommands",
    "PinnedSingleVMProcessError",
    "PinnedSingleVMProcessRun",
    "PinnedSingleVMProcessSupervisor",
    "read_pinned_process_events",
]
