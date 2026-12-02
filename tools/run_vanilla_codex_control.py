#!/usr/bin/env python3
"""A clock/logger for one ordinary Codex conversation. No research orchestration.

Runs stock codex exec/resume. Never imports ProofGraph, invents a research task,
parses mathematical claims, creates nodes, or assembles a synthetic agent context.
The only follow-ups are fixed continue/write-up messages in the same native thread.
"""
import argparse
from contextlib import contextmanager
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import time


DISABLED_HOSTED_FEATURES = (
    "apps", "auth_elicitation", "browser_use", "browser_use_external",
    "browser_use_full_cdp_access", "computer_use", "goals", "hooks",
    "image_generation", "in_app_browser", "in_app_chat", "in_app_dictation",
    "in_app_updates", "memories", "mentions_v2", "multi_agent", "multi_agent_v2",
    "plugin_sharing", "plugins", "remote_plugin", "skill_mcp_dependency_install",
    "skill_search", "tool_call_mcp_elicitation", "tool_suggest", "view_image",
    "workspace_dependencies",
)
STATE_MOUNT = "/proofgraph-state"
LOG_MOUNT = "/control-logs"
RUNTIME_MOUNT = "/proofgraph-runtime"
SHARED_MOUNT = "/shared"
SANDBOX_EXECUTABLE = RUNTIME_MOUNT + "/codex-linux-sandbox"
EVENT_READ_BYTES = 64 * 1024
MAX_EVENT_BYTES = 8 * 1024 * 1024


def overlaps(first, second):
    return first == second or first in second.parents or second in first.parents


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class ClosedAccess:
    """Linux filesystem namespace plus Codex's command-network sandbox.

    The stock client retains model transport. Its commands see only the working
    directory and declared mathematical runtimes, without credentials or network.
    Native conversation state persists outside the researcher workspace.
    """

    def __init__(self, root, executable, codex_home, bubblewrap, read_only_paths,
                 command_search_paths, *, shared_workspace=None, resume=False):
        if sys.platform != "linux":
            raise ValueError("closed control access requires Linux and Bubblewrap")
        self.root = root.resolve()
        self.executable = Path(executable).resolve(strict=True)
        self.bubblewrap = Path(bubblewrap).resolve(strict=True)
        self.auth = (codex_home / "auth.json").absolute()
        for executable_path in (self.executable, self.bubblewrap):
            if not executable_path.is_file() or not os.access(executable_path, os.X_OK):
                raise ValueError("closed access requires executable Codex and Bubblewrap files")
        with self.executable.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError("--codex must name the native Linux binary, not a wrapper")
        self.code_mode_host = self.executable.with_name("codex-code-mode-host")
        if (self.code_mode_host.is_symlink() or not self.code_mode_host.is_file()
                or not os.access(self.code_mode_host, os.X_OK)):
            raise ValueError("closed access requires the adjacent codex-code-mode-host executable")
        if self.auth.is_symlink() or not self.auth.is_file():
            raise ValueError("--codex-home must contain a regular, non-symlink auth.json")
        self.read_only_paths = tuple(sorted(set(path.absolute() for path in read_only_paths)))
        if not self.read_only_paths:
            raise ValueError("closed access requires explicit --read-only-path runtimes")
        self.shared_workspace = None
        if shared_workspace is not None:
            shared_workspace = Path(shared_workspace).absolute()
            expected = self.root.parent.parent / "workspace"
            if (self.root.parent.name != "workers" or shared_workspace != expected
                    or shared_workspace.is_symlink() or not shared_workspace.is_dir()
                    or shared_workspace.resolve(strict=True) != expected):
                raise ValueError("closed shared access requires the team's dedicated sibling notebook")
            self.shared_workspace = shared_workspace
        private = (self.root, codex_home.resolve(strict=True), self.executable, self.code_mode_host,
                   Path("/proc"), Path("/dev"), Path("/tmp"), Path("/workspace"),
                   Path(STATE_MOUNT), Path(LOG_MOUNT), Path(RUNTIME_MOUNT), Path(SHARED_MOUNT))
        if self.shared_workspace is not None:
            if any(overlaps(self.shared_workspace, denied) for denied in private):
                raise ValueError("shared notebook overlaps private or reserved storage")
            private += (self.shared_workspace, self.root.parent)
        for path in self.read_only_paths:
            if any(overlaps(path, denied) for denied in private):
                raise ValueError(f"read-only path overlaps private or reserved storage: {path}")
            resolved = path.resolve(strict=True)
            if not (resolved.is_file() or resolved.is_dir()):
                raise ValueError("read-only paths must be regular files or directories")
            if any(overlaps(candidate, denied) for candidate in (path, resolved) for denied in private):
                raise ValueError(f"read-only path overlaps private or reserved storage: {path}")
        for index, path in enumerate(self.read_only_paths):
            if any(overlaps(path, other) for other in self.read_only_paths[index + 1:]):
                raise ValueError("read-only paths must not overlap")
        self.command_search_paths = tuple(path.absolute() for path in command_search_paths)
        if not self.command_search_paths or any(
            not path.is_dir() or not any(
                path == root or root in path.parents for root in self.read_only_paths)
            for path in self.command_search_paths
        ):
            raise ValueError("command search paths must be directories inside declared runtimes")
        self.state_directory = self.root / "codex-state"
        self.profile_path = self.root / "closed-access.json"
        self.resume = resume
        self._auth_lock = None
        self._source_auth_digest = None
        if self.state_directory.exists() and not resume:
            raise ValueError("closed access requires fresh native conversation state")

    def prepare(self):
        self._auth_lock = (self.auth.parent / '.closed-control.lock').open('a+b')
        try:
            fcntl.flock(self._auth_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._auth_lock.close()
            self._auth_lock = None
            raise ValueError('this Codex login is already leased by a closed control') from None
        try:
            self._source_auth_digest = file_sha256(self.auth)
            profile = {"access": self.receipt(), "source_auth_path": str(self.auth)}
            if self.state_directory.exists():
                if not self.resume or self.state_directory.is_symlink():
                    raise ValueError("cannot resume an unsafe closed native-state directory")
                saved = json.loads(self.profile_path.read_text())
                if any(saved.get(key) != value for key, value in profile.items()):
                    raise ValueError("closed access configuration/runtime differs from the original run")
                current = self.state_directory / "auth.json"
                if current.is_symlink() or not current.is_file():
                    raise ValueError("closed native state has no regular authentication file")
                if self._source_auth_digest not in (saved["source_auth_sha256"], file_sha256(current)):
                    raise ValueError("authentication source changed outside its exclusive closed lease")
            else:
                self.state_directory.mkdir(mode=0o700)
                # Copy only authentication, never the operator's config, MCPs or skills.
                with self.auth.open("rb") as source, (self.state_directory / "auth.json").open("xb") as target:
                    os.fchmod(target.fileno(), 0o600)
                    shutil.copyfileobj(source, target)
                (self.state_directory / "home").mkdir(mode=0o700)
            profile["source_auth_sha256"] = self._source_auth_digest
            atomic_json(self.profile_path, profile)
            self.profile_path.chmod(0o600)
        except BaseException:
            self._auth_lock.close()
            self._auth_lock = None
            raise
        for name in ("home", "tmp"):
            (self.root / "workspace" / name).mkdir(mode=0o700, exist_ok=True)

    def close(self):
        """Return a rotated exclusive grant without exposing it to evidence."""
        if self._auth_lock is None:
            return
        try:
            current = self.state_directory / 'auth.json'
            if current.is_file() and not current.is_symlink():
                if file_sha256(self.auth) != self._source_auth_digest:
                    raise RuntimeError('source authentication changed during exclusive lease; retain private state')
                temporary = self.auth.with_name(f'.closed-control-auth.{os.getpid()}.{time.time_ns()}.tmp')
                with temporary.open('xb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(current.read_bytes())
                os.replace(temporary, self.auth)
        finally:
            self._auth_lock.close()
            self._auth_lock = None

    def configuration(self):
        filesystem = {":minimal": "read", "/proc": "deny", STATE_MOUNT: "deny",
                      LOG_MOUNT: "deny", RUNTIME_MOUNT: "deny", "/workspace": "write"}
        # Native bootstrap re-executes the client inside its command sandbox.
        # Relocated /opt clients are outside :minimal; expose only exact files.
        filesystem.update({str(self.executable): "read", SANDBOX_EXECUTABLE: "read"})
        filesystem.update({str(path): "read" for path in self.read_only_paths})
        if self.shared_workspace is not None:
            filesystem[SHARED_MOUNT] = "write"
        policy = "{" + ",".join(f"{json.dumps(key)}={json.dumps(value)}"
                                  for key, value in filesystem.items()) + "}"
        return {
            "approval_policy": '"never"', "default_permissions": '"closed_research"',
            "permissions.closed_research.filesystem": policy,
            "permissions.closed_research.network.enabled": "false",
            "agents.enabled": "false", "orchestrator.mcp.enabled": "false",
            "orchestrator.skills.enabled": "false", "skills.bundled.enabled": "false",
            "skills.include_instructions": "false", "web_search": '"disabled"',
            "shell_environment_policy.inherit": '"none"',
            "shell_environment_policy.set.PATH": json.dumps(":".join((RUNTIME_MOUNT, *map(str, self.command_search_paths)))),
            "shell_environment_policy.set.HOME": '"/workspace/home"',
            "shell_environment_policy.set.TMPDIR": '"/workspace/tmp"',
            **{f"shell_environment_policy.set.{name}": '"2"'
               for name in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS")},
            **{f"features.{name}": "false" for name in DISABLED_HOSTED_FEATURES},
        }

    def wrap(self, command):
        paths = (*self.read_only_paths, self.executable, self.code_mode_host, Path(SANDBOX_EXECUTABLE),
                 Path(STATE_MOUNT), Path(LOG_MOUNT), Path("/workspace"))
        directories = {parent for path in paths for parent in path.parents if parent != Path("/")}
        argv = [str(self.bubblewrap), "--unshare-all", "--share-net", "--die-with-parent",
                "--new-session", "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
        for directory in sorted(directories, key=lambda path: (len(path.parts), str(path))):
            if directory not in (Path("/proc"), Path("/dev"), Path("/tmp")):
                argv += ["--dir", str(directory)]
        for path in self.read_only_paths:
            argv += ["--ro-bind", str(path), str(path)]
        argv += ["--ro-bind", str(self.executable), str(self.executable),
                 "--ro-bind", str(self.code_mode_host), str(self.code_mode_host),
                 "--ro-bind", str(self.executable), SANDBOX_EXECUTABLE,
                 "--bind", str(self.state_directory), STATE_MOUNT,
                 "--bind", str(self.root / "logs"), LOG_MOUNT,
                 "--bind", str(self.root / "workspace"), "/workspace"]
        if self.shared_workspace is not None:
            argv += ["--bind", str(self.shared_workspace), SHARED_MOUNT]
        for key, value in {"CODEX_HOME": STATE_MOUNT, "HOME": STATE_MOUNT + "/home",
                           "PATH": ":".join((RUNTIME_MOUNT, *map(str, self.command_search_paths))),
                           "TMPDIR": "/tmp", "LANG": "C.UTF-8",
                           "OMP_NUM_THREADS": "2", "OPENBLAS_NUM_THREADS": "2", "MKL_NUM_THREADS": "2"}.items():
            argv += ["--setenv", key, value]
        return argv + ["--chdir", "/workspace", "--", *command]

    def receipt(self):
        return {"filesystem_isolation": "bubblewrap", "command_network": "disabled",
                "hosted_search": "disabled", "model_transport": "enabled",
                "codex_sha256": file_sha256(self.executable),
                "code_mode_host_sha256": file_sha256(self.code_mode_host),
                "bubblewrap_sha256": file_sha256(self.bubblewrap),
                "read_only_paths": list(map(str, self.read_only_paths)),
                "command_search_paths": list(map(str, self.command_search_paths)),
                "shared_workspace": str(self.shared_workspace) if self.shared_workspace else None,
                "shared_mount": SHARED_MOUNT if self.shared_workspace else None,
                "native_sandbox_alias": SANDBOX_EXECUTABLE,
                "proc_metadata": "sandbox-local metadata may remain readable; qualify private state/log root aliases",
                "linux_live_qualification": "required"}


def validate_duration(hours, writeup_minutes):
    if not (math.isfinite(hours) and math.isfinite(writeup_minutes)
            and 0 < writeup_minutes * 60 < hours * 3600):
        raise ValueError("write-up must be positive and inside a finite total deadline")


def prepare_problem(root, problem, research_network="open"):
    """Copy the common input and add only the standalone control's fixed brief.

    Preparation calls no model and starts no clock. Refuse an existing root so
    a fresh benchmark cannot overwrite results or reset an old allowance.
    """
    if research_network not in ("open", "disabled"):
        raise ValueError("unsupported research network profile")
    payload = problem.read_bytes()
    problem_text = payload.decode("utf-8")
    if not problem_text.strip():
        raise ValueError("problem must be nonempty UTF-8 text")
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    (root / "problem.txt").write_bytes(payload)
    prompt = (
        "You are one mathematical researcher working on the problem below. "
        "Choose your own approaches and use the available shell, computation, "
        + ("proof tools and internet. " if research_network == "open" else
           "proof tools and the supplied local background. Research internet access is disabled. ") +
        "Work in this conversation and workspace; "
        "do not delegate to other AI researchers or use ProofGraph orchestration.\n"
        "Start: {{START_UTC}}. Final deadline: {{DEADLINE_UTC}}. "
        "Reserve the period from {{WRITEUP_UTC}} for checking and writing up.\n"
        "Preserve useful proofs, counterexamples, programs and evidence as you work. "
        "Before the deadline write final-report.md with your strongest results, "
        "exact hypotheses, complete arguments, prior work, reproduction commands "
        "and unresolved gaps. Distinguish finite evidence from universal proofs "
        "and known results from possible new contributions.\n\n"
        "COMMON PROBLEM INPUT\n\n" + problem_text
    )
    (root / "research-prompt.txt").write_text(prompt, encoding="utf-8")
    receipt = {
        "kind": "standalone_codex_control_preparation",
        "problem_sha256": hashlib.sha256(payload).hexdigest(),
        "prompt_template_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
        "model_calls": 0,
        "clock_started": False,
        "research_network": research_network,
    }
    atomic_json(root / "preparation.json", receipt)
    return receipt


def utc(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat(timespec="seconds")


def atomic_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def stop_group(process):
    for sig, seconds in ((signal.SIGINT, 15), (signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        try:
            process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            continue
        # Descendants may have survived the CLI's exit. Terminate this invocation's
        # own process group; no shared services or other experiments are targeted.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        break


def cgroup_sample():
    try:
        group = next(line.split(":", 2)[2] for line in Path("/proc/self/cgroup").read_text().splitlines()
                     if line.startswith("0::"))
        base = Path("/sys/fs/cgroup") / group.lstrip("/")
        row = {"utc": utc(time.time())}
        for filename in ("cpu.stat", "memory.current", "memory.peak", "memory.events", "pids.current"):
            if (base / filename).exists():
                row[filename] = (base / filename).read_text().strip()
        return row
    except (OSError, StopIteration):
        return {"utc": utc(time.time()), "unavailable": True}


@contextmanager
def run_lock(root):
    """Only one supervisor may own this clock and its native conversations."""
    with (root / ".supervisor.lock").open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another supervisor already owns this run") from None
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def resume_state(state):
    """Record an interruption without erasing its history or moving the clock."""
    state.setdefault("supervisor_restarts", []).append({
        "resumed_utc": utc(time.time()), "previous_status": state["status"],
        "previous_updated_utc": state.get("updated_utc"),
        "operator_signal": state.pop("operator_signal", None),
    })
    state["status"] = "running"
    state.pop("finished_utc", None)


class EventLines:
    """Frame live and retained JSONL with a bound on one parsed event."""

    def __init__(self, consume):
        self.consume = consume
        self.pending = bytearray()
        self.oversized = False

    def _append(self, fragment):
        if self.oversized:
            return
        if len(self.pending) + len(fragment) > MAX_EVENT_BYTES:
            self.pending.clear()
            self.oversized = True
        else:
            self.pending.extend(fragment)

    def _emit(self):
        # The empty buffer counts an oversized event as unparsed. The complete
        # bytes still belong to the raw log.
        self.consume(self.pending)
        self.pending.clear()
        self.oversized = False

    def feed(self, chunk):
        fragments = chunk.split(b"\n")
        for line in fragments[:-1]:
            self._append(line)
            self._emit()
        self._append(fragments[-1])

    def finish(self):
        if self.pending or self.oversized:
            self._emit()


class Run:
    def __init__(self, root, hours, writeup_minutes, executable, model,
                 research_network="open", closed_access=None, *, resume=False,
                 fixed_clock=None):
        validate_duration(hours, writeup_minutes)
        self.root = root.resolve()
        self.workspace = self.root / "workspace"
        self.logs = self.root / "logs"
        self.executable = executable
        self.model = model
        if research_network not in ("open", "disabled") or ((research_network == "disabled") != (closed_access is not None)):
            raise ValueError("disabled research access requires an explicit closed sandbox")
        if closed_access and (closed_access.root != self.root or
                              closed_access.executable != Path(executable).resolve(strict=True)):
            raise ValueError("closed sandbox must match the run root and Codex executable")
        if closed_access:
            self.executable = str(closed_access.executable)
        self.closed_access = closed_access
        preparation = self.root / "preparation.json"
        if preparation.is_file():
            prepared = json.loads(preparation.read_text())
            if prepared.get("research_network", "open") != research_network:
                raise ValueError("research network differs from the prepared problem profile")
            if (closed_access or resume) and any(
                file_sha256(self.root / name) != prepared[key]
                for name, key in (("problem.txt", "problem_sha256"),
                                  ("research-prompt.txt", "prompt_template_sha256"))
            ):
                raise ValueError("prepared problem or prompt was changed")
        elif closed_access:
            raise ValueError("closed control requires a prepared problem and preparation.json")
        if closed_access and any(path.is_symlink() for path in (self.logs, self.workspace)):
            raise ValueError("closed control logs and workspace must not be symlinks")
        self.logs.mkdir(exist_ok=True)
        self.workspace.mkdir(exist_ok=True)
        self.duration = hours * 3600
        self.writeup_seconds = writeup_minutes * 60
        status_path = self.logs / "status.json"
        if status_path.exists() and not resume:
            raise RuntimeError("This run already started; do not silently reset its clock")
        configuration = {
            "hours": hours, "writeup_minutes": writeup_minutes, "model": model,
            "research_network": research_network, "reasoning_effort": "xhigh",
            "executable": str(Path(self.executable).resolve()),
            "codex_home": os.environ.get("CODEX_HOME"),
            "input_hashes": {name: file_sha256(self.root / name)
                             for name in ("problem.txt", "research-prompt.txt")
                             if (self.root / name).is_file()},
        }
        access_receipt = None
        if closed_access:
            configuration["closed_access"] = closed_access.receipt()
        saved = json.loads(status_path.read_text()) if status_path.exists() else None
        if saved is not None and saved.get("resume_configuration") != configuration:
            raise ValueError("resume configuration/input differs from the original run")
        if closed_access:
            if closed_access.state_directory.exists() and saved is None:
                raise ValueError("cannot resume closed native state without its original clock")
            closed_access.prepare()
            access_receipt = closed_access.receipt()
        self.start = time.time()
        self.deadline = self.start + self.duration
        self.writeup = self.deadline - self.writeup_seconds
        if fixed_clock is not None:
            self.start, self.deadline, self.writeup = fixed_clock
        self.stop_requested = False
        self.last_flush = 0
        self.current = None
        self.state = {
            "kind": "standalone_codex_control", "status": "running", "phase": "research",
            "started_utc": utc(self.start), "writeup_utc": utc(self.writeup),
            "deadline_utc": utc(self.deadline), "model": self.model, "reasoning_effort": "xhigh",
            "thread_id": None, "invocations": [], "tool_events": 0, "web_search_events": 0,
            "usage_reports": [], "unparsed_event_lines": 0,
            "framework_imports": False, "native_conversation_resume": True,
            "research_network": research_network, "closed_access": access_receipt,
            "resume_configuration": configuration,
        }
        self.already_finished = False
        if saved is not None:
            self.start, self.deadline, self.writeup = (
                dt.datetime.fromisoformat(saved[key]).timestamp()
                for key in ("started_utc", "deadline_utc", "writeup_utc"))
            if fixed_clock is not None and any(
                utc(value) != saved[key] for value, key in zip(fixed_clock,
                    ("started_utc", "deadline_utc", "writeup_utc"))
            ):
                raise ValueError("resumed researcher must keep the original team clock")
            self.state = saved
            self.already_finished = saved["status"] in ("completed", "deadline_reached", "failed")
            if not self.already_finished:
                self.recover_events()
                if self.state["status"] != "failed":
                    resume_state(self.state)
        self.monotonic_deadline = time.monotonic() + max(0, self.deadline - time.time())
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        self.flush(True)

    def recover_events(self):
        """Replay durable JSONL, including events not flushed before SIGKILL."""
        for invocation in self.state["invocations"]:
            if "finished_utc" not in invocation and invocation.get("pid"):
                try:
                    os.kill(invocation["pid"], 0)
                except ProcessLookupError:
                    pass
                else:
                    raise ValueError("prior native process may still be alive; stop the entire service before resuming")
        self.state.update(tool_events=0, web_search_events=0, usage_reports=[], unparsed_event_lines=0)
        self._recovering_events = True
        try:
            for invocation in self.state["invocations"]:
                self.current = invocation
                path = self.logs / f'{invocation["number"]:04d}-{invocation["phase"]}.events.jsonl'
                if path.exists():
                    lines = EventLines(self.event)
                    with path.open("rb") as stream:
                        while chunk := stream.read(EVENT_READ_BYTES):
                            lines.feed(chunk)
                    lines.finish()
                if "finished_utc" not in invocation:
                    invocation.update(finished_utc=utc(time.time()), exit_code=None,
                                      interruption="supervisor_restart")
            if self.state["invocations"] and not self.state["thread_id"]:
                raise ValueError("cannot safely resume: no durable native conversation ID")
        finally:
            self._recovering_events = False
            self.current = None

    def request_stop(self, signum, frame):
        self.stop_requested = True
        self.state["operator_signal"] = signum

    def remaining(self):
        return min(self.deadline - time.time(), self.monotonic_deadline - time.monotonic())

    def flush(self, force=False):
        if force or time.monotonic() - self.last_flush >= 30:
            self.state["updated_utc"] = utc(time.time())
            self.state["remaining_seconds"] = max(0, round(self.remaining()))
            atomic_json(self.logs / "status.json", self.state)
            with (self.logs / "resources.jsonl").open("a") as stream:
                stream.write(json.dumps(cgroup_sample()) + "\n")
            self.last_flush = time.monotonic()

    def event(self, raw):
        try:
            obj = json.loads(raw)
        except (ValueError, RecursionError):
            self.state["unparsed_event_lines"] += 1
            return
        if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
            self.state["unparsed_event_lines"] += 1
            return
        kind = obj.get("type")
        if kind in ("item.started", "item.completed"):
            item = obj.get("item")
            if not isinstance(item, dict):
                self.state["unparsed_event_lines"] += 1
                return
            if self.closed_access and item.get("type") in ("web_search", "mcp_tool_call"):
                self.stop_requested = True
                self.state.update(status="failed", failure_reason="Forbidden hosted research tool appeared in a closed run")
        if kind == "thread.started":
            thread = obj.get("thread_id")
            if not isinstance(thread, str) or not thread:
                self.state["unparsed_event_lines"] += 1
                return
            if self.state["thread_id"] not in (None, thread):
                raise RuntimeError("Codex resumed a different conversation")
            self.state["thread_id"] = thread
        if kind == "turn.completed":
            self.current["turn_completed"] = True
            if isinstance(obj.get("usage"), dict):
                self.state["usage_reports"].append({"invocation": self.current["number"], **obj["usage"]})
        if kind in ("error", "turn.failed"):
            self.current["reported_error"] = str(obj)[:2000]
        if kind == "item.completed":
            if item.get("type") == "agent_message":
                self.state["latest_agent_message"] = str(item.get("text", ""))[-1600:]
            if item.get("type") in ("command_execution", "mcp_tool_call", "web_search", "file_change"):
                self.state["tool_events"] += 1
            if item.get("type") == "web_search":
                self.state["web_search_events"] += 1
        if not getattr(self, "_recovering_events", False):
            self.state["last_event_utc"] = utc(time.time())
        if kind in ("thread.started", "turn.completed") and not getattr(self, "_recovering_events", False):
            self.flush(True)

    def invoke(self, prompt, phase):
        number = len(self.state["invocations"]) + 1
        label = f"{number:04d}-{phase}"
        prompt_path = self.logs / f"{label}.prompt.txt"
        prompt_path.write_text(prompt)
        cmd = [self.executable, "exec"]
        if self.state["thread_id"]:
            cmd += ["resume", self.state["thread_id"]]
        cmd += ["--model", self.model, "--config", 'model_reasoning_effort="xhigh"',
                "--disable", "multi_agent"]
        if self.closed_access:
            cmd += ["--ignore-user-config", "--ignore-rules", "--strict-config"]
            for key, value in self.closed_access.configuration().items():
                cmd += ["--config", f"{key}={value}"]
            last_message = f"{LOG_MOUNT}/{label}.last-message.txt"
        else:
            cmd += ["--config", 'web_search="live"', "--dangerously-bypass-approvals-and-sandbox"]
            last_message = str(self.logs / f"{label}.last-message.txt")
        cmd += ["--skip-git-repo-check", "--json", "--output-last-message", last_message, "-"]
        if self.closed_access:
            cmd = self.closed_access.wrap(cmd)
        invocation = {"number": number, "phase": phase, "started_utc": utc(time.time()),
                      "argv": cmd, "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest()}
        self.state["invocations"].append(invocation)
        self.current = invocation
        self.state["phase"] = phase
        self.flush(True)
        interrupted = None
        with prompt_path.open("rb") as stdin, (self.logs / f"{label}.stderr.log").open("wb") as stderr, \
                (self.logs / f"{label}.events.jsonl").open("wb") as events:
            try:
                process = subprocess.Popen(cmd, cwd=self.workspace, stdin=stdin,
                                           stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
            except OSError as exc:
                invocation.update(finished_utc=utc(time.time()), exit_code=None,
                                  interruption=None, reported_error=f"Could not start Codex: {exc.strerror or exc}")
                self.flush(True)
                return invocation
            invocation["pid"] = process.pid
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            lines = EventLines(self.event)
            try:
                while True:
                    if self.stop_requested or self.remaining() <= 0 or (phase == "research" and time.time() >= self.writeup):
                        interrupted = ("operator_stop" if self.stop_requested else
                                       "deadline" if self.remaining() <= 0 else "writeup_reminder")
                        stop_group(process)
                        break
                    for key, _ in selector.select(timeout=1):
                        data = os.read(key.fileobj.fileno(), EVENT_READ_BYTES)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        events.write(data)
                        events.flush()
                        lines.feed(data)
                    self.flush()
                    if process.poll() is not None and not selector.get_map():
                        break
                # Drain event bytes after a controlled interruption as well.
                try:
                    os.set_blocking(process.stdout.fileno(), False)
                    tail = process.stdout.read()
                    if tail:
                        events.write(tail)
                        lines.feed(tail)
                except OSError:
                    pass
                lines.finish()
                process.wait(timeout=5)
            finally:
                selector.close()
                if process.poll() is None:
                    stop_group(process)
                process.stdout.close()
            invocation.update(finished_utc=utc(time.time()), exit_code=process.returncode,
                              interruption=interrupted)
        self.flush(True)
        return invocation

    def run(self):
        if self.already_finished:
            return int(self.state["status"] == "failed")
        template = (self.root / "research-prompt.txt").read_text()
        prompt = template.replace("{{START_UTC}}", utc(self.start)).replace("{{DEADLINE_UTC}}", utc(self.deadline)).replace("{{WRITEUP_UTC}}", utc(self.writeup))
        (self.workspace / "research-request.txt").write_text(prompt)
        if self.state["thread_id"]:
            prompt = (f"Resume the original research in this same conversation and workspace after a supervisor "
                      f"interruption. The original deadline remains {utc(self.deadline)}; write-up starts "
                      f"at {utc(self.writeup)}. Review your saved work and continue from it. "
                      "Do not delegate to other AI researchers.")
        errors = 0
        phase = "research"
        while self.remaining() > 0 and not self.stop_requested:
            if time.time() >= self.writeup:
                phase = "writeup"
                prompt = (f"There is at most {max(0, int(self.remaining()/60))} minutes left, until {utc(self.deadline)}. "
                          "Stop opening new research directions and write up your findings now. In this same conversation "
                          "and workspace, create a self-contained final-report.md explaining the strongest results, "
                          "full hypotheses and proofs, known literature, verification evidence, and unresolved gaps. "
                          "Organize and check the code and artifacts needed to reproduce your results. Do not overclaim "
                          "correctness, generality, or novelty. Finish before the deadline.")
            outcome = self.invoke(prompt, phase)
            if self.stop_requested or self.remaining() <= 0:
                break
            if outcome["interruption"] == "writeup_reminder":
                continue
            if outcome["exit_code"] == 0 and outcome.get("turn_completed"):
                errors = 0
                if phase == "writeup":
                    self.state["status"] = "completed"
                    break
                prompt = (f"Continue working on the original problem in this same conversation. Choose the next "
                          f"mathematical steps yourself, test your strongest claims, and preserve useful results. "
                          f"The deadline is {utc(self.deadline)}; reserve the period from {utc(self.writeup)} "
                          "for your final write-up. Do not delegate to other AI researchers.")
            else:
                errors += 1
                if errors >= 3 or not self.state["thread_id"]:
                    self.state["status"] = "failed"
                    self.state["failure_reason"] = "Codex invocation failed; no fresh-thread fallback or model/account substitution"
                    break
                prompt = (f"Continue the original research after the execution interruption. Keep the existing "
                          f"conversation and files. The final deadline is {utc(self.deadline)}.")
            # A small pause prevents a busy loop on immediate answers or transient errors.
            until = time.monotonic() + (30 * errors if errors else 5)
            while time.monotonic() < until and self.remaining() > 0 and not self.stop_requested:
                self.flush()
                time.sleep(1)
        if self.state["status"] == "running":
            self.state["status"] = "interrupted" if self.stop_requested else "deadline_reached"
        report = self.workspace / "final-report.md"
        self.state.update(finished_utc=utc(time.time()), final_report_present=report.is_file(),
                          final_report_bytes=report.stat().st_size if report.is_file() else 0,
                          mathematical_correctness_certified=False)
        self.flush(True)
        print(json.dumps({key: self.state[key] for key in ("status", "thread_id", "finished_utc", "final_report_present")}), flush=True)
        return 75 if self.state["status"] == "interrupted" else int(self.state["status"] == "failed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--problem", type=Path,
                        help="prepare a fresh root from this common UTF-8 problem file")
    parser.add_argument("--prepare-only", action="store_true",
                        help="with --problem, save the brief without starting a clock or calling Codex")
    parser.add_argument("--resume", action="store_true",
                        help="allow supervisor restart with the same native session and original deadline")
    parser.add_argument("--hours", type=float, required=True)
    parser.add_argument("--writeup-minutes", type=float, default=60)
    parser.add_argument("--codex", default=shutil.which("codex") or "codex")
    parser.add_argument("--model", required=True, help="Explicit pinned model; no fallback")
    parser.add_argument("--research-network", choices=("open", "disabled"), default="open")
    parser.add_argument("--codex-home", type=Path, help="closed mode: private file-backed credential source")
    parser.add_argument("--bubblewrap", type=Path, help="closed mode: native Bubblewrap executable")
    parser.add_argument("--read-only-path", type=Path, action="append", default=[],
                        help="closed mode: repeat for the common tools, libraries and frozen documentation")
    parser.add_argument("--command-search-path", type=Path, action="append", default=[],
                        help="closed mode: repeat for declared mathematical tool directories")
    args = parser.parse_args(argv)
    try:
        validate_duration(args.hours, args.writeup_minutes)
        if args.prepare_only and args.problem is None:
            parser.error("--prepare-only requires --problem")
        if args.problem is not None:
            receipt = prepare_problem(args.root, args.problem, args.research_network)
            if args.prepare_only:
                print(json.dumps(receipt))
                return 0
        if not (args.root / "research-prompt.txt").is_file():
            parser.error("supply --problem for a fresh run, or a prepared root with research-prompt.txt")
        closed_access = None
        if args.research_network == "disabled":
            if args.codex_home is None or args.bubblewrap is None:
                parser.error("--research-network disabled requires --codex-home and --bubblewrap")
            closed_access = ClosedAccess(args.root, args.codex, args.codex_home, args.bubblewrap,
                                         args.read_only_path, args.command_search_path, resume=args.resume)
        elif args.codex_home or args.bubblewrap or args.read_only_path or args.command_search_path:
            parser.error("closed sandbox options require --research-network disabled")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    try:
        with run_lock(args.root):
            run = Run(args.root, args.hours, args.writeup_minutes, args.codex, args.model,
                      args.research_network, closed_access, resume=args.resume)
            return run.run()
    finally:
        if closed_access:
            closed_access.close()


if __name__ == "__main__":
    raise SystemExit(main())
