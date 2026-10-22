#!/usr/bin/env python3
"""A clock/logger for one ordinary Codex conversation. No research orchestration.

Runs stock codex exec/resume. Never imports ProofGraph, invents a research task,
parses mathematical claims, creates nodes, or assembles a synthetic agent context.
The only follow-ups are fixed continue/write-up messages in the same native thread.
"""
import argparse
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
import weakref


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
SANDBOX_EXECUTABLE = RUNTIME_MOUNT + "/codex-linux-sandbox"


def overlaps(first, second):
    return first == second or first in second.parents or second in first.parents


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class ClosedAccess:
    """Linux filesystem namespace plus Codex's command-network sandbox.

    The stock client retains model transport. Its commands see only the working
    directory and declared mathematical runtimes, without credentials or network.
    Native conversation state persists outside the researcher workspace.
    """

    def __init__(self, root, executable, codex_home, bubblewrap, read_only_paths,
                 command_search_paths):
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
        private = (self.root, codex_home.resolve(strict=True), self.executable, self.code_mode_host,
                   Path("/proc"), Path("/dev"), Path("/tmp"), Path("/workspace"),
                   Path(STATE_MOUNT), Path(LOG_MOUNT), Path(RUNTIME_MOUNT))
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
        self._auth_lock = None
        self._source_auth_digest = None
        if self.state_directory.exists():
            raise ValueError("closed access requires fresh native conversation state")

    def prepare(self):
        self._auth_lock = (self.auth.parent / '.closed-control.lock').open('a+b')
        try:
            fcntl.flock(self._auth_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._auth_lock.close()
            self._auth_lock = None
            raise ValueError('this Codex login is already leased by a closed control') from None
        self._source_auth_digest = file_sha256(self.auth)
        self.state_directory.mkdir(mode=0o700)
        # Copy only authentication, never the operator's config, MCPs or skills.
        with self.auth.open("rb") as source, (self.state_directory / "auth.json").open("xb") as target:
            os.fchmod(target.fileno(), 0o600)
            shutil.copyfileobj(source, target)
        (self.state_directory / "home").mkdir(mode=0o700)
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
                temporary = self.auth.with_name('.closed-control-auth.tmp')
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
        filesystem.update({str(path): "read" for path in self.read_only_paths})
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
            "shell_environment_policy.set.PATH": json.dumps(":".join(map(str, self.command_search_paths))),
            "shell_environment_policy.set.HOME": '"/workspace/home"',
            "shell_environment_policy.set.TMPDIR": '"/workspace/tmp"',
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
        for key, value in {"CODEX_HOME": STATE_MOUNT, "HOME": STATE_MOUNT + "/home",
                           "PATH": ":".join(map(str, self.command_search_paths)),
                           "TMPDIR": "/tmp", "LANG": "C.UTF-8"}.items():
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


class Run:
    def __init__(self, root, hours, writeup_minutes, executable, model,
                 research_network="open", closed_access=None, *, resume=False, continue_from=None):
        validate_duration(hours, writeup_minutes)
        self.root = root.resolve()
        self.workspace = self.root / "workspace"
        self.logs = self.root / "logs"
        self.executable = executable
        self.model = model
        if continue_from is not None and (resume or closed_access):
            raise ValueError("a new continuation requires open access and cannot also resume")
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
            if any(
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
        if resume and closed_access:
            raise ValueError("process recovery currently supports open research access")
        if resume and not status_path.exists():
            raise ValueError("--resume requires an existing run status")
        self._run_lock = (self.logs / "run.lock").open("a")
        self._close_lock = weakref.finalize(self, self._run_lock.close)
        try:
            fcntl.flock(self._run_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._run_lock.close()
            raise RuntimeError("Another process is already using this control root") from None
        access_receipt = None
        if closed_access:
            closed_access.prepare()
            access_receipt = closed_access.receipt()
        self.start = time.time()
        self.deadline = self.start + self.duration
        self.writeup = self.deadline - self.writeup_seconds
        self.monotonic_deadline = time.monotonic() + self.duration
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
            "executable": self.executable,
            "started_unix_seconds": self.start, "deadline_unix_seconds": self.deadline,
            "writeup_unix_seconds": self.writeup,
        }
        self.resumed = resume
        if continue_from is not None:
            source = Path(continue_from).resolve(strict=True)
            if source == self.root:
                self.close()
                raise ValueError("a continuation requires a new run root")
            with (source / 'logs/run.lock').open('r') as source_lock:
                fcntl.flock(source_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                previous = json.loads((source / 'logs/status.json').read_text())
                if (previous['model'] != model or previous['reasoning_effort'] != 'xhigh'
                        or previous.get('research_network', 'open') != research_network
                        or previous.get('executable', executable) != executable
                        or not previous.get('thread_id')
                        or file_sha256(source / 'problem.txt') != file_sha256(self.root / 'problem.txt')):
                    self.close()
                    raise ValueError("continuation must retain the problem, model, access and native thread")
            self.state['thread_id'] = previous['thread_id']
            self.state['continuation'] = {
                'source_root': str(source), 'source_status': previous['status'],
                'source_deadline_utc': previous['deadline_utc'],
                'new_allocation_hours': hours,
            }
            self.resumed = True
        if resume:
            self.state = json.loads(status_path.read_text())
            if (self.state["model"] != model or self.state["reasoning_effort"] != "xhigh"
                    or self.state.get("research_network", "open") != research_network
                    or self.state.get("executable", executable) != executable):
                self.close()
                raise ValueError("resume must retain the original model, reasoning, access and executable")
            def saved_time(name):
                return self.state.get(name + "_unix_seconds", dt.datetime.fromisoformat(self.state[name + "_utc"]).timestamp())
            self.start, self.deadline, self.writeup = map(saved_time, ("started", "deadline", "writeup"))
            if (abs(self.deadline - self.start - self.duration) > 1
                    or abs(self.deadline - self.writeup - self.writeup_seconds) > 1):
                self.close()
                raise ValueError("resume must retain the original allocation and write-up reserve")
            if time.time() >= self.deadline:
                self.close()
                raise ValueError("original deadline has expired; recovery cannot extend it")
            self.monotonic_deadline = time.monotonic() + self.deadline - time.time()
            if not self.state['thread_id'] and self.state['invocations']:
                last = self.state['invocations'][-1]
                events = self.logs / f"{last['number']:04d}-{last['phase']}.events.jsonl"
                if events.exists():
                    with events.open('rb') as stream:
                        for line in stream:
                            try:
                                event = json.loads(line)
                            except ValueError:
                                continue
                            if event.get('type') == 'thread.started':
                                self.state['thread_id'] = event['thread_id']
                                break
            self.state.setdefault("recoveries", []).append({"resumed_utc": utc(time.time()), "previous_status": self.state["status"]})
            self.state.update(status="running")
            self.state.pop("operator_signal", None)
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)

    def close(self):
        self._close_lock()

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
        except (ValueError, UnicodeDecodeError):
            self.state["unparsed_event_lines"] += 1
            return
        kind = obj.get("type")
        if self.closed_access and kind in ("item.started", "item.completed") and obj.get("item", {}).get("type") in ("web_search", "mcp_tool_call"):
            self.stop_requested = True
            self.state.update(status="failed", failure_reason="Forbidden hosted research tool appeared in a closed run")
        if kind == "thread.started":
            thread = obj.get("thread_id")
            if self.state["thread_id"] not in (None, thread):
                raise RuntimeError("Codex resumed a different conversation")
            self.state["thread_id"] = thread
        if kind == "turn.completed":
            self.current["turn_completed"] = True
            if isinstance(obj.get("usage"), dict):
                self.state["usage_reports"].append({"invocation": self.current["number"], **obj["usage"]})
        if kind in ("error", "turn.failed"):
            self.current["reported_error"] = str(obj)[:2000]
            error = obj.get("error") or {}
            message = obj.get("message") or (error.get("message") if isinstance(error, dict) else error)
            if message == "Selected model is at capacity. Please try a different model.":
                self.current["capacity_error_events"] = self.current.get("capacity_error_events", 0) + 1
            elif isinstance(message, str) and 'usage limit' in message.lower():
                self.current['usage_limit_events'] = self.current.get('usage_limit_events', 0) + 1
            else:
                self.current["other_failure_seen"] = True
        if kind == "item.completed":
            item = obj.get("item", {})
            if item.get("type") == "agent_message":
                self.state["latest_agent_message"] = str(item.get("text", ""))[-1600:]
            if item.get("type") in ("command_execution", "mcp_tool_call", "web_search", "file_change"):
                self.state["tool_events"] += 1
            if item.get("type") == "web_search":
                self.state["web_search_events"] += 1
        self.state["last_event_utc"] = utc(time.time())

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
            process = subprocess.Popen(cmd, cwd=self.workspace, stdin=stdin,
                                       stdout=subprocess.PIPE, stderr=stderr, start_new_session=True)
            invocation["pid"] = process.pid
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            pending = b""
            try:
                while True:
                    if self.stop_requested or self.remaining() <= 0 or (phase == "research" and time.time() >= self.writeup):
                        interrupted = ("operator_stop" if self.stop_requested else
                                       "deadline" if self.remaining() <= 0 else "writeup_reminder")
                        stop_group(process)
                        break
                    for key, mask in selector.select(timeout=1):
                        data = os.read(key.fileobj.fileno(), 65536)
                        if not data:
                            selector.unregister(key.fileobj)
                            continue
                        events.write(data)
                        events.flush()
                        pending += data
                        while b"\n" in pending:
                            line, pending = pending.split(b"\n", 1)
                            self.event(line)
                    self.flush()
                    if process.poll() is not None and not selector.get_map():
                        break
                # Drain event bytes after a controlled interruption as well.
                try:
                    os.set_blocking(process.stdout.fileno(), False)
                    tail = process.stdout.read()
                    if tail:
                        events.write(tail)
                        pending += tail
                except OSError:
                    pass
                for line in pending.splitlines():
                    if line:
                        self.event(line)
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
        template = (self.root / "research-prompt.txt").read_text()
        prompt = template.replace("{{START_UTC}}", utc(self.start)).replace("{{DEADLINE_UTC}}", utc(self.deadline)).replace("{{WRITEUP_UTC}}", utc(self.writeup))
        if self.resumed and self.state["thread_id"]:
            prompt = (f"Resume the original problem in this same conversation and workspace after an interruption. "
                      f"Inspect your saved work and continue. The original deadline remains {utc(self.deadline)}. "
                      f"Reserve the period from {utc(self.writeup)} for your final write-up. "
                      "Do not delegate to other AI researchers.")
        if self.state.get('continuation'):
            prompt = (f"This is an explicitly authorized new {self.duration / 3600:g}-hour continuation. "
                      f"The previous phase is preserved at {self.state['continuation']['source_root']}. "
                      f"Your current restored workspace is {self.workspace}. Write new work there. "
                      f"The active deadline is {utc(self.deadline)}. Earlier deadlines are historical.\n\n" + prompt)
        (self.workspace / "research-request.txt").write_text(prompt)
        errors = 0
        capacity_errors = 0
        phase = "research"
        while self.remaining() > 0 and not self.stop_requested:
            quota_wait = False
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
                self.state['waiting_for_usage'] = False
                errors = 0
                capacity_errors = 0
                if phase == "writeup":
                    self.state["status"] = "completed"
                    break
                prompt = (f"Continue working on the original problem in this same conversation. Choose the next "
                          f"mathematical steps yourself, test your strongest claims, and preserve useful results. "
                          f"The deadline is {utc(self.deadline)}; reserve the period from {utc(self.writeup)} "
                          "for your final write-up. Do not delegate to other AI researchers.")
            else:
                capacity = outcome.get("capacity_error_events") and not outcome.get("other_failure_seen")
                quota_wait = outcome.get('usage_limit_events') and not outcome.get('other_failure_seen')
                if quota_wait:
                    self.state['waiting_for_usage'] = True
                    self.state['usage_limit_waits'] = self.state.get('usage_limit_waits', 0) + 1
                    capacity_errors = 0
                elif capacity:
                    capacity_errors += 1
                    self.state['capacity_retries'] = self.state.get('capacity_retries', 0) + 1
                else:
                    errors += 1
                    capacity_errors = 0
                if errors >= 3 or (not self.state["thread_id"] and not capacity and not quota_wait):
                    self.state["status"] = "failed"
                    self.state["failure_reason"] = "Codex invocation failed; no fresh-thread fallback or model/account substitution"
                    break
                if self.state["thread_id"]:
                    prompt = (f"Continue the original research after the execution interruption. Keep the existing "
                              f"conversation and files. The final deadline is {utc(self.deadline)}.")
            # A small pause prevents a busy loop on immediate answers or transient errors.
            delay = (300 if quota_wait else
                     (5, 20, 60, 120, 240, 300)[min(capacity_errors - 1, 5)] if capacity_errors
                     else 30 * errors if errors else 5)
            until = time.monotonic() + delay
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
        return 1 if self.state["status"] == "failed" else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--problem", type=Path,
                        help="prepare a fresh root from this common UTF-8 problem file")
    parser.add_argument("--prepare-only", action="store_true",
                        help="with --problem, save the brief without starting a clock or calling Codex")
    parser.add_argument("--resume", action="store_true", help="recover the same conversation without extending its original deadline")
    parser.add_argument("--continue-from", type=Path,
                        help="new root and time allowance, retaining a stopped run's native conversation")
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
        if args.resume and (args.problem is not None or args.prepare_only or args.continue_from):
            parser.error("--resume uses the retained problem and cannot prepare a new root")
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
                                         args.read_only_path, args.command_search_path)
        elif args.codex_home or args.bubblewrap or args.read_only_path or args.command_search_path:
            parser.error("closed sandbox options require --research-network disabled")
        run = Run(args.root, args.hours, args.writeup_minutes, args.codex, args.model,
                  args.research_network, closed_access, resume=args.resume, continue_from=args.continue_from)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    try:
        return run.run()
    finally:
        run.close()
        if closed_access:
            closed_access.close()


if __name__ == "__main__":
    raise SystemExit(main())
