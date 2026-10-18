#!/usr/bin/env python3
"""A clock/logger for one ordinary Codex conversation. No research orchestration.

Runs stock codex exec/resume. Never imports ProofGraph, invents a research task,
parses mathematical claims, creates nodes, or assembles a synthetic agent context.
The only follow-ups are fixed continue/write-up messages in the same native thread.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import time


def validate_duration(hours, writeup_minutes):
    if not (math.isfinite(hours) and math.isfinite(writeup_minutes)
            and 0 < writeup_minutes * 60 < hours * 3600):
        raise ValueError("write-up must be positive and inside a finite total deadline")


def prepare_problem(root, problem):
    """Copy the common input and add only the standalone control's fixed brief.

    Preparation calls no model and starts no clock. Refuse an existing root so
    a fresh benchmark cannot overwrite results or reset an old allowance.
    """
    payload = problem.read_bytes()
    problem_text = payload.decode("utf-8")
    if not problem_text.strip():
        raise ValueError("problem must be nonempty UTF-8 text")
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    (root / "problem.txt").write_bytes(payload)
    prompt = (
        "You are one mathematical researcher working on the problem below. "
        "Choose your own approaches and use the available shell, computation, "
        "proof tools and internet. Work in this conversation and workspace; "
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
    def __init__(self, root, hours, writeup_minutes, executable, model):
        validate_duration(hours, writeup_minutes)
        self.root = root.resolve()
        self.workspace = self.root / "workspace"
        self.logs = self.root / "logs"
        self.executable = executable
        self.model = model
        self.logs.mkdir(exist_ok=True)
        self.workspace.mkdir(exist_ok=True)
        self.duration = hours * 3600
        self.writeup_seconds = writeup_minutes * 60
        if (self.logs / "status.json").exists():
            raise RuntimeError("This run already started; do not silently reset its clock")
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
        }
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)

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
                "--config", 'web_search="live"', "--disable", "multi_agent",
                "--dangerously-bypass-approvals-and-sandbox", "--skip-git-repo-check", "--json",
                "--output-last-message", str(self.logs / f"{label}.last-message.txt"), "-"]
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
        (self.workspace / "research-request.txt").write_text(prompt)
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
        return 1 if self.state["status"] == "failed" else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--problem", type=Path,
                        help="prepare a fresh root from this common UTF-8 problem file")
    parser.add_argument("--prepare-only", action="store_true",
                        help="with --problem, save the brief without starting a clock or calling Codex")
    parser.add_argument("--hours", type=float, required=True)
    parser.add_argument("--writeup-minutes", type=float, default=60)
    parser.add_argument("--codex", default=shutil.which("codex") or "codex")
    parser.add_argument("--model", required=True, help="Explicit pinned model; no fallback")
    args = parser.parse_args(argv)
    try:
        validate_duration(args.hours, args.writeup_minutes)
        if args.prepare_only and args.problem is None:
            parser.error("--prepare-only requires --problem")
        if args.problem is not None:
            receipt = prepare_problem(args.root, args.problem)
            if args.prepare_only:
                print(json.dumps(receipt))
                return 0
        if not (args.root / "research-prompt.txt").is_file():
            parser.error("supply --problem for a fresh run, or a prepared root with research-prompt.txt")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return Run(args.root, args.hours, args.writeup_minutes, args.codex, args.model).run()


if __name__ == "__main__":
    raise SystemExit(main())
