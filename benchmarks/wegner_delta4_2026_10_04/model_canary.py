#!/usr/bin/env python3
"""Explicit, unscored five-login model/tool/web canary on a prepared host.

Invoke only after host.py install and before host.py start. This makes real
model calls, but supplies no open research problem. It never refreshes or
copies credentials itself; production workers use their exclusive pool leases.
Only allowlisted known-answer probes and numeric receipts are public. Scratch
is private, outside the launch directory, and is normally removed by workers.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (ResearchNetworkPolicy, ResearchNodeEnvelope,
                                ResearchResourceBudget, ResearchToolPolicy)
from proofgraph_research.adaptive_codex import adaptive_codex_worker_config, adaptive_model_config
from proofgraph_research.adaptive_local import _parser, default_live_component_builder
from proofgraph_research.codex_auth_pool import (codex_auth_pool_slots, lease_codex_auth,
                                               _refresh_fingerprint)
from proofgraph_research.codex_worker import (CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL, CodexCliResearchWorker, CodexFilesystemIsolation, CodexOutputRoleSpec)
from proofgraph_research.experiment_spec import load, read_json, verify_command, write_new

PROFILE = "proofgraph.wegner.model-canary/1"
MODEL_PROFILE = "gpt-6.1-sol-xhigh"
WALL_TIME_MS = 300_000
PACKAGE = Path(__file__).resolve().parent


def host_helper():
    spec = importlib.util.spec_from_file_location("wegner_canary_host", PACKAGE / "host.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def overlapping(left, right):
    return left == right or left in right.parents or right in left.parents


def idle_slots(pools):
    """Read grant distinctness only while all five existing leases are held."""
    groups = tuple(codex_auth_pool_slots(pool, validate_credentials=False) for pool in pools)
    if tuple(map(len, groups)) != (1, 4) or overlapping(*pools):
        raise ValueError("require separate one-slot and four-slot private pools")
    with ExitStack() as leases:
        slots = [leases.enter_context(lease_codex_auth(pool, deadline=time.monotonic() + 2))
                 for pool, group in zip(pools, groups) for _ in group]
        fingerprints = {_refresh_fingerprint(slot / "auth.json") for slot in slots}
        if len(set(slots)) != 5 or len(fingerprints) != 5:
            raise ValueError("require five independent idle grants")
    return groups


class CanaryWorker(CodexCliResearchWorker):
    """Barrier inside the production worker's exclusive lease, not around it."""
    def __init__(self, *args, barrier, **kwargs):
        super().__init__(*args, **kwargs)
        self.barrier = barrier
        self.slot = None
        self.lease_started_ns = self.lease_finished_ns = None

    def _run(self, envelope, inputs):
        self.slot = self._leased_auth_home()
        self.lease_started_ns = time.monotonic_ns()
        try:
            self.barrier.wait(timeout=30)
            return super()._run(envelope, inputs)
        finally:
            self.lease_finished_ns = time.monotonic_ns()


def target_program(label, cpus, lean):
    expected = {"label": label, "known_answer": 4, "python_sum": 55,
                "cpus": cpus, "gnu_coreutils": True, "lean": True, "https": True}
    program = f'''import hashlib, json, os, subprocess, urllib.request
from pathlib import Path
result = {{"label": {label!r}, "known_answer": 2+2, "python_sum": sum(range(1,11)),
          "cpus": sorted(os.sched_getaffinity(0)), "gnu_coreutils": False,
          "lean": False, "https": False}}
for name in ("cat", "date"):
    version = subprocess.run(["/usr/bin/"+name, "--version"],
        capture_output=True, text=True, timeout=20, check=True)
    assert "GNU coreutils" in version.stdout
result["gnu_coreutils"] = True
Path("work").mkdir(exist_ok=True)
Path("work/Canary.lean").write_text("example : 2 + 2 = 4 := by decide\\n")
subprocess.run([{str(lean)!r}, "work/Canary.lean"],
    capture_output=True, timeout=45, check=True)
result["lean"] = True
with urllib.request.urlopen("https://www.python.org/", timeout=20) as response:
    assert response.status == 200 and b"Python" in response.read(32768)
result["https"] = True
assert result == {expected!r}
Path("outputs").mkdir(exist_ok=True)
payload = (json.dumps(result, sort_keys=True)+"\\n").encode()
Path("outputs/probe.json").write_bytes(payload)
request = json.loads(Path("control/request.json").read_bytes())
manifest = {{"schema_version": request["schema_version"], "status": "completed",
    "execution_metadata_digest": request["execution_metadata_digest"],
    "summary": "Known-answer operational canary, not mathematical discovery.",
    "outputs": [{{"path": "probe.json", "role": "smoke_probe", "media_type": "application/json",
        "sha256": "sha256:"+hashlib.sha256(payload).hexdigest(), "size_bytes": len(payload)}}]}}
Path("work/canary-manifest.json").write_text(json.dumps(manifest, sort_keys=True)+"\\n")
print("Known-answer canary passed; return work/canary-manifest.json exactly.")
'''.encode()
    compile(program, "<known-answer-canary>", "exec")
    return program, expected


def safe_probe(value, expected):
    if type(value) is not dict or set(value) != set(expected):
        return None
    if any(type(value[key]) is not type(expected[key]) for key in expected):
        return None
    if any(type(cpu) is not int for cpu in value["cpus"]):
        return None
    return value if value == expected else None


def safe_event_flags(result):
    """Observe tool use without exporting commands, URLs or model prose."""
    command = web = False
    for artifact in result.retained_artifacts:
        if artifact.path != "raw/events.jsonl":
            continue
        for line in artifact.payload.splitlines():
            try:
                event = json.loads(line)
            except (ValueError, UnicodeError):
                continue
            item = event.get("item") if type(event) is dict else None
            if type(item) is not dict:
                continue
            if item.get("type") == "command_execution":
                text = item.get("command")
                command |= (type(text) is str and "inputs/target.bin" in text
                            and type(item.get("exit_code")) is int and item["exit_code"] == 0)
            web |= item.get("type") == "web_search"
    return {"supplied_command_succeeded": command, "hosted_web_search_observed": web}


def collect_results(tasks, public_directory, barrier):
    """Export a fixed-schema summary, never retained streams or diagnostics."""
    def execute(task):
        arm, label, worker, envelope, target, expected = task
        row = {"arm": arm, "label": label, "passed": False, "status": "canary_exception",
               "probe_valid": False, "tool_calls": 0, "network_requests": 0}
        try:
            result = worker.run(envelope, {envelope.target_digest: target})
            probe = None
            if result.succeeded and len(result.outputs) == 1 and result.outputs[0][0] == "application/json":
                try:
                    probe = safe_probe(json.loads(result.outputs[0][1]), expected)
                except (ValueError, UnicodeError):
                    pass
            flags = safe_event_flags(result)
            row.update(flags, status=result.telemetry.status, probe_valid=probe is not None,
                       tool_calls=result.telemetry.tool_calls,
                       network_requests=result.telemetry.network_requests)
            row["passed"] = (probe is not None and all(flags.values())
                             and row["tool_calls"] > 0 and row["network_requests"] > 0)
            if probe is not None:
                write_new(public_directory / (label + "-probe.json"), probe)
        except Exception:
            barrier.abort()
        row.update(lease_started_ns=worker.lease_started_ns,
                   lease_finished_ns=worker.lease_finished_ns)
        write_new(public_directory / (label + "-receipt.json"), row)
        return row
    with ThreadPoolExecutor(max_workers=5, thread_name_prefix="wegner-native-canary") as executor:
        rows = list(executor.map(execute, tasks))
    return rows


def make_report(directory, frozen, tasks, groups, rows):
    arms = frozen["spec"]["arms"]
    used = all({task[2].slot for task in tasks if task[0] == arm["id"]} == set(group)
               for arm, group in zip(arms, groups))
    complete = all(row["lease_started_ns"] is not None and row["lease_finished_ns"] is not None for row in rows)
    overlap = max(0, (min(row["lease_finished_ns"] for row in rows)
                     - max(row["lease_started_ns"] for row in rows)) // 1_000_000) if complete and rows else 0
    passed = len(rows) == 5 and all(row["passed"] for row in rows) and used and overlap > 0
    return {"profile": PROFILE, "status": "passed" if passed else "failed",
            "launch_directory": str(directory), "experiment_digest": frozen["digest"],
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "helper_digest": sha256_digest(Path(__file__).read_bytes()),
            "host_manifest_digest": sha256_digest((directory / "host-manifest.json").read_bytes()),
            "model_profile": MODEL_PROFILE, "wall_time_ms_per_worker": WALL_TIME_MS,
            "all_five_slots_used": used, "five_lease_overlap_ms": overlap, "rows": rows,
            "mathematical_discovery": False, "research_started": False,
            "raw_model_streams_exported": False, "credential_bytes_read_by_probe": False,
            "rotated_auth_remains_in_private_pool": True,
            "full_adaptive_checkpoint_handoff_synthesis_qualified": False}


def run(launch_directory):
    if os.geteuid() != 0:
        raise ValueError("model canary requires the qualified root host")
    host = host_helper()
    directory, launch = host.launch_record(launch_directory)
    frozen = load(directory / "experiment")
    if frozen != launch["frozen"] or (directory / "experiment/trials").exists():
        raise ValueError("canary requires the unchanged, unstarted frozen experiment")
    service = host.command("/usr/bin/systemctl", "show", launch["service"],
                           "-pActiveState", "-pLoadState", "-pExecMainStartTimestampMonotonic")
    state = dict(line.split("=", 1) for line in service.splitlines())
    if state != {"ActiveState": "inactive", "LoadState": "loaded", "ExecMainStartTimestampMonotonic": "0"}:
        raise ValueError("install the units first; the benchmark must never have started")
    enforcement = read_json(directory / "resource-enforcement.json")
    protocol = read_json(directory / "plan/protocol.json")
    if enforcement.get("status") != "passed":
        raise ValueError("resource enforcement has not passed")
    arms = frozen["spec"]["arms"]
    if [(arm["id"], arm["workers"]) for arm in arms] != [("single_stream", 1), ("adaptive4", 4)]:
        raise ValueError("the canary profile requires one control and four adaptive workers")
    pools = []
    for arm in arms:
        verify_command(arm["command"])
        pairs = list(zip(arm["options"][::2], arm["options"][1::2]))
        options = dict(pairs)
        if options["--model-profile"] != MODEL_PROFILE or frozen["spec"]["knowledge"]["network"] != "open":
            raise ValueError("canary must match the frozen model and open research network")
        pools.append(Path(options["--codex-auth-pool"]))
        resource = protocol["resources"][arm["id"]]
        observed = host.command("/usr/bin/systemctl", "show", options["--systemd-slice"],
                                "-pActiveState", "-pEffectiveCPUs", "-pMemoryMax", "-pMemorySwapMax")
        values = dict(line.split("=", 1) for line in observed.splitlines())
        if (values["ActiveState"] != "active" or values["MemorySwapMax"] != "0"
                or values["MemoryMax"] != str(resource["research_memory_bytes"])
                or host.parse_cpu_set(values["EffectiveCPUs"]) != host.parse_cpu_set(resource["cpus"])):
            raise ValueError("actual arm slice differs from the frozen resources")
    groups = idle_slots(tuple(pools))
    public = directory / "model-canary"
    if public.exists() or (directory / "model-canary.json").exists():
        raise ValueError("canary evidence already exists; do not overwrite a qualification")
    private = Path(tempfile.mkdtemp(prefix="." + launch["run_name"] + "-canary-", dir=directory.parent))
    if any(overlapping(private, pool) for pool in pools):
        raise ValueError("private scratch cannot overlap authentication trees")
    barrier = threading.Barrier(5)
    tasks = []
    for arm in arms:
        scratch = private / arm["id"]
        scratch.mkdir(mode=0o700)
        arguments = ["--run-root", str(private / (arm["id"] + "-uncreated-campaign")),
                     "--scratch-root", str(scratch), "--research-network", "open",
                     "--workers", str(arm["workers"]), "--max-concurrent", str(arm["workers"]),
                     *arm["options"]]
        builder = default_live_component_builder(_parser().parse_args(arguments))
        if any(overlapping(private, path) for path in builder.isolation_read_only_paths):
            raise ValueError("private scratch overlaps a read-only runtime root")
        isolation = CodexFilesystemIsolation(mode="bubblewrap",
            bubblewrap_executable=builder.bubblewrap_executable,
            read_only_paths=builder.isolation_read_only_paths, codex_home=builder.codex_home,
            auth_pool=builder.codex_auth_pool)
        base = adaptive_model_config(adaptive_codex_worker_config(
            codex_executable=builder.codex_executable, scratch_root=scratch,
            filesystem_isolation=isolation, toolchain=builder.toolchain,
            process_scope=builder.process_scope), MODEL_PROFILE)
        config = replace(base, max_wall_time_ms=WALL_TIME_MS, retain_scratch=False,
            max_output_entries=1, max_output_file_bytes=65536, max_total_output_bytes=65536,
            output_role_specs=(CodexOutputRoleSpec("smoke_probe", 1, 1, ("application/json",)),))
        cpus = sorted(host.parse_cpu_set(protocol["resources"][arm["id"]]["cpus"]))
        lean = next(tool.executable_path for tool in builder.toolchain.tools if tool.name == "lean")
        memory = int(dict(zip(arm["options"][::2], arm["options"][1::2]))["--node-memory-bytes"])
        for index in range(arm["workers"]):
            label = f"{arm['id']}-{index:02d}"
            target, expected = target_program(label, cpus, lean)
            envelope = ResearchNodeEnvelope(node_id=label,
                frontier_digest=sha256_digest(b"known-answer-five-slot-operational-canary/1"),
                target_digest=sha256_digest(target), context_digests=(),
                instruction="Known-answer operational canary, not research. Never inspect credentials or "
                    "client state. Run `python3 inputs/target.bin` exactly once, without changing the "
                    "supplied program or manufacturing output. It checks 2+2=4, Python, GNU utilities, "
                    "CPU affinity, Lean's known answer and HTTPS to Python.org. Also perform one hosted "
                    "live web search for the official Python documentation of the built-in len function. "
                    "Do not save other outputs. Read work/canary-manifest.json and return its exact JSON "
                    "as your final response; the manifest is not an extra deliverable. If a check fails, "
                    "report failure rather than fixing or replacing the test. No open problem is supplied; "
                    "do not investigate any conjecture.",
                budget=ResearchResourceBudget(max_output_blobs=1, max_output_blob_bytes=65536,
                    max_total_output_bytes=65536, max_wall_time_ms=WALL_TIME_MS,
                    max_peak_memory_bytes=memory, max_tool_calls=24, max_network_requests=8),
                tool_policy=ResearchToolPolicy(sandbox_policy_digest=sha256_digest(b"native-known-answer-canary/1"),
                    allowed_tool_ids=tuple(sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL)))),
                network_policy=ResearchNetworkPolicy(mode="unrestricted"))
            worker = CanaryWorker(config, environment={}, barrier=barrier)
            tasks.append((arm["id"], label, worker, envelope, target, expected))
    public.mkdir(mode=0o700)
    rows = collect_results(tasks, public, barrier)
    report = make_report(directory, frozen, tasks, groups, rows)
    write_new(directory / "model-canary.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launch-directory", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = run(args.launch_directory)
    except Exception as error:
        # Exception text or local variables could contain private client state.
        print(json.dumps({"profile": PROFILE, "status": "failed", "stage": "qualification",
                          "exception_type": type(error).__name__}), flush=True)
        return 2
    print(canonical_json_bytes(report).decode(), flush=True)
    return 0 if report["status"] == "passed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
