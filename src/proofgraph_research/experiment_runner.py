"""Frozen, non-resumable trials around existing campaign executables."""

from __future__ import annotations

import fcntl
from contextlib import ExitStack
import sqlite3
from pathlib import Path
import sys
import time

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .experiment_adapters import allocation, environment, producer_argv, protocol_argv
from .experiment_metrics import USAGE_FIELDS, aggregate, process_metrics, retained_usage, summarize, usage
from .experiment_process import (cleanup_native_scopes, harvest_large_evidence,
                                 harvest_native_candidates, supervise, tree_usage)
from .experiment_budget import ModelBudget
from .experiment_isolation import offline_argv
from .experiment_library import add_library
from .experiment_evidence import preflight_disk, seal_native_evidence, inventory_difference
from .experiment_spec import (
    DEFAULT_SCRATCH_ENTRIES, ExperimentError, MAX_BYTES, MAX_FILES, exact, inventory, load, materialize, read_json, regular_bytes,
    relative, retained_limit, retained_entry_limit, retained_file_limit, snapshot_file, verify_command, write_new,
)


def schedule(spec):
    rows = [{"task": task["id"], "arm": arm["id"], "repetition": repetition,
             "id": f'{task["id"]}--{repetition:03d}--{arm["id"]}'}
            for task in spec["tasks"] for repetition in range(spec["repetitions"])
            for arm in spec["arms"]]
    return sorted(rows, key=lambda row: sha256_digest(canonical_json_bytes([spec["order_seed"], row])))


def sealed(value):
    return {"value": value, "digest": sha256_digest(canonical_json_bytes(value))}


def unseal(path):
    record = read_json(path)
    exact(record, "value digest", "receipt")
    if sealed(record["value"]) != record:
        raise ExperimentError(f"receipt changed: {path}")
    return record["value"]


def evidence_inventory(root, spec):
    return inventory(root, limit=retained_limit(spec), max_entries=retained_entry_limit(spec),
                     file_limit=retained_file_limit(spec))


def copy_inventory(source, expected, destination, *, limit, max_entries=MAX_FILES, file_limit=MAX_BYTES):
    destination.mkdir(mode=0o700)
    if inventory(source, limit=limit, max_entries=max_entries, file_limit=file_limit) != expected:
        raise ExperimentError("retained artifacts changed")
    for name, entry in expected.items():
        target = destination / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as stream:
            copied = snapshot_file(source / name, limit=file_limit, destination=stream)
        if copied != entry:
            raise ExperimentError("artifact changed during copying")
        target.chmod(0o500 if entry["executable"] else 0o400)


def verdict(value, request, artifacts):
    exact(value, "schema_version request_digest obligations", "checker verdict")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ExperimentError("unsupported checker version")
    if value["request_digest"] != sha256_digest(canonical_json_bytes(request)):
        raise ExperimentError("checker verdict belongs to another request")
    obligations = value["obligations"]
    if type(obligations) is not dict or set(obligations) != set(request["obligations"]):
        raise ExperimentError("checker must score exactly the frozen obligations")
    for result in obligations.values():
        exact(result, "status artifacts", "obligation result")
        if result["status"] not in {"proved", "unproved"} or type(result["artifacts"]) is not list:
            raise ExperimentError("invalid obligation status/artifacts")
        if len(result["artifacts"]) > len(artifacts):
            raise ExperimentError("invalid evidence list")
        names = [relative(name) for name in result["artifacts"]]
        if len(set(names)) != len(names):
            raise ExperimentError("invalid evidence list")
        if any(name not in artifacts for name in names):
            raise ExperimentError("checker cited an unretained artifact")
        if result["status"] == "proved" and not names:
            raise ExperimentError("proved obligation has no retained evidence")
    return value


def check(root, record, task, trial, artifacts, label):
    destination = trial / label
    destination.mkdir(mode=0o700)
    inputs, candidates, output = destination / "inputs", destination / "artifacts", destination / "output"
    materialize(root, task, inputs)
    evidence_limit = retained_limit(record["spec"])
    copy_inventory(trial / "artifacts", artifacts, candidates, limit=evidence_limit,
                   max_entries=retained_entry_limit(record["spec"]),
                   file_limit=retained_file_limit(record["spec"]))
    output.mkdir(mode=0o700)
    request = {
        "schema_version": 1, "experiment_digest": record["digest"], "task": task["id"],
        "inputs": str(inputs), "problem": task["problem"], "artifacts": str(candidates),
        "artifact_inventory": artifacts, "obligations": task["obligations"],
        "result": str(output / "verdict.json"),
    }
    path = destination / "request.json"
    write_new(path, request)
    command = task["checker"]
    verify_command(command)
    process = supervise([{"argv": protocol_argv(command, path), "cwd": destination,
                          "env": environment(command, output), "output": output}],
                        record["spec"]["budget"]["checker_time_ms"],
                        record["spec"]["budget"]["output_bytes"])
    verify_command(command)
    if inventory(inputs) != task["inputs"] or evidence_inventory(candidates, record["spec"]) != artifacts:
        raise ExperimentError("checker changed frozen inputs or evidence")
    result = None
    if process["status"] == "completed":
        result = verdict(read_json(output / "verdict.json"), request, artifacts)
    receipt = {"request_digest": sha256_digest(canonical_json_bytes(request)),
               "process": process, "verdict": result}
    facts_path = output / "checked-lean-facts.json"
    if facts_path.exists() and result is not None:
        facts = read_json(facts_path)
        if facts.get("profile") != "proofgraph.research.checked-lean-terms/1" or facts.get("authority_effect") != "none":
            raise ExperimentError("unsupported checker term metadata")
        receipt["checked_lean_facts"] = facts
    write_new(destination / "receipt.json", sealed(receipt))
    return receipt


def run_trial(root, record, row):
    # Reject an impossible capacity plan before consuming a trial or a model call.
    disk_preflight = preflight_disk(root, record["spec"])
    trial_started = time.monotonic_ns()
    trial_started_unix_ns = time.time_ns()
    spec = record["spec"]
    task = next(task for task in spec["tasks"] if task["id"] == row["task"])
    arm = next(arm for arm in spec["arms"] if arm["id"] == row["arm"])
    trial = root / "trials" / row["id"]
    trial.mkdir(mode=0o700)  # Existing/incomplete trials are never rerun.
    plan = allocation(arm, spec["budget"])
    native = arm["adapter"].startswith("adaptive")
    producer_deadline = trial_started + plan["instance_wall_time_ms"] * 1_000_000
    producer_deadline_unix_ms = (trial_started_unix_ns // 1_000_000
                                 + plan["instance_wall_time_ms"])
    # Leave time for real worker drain, SQLite closure and export. This is
    # deducted from the SAME allocation, never added after a research deadline.
    native_export_headroom_ms = min(120_000, plan["instance_wall_time_ms"] // 10)
    started = {**row, "experiment_digest": record["digest"], "allocation": plan,
               "started_unix_ns": trial_started_unix_ns}
    if native:
        started.update(deadline_unix_ms=producer_deadline_unix_ms,
                       native_export_headroom_ms=native_export_headroom_ms)
    write_new(trial / "started.json", sealed(started))
    artifacts = trial / "artifacts"
    artifacts.mkdir(mode=0o700)
    result = {**row, "experiment_digest": record["digest"], "status": "invalid",
              "success": False, "proved_count": 0, "obligation_count": len(task["obligations"]),
              "allocation": plan, "usage": {key: None for key in USAGE_FIELDS}}
    if disk_preflight is not None:
        result["disk_preflight"] = disk_preflight
    # Failure is retained and consumes the trial. It never purchases a replacement
    # run. KeyboardInterrupt instead leaves an interrupted trial for the report.
    gateway_stack = ExitStack()
    try:
        controls = spec.get("controls", {})
        evidence_limit = retained_limit(spec)
        evidence_entries = retained_entry_limit(spec)
        evidence_file_bytes = retained_file_limit(spec)
        native_storage = controls.get("native_storage")
        ledger = None
        if controls.get("admission_budget") is not None:
            ledger = ModelBudget.create(trial / "model-budget.sqlite", controls["admission_budget"])
        gateway = None
        if "model_gateway" in controls:
            from .experiment_gateway import ModelGateway
            gateway = ModelGateway(ledger, controls["model_gateway"], arm["model"], plan["instance_wall_time_ms"])
            if native:
                gateway.deadline = producer_deadline / 1_000_000_000
            gateway = gateway_stack.enter_context(gateway)
            gateway_home = trial / "gateway-codex-home"
            gateway_home.mkdir(mode=0o700)
            (gateway_home / "auth.json").write_bytes(b"{}\n")
        jobs, requests = [], []
        verify_command(arm["command"])
        for index in range(plan["instances"]):
            work = trial / f"instance-{index:03d}"
            work.mkdir(mode=0o700)
            inputs, output = work / "inputs", artifacts / f"{index:03d}"
            materialize(root, task, inputs)
            effective_task = add_library(root, controls, arm, inputs, task)
            expected_inputs = inventory(inputs)
            output.mkdir(mode=0o700)
            request = {"schema_version": 1, "experiment_digest": record["digest"],
                       "task": task["id"], "repetition": row["repetition"], "instance": index,
                       "inputs": str(inputs), "problem": effective_task["problem"], "artifacts": str(output),
                       "obligations": task["obligations"], "model": arm["model"],
                       "network": spec["knowledge"]["network"], "allocation": plan,
                       "output_bytes": spec["budget"]["output_bytes"],
                       "usage": str(output / "usage.json")}
            if native:
                request.update(deadline_unix_ms=producer_deadline_unix_ms,
                               native_export_headroom_ms=native_export_headroom_ms)
            scratch = None
            if native_storage is not None:
                scratch = work / "scratch"
                scratch.mkdir(mode=0o700)
                request["scratch_root"] = str(scratch)
            if gateway is not None:
                request["model_gateway_url"] = gateway.url
                request["gateway_codex_home"] = str(gateway_home)
            elif ledger is not None:
                request["model_budget"] = str(ledger.path)
            path = work / "request.json"
            write_new(path, request)
            requests.append((path, request, expected_inputs))
            argv = producer_argv(arm, effective_task, path, request)
            if controls.get("isolation") == "offline-seatbelt":
                argv = offline_argv(argv, arm["command"], work, output, controls["read_paths"])
            process_env = environment(arm["command"], output)
            if scratch is not None:
                # Launcher temporary files must not consume the evidence budget.
                process_env["TMPDIR"] = str(scratch)
                process_env["PROOFGRAPH_RESOURCE_PRESSURE_FILE"] = str(work / "resource-pressure.json")
            jobs.append({"argv": argv, "cwd": work,
                         "env": process_env, "output": output,
                         **({"pressure_file": work / "resource-pressure.json"} if scratch is not None else {}),
                         **({"scratch": scratch} if scratch is not None else {}),
                         "resume_argv": argv + ["--resume"] if arm["adapter"].startswith("adaptive") else None,
                         "cleanup": cleanup_native_scopes if (
                             arm["adapter"].startswith("adaptive") and sys.platform == "linux"
                             and Path("/run/systemd/system").is_dir()) else None})
        producer_offset = (time.monotonic_ns() - trial_started) // 1_000_000
        process = supervise(jobs, plan["instance_wall_time_ms"], evidence_limit,
                            faults=controls.get("faults", []), candidate_files=controls.get("candidate_files", []),
                            scratch_bytes=native_storage["scratch_bytes"] if native_storage is not None else None,
                            scratch_entries=native_storage.get("scratch_entries", DEFAULT_SCRATCH_ENTRIES)
                            if native_storage is not None else DEFAULT_SCRATCH_ENTRIES,
                            output_entries=evidence_entries, output_root_entries=len(jobs),
                            output_file_bytes=evidence_file_bytes,
                            **({"deadline_monotonic_ns": producer_deadline} if native else {}))
        gateway_stack.close()
        if ledger is not None:
            result["model_budget"] = ledger.snapshot()
            if any(call["state"] == "breached" for call in result["model_budget"]["calls"]):
                raise ExperimentError("model invocation exceeded its reservation")
        if controls.get("read_paths"):
            verify_command({"bindings": controls["read_paths"]})
        result["library_treatment"] = arm["id"] in controls.get("library", {}).get("arms", [])
        result["producer"] = process
        result["producer_elapsed_ms"] = process["elapsed_ms"]
        result["process_metrics"] = process_metrics(process)
        result["events"] = [{**event, "elapsed_ms": event["elapsed_ms"] + producer_offset}
                            for event in process["events"]]
        verify_command(arm["command"])
        for path, request, expected_inputs in requests:
            if read_json(path) != request or inventory(Path(request["inputs"])) != expected_inputs:
                raise ExperimentError("producer modified its frozen request or inputs")
        measurements = [usage(job["output"] / "usage.json") for job in jobs]
        result["usage"] = {key: aggregate([item[key] for item in measurements])["total"] for key in USAGE_FIELDS}
        if process["status"] in {"timeout", "output_limit"}:
            # Producer reports may predate a killed invocation's final calls.
            # A closed runner-owned gateway, however, can still provide complete
            # authoritative totals below when every reservation has settled.
            result["usage"] = {key: None for key in USAGE_FIELDS}
        if gateway is not None:
            calls = result["model_budget"]["calls"]
            complete = all(call["state"] == "settled" for call in calls)
            for field in ("input_tokens", "output_tokens", "model_requests"):
                result["usage"][field] = result["model_budget"]["charged"][field] if complete else None
            result["usage"]["cost_usd"] = result["model_budget"]["charged"]["cost_microusd"] / 1_000_000 if complete else None
            result["model_cost_semantics"] = "upper-bound cost at frozen rates; cached input charged in full; not an invoice"
        result["instance_usage"] = measurements
        # Budget expiry is a normal end to an anytime search. Kill producers,
        # then check exactly the retained cutoff snapshot on a separate budget.
        # An output-cap violation disqualifies the trial's candidate output.
        if process["status"] == "output_limit":
            result["status"] = "output_limit"
        else:
            # Producers and their detached native scopes are stopped before this
            # deterministic cutoff harvest. Evidence is independently checked;
            # scratch contents never become a causal checkpoint by this route.
            if native_storage is not None:
                current = evidence_inventory(artifacts, spec)
                remaining = evidence_limit - sum(entry["size"] for entry in current.values())
                entries = evidence_entries - tree_usage(artifacts, max_entries=evidence_entries)["entries"]
                files = evidence_entries - len(current)
                result["cutoff_harvest"] = []
                result["large_evidence_harvest"] = []
                for job in jobs:
                    large = harvest_large_evidence(job["output"], job["output"] / "large-evidence",
                                                   remaining_bytes=remaining, remaining_files=files,
                                                   remaining_entries=entries, file_limit=evidence_file_bytes)
                    result["large_evidence_harvest"].append(large)
                    remaining -= large["bytes"]
                    files -= large["files"]
                    entries -= large["entries"]
                    harvested = harvest_native_candidates(job["scratch"], job["output"] / "cutoff-candidates",
                                                          remaining_bytes=remaining, remaining_files=files,
                                                          remaining_entries=entries, file_limit=evidence_file_bytes)
                    result["cutoff_harvest"].append(harvested)
                    remaining -= harvested["bytes"]
                    files -= harvested["files"]
                    entries -= harvested["entries"]
            if native:
                result["evidence_export"] = seal_native_evidence(artifacts, spec)
            result["artifact_inventory"] = evidence_inventory(artifacts, spec)
            if native:
                result["native_campaign_outcomes"] = []
                for job in jobs:
                    status_path = job["output"] / "campaign/status.json"
                    findings_path = job["output"] / "campaign/synthesis/findings.json"
                    campaign_status = read_json(status_path) if status_path.exists() else {}
                    findings = read_json(findings_path) if findings_path.exists() else {}
                    result["native_campaign_outcomes"].append({
                        "research_status": campaign_status.get("status"),
                        "diagnostic": campaign_status.get("diagnostic"),
                        "consolidation_status": findings.get("status"),
                        "editorial_complete": findings.get("status") == "editorial_report_available",
                    })
            result["native_usage"] = [retained_usage(arm, job["output"]) for job in jobs]
            result["events"].append({"kind": "check_started", "elapsed_ms": (time.monotonic_ns() - trial_started) // 1_000_000})
            checked = check(root, record, task, trial, result["artifact_inventory"], "check")
            checked_at = (time.monotonic_ns() - trial_started) // 1_000_000
            result["events"].append({"kind": "check_finished", "elapsed_ms": checked_at})
            result["check_receipt_digest"] = sha256_digest(canonical_json_bytes(checked))
            result["checker_elapsed_ms"] = checked["process"]["elapsed_ms"]
            result["status"] = "completed" if checked["verdict"] is not None else "checker_failed"
            if checked["verdict"] is not None:
                result["proved_count"] = sum(item["status"] == "proved" for item in checked["verdict"]["obligations"].values())
                result["success"] = result["proved_count"] == len(task["obligations"])
                result["first_observed_checked_result_ms"] = checked_at if result["proved_count"] else None
                references = [name for item in checked["verdict"]["obligations"].values()
                              if item["status"] == "proved" for name in item["artifacts"]]
                digests = {result["artifact_inventory"][name]["digest"] for name in references}
                result["evidence"] = {"references": len(references), "unique_payloads": len(digests)}
                from .experiment_transfer import recovery_metrics, transfer_metrics
                if "candidate_files" in controls or any(fault.get("restart") for fault in controls.get("faults", [])):
                    result["recovery_metrics"] = recovery_metrics(process, checked["verdict"], result["artifact_inventory"])
                if "checked_lean_facts" in checked:
                    checker_inputs = trial / "check" / "inputs"
                    scopes = read_json(checker_inputs / "lean-obligations.json")
                    project = inventory(checker_inputs / "lean-project")
                    library_manifest = library_scopes = library_project = None
                    library = controls.get("library")
                    if library is not None and "library.json" in library["inputs"]:
                        entries = library["inputs"]
                        library_manifest = read_json(root / "objects" / entries["library.json"]["digest"][7:])
                        if library_manifest.get("profile") == "proofgraph.research.checked-lean-term-library/1":
                            library_scopes = read_json(root / "objects" / entries["context/lean-obligations.json"]["digest"][7:])
                            prefix = "context/lean-project/"
                            library_project = {name[len(prefix):]:entry for name,entry in entries.items() if name.startswith(prefix)}
                    result["transfer_metrics"] = transfer_metrics(checked["checked_lean_facts"]["facts"], scopes, project,
                        library_manifest, library_scopes, library_project)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["status"] = "output_limit" if result.get("producer", {}).get("status") == "output_limit" else "invalid"
        result["success"] = False
        result["proved_count"] = 0
    finally:
        gateway_stack.close()
    result["trial_elapsed_ms"] = (time.monotonic_ns() - trial_started) // 1_000_000
    write_new(trial / "result.json", sealed(result))
    return result


def run(root):
    root = Path(root).resolve(strict=True)
    record = load(root)
    if record["spec"].get("controls", {}).get("read_paths"):
        verify_command({"bindings": record["spec"]["controls"]["read_paths"]})
    # Kernel-released lock; a crash does not require unsafe stale-lock removal.
    with (root / "run.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for arm in record["spec"]["arms"]:
            allocation(arm, record["spec"]["budget"])
            verify_command(arm["command"])
        for task in record["spec"]["tasks"]:
            verify_command(task["checker"])
        (root / "trials").mkdir(mode=0o700, exist_ok=True)
        for row in schedule(record["spec"]):
            if not (root / "trials" / row["id"]).exists():
                run_trial(root, record, row)
    return report(root)


def _retained_trial(record, row, trial):
    """Read the sealed result and validate the original check, if present."""

    result = unseal(trial / "result.json")
    if any(result.get(key) != value for key, value in row.items()) or result.get("experiment_digest") != record["digest"]:
        raise ExperimentError("trial result identity mismatch")
    if "artifact_inventory" in result:
        expected = result["artifact_inventory"]
        actual = evidence_inventory(trial / "artifacts", record["spec"])
        if actual != expected:
            raise ExperimentError("trial evidence changed: " + inventory_difference(expected, actual))
    receipt = None
    if "check_receipt_digest" in result:
        receipt = unseal(trial / "check" / "receipt.json")
        if sha256_digest(canonical_json_bytes(receipt)) != result["check_receipt_digest"]:
            raise ExperimentError("check receipt changed")
        request = read_json(trial / "check" / "request.json")
        if sha256_digest(canonical_json_bytes(request)) != receipt["request_digest"]:
            raise ExperimentError("checker request changed")
        if receipt["verdict"] is not None:
            verdict(receipt["verdict"], request, result["artifact_inventory"])
    return result, receipt


def report(root):
    root = Path(root).resolve(strict=True)
    record = load(root)
    tasks = {task["id"]: task for task in record["spec"]["tasks"]}
    rows = []
    for row in schedule(record["spec"]):
        trial = root / "trials" / row["id"]
        if (trial / "result.json").exists():
            result, _ = _retained_trial(record, row, trial)
            rows.append(result)
        else:
            rows.append({**row, "status": "interrupted" if trial.exists() else "missing",
                         "success": False, "obligation_count": len(tasks[row["task"]]["obligations"]),
                         "proved_count": 0})
    summary = summarize(record, rows)
    library = record["spec"].get("controls", {}).get("library")
    if library is not None:
        summary["library_treatment"] = {"arms": library["arms"], "input_inventory": library["inputs"],
                                        "discovery": None}
        entry = library["inputs"].get("library.json")
        if entry is not None:
            path = root / "objects" / entry["digest"][7:]
            if sha256_digest(regular_bytes(path)) != entry["digest"]:
                raise ExperimentError("frozen library manifest changed")
            manifest = read_json(path)
            if manifest.get("profile") in {"proofgraph.research.checked-finite-library/1", "proofgraph.research.checked-lean-term-library/1"}:
                summary["library_treatment"]["discovery"] = manifest
                cost = manifest["discovery_usage"]["cost_usd"]["total"]
                for arm_id in library["arms"]:
                    arm_summary = summary["arms"][arm_id]
                    downstream = arm_summary["usage"]["cost_usd"]["total"]
                    arm_summary["cost_with_library_discovery_usd"] = (
                        cost + downstream if cost is not None and downstream is not None else None)
    return summary


def replay(root, trial_id):
    root = Path(root).resolve(strict=True)
    record = load(root)
    row = next((row for row in schedule(record["spec"]) if row["id"] == trial_id), None)
    if row is None:
        raise ExperimentError("unknown trial ID")
    task = next(task for task in record["spec"]["tasks"] if task["id"] == row["task"])
    trial = root / "trials" / trial_id
    with (root / "run.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not (trial / "result.json").exists():
            raise ExperimentError("trial has no retained result to replay")
        result, original = _retained_trial(record, row, trial)
        if original is None:
            raise ExperimentError("trial has no completed original check to replay")
        if original["verdict"] is None:
            raise ExperimentError("original checker did not produce a verdict")
        replayed = check(root, record, task, trial, result["artifact_inventory"], f"replay-{time.time_ns()}")
    return {"trial": trial_id, "authority_effect": "none", "receipt": sealed(replayed),
            "agrees": replayed["verdict"] is not None and
            replayed["verdict"]["obligations"] == original["verdict"]["obligations"]}
