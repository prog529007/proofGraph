"""Measurements with explicit missingness and fixed trial denominators."""

from __future__ import annotations

import math
import json
import stat
import tomllib

from proofgraph.canonical import sha256_digest

from .experiment_spec import ExperimentError, exact, integer, read_json, regular_bytes


USAGE_FIELDS = (
    "input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens",
    "tool_calls", "model_requests", "cpu_time_ms", "gpu_time_ms", "cost_usd",
    "human_interventions",
)


def usage(path):
    if not path.exists():
        return {key: None for key in USAGE_FIELDS}
    record = read_json(path)
    exact(record, "schema_version measurements", "usage")
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ExperimentError("unsupported usage version")
    exact(record["measurements"], " ".join(USAGE_FIELDS), "usage measurements")
    for key, value in record["measurements"].items():
        if value is None:
            continue
        if key == "cost_usd":
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ExperimentError("invalid dollar cost")
        else:
            integer(value, 0, 2**63 - 1, key)
    result = record["measurements"]
    # Contract: input includes cached input; output includes reasoning output.
    for subset, total in (("cached_input_tokens", "input_tokens"),
                          ("reasoning_output_tokens", "output_tokens")):
        if result[subset] is not None and result[total] is not None and result[subset] > result[total]:
            raise ExperimentError(f"{subset} exceeds {total}")
    return result


def aggregate(values):
    known = [value for value in values if value is not None]
    return {"total": sum(known) if len(known) == len(values) else None,
            "known_subtotal": sum(known) if known else None,
            "measured": len(known), "expected": len(values)}


def retained_usage(arm, output):
    """Extract native telemetry without mistaking retained records for all calls.

    Neither a crashed campaign's CAS nor OpenProver's completed-step metadata
    proves full coverage of model requests. Keep these separate from normalized
    complete invocation usage. OpenProver's cache counters also have different
    semantics from the normalized input-token contract.
    """
    records = []
    if arm["adapter"].startswith("adaptive"):
        from .codex_executor import CodexRunObservation, _MAX_OBSERVATION_BYTES

        seen = set()
        for path in sorted((output / "campaign" / "objects" / "v1" / "objects" / "sha256").rglob("*")):
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            if not stat.S_ISREG(info.st_mode):
                raise ExperimentError(f"telemetry source is not a regular file: {path}")
            # Retained evidence may include much larger opaque workspace/CAS
            # blobs. They cannot be observations under the observation schema
            # and must not consume the JSON read bound or invalidate the trial.
            if info.st_size > _MAX_OBSERVATION_BYTES:
                continue
            payload = regular_bytes(path, limit=_MAX_OBSERVATION_BYTES)
            if b'"record_type":"CodexRunObservation@1"' not in payload:
                continue
            try:
                raw = json.loads(payload)
            except (ValueError, UnicodeError):
                continue
            if type(raw) is not dict or raw.get("record_type") != "CodexRunObservation@1":
                continue
            observation = CodexRunObservation.from_bytes(payload)
            digest = sha256_digest(payload)
            if digest not in seen:
                seen.add(digest)
                records.append(observation.telemetry.to_dict())
        fields = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens",
                  "tool_calls", "network_requests", "wall_time_ms")
        source = "CodexRunObservation@1"
    elif arm["adapter"] == "openprover":
        for path in sorted((output / "openprover" / "steps").glob("step_*/meta.toml")):
            record = tomllib.loads(regular_bytes(path).decode())
            if "planner" in record:
                records.append(record["planner"])
            records.extend(record.get("workers", []))
        fields = ("input_tokens", "output_tokens", "cache_creation_tokens", "cache_read_tokens", "cost_usd")
        source = "OpenProver 1.0.1 step metadata (upstream missing values may be zero)"
    else:
        return None
    for record in records:
        if type(record) is not dict:
            raise ExperimentError("malformed native telemetry record")
        for key in fields:
            value = record.get(key)
            if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
                raise ExperimentError("malformed native telemetry measurement")
    return {"source": source, "coverage": "retained_records_only", "records": len(records),
            "measurements": {key: aggregate([record.get(key) for record in records])
                             if records else aggregate([None]) for key in fields}}


def wilson(successes, count):
    z = 1.959963984540054
    fraction = successes / count
    denominator = 1 + z * z / count
    center = (fraction + z * z / (2 * count)) / denominator
    radius = z * math.sqrt(fraction * (1 - fraction) / count + z * z / (4 * count * count)) / denominator
    return [max(0.0, center - radius), min(1.0, center + radius)]


def process_metrics(process):
    """Observed launcher overlap, explicitly not productive/CPU concurrency."""
    events = process.get("events", [])
    starts, intervals = {}, []
    for event in events:
        index = event["instance"]
        if event["kind"] in {"process_started", "process_restarted"}:
            starts[index] = event["elapsed_ms"]
        elif event["kind"] in {"process_exited", "process_stopped", "fault_kill"} and index in starts:
            intervals.append((starts.pop(index), event["elapsed_ms"]))
    boundaries = sorted({value for interval in intervals for value in interval})
    active_ms = overlap_ms = peak = 0
    for left, right in zip(boundaries, boundaries[1:]):
        active = sum(start <= left and end >= right for start, end in intervals)
        if active:
            active_ms += right - left
        if active >= 2:
            overlap_ms += right - left
        peak = max(peak, active)
    return {"observed_process_time_ms": sum(end - start for start, end in intervals),
            "any_process_active_ms": active_ms, "multiple_processes_active_ms": overlap_ms,
            "peak_processes": peak,
            "faults_injected": sum(event["kind"] == "fault_kill" for event in events),
            "faults_missed": sum(event["kind"] in {"fault_missed_already_exited", "fault_not_reached"} for event in events),
            "meaning": "launcher lifetimes; not useful-work overlap or remote worker utilization"}


def summarize(record, rows):
    spec = record["spec"]
    arms = {}
    for arm in spec["arms"]:
        selected = [row for row in rows if row["arm"] == arm["id"]]
        valid = [row for row in selected if row["status"] == "completed"]
        successes = sum(row["success"] for row in selected)
        count = len(selected)
        metrics = {}
        for key in USAGE_FIELDS:
            metrics[key] = aggregate([row.get("usage", {}).get(key) for row in selected])
        metrics["producer_elapsed_ms"] = aggregate([row.get("producer_elapsed_ms") for row in selected])
        metrics["checker_elapsed_ms"] = aggregate([row.get("checker_elapsed_ms") for row in selected])
        metrics["trial_elapsed_ms"] = aggregate([row.get("trial_elapsed_ms") for row in selected])
        obligations = sum(row["obligation_count"] for row in selected)
        arms[arm["id"]] = {
            "planned_trials": count, "completed_trials": len(valid), "successes": successes,
            "success_fraction": successes / count,
            "success_wilson_95": wilson(successes, count),
            "proved_obligations": sum(row.get("proved_count", 0) for row in selected),
            "planned_obligations": obligations, "usage": metrics,
            "cost_per_success_usd": (metrics["cost_usd"]["total"] / successes
                                     if successes and metrics["cost_usd"]["total"] is not None else None),
        }
    reference = spec["arms"][0]["id"]
    paired = []
    for arm in spec["arms"][1:]:
        other = arm["id"]
        differences = []
        for task in spec["tasks"]:
            for repetition in range(spec["repetitions"]):
                pair = {row["arm"]: row for row in rows
                        if row["task"] == task["id"] and row["repetition"] == repetition}
                differences.append(int(pair[other]["success"]) - int(pair[reference]["success"]))
        paired.append({"reference": reference, "arm": other, "pairs": len(differences),
                       "wins": differences.count(1), "losses": differences.count(-1),
                       "ties": differences.count(0), "success_fraction_difference": sum(differences) / len(differences)})
    return {
        "profile": "proofgraph.research.experiment-report/1", "experiment_digest": record["digest"],
        "authority_effect": "none", "comparison": spec["comparison"],
        "complete": all(row["status"] not in {"missing", "interrupted"} for row in rows),
        "arms": arms, "paired_comparisons": paired, "trials": rows,
        "task_strata": [{"task": task["id"], "arm": arm["id"],
                         "planned_trials": spec["repetitions"],
                         "successes": sum(row["success"] for row in rows
                                          if row["task"] == task["id"] and row["arm"] == arm["id"])}
                        for task in spec["tasks"] for arm in spec["arms"]],
        "enforcement": {
            "input_files": "content hashes checked before and after each invocation",
            "elapsed_time": "local process-group deadline; detached/remote work requires backend containment",
            "output_bytes": "aggregate local output tree sampled every 20 ms; not a filesystem quota",
            "worker_time": "reserved launcher slots times deadline; backend concurrency is not independently attested",
            "tokens_and_money": ("native Responses gateway: preflight input count, provider output cap, durable shared reservations and frozen cost upper-bound rates"
                                 if "model_gateway" in spec.get("controls", {}) else "durable reservation ledger for participating trusted adapters; alternate dispatch is not intercepted"
                                 if spec.get("controls", {}).get("admission_budget") is not None else
                                 "reported only; no shared hard budget"),
            "network_and_knowledge": ("offline Seatbelt producer: no network or fork; reads limited to system runtime and declared bindings"
                                      if spec.get("controls", {}).get("isolation") == "offline-seatbelt" else
                                      "declared backend policy; no OS sandbox or remote-service freeze"),
        },
        "completion_points": [
            {"trial": row["id"], "arm": row["arm"], "success": row["success"],
             "checked_at_trial_end_ms": row.get("trial_elapsed_ms") if row["status"] == "completed" else None,
             "input_tokens": row.get("usage", {}).get("input_tokens"),
             "output_tokens": row.get("usage", {}).get("output_tokens"),
             "cost_usd": row.get("usage", {}).get("cost_usd")}
            for row in rows
        ],
        "limitations": [
            "Frozen local bytes and declared implementations do not freeze model training data or remote services.",
            "Private working directories and environment allowlists are not an OS knowledge or network sandbox.",
            "Worker-time is reserved capacity, not measured CPU/GPU time or an enforced token/dollar budget.",
            "Usage is producer-reported; missing or incomplete measurements remain null.",
            "Success is the pinned task checker's verdict, not production proofGraph certification.",
            "Wilson intervals are descriptive pooled intervals; tasks/repetitions may be correlated.",
            "Lemma reuse, novelty, recovery overhead and productive concurrency require domain/event instrumentation.",
        ],
    }
