#!/usr/bin/env python3
"""Run a development pilot sequentially, stopping on infrastructure failures.

This is an operator wrapper around the frozen experiment protocol, not another
search implementation. Negative mathematical verdicts still consume their slot
and continue normally. Stopping never retries a started trial or changes a plan.
"""

from __future__ import annotations

import argparse
import fcntl
from pathlib import Path
import signal

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.experiment_adapters import allocation
from proofgraph_research.experiment_runner import report, run_trial, schedule, unseal
from proofgraph_research.experiment_spec import load, verify_command


def stop_reason(result):
    if result["status"] in {"invalid", "checker_failed", "output_limit"}:
        return result["status"]
    producer = result.get("producer", {})
    if (producer.get("status") == "failed"
            and producer.get("elapsed_ms", 60_001) <= 60_000
            and not result.get("proved_count")):
        return "early_producer_failure"
    return None


def emit(value):
    print(canonical_json_bytes(value).decode(), flush=True)


def run_guarded(root):
    root = Path(root).resolve(strict=True)
    record = load(root)
    with (root / "run.lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        controls = record["spec"].get("controls", {})
        if controls.get("read_paths"):
            verify_command({"bindings": controls["read_paths"]})
        for arm in record["spec"]["arms"]:
            allocation(arm, record["spec"]["budget"])
            verify_command(arm["command"])
        for task in record["spec"]["tasks"]:
            verify_command(task["checker"])
        (root / "trials").mkdir(mode=0o700, exist_ok=True)
        for row in schedule(record["spec"]):
            trial = root / "trials" / row["id"]
            if trial.exists():
                if not (trial / "result.json").is_file():
                    emit({"event": "pilot_stopped", "trial": row["id"],
                          "reason": "previous_interrupted_trial"})
                    return 2
                result = unseal(trial / "result.json")
            else:
                emit({"event": "trial_started", **row})
                result = run_trial(root, record, row)
                emit({"event": "trial_finished", "trial": row["id"],
                      "status": result["status"], "success": result["success"],
                      "producer_elapsed_ms": result.get("producer_elapsed_ms"),
                      "error": result.get("error")})
            reason = stop_reason(result)
            if reason is not None:
                emit({"event": "pilot_stopped", "trial": row["id"], "reason": reason})
                return 2
    emit({"event": "pilot_finished", "report": report(root)})
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    try:
        return run_guarded(args.root)
    except KeyboardInterrupt:
        emit({"event": "pilot_stopped", "reason": "operator_interrupt"})
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
