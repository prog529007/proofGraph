"""Small adapters for existing runners; no model or proof-search implementation."""

from __future__ import annotations

import os
from pathlib import Path
import shutil

from .experiment_spec import ExperimentError


# Everything else is owned by the experiment. In particular, users cannot
# override the task, concurrency, model, resume behavior, or budget via options.
ADAPTIVE_OPTIONS = {
    "--codex", "--codex-home", "--claude", "--claude-home", "--bubblewrap", "--python", "--shell", "--lean",
    "--cadical", "--linux-profile", "--worker-platform", "--runtime-root", "--node-tool-calls",
    "--node-search-events", "--node-memory-high-bytes", "--node-memory-bytes",
    "--node-swap-bytes", "--node-processes", "--host-memory-reserve-bytes",
    "--max-children", "--model-profile",
}
OPENPROVER_OPTIONS = {"--provider-url", "--effort", "--repl-dir"}


def validate_options(arm):
    options = arm["options"]
    if arm["adapter"] == "command":
        if options:
            raise ExperimentError("command adapters take arguments in command.argv")
        return
    allowed = OPENPROVER_OPTIONS if arm["adapter"] == "openprover" else ADAPTIVE_OPTIONS
    if len(options) % 2 or any(options[i] not in allowed for i in range(0, len(options), 2)):
        raise ExperimentError("adapter option is not an allowed flag/value pair")
    if any(item.startswith("-") for item in options[1::2]):
        raise ExperimentError("adapter option value cannot be another flag")
    if len(set(options[::2])) != len(options[::2]):
        raise ExperimentError("duplicate adapter option")
    # A command prefix is an executable / interpreter invocation, not a second
    # place to smuggle native CLI options. No shell parsing is ever performed.
    if any(item.startswith("--") for item in arm["command"]["argv"]):
        raise ExperimentError("native adapter flags belong in options")
    if arm["adapter"] == "openprover" and "-P" in arm["command"]["argv"]:
        raise ExperimentError("OpenProver worker count is managed by the experiment")


def adaptive_model_profile(arm):
    from .adaptive_codex import ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES
    options = dict(zip(arm["options"][::2], arm["options"][1::2]))
    profile = options.get("--model-profile", ADAPTIVE_DEFAULT_MODEL_PROFILE)
    if profile not in ADAPTIVE_MODEL_PROFILES:
        raise ExperimentError("unsupported adaptive model profile")
    if arm["model"] != ADAPTIVE_MODEL_PROFILES[profile][1]:
        raise ExperimentError("declared model differs from adaptive model profile")
    return profile


def allocation(arm, budget):
    validate_options(arm)
    independent = arm["adapter"] == "adaptive-independent"
    instances = arm["workers"] if independent else 1
    slots = 1 if independent else arm["workers"]
    if arm["adapter"] == "openprover":
        slots += 1  # Reserve planner capacity as well as worker capacity.
    duration = min(budget["wall_time_ms"], budget["worker_time_ms"] // (instances * slots))
    if duration < 1:
        raise ExperimentError("worker-time budget is below the minimum allocation")
    return {"instances": instances, "slots_per_instance": slots,
            "instance_wall_time_ms": duration,
            "reserved_worker_time_ms": duration * instances * slots}


def environment(command, home):
    # No implicit credential/environment forwarding. An allowlisted secret's
    # *name* is frozen; its value is intentionally never retained in receipts.
    missing = [key for key in command["inherit_env"] if key not in os.environ]
    if missing:
        raise ExperimentError(f"missing inherited environment variables: {', '.join(missing)}")
    result = {key: os.environ[key] for key in command["inherit_env"]}
    result.update(command["env"])
    result.setdefault("HOME", str(home))
    result.setdefault("TMPDIR", str(home))
    result["PYTHONDONTWRITEBYTECODE"] = "1"
    return result


def protocol_argv(command, request):
    argv = command["argv"]
    if argv.count("{request}") != 1:
        raise ExperimentError("protocol command must contain one standalone {request} argument")
    return [str(request) if item == "{request}" else item for item in argv]


def producer_argv(arm, task, request_path, request):
    if arm["adapter"] == "command":
        return protocol_argv(arm["command"], request_path)
    prefix = arm["command"]["argv"]
    inputs = Path(request["inputs"])
    artifacts = Path(request["artifacts"])
    duration = request["allocation"]["instance_wall_time_ms"]
    if arm["adapter"].startswith("adaptive"):
        single = arm["adapter"] != "adaptive"
        count = 1 if single else arm["workers"]
        return prefix + [
            "--run-root", str(artifacts / "campaign"), "--problem", str(inputs / task["problem"]),
            "--workers", str(count), "--max-concurrent", str(count),
            "--max-nodes", str(1 if single else arm["node_limit"]),
            "--max-depth", str(0 if single else arm["node_limit"]),
            "--ui-port", "0",
            "--research-network", request["network"],
            "--node-wall-time-ms", str(min(duration, 90 * 60_000)),
            "--run-wall-time-ms", str(duration),
            "--node-output-bytes", str(min(request["output_bytes"], 4 * 1024 * 1024)),
        ] + (["--model-gateway-url", request["model_gateway_url"], "--codex-home", request["gateway_codex_home"]]
             if "model_gateway_url" in request else []) + arm["options"]
    # The original project remains frozen; OpenProver builds in a private copy.
    project = artifacts / "lean-project"
    shutil.copytree(inputs / task["lean_project"], project)
    for path in [project, *project.rglob("*")]:
        path.chmod(path.stat().st_mode | 0o200)
    return prefix + [
        str(artifacts / "openprover"), "--theorem", str(inputs / task["problem"]),
        "--lean-project", str(project), "--lean-theorem", str(inputs / task["lean_statement"]),
        "--model", arm["model"], "--max-workers", str(arm["workers"]),
        "--max-time", f"{max(1, (duration + 999) // 1000)}s", "--autonomous", "--headless",
        "--isolation" if request["network"] == "disabled" else "--no-isolation",
    ] + arm["options"]
