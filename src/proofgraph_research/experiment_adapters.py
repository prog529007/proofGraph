"""Small adapters for existing runners; no model or proof-search implementation."""

from __future__ import annotations

import os
from pathlib import Path
import shutil

from .experiment_spec import ExperimentError
from .codex_worker import validate_systemd_slice_name


# Everything else is owned by the experiment. In particular, users cannot
# override the task, concurrency, model, resume behavior, or enclosing budget
# via options. The optional per-node wall cap can only shorten that allocation.
ADAPTIVE_OPTIONS = {
    "--codex", "--codex-home", "--codex-auth-pool", "--claude", "--claude-home", "--claude-auth-pool", "--bubblewrap", "--python", "--shell", "--lean",
    "--cadical", "--linux-profile", "--worker-platform", "--runtime-root", "--node-tool-calls",
    "--node-search-events", "--node-memory-high-bytes", "--node-memory-bytes",
    "--node-swap-bytes", "--node-processes", "--host-memory-reserve-bytes",
    "--max-children", "--node-wall-time-ms", "--systemd-slice", "--model-profile",
    "--large-evidence-file-bytes", "--large-evidence-total-bytes",
    "--node-tool-threads",
}
OPENPROVER_OPTIONS = {"--provider-url", "--effort", "--repl-dir"}
# The launcher accepts these flags more than once.
REPEATABLE_OPTIONS = {"--runtime-root"}
# Experiments frozen before model profiles existed declare only the model; the
# launcher then ran this profile, which such an arm therefore still selects.
LEGACY_MODEL_PROFILES = {"gpt-5.6-sol": "gpt-5.6-sol-max"}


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
    flags = [flag for flag in options[::2] if flag not in REPEATABLE_OPTIONS]
    if len(set(flags)) != len(flags):
        raise ExperimentError("duplicate adapter option")
    transport = dict(zip(options[::2], options[1::2]))
    if "--node-tool-threads" in transport:
        from .native_resources import tool_environment
        try:
            count = int(transport["--node-tool-threads"])
            if str(count) != transport["--node-tool-threads"]:
                raise ValueError("noncanonical tool thread count")
            tool_environment(count)
        except ValueError as exc:
            raise ExperimentError(str(exc)) from exc
    try:
        from .large_evidence import validate_limits
        transport_limits = [int(transport.get(flag, "0")) for flag in
                            ("--large-evidence-file-bytes", "--large-evidence-total-bytes")]
        for flag, value in zip(("--large-evidence-file-bytes", "--large-evidence-total-bytes"), transport_limits):
            if flag in transport and str(value) != transport[flag]:
                raise ValueError("large evidence limits must be canonical integers")
        validate_limits(*transport_limits)
    except ValueError as exc:
        raise ExperimentError(str(exc)) from exc
    if "--systemd-slice" in options[::2]:
        if options[::2].count("--systemd-slice") != 1:
            raise ExperimentError("systemd slice option must occur exactly once")
        try:
            validate_systemd_slice_name(options[options.index("--systemd-slice") + 1])
        except ValueError as exc:
            raise ExperimentError(str(exc)) from exc
    if "--node-wall-time-ms" in options[::2]:
        if options[::2].count("--node-wall-time-ms") != 1:
            raise ExperimentError("per-node wall-time option must occur exactly once")
        value = options[options.index("--node-wall-time-ms") + 1]
        try:
            cap = int(value)
        except ValueError as exc:
            raise ExperimentError("per-node wall-time cap must be a positive integer") from exc
        if cap < 1 or str(cap) != value:
            raise ExperimentError("per-node wall-time cap must be a positive integer")
    # A command prefix is an executable / interpreter invocation, not a second
    # place to smuggle native CLI options. No shell parsing is ever performed.
    if any(item.startswith("--") for item in arm["command"]["argv"]):
        raise ExperimentError("native adapter flags belong in options")
    if arm["adapter"] == "openprover" and "-P" in arm["command"]["argv"]:
        raise ExperimentError("OpenProver worker count is managed by the experiment")


def adaptive_model_profile(arm):
    from .adaptive_codex import ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES
    options = dict(zip(arm["options"][::2], arm["options"][1::2]))
    profile = options.get("--model-profile",
                          LEGACY_MODEL_PROFILES.get(arm["model"], ADAPTIVE_DEFAULT_MODEL_PROFILE))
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
    validate_options(arm)
    if arm["adapter"] == "command":
        return protocol_argv(arm["command"], request_path)
    prefix = arm["command"]["argv"]
    inputs = Path(request["inputs"])
    artifacts = Path(request["artifacts"])
    duration = request["allocation"]["instance_wall_time_ms"]
    if arm["adapter"].startswith("adaptive"):
        stream = arm["adapter"] == "adaptive-stream"
        single = arm["adapter"] in {"adaptive-single", "adaptive-independent"}
        count = 1 if single else arm["workers"]
        node_limit = "unlimited" if arm["node_limit"] is None else str(arm["node_limit"])
        node_duration = min(duration, 90 * 60_000)
        # The launcher's own default may differ from the profile this arm was
        # frozen with; always pass the resolved profile explicitly.
        options = ([] if "--model-profile" in arm["options"][::2] or "model" not in arm
                   else ["--model-profile", adaptive_model_profile(arm)])
        for flag, value in zip(arm["options"][::2], arm["options"][1::2]):
            if flag == "--node-wall-time-ms":
                node_duration = min(node_duration, int(value))
            else:
                options.extend((flag, value))
        deadline_options = []
        if "deadline_unix_ms" in request:
            deadline = request["deadline_unix_ms"]
            headroom = request.get("native_export_headroom_ms", 0)
            if (type(deadline) is not int or deadline < 1 or type(headroom) is not int
                    or not 0 <= headroom < duration or deadline <= headroom):
                raise ExperimentError("invalid native experiment deadline")
            # Keep process cleanup/export inside the enclosing allocation. The
            # launcher also clamps this absolute cutoff by its relative cap.
            deadline_options = ["--deadline-unix-ms", str(deadline - headroom)]
        return prefix + [
            "--run-root", str(artifacts / "campaign"), "--problem", str(inputs / task["problem"]),
            "--workers", str(count), "--max-concurrent", str(count),
            "--max-nodes", "1" if single else node_limit,
            "--max-depth", "0" if single else node_limit,
            "--ui-port", "0",
            "--research-network", request["network"],
            "--node-wall-time-ms", str(node_duration),
            "--run-wall-time-ms", str(duration),
            "--node-output-bytes", str(min(request["output_bytes"], 4 * 1024 * 1024)),
        ] + deadline_options + (["--research-mode", "single-stream"] if stream else []) + (
            ["--scratch-root", request["scratch_root"]] if "scratch_root" in request else []
        ) + (["--model-gateway-url", request["model_gateway_url"], "--codex-home", request["gateway_codex_home"]]
             if "model_gateway_url" in request else []) + options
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
