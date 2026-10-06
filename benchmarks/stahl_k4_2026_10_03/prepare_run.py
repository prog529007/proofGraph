#!/usr/bin/env python3
"""Prepare a frozen-input Stahl comparison; this command never launches research."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import re
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_codex import ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES
from proofgraph_research.codex_worker import validate_systemd_slice_name
from proofgraph_research.experiment_runner import schedule
from proofgraph_research.experiment_evidence import native_storage_policy, disk_requirement
from proofgraph_research.native_resources import DEFAULT_NODE_TASKS
from proofgraph_research.experiment_spec import identity, read_json, validate, write_new


GIB = 1024**3


def _cpus(value):
    if (type(value) is not str or len(value) > 4096
            or re.fullmatch(r"(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*))?(?:,(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*))?)*", value) is None):
        raise ValueError("CPU partitions must be canonical IDs or ranges")
    intervals = []
    for item in value.split(","):
        bounds = item.split("-")
        start, end = int(bounds[0]), int(bounds[-1])
        if (end < start or len(bounds) == 2 and start == end
                or intervals and start <= intervals[-1][1]):
            raise ValueError("CPU partitions must be ordered, disjoint ranges")
        intervals.append((start, end))
    return intervals


def prepare(destination, source, runtime, codex_home, *, hours=24, adaptive_workers=4,
            research_memory_gib=48, host_reserve_gib=32, execution_mode="concurrent",
            baseline_cpus="0-13", adaptive_cpus="14-27",
            baseline_systemd_slice="proofgraph-stahl-control.slice",
            adaptive_systemd_slice="proofgraph-stahl-adaptive.slice",
            baseline_auth_pool=None, adaptive_auth_pool=None, runtime_roots=(),
            model_profile=ADAPTIVE_DEFAULT_MODEL_PROFILE, lrat_check=None, lrat_metadata=None,
            retained_gib=32):
    storage_policy = native_storage_policy(retained_gib)
    if type(hours) is not int or hours not in (6, 12, 24):
        raise ValueError("campaign hours must be 6, 12, or 24")
    if type(adaptive_workers) is not int or not 1 <= adaptive_workers <= 4:
        raise ValueError("adaptive workers must be an integer in 1..4")
    if execution_mode not in {"concurrent", "sequential"}:
        raise ValueError("execution mode must be concurrent or sequential")
    for label, value in (("research RAM", research_memory_gib), ("host reserve", host_reserve_gib)):
        if type(value) is not int or value < 1:
            raise ValueError(f"{label} must be a positive integer in GiB")
    if research_memory_gib % adaptive_workers:
        raise ValueError("research RAM must divide exactly across adaptive workers")
    if model_profile not in ADAPTIVE_MODEL_PROFILES or ADAPTIVE_MODEL_PROFILES[model_profile][0] != "codex":
        raise ValueError("this benchmark requires a supported Codex model profile")
    baseline_intervals, adaptive_intervals = _cpus(baseline_cpus), _cpus(adaptive_cpus)
    if sum(b - a + 1 for a, b in baseline_intervals) != sum(b - a + 1 for a, b in adaptive_intervals):
        raise ValueError("both arms require the same aggregate CPU count")
    if execution_mode == "concurrent" and any(max(a, c) <= min(b, d)
            for a, b in baseline_intervals for c, d in adaptive_intervals):
        raise ValueError("concurrent CPU partitions must be disjoint")
    for name in (baseline_systemd_slice, adaptive_systemd_slice):
        validate_systemd_slice_name(name)
    if baseline_systemd_slice == adaptive_systemd_slice:
        raise ValueError("each arm requires its own named resource slice")
    if (baseline_auth_pool is None) != (adaptive_auth_pool is None):
        raise ValueError("provide both authentication pools or neither")
    destination = Path(destination).absolute()
    source = Path(source).resolve(strict=True)
    codex_home = Path(codex_home).resolve(strict=True)
    runtime = {key: Path(path).resolve(strict=True) for key, path in runtime.items()}
    required = {"python", "codex", "bubblewrap", "shell", "lean", "cadical"}
    if not required <= runtime.keys():
        raise ValueError("runtime must supply Python, Codex, Bubblewrap, shell, Lean and CaDiCaL")
    if any(not path.is_file() for path in runtime.values()) or not source.is_dir() or not codex_home.is_dir():
        raise ValueError("runtime files, source directory or Codex home are unavailable")
    roots = tuple(sorted(Path(root).resolve(strict=True) for root in runtime_roots))
    if len(set(roots)) != len(roots) or any(not root.is_dir() or root == Path(root.anchor) for root in roots):
        raise ValueError("runtime roots must be unique directories below the filesystem root")
    if baseline_auth_pool is not None:
        baseline_auth_pool = Path(baseline_auth_pool).resolve(strict=True)
        adaptive_auth_pool = Path(adaptive_auth_pool).resolve(strict=True)
        pools = (baseline_auth_pool, adaptive_auth_pool)
        if (any(not pool.is_dir() for pool in pools)
                or baseline_auth_pool == adaptive_auth_pool
                or baseline_auth_pool in adaptive_auth_pool.parents
                or adaptive_auth_pool in baseline_auth_pool.parents):
            raise ValueError("authentication pools must be separate directories")
        plan_root = destination.resolve()
        if any(pool == plan_root or pool in plan_root.parents or plan_root in pool.parents for pool in pools):
            raise ValueError("authentication pools must be outside the plan tree")
    if lrat_check is None:
        raise ValueError("a scored Stahl plan requires an explicitly pinned LRAT checker")
    lrat_check = Path(lrat_check).resolve(strict=True)
    if not lrat_check.is_file():
        raise ValueError("LRAT checker must name a pinned executable file")
    lrat_build = None
    if lrat_metadata is not None:
        lrat_metadata = Path(lrat_metadata).resolve(strict=True)
        lrat_build = read_json(lrat_metadata)
        if (type(lrat_build) is not dict or lrat_build.get("profile") != "stahl-full-lrat-text-v1"
                or lrat_build.get("binary_digest") != sha256_digest(lrat_check.read_bytes())
                or lrat_build.get("authority") != "benchmark-computational-replay-only"):
            raise ValueError("LRAT build metadata must identify the exact benchmark checker")
    loader = importlib.util.spec_from_file_location("stahl_case_study_inputs", Path(__file__).with_name("build.py"))
    builder = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(builder)
    files = builder.public_files(hours=hours, source_root=source)
    if lrat_build is not None:
        if lrat_build.get("generated_source_digest") != sha256_digest(files["stahl_lrat_checker.c"]):
            raise ValueError("LRAT build metadata must match the exact public checker source")
        files["lrat-checker-build.json"] = canonical_json_bytes(lrat_build) + b"\n"
    duration_ms = hours * 3_600_000
    destination.mkdir(mode=0o700)
    inputs = destination / "inputs"
    inputs.mkdir(mode=0o700)
    for name, payload in files.items():
        with (inputs / name).open("xb") as output:
            output.write(payload)
    runtime_manifest = {key: {"path": str(path), "digest": identity(path)}
                        for key, path in sorted(runtime.items())}
    runtime_manifest["lrat_check"] = {"path": str(lrat_check), "digest": identity(lrat_check)}
    if lrat_metadata is not None:
        runtime_manifest["lrat_build_metadata"] = {"path": str(lrat_metadata), "digest": identity(lrat_metadata)}
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": str(source),
                   "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    bindings = sorted({str(source), *(str(path) for path in runtime.values())})

    def command(*, checker=False):
        module = "proofgraph_research.experiment_stahl_checker" if checker else "proofgraph_research.adaptive_local"
        value = {"argv": [str(runtime["python"]), "-B", "-m", module] + (["{request}"] if checker else []),
                 "bindings": bindings.copy(), "env": environment.copy(), "inherit_env": []}
        if checker and lrat_check is not None:
            value["bindings"].append(str(lrat_check))
            value["env"]["PROOFGRAPH_STAHL_LRAT_CHECK"] = str(lrat_check)
            if lrat_metadata is not None:
                value["bindings"].append(str(lrat_metadata))
        return value

    arms = []
    for name, adapter, workers, resource_slice, auth_pool in (
            ("single_stream", "adaptive-stream", 1, baseline_systemd_slice, baseline_auth_pool),
            (f"adaptive{adaptive_workers}", "adaptive", adaptive_workers, adaptive_systemd_slice, adaptive_auth_pool)):
        memory = research_memory_gib * GIB // workers
        options = ["--codex-home", str(codex_home), "--worker-platform", "linux",
                   "--node-processes", str(DEFAULT_NODE_TASKS),
                   "--node-tool-threads", str(max(1, sum(b - a + 1 for a, b in baseline_intervals) // workers)),
                   "--linux-profile", "linux-x86_64", "--model-profile", model_profile,
                   "--node-wall-time-ms", "5400000", "--node-memory-high-bytes", str(memory * 4 // 5),
                   "--node-memory-bytes", str(memory), "--node-swap-bytes", "0",
                   "--host-memory-reserve-bytes", str(host_reserve_gib * GIB),
                   "--large-evidence-file-bytes", str(512 * 1024**2),
                   "--large-evidence-total-bytes", str(2 * GIB),
                   "--systemd-slice", resource_slice]
        for key in sorted(required):
            options += ["--" + key, str(runtime[key])]
        if auth_pool is not None:
            options += ["--codex-auth-pool", str(auth_pool)]
        for root in roots:
            options += ["--runtime-root", str(root)]
        arms.append({"id": name, "adapter": adapter, "workers": workers, "node_limit": None,
                     "model": ADAPTIVE_MODEL_PROFILES[model_profile][1], "command": command(), "options": options})
    spec = {
        "schema_version": 2, "name": f"stahl-k4-{hours}hour-2026-10-03",
        "comparison": "controlled", "repetitions": 1, "order_seed": 20261003,
        "budget": {"wall_time_ms": duration_ms, "worker_time_ms": adaptive_workers * duration_ms,
                   "checker_time_ms": 900_000, "output_bytes": 64 * 1024**2},
        "knowledge": {"network": "open", "runtime_fingerprint": sha256_digest(canonical_json_bytes(runtime_manifest)),
                      "description": f"Prospective Stahl KG(11,4) 45-fold coloring discovery case study. Two {execution_mode} "
                      f"{hours}-hour methods, one continuing checkpointed ProofGraph researcher versus {adaptive_workers}-worker "
                      "adaptive ProofGraph. Identical starting files and model/reasoning, full research internet, "
                      "equal aggregate maximum local CPU count and research RAM, fresh starts. Model expenditure is "
                      "observed retrospectively, not matched or hard capped; no equal-inference efficiency claim. "
                      "The serial control uses the native checked-packet/checkpoint harness, not vanilla Codex. "
                      "Independent witness/LRAT checking is separate and equally bounded; prose/Lean proposals "
                      "require manual or separately qualified formal review. Remote literature and provider state are not frozen. "
                      f"Frozen declared resource policy: each arm {research_memory_gib} GiB; control CPUs {baseline_cpus} "
                      f"in {baseline_systemd_slice}; adaptive CPUs {adaptive_cpus} in {adaptive_systemd_slice}; "
                      f"host reserve {host_reserve_gib} GiB. Actual cgroup enforcement requires host preflight."},
        "controls": {"isolation": "declared", "read_paths": [], "admission_budget": None, "faults": [],
                     "native_storage": storage_policy},
        "tasks": [{"id": "stahl_11_4_45", "inputs": str(inputs), "problem": "problem.txt",
                   "obligations": builder.obligation_ids(), "checker": command(checker=True),
                   "lean_project": None, "lean_statement": None}],
        "arms": arms,
    }
    validate(spec)
    resources = {
        "single_stream": {"cpus": baseline_cpus, "systemd_slice": baseline_systemd_slice,
                          "research_memory_bytes": research_memory_gib * GIB, "researchers": 1},
        f"adaptive{adaptive_workers}": {"cpus": adaptive_cpus, "systemd_slice": adaptive_systemd_slice,
                                       "research_memory_bytes": research_memory_gib * GIB, "researchers": adaptive_workers},
    }
    write_new(destination / "spec.json", spec)
    write_new(destination / "runtime-manifest.json", runtime_manifest)
    write_new(destination / "protocol.json", {
        "schema_version": 1, "case_study": "prospective-open-problem-discovery", "execution_mode": execution_mode,
        "resources": resources, "host_reserve_bytes": host_reserve_gib * GIB,
        "resource_enforcement": "externally configured Linux systemd slices; verify before launch",
        "per_method_allocation_ms": duration_ms, "per_method_independent_checker_ms": 900_000,
        "planned_trials": [row["id"] for row in schedule(spec)], "model_profile": model_profile,
        "same_inference_budget": False, "same_maximum_local_resource_capacity": True,
        "raw_codex_control": False, "fresh_start_no_previous_findings": True,
        "deadline_synthesis_inside_allocation": True, "independent_checking_outside_research_allocation": True,
        "disk_capacity_plan": disk_requirement(spec, 2 if execution_mode == "concurrent" else 1),
        "lrat_build_metadata_supplied": lrat_build is not None,
        "large_evidence": {"file_bytes": 512 * 1024**2, "per_attempt_total_bytes": 2 * GIB,
                           "per_arm_retained_bytes": storage_policy["retained_bytes"],
                           "retained_budget_includes_chunks_reassembled_files_and_logs": True},
        "alternative_outcomes": {"lower125": "progress to chi45 >= 125", "lower126": "chi45 >= 126",
                                 "counterexample125": "chi45 <= 125; refutes the conjectured value"},
        "all_obligations_success_is_meaningful": False,
        "analysis": "Report per-obligation certificates and blinded mathematical review; mutually exclusive routes must not be summed as independent tasks.",
        "account_usage_shortfall": "An early quota-triggered wrap-up remains an observed truncated allocation, not a completed full-duration benchmark.",
        "input_digests": {name: sha256_digest(payload) for name, payload in sorted(files.items())},
    })
    return spec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--hours", type=int, choices=(6, 12, 24), default=24)
    parser.add_argument("--adaptive-workers", type=int, choices=range(1, 5), default=4)
    parser.add_argument("--research-memory-gib", type=int, default=48)
    parser.add_argument("--host-reserve-gib", type=int, default=32)
    parser.add_argument("--retained-gib", type=int, default=32)
    parser.add_argument("--execution-mode", choices=("concurrent", "sequential"), default="concurrent")
    parser.add_argument("--baseline-cpus", default="0-13")
    parser.add_argument("--adaptive-cpus", default="14-27")
    parser.add_argument("--baseline-systemd-slice", default="proofgraph-stahl-control.slice")
    parser.add_argument("--adaptive-systemd-slice", default="proofgraph-stahl-adaptive.slice")
    parser.add_argument("--baseline-auth-pool", type=Path)
    parser.add_argument("--adaptive-auth-pool", type=Path)
    parser.add_argument("--runtime-root", type=Path, action="append", default=[])
    parser.add_argument("--model-profile", choices=[name for name, profile in ADAPTIVE_MODEL_PROFILES.items()
                                                  if profile[0] == "codex"], default=ADAPTIVE_DEFAULT_MODEL_PROFILE)
    parser.add_argument("--lrat-check", type=Path, required=True)
    parser.add_argument("--lrat-metadata", type=Path, help="JSON emitted by lrat_profile.py build, supplied identically to both arms")
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    for key in ("codex", "bubblewrap", "shell", "lean", "cadical", "codex-home"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    runtime = {key: getattr(args, key) for key in ("python", "codex", "bubblewrap", "shell", "lean", "cadical")}
    prepare(args.destination, args.source_root, runtime, args.codex_home, hours=args.hours,
            adaptive_workers=args.adaptive_workers, research_memory_gib=args.research_memory_gib,
            host_reserve_gib=args.host_reserve_gib, execution_mode=args.execution_mode,
            baseline_cpus=args.baseline_cpus, adaptive_cpus=args.adaptive_cpus,
            baseline_systemd_slice=args.baseline_systemd_slice, adaptive_systemd_slice=args.adaptive_systemd_slice,
            baseline_auth_pool=args.baseline_auth_pool, adaptive_auth_pool=args.adaptive_auth_pool,
            runtime_roots=args.runtime_root, model_profile=args.model_profile, lrat_check=args.lrat_check,
            lrat_metadata=args.lrat_metadata, retained_gib=args.retained_gib)
    print(f"Prepared exactly two {args.execution_mode} trials, {args.hours} hours each; nothing launched.")
    print(args.destination.absolute() / "spec.json")


if __name__ == "__main__":
    main()
