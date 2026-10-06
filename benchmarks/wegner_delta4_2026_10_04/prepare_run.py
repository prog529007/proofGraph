#!/usr/bin/env python3
"""Prepare exactly two Wegner research trials; never launch models or compute."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import re
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_codex import ADAPTIVE_MODEL_PROFILES
from proofgraph_research.codex_worker import validate_systemd_slice_name
from proofgraph_research.deadline_synthesis import DeadlineSynthesisPlan
from proofgraph_research.experiment_runner import schedule
from proofgraph_research.experiment_evidence import native_storage_policy, disk_requirement
from proofgraph_research.native_resources import DEFAULT_NODE_TASKS
from proofgraph_research.experiment_spec import identity, validate, write_new


GIB = 1024**3
MODEL_PROFILE = "gpt-6.1-sol-xhigh"
RUNTIME_NAMES = ("python", "codex", "bubblewrap", "shell", "lean", "cadical")


def _cpu_ids(value):
    """Validate declared masks; actual SMT sibling ownership is a host gate."""
    number = r"(?:0|[1-9][0-9]*)"
    if (type(value) is not str or len(value) > 4096
            or re.fullmatch(rf"{number}(?:-{number})?(?:,{number}(?:-{number})?)*", value) is None):
        raise ValueError("CPU partitions must be canonical IDs or ranges")
    cpus = set()
    previous = -1
    for item in value.split(","):
        bounds = item.split("-")
        start, end = int(bounds[0]), int(bounds[-1])
        if (end < start or len(bounds) == 2 and start == end
                or start <= previous or end - start > 4096):
            raise ValueError("CPU partitions must be ordered, disjoint ranges")
        cpus.update(range(start, end + 1))
        previous = end
    return cpus


def _load_builder():
    loader = importlib.util.spec_from_file_location(
        "wegner_public_inputs", Path(__file__).with_name("build.py"))
    builder = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(builder)
    return builder


def prepare(destination, source, runtime, codex_home, *, hours=24, adaptive_workers=4,
            research_memory_gib=48, host_reserve_gib=32, execution_mode="concurrent",
            baseline_cpus="0-6,16-22", adaptive_cpus="7-13,23-29",
            baseline_systemd_slice="proofgraph-wegner-control.slice",
            adaptive_systemd_slice="proofgraph-wegner-adaptive.slice",
            baseline_auth_pool=None, adaptive_auth_pool=None, runtime_roots=(),
            model_profile=MODEL_PROFILE, host_manifest=None, retained_gib=32):
    storage_policy = native_storage_policy(retained_gib)
    if type(hours) is not int or hours not in (6, 12, 24):
        raise ValueError("campaign hours must be 6, 12, or 24")
    if type(adaptive_workers) is not int or not 1 <= adaptive_workers <= 4:
        raise ValueError("adaptive workers must be an integer in 1..4")
    if execution_mode not in {"concurrent", "sequential"}:
        raise ValueError("execution mode must be concurrent or sequential")
    for label, value in (("research RAM", research_memory_gib), ("host admission reserve", host_reserve_gib)):
        if type(value) is not int or value < 1:
            raise ValueError(f"{label} must be a positive integer in GiB")
    if research_memory_gib % adaptive_workers:
        raise ValueError("research RAM must divide exactly across adaptive workers")
    if model_profile != MODEL_PROFILE or model_profile not in ADAPTIVE_MODEL_PROFILES:
        raise ValueError(f"this case-study protocol requires {MODEL_PROFILE}")
    baseline_ids, adaptive_ids = _cpu_ids(baseline_cpus), _cpu_ids(adaptive_cpus)
    if len(baseline_ids) != len(adaptive_ids):
        raise ValueError("both arms require the same aggregate CPU count")
    if execution_mode == "concurrent" and baseline_ids & adaptive_ids:
        raise ValueError("concurrent CPU partitions must be disjoint")
    for name in (baseline_systemd_slice, adaptive_systemd_slice):
        validate_systemd_slice_name(name)
    if baseline_systemd_slice == adaptive_systemd_slice:
        raise ValueError("each arm requires its own named resource slice")
    if baseline_auth_pool is None or adaptive_auth_pool is None:
        raise ValueError("a scored paired plan requires both independent authentication pools")
    destination = Path(destination).absolute()
    source = Path(source).resolve(strict=True)
    codex_home = Path(codex_home).resolve(strict=True)
    runtime = {key: Path(path).resolve(strict=True) for key, path in runtime.items()}
    if not set(RUNTIME_NAMES) <= runtime.keys():
        raise ValueError("runtime must supply Python, native Codex, Bubblewrap, shell, Lean and CaDiCaL")
    if any(not path.is_file() for path in runtime.values()) or not source.is_dir() or not codex_home.is_dir():
        raise ValueError("runtime files, source directory or Codex home are unavailable")
    roots = tuple(sorted(Path(root).resolve(strict=True) for root in runtime_roots))
    if len(set(roots)) != len(roots) or any(not root.is_dir() or root == Path(root.anchor) for root in roots):
        raise ValueError("runtime roots must be unique directories below the filesystem root")
    pools = tuple(Path(pool).resolve(strict=True) for pool in (baseline_auth_pool, adaptive_auth_pool))
    if (any(not pool.is_dir() for pool in pools) or pools[0] == pools[1]
            or pools[0] in pools[1].parents or pools[1] in pools[0].parents):
        raise ValueError("authentication pools must be separate, nonoverlapping directories")
    plan_root = destination.resolve()
    if any(pool == plan_root or pool in plan_root.parents or plan_root in pool.parents for pool in pools):
        raise ValueError("authentication pools must be outside the plan tree")
    # Credential contents are never opened, hashed, copied or frozen here.
    manifest_path = None if host_manifest is None else Path(host_manifest).resolve(strict=True)
    if manifest_path is not None and not manifest_path.is_file():
        raise ValueError("host manifest must be a public regular file")
    builder = _load_builder()
    files = builder.public_files(hours=hours, source_root=source)
    if manifest_path is not None:
        files["host-manifest.json"] = manifest_path.read_bytes()
    runtime_manifest = {key: {"path": str(path), "digest": identity(path)}
                        for key, path in sorted(runtime.items())}
    runtime_manifest["source"] = {"path": str(source), "digest": identity(source)}
    for index, root in enumerate(roots):
        runtime_manifest[f"runtime_root_{index:02d}"] = {
            "path": str(root),
            "coverage": "launcher runtime attestation and public host manifest; not a whole-filesystem snapshot",
        }
    if manifest_path is not None:
        runtime_manifest["host_manifest"] = {"path": str(manifest_path), "digest": identity(manifest_path)}
    duration_ms = hours * 3_600_000
    synthesis_plan = DeadlineSynthesisPlan.create(0, duration_ms)
    synthesis_reserve_ms = duration_ms - synthesis_plan.research_cutoff_unix_ms
    bindings = sorted({str(source), *(str(path) for path in runtime.values())})
    if manifest_path is not None:
        bindings.append(str(manifest_path))
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": str(source),
                   "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}

    def command(*, checker=False):
        module = "proofgraph_research.wegner_experiment_checker" if checker else "proofgraph_research.adaptive_local"
        return {"argv": [str(runtime["python"]), "-B", "-m", module] + (["{request}"] if checker else []),
                "bindings": bindings.copy(), "env": environment.copy(), "inherit_env": []}

    arms = []
    resources = {}
    for name, adapter, workers, cpus, resource_slice, auth_pool in (
            ("single_stream", "adaptive-stream", 1, baseline_cpus, baseline_systemd_slice, pools[0]),
            (f"adaptive{adaptive_workers}", "adaptive", adaptive_workers, adaptive_cpus, adaptive_systemd_slice, pools[1])):
        memory = research_memory_gib * GIB // workers
        options = ["--codex-home", str(codex_home), "--codex-auth-pool", str(auth_pool),
                   "--node-processes", str(DEFAULT_NODE_TASKS),
                   "--node-tool-threads", str(max(1, len(_cpu_ids(cpus)) // workers)),
                   "--worker-platform", "linux", "--linux-profile", "linux-x86_64",
                   "--model-profile", model_profile, "--node-wall-time-ms", "5400000",
                   "--node-memory-high-bytes", str(memory * 4 // 5), "--node-memory-bytes", str(memory),
                   "--node-swap-bytes", "0", "--host-memory-reserve-bytes", str(host_reserve_gib * GIB),
                   "--large-evidence-file-bytes", str(512 * 1024**2),
                   "--large-evidence-total-bytes", str(2 * GIB), "--systemd-slice", resource_slice]
        for key in RUNTIME_NAMES:
            options += ["--" + key, str(runtime[key])]
        for root in roots:
            options += ["--runtime-root", str(root)]
        arms.append({"id": name, "adapter": adapter, "workers": workers, "node_limit": None,
                     "model": ADAPTIVE_MODEL_PROFILES[model_profile][1], "command": command(), "options": options})
        resources[name] = {"cpus": cpus, "systemd_slice": resource_slice,
                           "research_memory_bytes": research_memory_gib * GIB, "researchers": workers}
    spec = {
        "schema_version": 2, "name": f"wegner-delta4-{hours}hour-2026-10-04",
        "comparison": "controlled", "repetitions": 1, "order_seed": 20261004,
        "budget": {"wall_time_ms": duration_ms, "worker_time_ms": adaptive_workers * duration_ms,
                   "checker_time_ms": 900_000, "output_bytes": 64 * 1024**2},
        "knowledge": {"network": "open", "runtime_fingerprint": sha256_digest(canonical_json_bytes(runtime_manifest)),
                      "description": f"Prospective Wegner planar degree-four square-coloring case study. Two {execution_mode} "
                      f"{hours}-hour methods, one continuing checkpointed ProofGraph researcher versus {adaptive_workers}-worker "
                      "adaptive ProofGraph. Universal target: eleven colors, from the reported twelve-color bound. "
                      "Identical fresh public inputs, model/reasoning and full research internet; matched aggregate maximum local "
                      "CPU and RAM ceilings, not matched/hard-capped model inference. Control is native checked-packet/checkpoint "
                      "research, not vanilla Codex. Universal theorems and reusable reductions require manual mathematical review; "
                      "bounded exact local certificates are diagnostic evidence, not novelty or universal-proof scores. "
                      "Remote literature/provider state are not frozen. "
                      f"Each arm {research_memory_gib} GiB RAM; control CPUs {baseline_cpus} in {baseline_systemd_slice}; "
                      f"adaptive CPUs {adaptive_cpus} in {adaptive_systemd_slice}; {host_reserve_gib} GiB per-campaign "
                      "host-admission reserve. CPU topology, slice enforcement and actual remaining host RAM require preflight."},
        "controls": {"isolation": "declared", "read_paths": [], "admission_budget": None, "faults": [],
                     "native_storage": storage_policy},
        "tasks": [{"id": "wegner_delta4", "inputs": str(destination / "inputs"), "problem": "problem.txt",
                   "obligations": builder.obligation_ids(), "checker": command(checker=True),
                   "lean_project": None, "lean_statement": None}],
        "arms": arms,
    }
    validate(spec)
    # Validate everything before creating the new-only destination.
    destination.mkdir(mode=0o700)
    inputs = destination / "inputs"
    inputs.mkdir(mode=0o700)
    for name, payload in files.items():
        with (inputs / name).open("xb") as output:
            output.write(payload)
    write_new(destination / "spec.json", spec)
    write_new(destination / "runtime-manifest.json", runtime_manifest)
    write_new(destination / "protocol.json", {
        "schema_version": 1, "case_study": "prospective-open-problem-discovery", "execution_mode": execution_mode,
        "resources": resources, "host_admission_reserve_bytes": host_reserve_gib * GIB,
        "host_admission_reserve_is_separate_allocated_cgroup": False,
        "resource_enforcement": "externally configured Linux systemd slices; verify whole-core SMT ownership and actual RAM before launch",
        "per_method_allocation_ms": duration_ms, "per_method_independent_checker_ms": 900_000,
        "planned_trials": [row["id"] for row in schedule(spec)], "model_profile": model_profile,
        "node_wall_time_ms": 5_400_000, "node_count_limit": None, "depth_limit": None,
        "same_inference_budget": False, "same_maximum_local_resource_capacity": True,
        "raw_codex_control": False, "fresh_start_no_previous_findings": True,
        "deadline_synthesis_inside_allocation": True, "deadline_synthesis_reserve_ms": synthesis_reserve_ms,
        "deadline_synthesis_policy": "qualified launcher automatic reserve min(1h, allocation/10), including handoff/accumulation/editorial/export",
        "independent_checking_outside_research_allocation": True,
        "public_host_manifest_supplied": manifest_path is not None,
        "large_evidence": {"file_bytes": 512 * 1024**2, "per_attempt_total_bytes": 2 * GIB,
                           "per_arm_retained_bytes": storage_policy["retained_bytes"],
                           "retained_budget_includes_chunks_reassembled_files_and_logs": True},
        "automatic_universal_theorem_scoring": False, "all_obligations_success_is_meaningful": False,
        "disk_capacity_plan": disk_requirement(spec, 2 if execution_mode == "concurrent" else 1),
        "finite_checked_evidence_is_novelty_score": False,
        "analysis": "Blinded mathematical review ranks universal proofs, new usable reductions, exact finite probes and known reproductions separately. Report failures, missingness and usage coverage.",
        "account_usage_shortfall": "Quota-triggered wrap-up is a truncated allocation, not a completed full-duration benchmark.",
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
    parser.add_argument("--baseline-cpus", default="0-6,16-22")
    parser.add_argument("--adaptive-cpus", default="7-13,23-29")
    parser.add_argument("--baseline-systemd-slice", default="proofgraph-wegner-control.slice")
    parser.add_argument("--adaptive-systemd-slice", default="proofgraph-wegner-adaptive.slice")
    parser.add_argument("--baseline-auth-pool", type=Path, required=True)
    parser.add_argument("--adaptive-auth-pool", type=Path, required=True)
    parser.add_argument("--runtime-root", type=Path, action="append", default=[])
    parser.add_argument("--model-profile", choices=(MODEL_PROFILE,), default=MODEL_PROFILE)
    parser.add_argument("--host-manifest", type=Path, help="credential-free public host qualification receipt")
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    for key in (*RUNTIME_NAMES[1:], "codex-home"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    runtime = {key: getattr(args, key) for key in RUNTIME_NAMES}
    prepare(args.destination, args.source_root, runtime, args.codex_home, hours=args.hours,
            adaptive_workers=args.adaptive_workers, research_memory_gib=args.research_memory_gib,
            host_reserve_gib=args.host_reserve_gib, execution_mode=args.execution_mode,
            baseline_cpus=args.baseline_cpus, adaptive_cpus=args.adaptive_cpus,
            baseline_systemd_slice=args.baseline_systemd_slice, adaptive_systemd_slice=args.adaptive_systemd_slice,
            baseline_auth_pool=args.baseline_auth_pool, adaptive_auth_pool=args.adaptive_auth_pool,
            runtime_roots=args.runtime_root, model_profile=args.model_profile, host_manifest=args.host_manifest,
            retained_gib=args.retained_gib)
    print(f"Prepared two {args.execution_mode} {args.hours}-hour trials; no research launched.")
    print(args.destination.absolute() / "spec.json")


if __name__ == "__main__":
    main()
