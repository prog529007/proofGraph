#!/usr/bin/env python3
"""Prepare one fresh paired general-discovery benchmark; never start research."""

import argparse
from pathlib import Path
import re
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_codex import ADAPTIVE_MODEL_PROFILES
from proofgraph_research.codex_worker import validate_systemd_slice_name
from proofgraph_research.experiment_evidence import disk_requirement, native_storage_policy
from proofgraph_research.experiment_spec import identity, validate, write_new
from proofgraph_research.general_graph_witness import FAMILIES, PROFILE
from proofgraph_research.native_resources import DEFAULT_NODE_TASKS

MODEL_PROFILE = "gpt-6-astra-xhigh"
RUNTIME_NAMES = ("python", "codex", "bubblewrap", "shell", "lean", "cadical")
GIB = 1024**3
LITERATURE = {
    "fan_raspaud": (
        "https://arxiv.org/abs/1811.08363 states this conjecture; its oddness-four result is a weaker assertion.\n"
        "https://arxiv.org/abs/2607.29511 studies finite/infinite formulations; it is not a general resolution."),
    "linear_arboricity": (
        "https://arxiv.org/abs/2610.02065 gives finite/infinite equivalence, not a general solution.\n"
        "https://arxiv.org/abs/2007.06066 covers 3-degenerate graphs.\n"
        "https://arxiv.org/abs/2607.14881 concerns random graphs; distinguish typical from universal results."),
    "tuza": (
        "https://arxiv.org/abs/2609.13831 reports a universal 165/59 bound and Lean verification.\n"
        "https://arxiv.org/abs/2608.06538 reports the conjecture for maximum degree at most seven.\n"
        "These are reported results, not independently verified by the operator. Do not count known cases as new."),
}
WITNESS = {
    "fan_raspaud": '"matchings": [[edge_indices], [edge_indices], [edge_indices]]; each must be perfect, with empty triple intersection.',
    "linear_arboricity": '"forests": [[edge_indices], ...]; partition every edge into at most ceil((Delta+1)/2) acyclic degree-at-most-two graphs.',
    "tuza": '"packing": [[u,v,w], ...], "cover": [edge_indices]; triangles must be edge-disjoint, the cover must hit every triangle, and its size must be at most twice the packing size.',
}


def cpu_ids(text):
    if type(text) is not str or len(text) > 4096 or not re.fullmatch(r"[0-9]+(?:-[0-9]+)?(?:,[0-9]+(?:-[0-9]+)?)*", text):
        raise ValueError("CPU mask must be IDs or ranges")
    result = set()
    for part in text.split(","):
        bounds = part.split("-")
        a, b = int(bounds[0]), int(bounds[-1])
        if not 0 <= a <= b <= 4095:
            raise ValueError("CPU range outside supported host bound")
        values = set(range(a, b + 1))
        if values & result:
            raise ValueError("repeated CPU in mask")
        result.update(values)
    return result


def public_files(problem, *, wall_hours=24):
    if problem not in FAMILIES:
        raise ValueError("unknown problem")
    if type(wall_hours) is not int or not 2 <= wall_hours <= 42:
        raise ValueError("wall hours must be an integer from 2 to 42")
    root = Path(__file__).with_name(problem + ".txt").read_text()
    common = f"""
Equal starting literature (status checked 2026-10-06; verify current status yourself):
{LITERATURE[problem]}

You have a {wall_hours}-hour campaign allocation, including the last hour for handoff,
accumulation and editorial synthesis. Choose your own mathematical decomposition.
Preserve exact hypotheses, proof dependencies, failed approaches and reusable
artifacts incrementally. At handoff distinguish complete proofs, conditional
lemmas, finite evidence, known reproduction, and unresolved gaps. Do not turn a
finite experiment into a universal or novelty claim. Full research internet,
Python, C/C++, Lean and SAT tools are available. You may choose your own tools.

Optional exact finite witness format (not the definition of success): JSON with
profile={PROFILE!r}, family={problem!r}, vertex_count=n, edges=[[u,v], ...],
with integer vertices 0..n-1, u<v, no duplicate edges. Edge indices start at zero.
Additional fields: {WITNESS[problem]}
The automatic witness checker handles n<=256 and files<=1 MiB; these are checker
resource limits, NOT bounds on the research problem. General proofs, other
evidence, and counterexample claims require separate mathematical review. A
valid packet or finite witness is not a certified theorem or novelty score.
"""
    return {"problem.txt": (root + common).encode(),
            "scope.json": canonical_json_bytes({"family": problem,
                "manual_obligations": ["general_progress", "root_theorem"]})}


def prepare(destination, source, runtime, *, problem, baseline_auth_pool,
            adaptive_auth_pool, baseline_cpus, adaptive_cpus,
            baseline_systemd_slice="proofgraph-general-control.slice",
            adaptive_systemd_slice="proofgraph-general-adaptive.slice",
            research_memory_gib=48, host_reserve_gib=24, runtime_roots=(),
            wall_hours=24, comparison="controlled", adaptive_workers=4, model_profile=MODEL_PROFILE,
            baseline_memory_gib=None, adaptive_memory_gib=None):
    files = public_files(problem, wall_hours=wall_hours)
    wall_time_ms = wall_hours * 3_600_000
    if comparison not in {"controlled", "systems"}:
        raise ValueError("comparison must be controlled or systems")
    source = Path(source).resolve(strict=True)
    destination = Path(destination).absolute()
    runtime = {key: Path(value).resolve(strict=True) for key, value in runtime.items()}
    if set(runtime) != set(RUNTIME_NAMES) or not source.is_dir() or any(not p.is_file() for p in runtime.values()):
        raise ValueError("need a source directory and all six runtime executables")
    if type(adaptive_workers) is not int or not 1 <= adaptive_workers <= 8 or model_profile not in ADAPTIVE_MODEL_PROFILES:
        raise ValueError("need 1..8 adaptive workers and an explicit supported model profile")
    if (type(research_memory_gib) is not int or research_memory_gib < adaptive_workers or research_memory_gib % adaptive_workers
            or type(host_reserve_gib) is not int or host_reserve_gib < 1):
        raise ValueError("research GiB must be positive and divisible by worker count; reserve must be positive")
    memory_gib = [research_memory_gib if baseline_memory_gib is None else baseline_memory_gib,
                  research_memory_gib if adaptive_memory_gib is None else adaptive_memory_gib]
    if any(type(value) is not int or value < 1 for value in memory_gib) or memory_gib[1] % adaptive_workers:
        raise ValueError("memory allocations must be positive integer GiB; adaptive must divide across workers")
    equal_memory = memory_gib[0] == memory_gib[1]
    if not equal_memory and comparison != "systems":
        raise ValueError("unequal RAM allocations require an explicit systems comparison")
    masks = [cpu_ids(baseline_cpus), cpu_ids(adaptive_cpus)]
    if masks[0] & masks[1]:
        raise ValueError("arms need disjoint CPU partitions")
    equal_cpus = len(masks[0]) == len(masks[1])
    if comparison == "controlled" and not equal_cpus:
        raise ValueError("unequal CPU partitions require an explicit systems comparison")
    slices = (baseline_systemd_slice, adaptive_systemd_slice)
    for name in slices:
        validate_systemd_slice_name(name)
    if slices[0] == slices[1]:
        raise ValueError("arms need separate systemd slices")
    pools = [Path(p).resolve(strict=True) for p in (baseline_auth_pool, adaptive_auth_pool)]
    for pool in pools:
        if (not pool.is_dir() or pool == destination.resolve() or pool in destination.resolve().parents
                or destination.resolve() in pool.parents or pool == source or source in pool.parents or pool in source.parents):
            raise ValueError("auth pools must be outside source and plan trees")
    if pools[0] == pools[1] or pools[0] in pools[1].parents or pools[1] in pools[0].parents:
        raise ValueError("auth pools must be separate")
    if any(not (pool / "slot-00").is_dir() for pool in pools):
        raise ValueError("each authentication pool needs slot-00 for native preflight")
    roots = sorted({Path(p).resolve(strict=True) for p in runtime_roots})
    if any(not p.is_dir() or p == Path(p.anchor) for p in roots):
        raise ValueError("runtime roots must be directories below filesystem root")
    bindings = sorted({str(source), *(str(p) for p in runtime.values())})
    runtime_manifest = {key: {"path": str(p), "digest": identity(p)} for key, p in runtime.items()}
    runtime_manifest["source"] = {"path": str(source), "digest": identity(source)}
    runtime_manifest["runtime_roots"] = [str(p) for p in roots]

    def command(checker=False):
        module = "proofgraph_research.general_discovery_checker" if checker else "proofgraph_research.adaptive_local"
        return {"argv": [str(runtime["python"]), "-B", "-m", module] + (["{request}"] if checker else []),
                "bindings": bindings.copy(), "inherit_env": [],
                "env": {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": str(source),
                        "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}}

    arms = []
    for index, (name, adapter, workers) in enumerate((("single_stream", "adaptive-stream", 1), (f"adaptive{adaptive_workers}", "adaptive", adaptive_workers))):
        memory = memory_gib[index] * GIB // workers
        options = ["--model-profile", model_profile, "--worker-platform", "linux",
                   "--codex-home", str(pools[index] / "slot-00"), "--codex-auth-pool", str(pools[index]),
                   "--node-wall-time-ms", "5400000", "--node-processes", str(DEFAULT_NODE_TASKS),
                   "--node-tool-threads", str(max(1, len(masks[index]) // workers)),
                   "--node-memory-bytes", str(memory), "--node-memory-high-bytes", str(memory * 4 // 5),
                   "--node-swap-bytes", "0", "--host-memory-reserve-bytes", str(host_reserve_gib * GIB),
                   "--systemd-slice", slices[index], "--large-evidence-file-bytes", str(512 * 1024**2),
                   "--large-evidence-total-bytes", str(2 * GIB)]
        for key, path in runtime.items():
            options += ["--" + key, str(path)]
        for path in roots:
            options += ["--runtime-root", str(path)]
        arms.append({"id": name, "adapter": adapter, "workers": workers, "node_limit": None,
                     "model": ADAPTIVE_MODEL_PROFILES[model_profile][1], "command": command(), "options": options})
    cpu_description = ("equal aggregate local CPU/RAM/storage ceilings" if equal_cpus else
                       f"unequal CPU ceilings (control {len(masks[0])}, adaptive {len(masks[1])} vCPUs), equal aggregate RAM/storage ceilings")
    if not equal_memory:
        cpu_description = (f"explicit systems allocation: control {len(masks[0])} vCPUs/{memory_gib[0]} GiB, "
                           f"adaptive {len(masks[1])} vCPUs/{memory_gib[1]} GiB; equal storage ceilings")
    edition = "2026-10-06" if adaptive_workers == 4 and model_profile == MODEL_PROFILE else "convergence-2026-10-13"
    spec = {"schema_version": 2, "name": f"general-{problem}-{edition}", "comparison": comparison,
            "repetitions": 1, "order_seed": 20261006,
            "budget": {"wall_time_ms": wall_time_ms, "worker_time_ms": adaptive_workers * wall_time_ms,
                       "checker_time_ms": 900_000, "output_bytes": 64 * 1024**2},
            "knowledge": {"network": "open", "runtime_fingerprint": sha256_digest(canonical_json_bytes(runtime_manifest)),
                          "description": f"Fresh general-discovery pair; equal starting text, model/reasoning and wall deadline; {cpu_description}. One checkpointed researcher, not raw Codex, versus {'four' if adaptive_workers == 4 else str(adaptive_workers)} adaptive researchers. Inference measured, not equalized. Internet/provider state not frozen. General claims require manual proof and novelty review."},
            "controls": {"isolation": "declared", "read_paths": [], "admission_budget": None, "faults": [],
                         "native_storage": native_storage_policy()},
            "tasks": [{"id": problem, "inputs": str(destination / "inputs"), "problem": "problem.txt",
                       "obligations": ["general_progress", "root_theorem"], "checker": command(True),
                       "lean_project": None, "lean_statement": None}], "arms": arms}
    validate(spec)
    protocol = {"profile": "proofgraph.general-discovery-pair/1", "problem": problem,
                "model_profile": model_profile, "model": ADAPTIVE_MODEL_PROFILES[model_profile][1],
                "reasoning_effort": ADAPTIVE_MODEL_PROFILES[model_profile][2],
                "allocation_ms": wall_time_ms, "synthesis_inside_allocation": True,
                "comparison": comparison, "cpu_equalized": equal_cpus,
                "cpu_counts": [len(mask) for mask in masks],
                "node_limit": None, "depth_limit": None, "node_wall_time_ms": 5_400_000,
                "raw_codex_control": False, "inference_equalized": False,
                "cpu_masks": [baseline_cpus, adaptive_cpus], "systemd_slices": list(slices),
                "aggregate_ram_bytes_per_arm": memory_gib[0] * GIB if equal_memory else None,
                **({"aggregate_ram_bytes": [value * GIB for value in memory_gib], "ram_equalized": False} if not equal_memory else {}),
                "host_reserve_bytes": host_reserve_gib * GIB, "host_qualified": False,
                "prior_problem_family_exposure": problem == "tuza", "previous_findings_supplied": False,
                "disk": disk_requirement(spec, 2),
                "input_digests": {name: sha256_digest(data) for name, data in files.items()}}
    destination.mkdir(mode=0o700)
    (destination / "inputs").mkdir(mode=0o700)
    for name, data in files.items():
        with (destination / "inputs" / name).open("xb") as stream:
            stream.write(data)
    for name, value in (("spec.json", spec), ("protocol.json", protocol), ("runtime-manifest.json", runtime_manifest)):
        write_new(destination / name, value)
    return spec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--problem", choices=FAMILIES, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    for flag in ("baseline-auth-pool", "adaptive-auth-pool"):
        parser.add_argument("--" + flag, type=Path, required=True)
    for flag in ("baseline-cpus", "adaptive-cpus"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--baseline-systemd-slice", default="proofgraph-general-control.slice")
    parser.add_argument("--adaptive-systemd-slice", default="proofgraph-general-adaptive.slice")
    parser.add_argument("--research-memory-gib", type=int, default=48)
    parser.add_argument("--baseline-memory-gib", type=int, help="optional control RAM override; unequal allocations require systems")
    parser.add_argument("--adaptive-memory-gib", type=int, help="optional aggregate adaptive RAM override")
    parser.add_argument("--adaptive-workers", type=int, default=4)
    parser.add_argument("--model-profile", choices=sorted(ADAPTIVE_MODEL_PROFILES), default=MODEL_PROFILE)
    parser.add_argument("--host-reserve-gib", type=int, default=24)
    parser.add_argument("--wall-hours", type=int, default=24,
                        help="total allocation including final-hour synthesis (2..42)")
    parser.add_argument("--comparison", choices=("controlled", "systems"), default="controlled",
                        help="unequal CPU partitions require systems; budgets remain explicitly recorded")
    parser.add_argument("--runtime-root", type=Path, action="append", default=[])
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    for key in RUNTIME_NAMES[1:]:
        parser.add_argument("--" + key, type=Path, required=True)
    args = vars(parser.parse_args())
    runtime = {key: args.pop(key) for key in RUNTIME_NAMES}
    args["source"] = args.pop("source_root")
    args["runtime_roots"] = args.pop("runtime_root")
    prepare(runtime=runtime, **args)


if __name__ == "__main__":
    main()
