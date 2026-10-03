#!/usr/bin/env python3
"""Prepare (but do not launch) a paired six-, twelve-, or 24-hour research case study."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import re
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.codex_worker import validate_systemd_slice_name
from proofgraph_research.experiment_runner import schedule
from proofgraph_research.adaptive_codex import ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES
from proofgraph_research.experiment_spec import MAX_SCRATCH_ENTRIES, identity, read_json, validate, write_new


GIB = 1024**3


def _cpu_intervals(value: str) -> tuple[tuple[int, int], ...]:
    """Accept ordered, disjoint CPU IDs/ranges without silently repairing typos."""
    number = r"(?:0|[1-9][0-9]*)"
    component = rf"{number}(?:-{number})?"
    if (type(value) is not str or len(value) > 4096
            or re.fullmatch(rf"{component}(?:,{component})*", value) is None):
        raise ValueError("CPU partitions must be canonical comma-separated CPU IDs or ranges")
    intervals = []
    for component in value.split(","):
        bounds = component.split("-")
        start, end = int(bounds[0]), int(bounds[-1])
        if (end < start or (len(bounds) == 2 and start == end)
                or (intervals and start <= intervals[-1][1])):
            raise ValueError("CPU partitions must contain ordered, nonoverlapping canonical ranges")
        intervals.append((start, end))
    return tuple(intervals)


def prepare(destination: Path, source: Path, runtime: dict[str, Path], codex_home: Path,
            *, adaptive_rerun_of: Path | None = None, hours: int = 6,
            adaptive_workers: int = 2, research_memory_gib: int = 20,
            baseline_memory_gib: int | None = None, adaptive_memory_gib: int | None = None,
            host_reserve_gib: int = 4, scratch_gib: int = 32,
            scratch_entries: int = 2_000_000, runtime_roots: tuple[Path, ...] = (),
            concurrent: bool = False, baseline_systemd_slice: str | None = None,
            adaptive_systemd_slice: str | None = None, baseline_cpus: str | None = None,
            adaptive_cpus: str | None = None, retained_mib: int = 512,
            retained_entries: int | None = None, retained_file_mib: int | None = None,
            baseline_auth_pool: Path | None = None, adaptive_auth_pool: Path | None = None):
    if type(hours) is not int or hours not in (6, 12, 24):
        raise ValueError("campaign hours must be 6, 12, or 24")
    if type(adaptive_workers) is not int or not 1 <= adaptive_workers <= 4:
        raise ValueError("adaptive workers must be an integer in 1..4")
    if type(concurrent) is not bool:
        raise ValueError("concurrent must be a boolean")
    partitions = (baseline_systemd_slice, adaptive_systemd_slice, baseline_cpus, adaptive_cpus)
    if not concurrent and any(value is not None for value in partitions):
        raise ValueError("CPU and systemd slice partitions require concurrent mode")
    if concurrent:
        if adaptive_rerun_of is not None:
            raise ValueError("concurrent mode cannot be used for a historical adaptive rerun")
        if any(value is None for value in partitions):
            raise ValueError("concurrent mode requires both systemd slices and both CPU partitions")
        for value in (baseline_systemd_slice, adaptive_systemd_slice):
            validate_systemd_slice_name(value)
        if baseline_systemd_slice == adaptive_systemd_slice:
            raise ValueError("concurrent arms require distinct systemd slices")
        baseline_intervals = _cpu_intervals(baseline_cpus)
        adaptive_intervals = _cpu_intervals(adaptive_cpus)
        if any(max(a, c) <= min(b, d) for a, b in baseline_intervals
               for c, d in adaptive_intervals):
            raise ValueError("concurrent CPU partitions must be disjoint")
    for label, value in (("research memory GiB", research_memory_gib),
                         ("host reserve GiB", host_reserve_gib)):
        if type(value) is not int or value < 1:
            raise ValueError(f"{label} must be a positive integer")
    for label, value in (("baseline memory GiB", baseline_memory_gib),
                         ("adaptive memory GiB", adaptive_memory_gib)):
        if value is not None and (type(value) is not int or value < 1):
            raise ValueError(f"{label} must be a positive integer")
    baseline_ram = research_memory_gib if baseline_memory_gib is None else baseline_memory_gib
    adaptive_ram = research_memory_gib if adaptive_memory_gib is None else adaptive_memory_gib
    if adaptive_ram % adaptive_workers:
        raise ValueError("adaptive research memory GiB must divide exactly across adaptive workers")
    if type(scratch_gib) is not int or not 1 <= scratch_gib <= 64:
        raise ValueError("scratch GiB must be an integer in 1..64")
    if type(scratch_entries) is not int or not 1 <= scratch_entries <= MAX_SCRATCH_ENTRIES:
        raise ValueError(f"scratch entries must be an integer in 1..{MAX_SCRATCH_ENTRIES}")
    if type(retained_mib) is not int or not 1 <= retained_mib <= 4096:
        raise ValueError("retained MiB must be an integer in 1..4096")
    if retained_entries is not None and (type(retained_entries) is not int
                                        or not 1 <= retained_entries <= 100_000):
        raise ValueError("retained entries must be an integer in 1..100000")
    if retained_file_mib is not None and (type(retained_file_mib) is not int
                                        or not 1 <= retained_file_mib <= min(512, retained_mib)):
        raise ValueError("retained file MiB must be positive and within the aggregate and 512 MiB caps")
    if (baseline_auth_pool is None) != (adaptive_auth_pool is None):
        raise ValueError("provide both independent authentication pools or neither")
    if baseline_auth_pool is not None:
        baseline_auth_pool = baseline_auth_pool.resolve(strict=True)
        adaptive_auth_pool = adaptive_auth_pool.resolve(strict=True)
        if (not baseline_auth_pool.is_dir() or not adaptive_auth_pool.is_dir()
                or baseline_auth_pool == adaptive_auth_pool
                or baseline_auth_pool in adaptive_auth_pool.parents
                or adaptive_auth_pool in baseline_auth_pool.parents):
            raise ValueError("authentication pools must be separate, nonoverlapping directories")
        plan_root = destination.resolve()
        for pool in (baseline_auth_pool, adaptive_auth_pool):
            if pool == plan_root or pool in plan_root.parents or plan_root in pool.parents:
                raise ValueError("authentication pools must be outside the plan tree")
    if not isinstance(runtime_roots, (tuple, list)):
        raise ValueError("runtime roots must be a sequence of absolute directory paths")
    roots = []
    for path in runtime_roots:
        if not isinstance(path, Path) or not path.is_absolute():
            raise ValueError("runtime roots must be absolute directory paths")
        resolved = path.resolve(strict=True)
        if not resolved.is_dir() or resolved == Path(resolved.anchor):
            raise ValueError("runtime roots must be directories other than the filesystem root")
        if resolved in roots:
            raise ValueError("runtime roots must be unique after canonicalization")
        roots.append(resolved)
    runtime_roots = tuple(sorted(roots))
    if adaptive_rerun_of is not None and (
            adaptive_workers != 2 or research_memory_gib != 20 or host_reserve_gib != 4
            or baseline_memory_gib is not None or adaptive_memory_gib is not None
            or scratch_gib != 32 or scratch_entries != 2_000_000 or runtime_roots
            or retained_mib != 512 or retained_entries is not None
            or retained_file_mib is not None or baseline_auth_pool is not None):
        raise ValueError("historical adaptive rerun requires the default resource profile; prepare a fresh pair")
    duration_ms = hours * 60 * 60 * 1000
    destination = destination.absolute()
    source = source.resolve(strict=True)
    runtime = {key: path.resolve(strict=True) for key, path in runtime.items()}
    codex_home = codex_home.resolve(strict=True)
    module_spec = importlib.util.spec_from_file_location("fresh_total_coloring_inputs", Path(__file__).with_name("build.py"))
    inputs_builder = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(inputs_builder)
    destination.mkdir(mode=0o700)
    inputs = destination / "inputs"
    evaluation = destination / "evaluation"
    inputs.mkdir(mode=0o700)
    evaluation.mkdir(mode=0o700)
    for name, payload in inputs_builder.public_files(hours=hours).items():
        (inputs / name).write_bytes(payload)
    heldout = evaluation / "heldout-obligations.json"
    write_new(heldout, inputs_builder.heldout_scopes())
    heldout.chmod(0o400)
    runtime_manifest = {key: {"path": str(path), "digest": identity(path)}
                        for key, path in sorted(runtime.items())}
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": str(source),
                   "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}
    bindings = sorted({str(source), *(str(path) for path in runtime.values())})

    def command(module, checker=False):
        result = {"argv": [str(runtime["python"]), "-B", "-m", module] + (["{request}"] if checker else []),
                  "bindings": bindings.copy(), "env": dict(environment), "inherit_env": []}
        if checker:
            result["bindings"].append(str(heldout))
            result["env"]["PROOFGRAPH_TOTAL_COLORING_HOLDOUT"] = str(heldout)
        return result

    arms = []
    for identifier, adapter, workers, memory in (
        ("single_stream", "adaptive-stream", 1, baseline_ram * GIB),
        (f"adaptive{adaptive_workers}", "adaptive", adaptive_workers,
         adaptive_ram * GIB // adaptive_workers),
    ):
        options = ["--codex-home", str(codex_home), "--worker-platform", "linux",
                   "--linux-profile", "linux-x86_64", "--node-wall-time-ms", "5400000",
                   "--node-memory-high-bytes", str(memory * 4 // 5),
                   "--node-memory-bytes", str(memory), "--node-swap-bytes", "0",
                   "--host-memory-reserve-bytes", str(host_reserve_gib * GIB)]
        if baseline_auth_pool is not None:
            options += ["--codex-auth-pool", str(baseline_auth_pool if identifier == "single_stream"
                                                else adaptive_auth_pool)]
        for key in ("codex", "bubblewrap", "python", "shell", "lean", "cadical"):
            options += ["--" + key, str(runtime[key])]
        for path in runtime_roots:
            options += ["--runtime-root", str(path)]
        # The repository default at build time, frozen into the spec.
        options += ["--model-profile", ADAPTIVE_DEFAULT_MODEL_PROFILE]
        if concurrent:
            options += ["--systemd-slice", baseline_systemd_slice if identifier == "single_stream"
                        else adaptive_systemd_slice]
        arms.append({"id": identifier, "adapter": adapter,
                     "command": command("proofgraph_research.adaptive_local"),
                     "model": ADAPTIVE_MODEL_PROFILES[ADAPTIVE_DEFAULT_MODEL_PROFILE][1], "workers": workers,
                     "node_limit": None, "options": options})
    spec = {
        "schema_version": 2, "name": {
            6: "total-coloring-sixhour-2026-09-20",
            12: "total-coloring-twelvehour-2026-09-22",
            24: "total-coloring-twentyfourhour-2026-09-25",
        }[hours],
        "comparison": "controlled", "repetitions": 1, "order_seed": 0,
        "budget": {"wall_time_ms": duration_ms, "worker_time_ms": adaptive_workers * duration_ms,
                   "checker_time_ms": 900_000, "output_bytes": 64 * 1024**2},
        "knowledge": {
            "network": "open", "runtime_fingerprint": sha256_digest(canonical_json_bytes(runtime_manifest)),
            "description": f"One Linux VM, paired exploratory case study; two "
            f"{'concurrent' if concurrent else 'sequential'} {hours}-hour methods. "
            "Same source-pinned model/reasoning/full research internet and identical public inputs. "
            f"One checkpointed single researcher versus {('one', 'two', 'three', 'four')[adaptive_workers - 1]}-worker adaptive exploration. Equal elapsed "
            "search allowance "
            + ("and aggregate maximum research RAM" if baseline_ram == adaptive_ram
               else "but asymmetric aggregate maximum research RAM")
            + ", not equal model tokens or reserved "
            "worker time. Held-out cases are evaluator-only; six withheld instances from public "
            "families test procedural transfer, not unseen-family generality. General theorem outputs "
            "require independent human/formal review and never pass merely from finite witnesses. "
            "Fresh starts; no previous experiment results or checkpoints are imported. "
            "Remote literature and model knowledge are not frozen.",
        },
        "controls": {"isolation": "declared", "read_paths": [], "admission_budget": None,
                     "faults": [], "native_storage": {"scratch_bytes": scratch_gib * GIB,
                                                       "scratch_entries": scratch_entries,
                                                       "retained_bytes": retained_mib * 1024**2,
                                                       **({"retained_entries": retained_entries}
                                                          if retained_entries is not None else {}),
                                                       **({"retained_file_bytes": retained_file_mib * 1024**2}
                                                          if retained_file_mib is not None else {})}},
        "tasks": [{"id": "degree6_extension", "inputs": str(inputs), "problem": "RESEARCH_TASK.md",
                   "obligations": inputs_builder.obligation_ids(),
                   "checker": command("proofgraph_research.experiment_total_coloring_checker", checker=True),
                   "lean_project": None, "lean_statement": None}],
        "arms": arms,
    }
    if retained_mib != 512 or retained_entries is not None or retained_file_mib is not None:
        spec["knowledge"]["description"] += (
            f" Each arm may retain {retained_mib} MiB of evidence, "
            f"{retained_entries if retained_entries is not None else 8192:,} entries including directories, "
            f"and {retained_file_mib if retained_file_mib is not None else 64} MiB per evidence file; "
            "public input and JSON limits are unchanged."
        )
    if baseline_auth_pool is not None:
        spec["knowledge"]["description"] += (
            " Concurrent researcher slots use separately authenticated, persistent Codex login "
            "caches with exclusive per-slot leases. Credentials are not frozen mathematical inputs."
        )
    if (adaptive_workers, baseline_ram, adaptive_ram, host_reserve_gib, scratch_gib, scratch_entries) != (
            2, 20, 20, 4, 32, 2_000_000) or runtime_roots:
        spec["knowledge"]["description"] += (
            (f" Each method has {baseline_ram} GiB aggregate maximum research RAM, "
             if baseline_ram == adaptive_ram else
             f" Single_stream has {baseline_ram} GiB and adaptive{adaptive_workers} has "
             f"{adaptive_ram} GiB aggregate maximum research RAM, ")
            + f"with {host_reserve_gib} GiB host reserve, {scratch_gib} GiB scratch and "
            f"{scratch_entries:,} scratch entries."
        )
        if runtime_roots:
            spec["knowledge"]["description"] += (
                " Additional runtime roots are declared read-only mounts; their complete "
                "directory contents are ambient runtime dependencies, not frozen task inputs."
            )
    cpu_partitions = None
    if concurrent:
        cpu_partitions = {
            "single_stream": {"cpus": baseline_cpus, "systemd_slice": baseline_systemd_slice},
            f"adaptive{adaptive_workers}": {"cpus": adaptive_cpus,
                                            "systemd_slice": adaptive_systemd_slice},
        }
        spec["knowledge"]["description"] += (
            f" Both arms run concurrently: single_stream uses CPUs {baseline_cpus} via "
            f"{baseline_systemd_slice}; adaptive{adaptive_workers} uses CPUs {adaptive_cpus} "
            f"via {adaptive_systemd_slice}. CPU partitions must be enforced externally by "
            "the declared systemd slices; preparing this plan does not configure them. "
            f"The concurrent research allowance totals {baseline_ram + adaptive_ram} GiB "
            f"({baseline_ram} GiB baseline plus {adaptive_ram} GiB adaptive). "
            "Shared-host memory bandwidth, disk and provider contention remain possible; "
            "these are not independent machines. CPU declarations are not measured usage."
        )
    prior_record = None
    if adaptive_rerun_of is not None:
        # A new, explicitly linked trial, not a mutation/retry of a frozen slot.
        prior_root = adaptive_rerun_of.resolve(strict=True)
        prior_record = read_json(prior_root / "experiment.json")
        prior_body = {key: prior_record[key] for key in ("spec", "harness_digest")}
        if prior_record["digest"] != sha256_digest(canonical_json_bytes(prior_body)):
            raise ValueError("prior experiment identity mismatch")
        validate(prior_record["spec"], frozen=True)
        prior_arm = next((arm for arm in prior_record["spec"]["arms"]
                          if arm["id"] == "adaptive2"), None)
        if (prior_arm is None or prior_arm["adapter"] != "adaptive" or prior_arm["workers"] != 2
                or prior_record["spec"]["budget"]["wall_time_ms"] != duration_ms
                or prior_record["spec"]["budget"]["worker_time_ms"] != 2 * duration_ms):
            raise ValueError("prior experiment does not use the historical adaptive rerun profile")
        prior_options = dict(zip(prior_arm["options"][::2], prior_arm["options"][1::2]))
        for flag, expected in (("--node-memory-bytes", str(10 * GIB)),
                               ("--host-memory-reserve-bytes", str(4 * GIB)),
                               ("--node-swap-bytes", "0")):
            if prior_options.get(flag) != expected:
                raise ValueError("prior experiment does not use the historical adaptive rerun profile")
        if "--runtime-root" in prior_options or "--systemd-slice" in prior_options:
            raise ValueError("prior experiment does not use the historical adaptive rerun profile")
        prior_task = next(task for task in prior_record["spec"]["tasks"]
                          if task["id"] == "degree6_extension")
        if prior_task["obligations"] != spec["tasks"][0]["obligations"]:
            raise ValueError("rerun changes the mathematical obligations")
        for name, payload in inputs_builder.public_files(hours=hours).items():
            if prior_task["inputs"][name]["digest"] != sha256_digest(payload):
                raise ValueError("rerun changes public mathematical inputs")
        prior_private = prior_task["checker"]["env"]["PROOFGRAPH_TOTAL_COLORING_HOLDOUT"]
        if prior_task["checker"]["bindings"][prior_private] != identity(heldout):
            raise ValueError("rerun changes the withheld evaluation cases")
        spec["arms"] = [arm for arm in arms if arm["id"] == "adaptive2"]
        spec["name"] += "-adaptive-rerun"
        spec["controls"]["native_storage"].update(
            scratch_bytes=32 * GIB, scratch_entries=2_000_000)
        spec["knowledge"]["description"] = (
            f"Explicit fresh {hours}-hour adaptive-only rerun after a scratch entry-count "
            "infrastructure failure. Same public problem and withheld cases as "
            f"{prior_record['digest']}; no previous mathematical outputs or checkpoints "
            "are imported. Completed baseline and failed adaptive attempt are retained "
            "unchanged. Scratch allowance is now 32 GiB and 2,000,000 entries; this "
            "operational protocol change must be disclosed in comparisons with the "
            "original baseline. Same model/reasoning, two workers, 20 GiB aggregate "
            f"maximum research RAM, open research internet, and {hours}-hour search cap. "
            "Finite results do not prove the manual-review universal lemma. "
            "Remote literature and model knowledge are not frozen."
        )
    else:
        # Stable slot order; the concurrent runner launches both slots together.
        for seed in range(100):
            spec["order_seed"] = seed
            if schedule(spec)[0]["arm"] == "single_stream":
                break
        else:
            raise ValueError("could not select declared baseline-first order")
    validate(spec)
    write_new(destination / "spec.json", spec)
    write_new(destination / "runtime-manifest.json", runtime_manifest)
    write_new(destination / "protocol.json", {
        "development_case_study": True,
        **({"execution_mode": "concurrent", "cpu_partitions": cpu_partitions,
            "cpu_partition_enforcement": "externally configured systemd slices",
            "maximum_concurrent_research_memory_bytes": (baseline_ram + adaptive_ram) * GIB,
            "shared_host_contention_possible": True} if concurrent else {}),
        "scheduled_trials": [row["id"] for row in schedule(spec)],
        "per_method_search_ms": duration_ms,
        "maximum_summed_search_ms": duration_ms * len(spec["arms"]),
        "per_method_checker_ms": 900_000,
        "resources": {
            "adaptive_workers": adaptive_workers,
            **({"aggregate_research_memory_bytes": baseline_ram * GIB}
               if baseline_ram == adaptive_ram else
               {"per_arm_research_memory_bytes": {
                   "single_stream": baseline_ram * GIB,
                   f"adaptive{adaptive_workers}": adaptive_ram * GIB}}),
            "adaptive_node_memory_bytes": adaptive_ram * GIB // adaptive_workers,
            "host_reserve_bytes": host_reserve_gib * GIB,
            "scratch_bytes": scratch_gib * GIB,
            "scratch_entries": scratch_entries,
            **({"retained_bytes": retained_mib * 1024**2,
                "retained_entries": retained_entries if retained_entries is not None else 8192,
                "retained_file_bytes": (retained_file_mib if retained_file_mib is not None else 64) * 1024**2}
               if retained_mib != 512 or retained_entries is not None or retained_file_mib is not None else {}),
            "runtime_roots": [str(path) for path in runtime_roots],
        },
        "heldout_digest": identity(heldout),
        "public_problem_count": len(inputs_builder.public_problems()),
        "heldout_problem_count": len(inputs_builder.heldout_problems()),
        "universal_proof_is_manually_reviewed": True,
        "previous_pilot_is_not_retried_or_overwritten": True,
        "fresh_start_no_mathematical_results_imported": True,
        "adaptive_rerun_of": None if prior_record is None else {
            "root": str(prior_root), "experiment_digest": prior_record["digest"],
            "failed_trial": "degree6_extension--000--adaptive2",
            "reason": "scratch entry-count limit interrupted legitimate Mathlib installation",
            "fresh_start_no_mathematical_results_imported": True,
            "completed_baseline_is_not_rerun": True,
        },
    })
    return spec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--hours", type=int, choices=(6, 12, 24), default=6,
                        help="search cap for each method; both get the full allowance")
    parser.add_argument("--adaptive-workers", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--research-memory-gib", type=int, default=20,
                        help="default aggregate RAM per method; overridden by per-arm memory options")
    parser.add_argument("--baseline-memory-gib", type=int,
                        help="baseline aggregate RAM override; defaults to --research-memory-gib")
    parser.add_argument("--adaptive-memory-gib", type=int,
                        help="adaptive aggregate RAM override; must divide exactly across adaptive workers")
    parser.add_argument("--host-reserve-gib", type=int, default=4)
    parser.add_argument("--scratch-gib", type=int, default=32)
    parser.add_argument("--scratch-entries", type=int, default=2_000_000)
    parser.add_argument("--retained-mib", type=int, default=512)
    parser.add_argument("--retained-entries", type=int)
    parser.add_argument("--retained-file-mib", type=int)
    parser.add_argument("--baseline-auth-pool", type=Path)
    parser.add_argument("--adaptive-auth-pool", type=Path)
    parser.add_argument("--runtime-root", type=Path, action="append", default=[],
                        help="additional absolute read-only runtime directory, repeatable")
    parser.add_argument("--concurrent", action="store_true",
                        help="prepare concurrent arms with externally enforced CPU partitions")
    parser.add_argument("--baseline-systemd-slice")
    parser.add_argument("--adaptive-systemd-slice")
    parser.add_argument("--baseline-cpus", help="declared baseline CPU IDs/ranges, e.g. 0-15")
    parser.add_argument("--adaptive-cpus", help="declared adaptive CPU IDs/ranges, e.g. 16-31")
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    for key in ("codex", "bubblewrap", "shell", "lean", "cadical", "codex-home"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--procedure-bwrap", type=Path, default=Path("/usr/bin/bwrap"))
    parser.add_argument("--systemd-run", type=Path, default=Path("/usr/bin/systemd-run"))
    parser.add_argument("--systemctl", type=Path, default=Path("/usr/bin/systemctl"))
    parser.add_argument("--adaptive-rerun-of", type=Path,
                        help="prior frozen experiment root; prepare only a fresh adaptive arm with corrected scratch limits")
    args = parser.parse_args()
    runtime = {name: getattr(args, name) for name in (
        "python", "codex", "bubblewrap", "shell", "lean", "cadical",
        "procedure_bwrap", "systemd_run", "systemctl")}
    spec = prepare(args.destination, args.source_root, runtime, args.codex_home,
                   adaptive_rerun_of=args.adaptive_rerun_of, hours=args.hours,
                   adaptive_workers=args.adaptive_workers, research_memory_gib=args.research_memory_gib,
                   baseline_memory_gib=args.baseline_memory_gib, adaptive_memory_gib=args.adaptive_memory_gib,
                   host_reserve_gib=args.host_reserve_gib, scratch_gib=args.scratch_gib,
                   scratch_entries=args.scratch_entries, runtime_roots=args.runtime_root,
                   concurrent=args.concurrent, baseline_systemd_slice=args.baseline_systemd_slice,
                   adaptive_systemd_slice=args.adaptive_systemd_slice,
                   baseline_cpus=args.baseline_cpus, adaptive_cpus=args.adaptive_cpus,
                   retained_mib=args.retained_mib, retained_entries=args.retained_entries,
                   retained_file_mib=args.retained_file_mib,
                   baseline_auth_pool=args.baseline_auth_pool, adaptive_auth_pool=args.adaptive_auth_pool)
    print(f"Prepared one fresh adaptive trial, {args.hours} hours; nothing launched." if args.adaptive_rerun_of
          else f"Prepared exactly two concurrent trials, {args.hours} hours each; nothing launched." if args.concurrent
          else f"Prepared exactly two trials, {args.hours} hours each, single stream first; nothing launched.")
    print(args.destination.absolute() / "spec.json")
    print("Fixed obligations:", len(spec["tasks"][0]["obligations"]))


if __name__ == "__main__":
    main()
