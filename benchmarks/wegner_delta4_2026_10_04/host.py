#!/usr/bin/env python3
"""Qualify and freeze a fresh Linux host; launch only with explicit ``start``.

Run from the delivered source tree after provision_host.sh and private sign-in.
Prepare/install make no model or AWS calls and never copy authentication.
Start launches the already-qualified benchmark service, which runs research.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.codex_auth_pool import codex_auth_pool_slots, lease_codex_auth, _refresh_fingerprint
from proofgraph_research.experiment_spec import freeze, identity, write_new

GIB = 1024**3
PACKAGE = Path(__file__).resolve().parent
REPOSITORY = PACKAGE.parents[1]


def load_helper(name):
    spec = importlib.util.spec_from_file_location("wegner_" + name, PACKAGE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def command(*argv, timeout=60):
    result = subprocess.run(argv, check=True, capture_output=True, text=True, timeout=timeout,
                            env={**os.environ, "LC_ALL": "C.UTF-8"})
    return result.stdout.strip()


def cpu_mask(cpus):
    values = sorted(set(cpus))
    if not values:
        raise ValueError("empty CPU partition")
    runs, first, last = [], values[0], values[0]
    for value in values[1:] + [None]:
        if value is not None and value == last + 1:
            last = value
            continue
        runs.append(str(first) if first == last else f"{first}-{last}")
        first = last = value
    return ",".join(runs)


def partition_topology(rows):
    """Give each arm seven whole physical cores; reserve two whole cores.

    Validate all online siblings, distribute by NUMA node and reserve cores
    across nodes. CPU numbers are discovered, never assumed from an EC2 name.
    """
    groups, seen = {}, set()
    for row in rows:
        if str(row.get("online", "yes")).lower() not in ("yes", "y", "true", "1"):
            continue
        cpu, core, socket = (int(row[name]) for name in ("cpu", "core", "socket"))
        if min(cpu, core, socket) < 0 or cpu in seen:
            raise ValueError("invalid or duplicate online CPU")
        seen.add(cpu)
        node = int(row["node"]) if str(row.get("node", "-")) != "-" else socket
        key = (node, socket, core)
        groups.setdefault(key, []).append(cpu)
    if len(groups) != 16 or len(seen) != 32 or {len(value) for value in groups.values()} != {2}:
        raise ValueError("this paired launch profile requires 16 physical cores / 32 vCPUs with SMT2")
    by_node = {}
    for key in sorted(groups):
        by_node.setdefault(key[0], []).append(key)
    nodes = sorted(by_node)
    reserve_keys = []
    for index in range(2):
        reserve_keys.append(by_node[nodes[index % len(nodes)]].pop())
    # Alternating within each node balances both arms across NUMA nodes;
    # alternating a node-interleaved sequence would instead segregate them.
    ordered = [key for node in nodes for key in by_node[node]]
    control_keys, adaptive_keys = ordered[::2], ordered[1::2]
    expand = lambda keys: sorted(cpu for key in keys for cpu in groups[key])
    return {"control": expand(control_keys), "adaptive": expand(adaptive_keys),
            "coordinator": expand(reserve_keys),
            "physical_cores": [{"node": key[0], "socket": key[1], "core": key[2],
                                "cpus": sorted(groups[key])} for key in sorted(groups)]}


def memory_inventory():
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in ("MemTotal", "MemAvailable", "SwapTotal"):
            amount, unit = value.split()
            if unit != "kB":
                raise ValueError("unexpected RAM unit")
            values[name + "_bytes"] = int(amount) * 1024
    return values


def safe_path(path):
    path = Path(path).resolve(strict=True)
    # Scoped npm packages put the real native executable below @openai.
    # @openai and g++ are literal within absolute systemd and shell-free argv
    # paths; retain the whitespace/control/other-metacharacter exclusions.
    if re.fullmatch(r"/[A-Za-z0-9_./@+-]+", str(path)) is None:
        raise ValueError("systemd launch paths must use simple absolute ASCII paths")
    return path


def discover_runtime():
    prefix = Path(command("/usr/bin/npm", "root", "-g"))
    candidates = [prefix / "@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex",
                  prefix / "@openai/codex/vendor/x86_64-unknown-linux-musl/bin/codex"]
    native = next((path for path in candidates if path.is_file()), None)
    if native is None:
        raise ValueError("pinned native Codex executable not found (Node wrapper is not accepted)")
    runtime = {"python": Path(sys.executable), "codex": native, "bubblewrap": Path("/usr/bin/bwrap"),
               "shell": Path("/usr/bin/bash"), "cadical": Path("/usr/bin/cadical"),
               "lean": Path("/root/.elan/toolchains/leanprover--lean4---v4.32.2/bin/lean"),
               "gcc": Path("/usr/bin/gcc"), "gxx": Path("/usr/bin/g++")}
    runtime = {name: safe_path(path) for name, path in runtime.items()}
    for name in ("codex", "lean", "python"):
        with runtime[name].open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError(f"{name} must be its real native executable")
    versions = {name: command(str(path), "--version").splitlines()[0]
                for name, path in runtime.items()}
    if "0.160.0" not in versions["codex"] or "4.32.2" not in versions["lean"]:
        raise ValueError("client/toolchain differs from the qualified benchmark profile")
    for name in ("cat", "date"):
        versions[name] = command(f"/usr/bin/{name}", "--version").splitlines()[0]
        if "GNU" not in versions[name]:
            raise ValueError("run provision_host.sh: GNU coreutils selector is required")
    return runtime, versions


def validate_auth_pools(control, adaptive):
    """Check private slot availability/distinctness without publishing identities.

    Preparation is not a lease. Start only when every grant is idle, and do not
    copy grants from another running benchmark. Runtime performs locked leases.
    """
    pools = [safe_path(control), safe_path(adaptive)]
    slots = [codex_auth_pool_slots(pool) for pool in pools]
    if [len(items) for items in slots] != [1, 4]:
        raise ValueError("the launch needs exactly one control and four adaptive auth slots")
    fingerprints = [_refresh_fingerprint(slot / "auth.json") for items in slots for slot in items]
    if None in fingerprints or len(set(fingerprints)) != 5:
        raise ValueError("five valid distinct idle grants are required; copying one login is not pooling")
    for pool in pools:
        if pool.stat().st_mode & 0o077:
            raise ValueError("private auth pool directories must have mode 0700")
    return pools, slots[0][0]


def unit_files(*, run_name, repository, experiment, runtime, partitions):
    if re.fullmatch(r"wegner-[a-z0-9]+(?:-[a-z0-9]+)*", run_name) is None or len(run_name) > 80:
        raise ValueError("use a unique simple run name beginning wegner-")
    prefix = "proofgraph-" + run_name
    slices = {arm: f"{prefix}-{arm}.slice" for arm in ("control", "adaptive")}
    units = {}
    for arm, name in slices.items():
        units[name] = (f"[Unit]\nDescription=Wegner {arm} research allocation\n\n[Slice]\n"
                       f"AllowedCPUs={cpu_mask(partitions[arm])}\nMemoryAccounting=yes\nCPUAccounting=yes\n"
                       f"MemoryMax={48 * GIB}\nMemorySwapMax=0\n")
    service = prefix + ".service"
    units[service] = (
        f"[Unit]\nDescription=Frozen Wegner paired 24h benchmark (no retries)\n"
        f"After=network-online.target {' '.join(slices.values())}\nWants=network-online.target\n"
        f"Requires={' '.join(slices.values())}\n\n[Service]\nType=exec\nWorkingDirectory={repository}\n"
        f"Environment=PYTHONDONTWRITEBYTECODE=1\nEnvironment=PYTHONUNBUFFERED=1\n"
        f"Environment=PYTHONPATH={repository / 'src'}\n"
        f"CPUAffinity={' '.join(str(cpu) for cpu in partitions['coordinator'])}\n"
        f"ExecStart={runtime['python']} -B {repository / 'tools/run_concurrent_proof_experiment.py'} {experiment}\n"
        f"ExecStopPost=/usr/bin/systemctl stop {' '.join(slices.values())}\n"
        f"RuntimeMaxSec=25h\nTimeoutStopSec=180s\nKillMode=control-group\nRestart=no\n")
    return units, slices, service


def qualify_and_prepare(destination, *, run_name, control_pool, adaptive_pool):
    if sys.platform != "linux" or os.geteuid() != 0 or sys.version_info[:2] != (3, 14):
        raise ValueError("run as root using Python 3.14 on the fresh provisioned Linux host")
    if command("/usr/bin/uname", "-m") != "x86_64" or not Path("/run/systemd/system").is_dir():
        raise ValueError("this EC2 profile requires x86_64 and a running systemd")
    repository = safe_path(REPOSITORY)
    destination = Path(destination).absolute()
    if destination.exists() or not destination.parent.is_dir():
        raise ValueError("destination must be new, with an existing parent")
    if re.fullmatch(r"/[A-Za-z0-9_./-]+", str(destination)) is None:
        raise ValueError("use a simple absolute launch path")
    if re.fullmatch(r"wegner-[a-z0-9]+(?:-[a-z0-9]+)*", run_name) is None or len(run_name) > 80:
        raise ValueError("use a unique simple run name beginning wegner-")
    topology = json.loads(command("/usr/bin/lscpu", "-J", "-e=CPU,CORE,SOCKET,NODE,ONLINE"))
    partitions = partition_topology(topology["cpus"])
    if not set(cpu for values in (partitions['control'], partitions['adaptive'], partitions['coordinator'])
               for cpu in values) <= os.sched_getaffinity(0):
        raise ValueError("host preparation must run outside restricted workload CPU scopes")
    memory = memory_inventory()
    if memory["MemTotal_bytes"] < 120 * GIB or memory["MemAvailable_bytes"] < 112 * GIB:
        raise ValueError("48+48 GiB pair plus 24 GiB host reserve requires an otherwise idle 128 GiB host")
    runtime, versions = discover_runtime()
    pools, codex_home = validate_auth_pools(control_pool, adaptive_pool)
    # No source mutation or broad directory digest of /usr; exact source/tools
    # plus public package versions and qualification receipt bind the condition.
    subprocess.run(["/usr/bin/make", "check-wegner-benchmark"], cwd=repository, check=True,
                   env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    subprocess.run(["/usr/bin/make", "check-adaptive-linux-x86_64"], cwd=repository, check=True,
                   env={**os.environ, "PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD": "1",
                        "PYTHONDONTWRITEBYTECODE": "1"})
    math_receipt = load_helper("tool_probe").probe(codex=runtime["codex"], python=runtime["python"],
                                                  bubblewrap=runtime["bubblewrap"])
    destination.mkdir(mode=0o700)
    units, slices, service = unit_files(run_name=run_name, repository=repository,
                                       experiment=destination / "experiment", runtime=runtime,
                                       partitions=partitions)
    manifest = {"schema_version": 1, "profile": "proofgraph.wegner.ec2-host/1",
                "captured_at_utc": datetime.now(timezone.utc).isoformat(), "cpu_topology": topology,
                "partitions": partitions, "memory": memory, "research_memory_per_arm_bytes": 48 * GIB,
                "declared_host_admission_reserve_bytes": 24 * GIB,
                "actual_capacity_outside_research_ceilings_bytes": memory["MemTotal_bytes"] - 96 * GIB,
                "versions": versions, "frozen_python": str(runtime["python"]), "math_tool_probe": math_receipt,
                "auth_slot_count": {"control": 1, "adaptive": 4},
                "model_calls": 0, "research_started": False,
                "source_digest": identity(repository / "src"),
                "native_systemd_test_gate": "check-adaptive-linux-x86_64 with required scopes passed",
                "slice_enforcement_gate": "must install staged units and validate before starting"}
    manifest_path = destination / "host-manifest.json"
    write_new(manifest_path, manifest)
    spec = load_helper("prepare_run").prepare(destination / "plan", repository / "src", runtime,
                                               codex_home, hours=24, adaptive_workers=4,
                                               host_reserve_gib=24,
                                               baseline_cpus=cpu_mask(partitions["control"]),
                                               adaptive_cpus=cpu_mask(partitions["adaptive"]),
                                               baseline_systemd_slice=slices["control"],
                                               adaptive_systemd_slice=slices["adaptive"],
                                               baseline_auth_pool=pools[0], adaptive_auth_pool=pools[1],
                                               host_manifest=manifest_path)
    frozen = freeze(spec, destination / "experiment")
    (destination / "units").mkdir()
    for name, payload in units.items():
        with (destination / "units" / name).open("x", encoding="utf-8") as output:
            output.write(payload)
    write_new(destination / "launch.json", {"service": service, "slices": slices,
                                           "run_name": run_name, "experiment": str(destination / "experiment"),
                                           "frozen": frozen, "research_started": False})
    return {"service": service, "launch_directory": str(destination), "research_started": False}


def parse_cpu_set(value):
    result = set()
    for part in re.split(r"[ ,]+", value.strip()):
        if not part:
            continue
        if re.fullmatch(r"[0-9]+(?:-[0-9]+)?", part) is None:
            raise ValueError("invalid systemd CPU set")
        bounds = [int(item) for item in part.split("-")]
        if bounds[0] > bounds[-1] or bounds[-1] - bounds[0] > 4096:
            raise ValueError("invalid systemd CPU range")
        result.update(range(bounds[0], bounds[-1] + 1))
    return result


def launch_record(destination):
    directory = safe_path(destination)
    return directory, json.loads((directory / "launch.json").read_text())


def install_units(destination):
    """Install only new, run-specific units and verify real scope enforcement."""
    if os.geteuid() != 0:
        raise ValueError("unit installation requires root")
    directory, launch = launch_record(destination)
    manifest = json.loads((directory / "host-manifest.json").read_text())
    files = sorted((directory / "units").iterdir())
    expected = {launch["service"], *launch["slices"].values()}
    if {path.name for path in files} != expected:
        raise ValueError("unexpected unit inventory")
    for path in files:
        target = Path("/etc/systemd/system") / path.name
        if target.exists() or target.is_symlink():
            raise ValueError("unit already exists: use a new run name, never replace a live unit")
    for path in files:
        with (Path("/etc/systemd/system") / path.name).open("xb") as output:
            output.write(path.read_bytes())
    command("/usr/bin/systemctl", "daemon-reload")
    command("/usr/bin/systemctl", "start", *launch["slices"].values())
    observations = {}
    for arm, name in launch["slices"].items():
        raw = command("/usr/bin/systemctl", "show", name,
                      "-pAllowedCPUs", "-pEffectiveCPUs", "-pMemoryMax", "-pMemorySwapMax")
        values = dict(line.split("=", 1) for line in raw.splitlines())
        wanted = set(manifest["partitions"][arm])
        if (parse_cpu_set(values["EffectiveCPUs"]) != wanted
                or parse_cpu_set(values["AllowedCPUs"]) != wanted
                or values["MemoryMax"] != str(48 * GIB) or values["MemorySwapMax"] != "0"):
            raise ValueError("actual slice resource partition differs from frozen protocol")
        # Run from coordinator-only affinity, just like the benchmark service.
        # The research scope must obtain its own whole-core cpuset rather than
        # retaining the coordinator mask inherited by the supervisor process.
        probe_unit = launch["run_name"] + "-" + arm + "-cpu-probe"
        output = command("/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect",
                         "--unit=" + probe_unit,
                         "--property=CPUAffinity=" + " ".join(map(str, manifest["partitions"]["coordinator"])),
                         "/usr/bin/systemd-run", "--quiet", "--scope", "--slice=" + name,
                         "--unit=" + probe_unit + "-scope", manifest["frozen_python"], "-I", "-B", "-c",
                         "import os,json; print(json.dumps(sorted(os.sched_getaffinity(0))))")
        actual = json.loads(output.splitlines()[-1])
        if set(actual) != wanted:
            raise ValueError("native scope CPU ownership failed")
        observations[arm] = {"slice": values, "scope_affinity": actual}
    write_new(directory / "resource-enforcement.json", {
        "profile": "proofgraph.wegner.resource-enforcement/1", "status": "passed",
        "observations": observations, "model_calls": 0, "research_started": False,
        "host_manifest_digest": sha256_digest((directory / "host-manifest.json").read_bytes())})
    return {"status": "passed", "service": launch["service"], "research_started": False}


def start_benchmark(destination):
    """Explicit launch after host, resources and unscored model gates pass."""
    from proofgraph_research.experiment_spec import load, verify_command
    directory, launch = launch_record(destination)
    if os.geteuid() != 0:
        raise ValueError("start requires root")
    if (directory / "experiment/trials").exists():
        raise ValueError("trials already exist: this paired benchmark never retries or resumes")
    enforcement = json.loads((directory / "resource-enforcement.json").read_text())
    canary = json.loads((directory / "model-canary.json").read_text())
    if enforcement.get("status") != "passed" or canary.get("status") != "passed":
        raise ValueError("resource enforcement and five-slot unscored model canary must pass first")
    if canary.get("launch_directory") != str(directory):
        raise ValueError("model canary is for a different launch")
    frozen = load(directory / "experiment")
    if (canary.get("profile") != "proofgraph.wegner.model-canary/1"
            or canary.get("experiment_digest") != frozen["digest"]
            or canary.get("all_five_slots_used") is not True
            or type(canary.get("five_lease_overlap_ms")) is not int
            or canary["five_lease_overlap_ms"] <= 0):
        raise ValueError("need the digest-bound five-slot simultaneous launch canary")
    if enforcement.get("host_manifest_digest") != sha256_digest((directory / "host-manifest.json").read_bytes()):
        raise ValueError("resource qualification belongs to another host manifest")
    manifest = json.loads((directory / "host-manifest.json").read_text())
    for arm, name in launch["slices"].items():
        values = dict(line.split("=", 1) for line in command(
            "/usr/bin/systemctl", "show", name, "-pEffectiveCPUs", "-pAllowedCPUs",
            "-pMemoryMax", "-pMemorySwapMax").splitlines())
        expected = set(manifest["partitions"][arm])
        if (parse_cpu_set(values["EffectiveCPUs"]) != expected
                or parse_cpu_set(values["AllowedCPUs"]) != expected
                or values["MemoryMax"] != str(48 * GIB) or values["MemorySwapMax"] != "0"):
            raise ValueError("resource slice changed after qualification")
    for arm in frozen["spec"]["arms"]:
        verify_command(arm["command"])
    for task in frozen["spec"]["tasks"]:
        verify_command(task["checker"])
    if memory_inventory()["MemAvailable_bytes"] < 112 * GIB:
        raise ValueError("host is no longer idle enough for the declared pair")
    if command("/usr/bin/systemctl", "is-active", "proofgraph-wegner-hardstop.timer") != "active":
        raise ValueError("independent EC2 stop backstop is missing")
    raw = command("/usr/bin/busctl", "get-property", "org.freedesktop.systemd1",
                  "/org/freedesktop/systemd1/unit/proofgraph_2dwegner_2dhardstop_2etimer",
                  "org.freedesktop.systemd1.Timer", "NextElapseUSecMonotonic")
    kind, micros = raw.split()
    if kind != "t" or int(micros) / 1_000_000 - time.monotonic() < 25 * 3600:
        raise ValueError("independent stop is too close: requalify a fresh host or explicitly reset the operator backstop")
    # No reboot auto-resume. Two independent supervisors begin together here;
    # their own timers include graceful synthesis. The 25h service timer and
    # independent 30h EC2 stop are operational crash backstops, not deadlines.
    pools = []
    for arm in frozen["spec"]["arms"]:
        options = arm["options"]
        pools.append(Path(options[options.index("--codex-auth-pool") + 1]))
    control = next(pool for pool, arm in zip(pools, frozen["spec"]["arms"]) if arm["workers"] == 1)
    adaptive = next(pool for pool, arm in zip(pools, frozen["spec"]["arms"]) if arm["workers"] == 4)
    with ExitStack() as leases:
        # Hold every grant while checking distinctness and starting. Release
        # immediately afterwards so the two trial supervisors can lease them.
        for pool, count in ((control, 1), (adaptive, 4)):
            for _ in range(count):
                leases.enter_context(lease_codex_auth(pool, deadline=time.monotonic() + 0.1))
        validate_auth_pools(control, adaptive)
        command("/usr/bin/systemctl", "start", launch["service"])
    return {"service": launch["service"], "research_started": True,
            "status": command("/usr/bin/systemctl", "is-active", launch["service"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    prepare_parser = actions.add_parser("prepare", help="qualify tools and freeze a new pair; no research")
    prepare_parser.add_argument("destination", type=Path)
    prepare_parser.add_argument("--run-name", required=True)
    prepare_parser.add_argument("--control-pool", type=Path, required=True)
    prepare_parser.add_argument("--adaptive-pool", type=Path, required=True)
    for name in ("install", "start"):
        actions.add_parser(name, help="install and test new units" if name == "install"
                           else "explicitly start the already qualified 24h pair").add_argument("destination", type=Path)
    args = parser.parse_args()
    if args.action == "prepare":
        result = qualify_and_prepare(args.destination, run_name=args.run_name,
                                     control_pool=args.control_pool, adaptive_pool=args.adaptive_pool)
    elif args.action == "install":
        result = install_units(args.destination)
    else:
        result = start_benchmark(args.destination)
    print(canonical_json_bytes(result).decode())


if __name__ == "__main__":
    main()
