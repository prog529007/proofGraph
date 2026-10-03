#!/usr/bin/env python3
"""Build the four-task Linux development pilot; never run a model or solver.

Run with the selected ProofGraph source directory on PYTHONPATH.  The destination
must be new.  Input generation is independent of runtime paths and treatment.
"""

from __future__ import annotations

import argparse
from collections import deque
from pathlib import Path
import random
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.adaptive_codex import ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES
from proofgraph_research.experiment_spec import identity, validate, write_new
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import SixArmSpiderInstance


ORDER_SEED = 20260920
SPIDERS = (
    ("spider43", (3, 4, 6, 7, 10, 13)),
    ("spider47", (2, 5, 7, 8, 11, 14)),
)
CUBICS = (
    ("cubic46", 46, 2026092001, 4),
    ("cubic62", 62, 2026092002, 5),
)
GIB = 1024**3


def graph_properties(graph: SimpleGraph) -> tuple[bool, int | None]:
    """Connectivity and girth only: no decomposition or certificate search."""
    adjacent = [set() for _ in range(graph.vertex_count)]
    for left, right in graph.edges:
        adjacent[left].add(right)
        adjacent[right].add(left)
    reached = {0}
    pending = [0]
    while pending:
        for vertex in adjacent[pending.pop()]:
            if vertex not in reached:
                reached.add(vertex)
                pending.append(vertex)
    girth = None
    for start in range(graph.vertex_count):
        distance = {start: 0}
        parents = {start: None}
        queue = deque([start])
        while queue:
            vertex = queue.popleft()
            for neighbor in sorted(adjacent[vertex]):
                if neighbor not in distance:
                    distance[neighbor] = distance[vertex] + 1
                    parents[neighbor] = vertex
                    queue.append(neighbor)
                elif parents[vertex] != neighbor:
                    length = distance[vertex] + distance[neighbor] + 1
                    girth = length if girth is None else min(girth, length)
    return len(reached) == graph.vertex_count, girth


def generate_cubic(order: int, seed: int, minimum_girth: int) -> tuple[SimpleGraph, int]:
    """First simple connected configuration-model graph meeting girth bound.

    Rejection examines only graph structure, never decomposition feasibility.
    The bounded loop makes accidental changes to this recipe fail explicitly.
    """
    if order < 4 or order % 2 or minimum_girth < 3:
        raise ValueError("expected even cubic order >=4 and girth >=3")
    rng = random.Random(seed)
    stubs = [vertex for vertex in range(order) for _ in range(3)]
    for attempt in range(1, 100_001):
        shuffled = stubs.copy()
        rng.shuffle(shuffled)
        edges = [tuple(sorted(shuffled[index:index + 2]))
                 for index in range(0, len(shuffled), 2)]
        if any(left == right for left, right in edges) or len(set(edges)) != len(edges):
            continue
        graph = SimpleGraph(order, tuple(sorted(edges)))
        connected, girth = graph_properties(graph)
        if connected and girth is not None and girth >= minimum_girth:
            return graph, attempt
    raise ValueError("deterministic cubic generation exhausted its fixed bound")


SERIALIZATION = """
Certificate serialization is exact: UTF-8 JSON, keys sorted, compact separators,
no trailing newline, and exactly the named fields (no explanation field).
From the provided scratch root, Python: Path('work').mkdir(exist_ok=True);
Path('work/certificate.json').write_bytes(json.dumps(certificate,
sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')).
Save work/certificate.json as a real file in your persistent research workspace
so the normal checkpoint retains it. If your current working directory is
already work/, the equivalent relative path is certificate.json: do not create
another nested work directory. A certificate saved only at the scratch root is
not retained. A prose claim, a program without its output,
or a pointer to an external certificate does not meet this finite obligation.
You may save intermediate work and supporting code as well. Independent checks
will test the retained certificate against the exact supplied graph; an accepted
research packet alone is not a mathematical verdict.
""".strip()


def task_payloads() -> list[dict]:
    tasks = []
    for task_id, lengths in SPIDERS:
        instance = SixArmSpiderInstance(lengths)
        graph = spider_graph(instance)
        question = (
            f"Find a graceful labeling for exactly the six-arm spider with sorted "
            f"arm lengths {list(lengths)} (lengths count edges). This is one finite "
            "construction task, not a request to prove a universal conjecture.\n\n"
            "The exact instance is root in spider-obligations.json, and its explicit "
            "graph is in graph.json. Vertex 0 is the hub; arm vertices occupy contiguous "
            "intervals in listed arm order, increasing outward from the hub.\n"
            f"Give every vertex a distinct label from 0 through {instance.edge_count}; "
            f"the absolute edge differences must be exactly 1 through {instance.edge_count}.\n\n"
            "Save a canonical GracefulLabelingCertificate with exactly these fields:\n"
            "schema_version: 1\n"
            f"instance_payload_digest: {instance.payload_digest}\n"
            f"graph_payload_digest: {graph.payload_digest}\n"
            "vertex_labels: an integer array in vertex-number order, starting at vertex 0.\n\n"
            + SERIALIZATION + "\n"
        )
        tasks.append({"id": task_id, "checker": "experiment_spider_checker",
                      "files": {"problem.txt": question, "graph.json": graph.to_dict(),
                                "spider-obligations.json": {"root": instance.to_dict()}},
                      "provenance": {"selection": "preselected unequal six-arm profiles; no solve-based filtering",
                                     "arm_lengths": list(lengths), "edge_count": instance.edge_count,
                                     "instance_payload_digest": instance.payload_digest,
                                     "graph_payload_digest": graph.payload_digest}})
    for task_id, order, seed, minimum_girth in CUBICS:
        graph, attempt = generate_cubic(order, seed, minimum_girth)
        _, girth = graph_properties(graph)
        question = (
            f"Construct a 3-decomposition of exactly the supplied connected simple cubic "
            f"graph with {order} vertices and {len(graph.edges)} edges. This is one finite "
            "construction task, not a request to prove the general conjecture.\n\n"
            "The exact graph is root in cubic-obligations.json and also in graph.json. "
            "Partition every edge into G, R, or B. G must be a spanning tree on all "
            "vertices; the R edges must be a vertex-disjoint union of cycles (each "
            "vertex has R-degree 0 or 2); B must be a matching (B-degree at most 1). "
            "Empty R or B is allowed if all other conditions hold.\n\n"
            "Save a canonical ThreeDecompositionCertificate with exactly these fields:\n"
            "schema_version: 1\n"
            f"graph_payload_digest: {graph.payload_digest}\n"
            "edge_order: simple-graph-lexicographic-edges-g-r-b-v1\n"
            "edge_colors: an array of strings G, R, or B, one per edge in the exact "
            "lexicographic order of the supplied edges array.\n\n"
            + SERIALIZATION + "\n"
        )
        tasks.append({"id": task_id, "checker": "experiment_cubic_checker",
                      "files": {"problem.txt": question, "graph.json": graph.to_dict(),
                                "cubic-obligations.json": {"root": graph.to_dict()}},
                      "provenance": {"selection": "first accepted seeded configuration-model graph",
                                     "seed": seed, "accepted_attempt": attempt,
                                     "minimum_girth": minimum_girth, "girth": girth,
                                     "vertex_count": order, "edge_count": len(graph.edges),
                                     "graph_payload_digest": graph.payload_digest}})
    return tasks


def build_spec(destination: Path, source: Path, runtime: dict[str, Path],
               codex_home: Path, runtime_roots: list[Path] | None = None) -> dict:
    """Write answer-free task inputs and return an unfrozen experiment spec."""
    destination = destination.absolute()
    source = source.resolve(strict=True)
    runtime = {key: value.resolve(strict=True) for key, value in runtime.items()}
    codex_home = codex_home.resolve(strict=True)
    runtime_roots = [path.resolve(strict=True) for path in (runtime_roots or [])]
    if not (source / "proofgraph_research" / "experiment_spec.py").is_file():
        raise ValueError("source root must be the src directory of the selected runtime snapshot")
    destination.mkdir(mode=0o700)
    inputs = destination / "inputs"
    inputs.mkdir()
    bindings = sorted({str(source), *(str(path) for path in runtime.values())})
    environment = {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": str(source),
                   "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"}

    def command(module: str, *, protocol: bool = False) -> dict:
        return {"argv": [str(runtime["python"]), "-B", "-m", module]
                        + (["{request}"] if protocol else []),
                "bindings": bindings, "env": dict(environment), "inherit_env": []}

    task_records = []
    provenance = {}
    for task in task_payloads():
        folder = inputs / task["id"]
        folder.mkdir()
        for name, value in task["files"].items():
            if isinstance(value, str):
                (folder / name).write_text(value, encoding="utf-8")
            else:
                write_new(folder / name, value)
        task_records.append({"id": task["id"], "inputs": str(folder), "problem": "problem.txt",
                             "obligations": ["root"], "lean_project": None, "lean_statement": None,
                             "checker": command("proofgraph_research." + task["checker"], protocol=True)})
        provenance[task["id"]] = task["provenance"]
    common_options = ["--codex-home", str(codex_home), "--worker-platform", "linux",
                      "--linux-profile", "linux-x86_64",
                      "--node-memory-high-bytes", str(6 * GIB),
                      "--node-memory-bytes", str(8 * GIB), "--node-swap-bytes", "0",
                      "--host-memory-reserve-bytes", str(4 * GIB),
                      # The repository default at build time, frozen into the spec.
                      "--model-profile", ADAPTIVE_DEFAULT_MODEL_PROFILE]
    for key in ("codex", "bubblewrap", "python", "shell", "lean", "cadical"):
        common_options += ["--" + key, str(runtime[key])]
    for path in runtime_roots:
        common_options += ["--runtime-root", str(path)]
    arms = []
    for name, adapter, workers, node_limit in (
        ("single", "adaptive-single", 1, 1),
        ("independent2", "adaptive-independent", 2, 1),
        ("adaptive_serial", "adaptive", 1, 64),
        ("adaptive2", "adaptive", 2, 64),
    ):
        options = common_options.copy()
        if adapter == "adaptive":
            options += ["--node-wall-time-ms", "900000"]
        arms.append({"id": name, "adapter": adapter, "workers": workers, "node_limit": node_limit,
                     "model": ADAPTIVE_MODEL_PROFILES[ADAPTIVE_DEFAULT_MODEL_PROFILE][1], "options": options,
                     "command": command("proofgraph_research.adaptive_local")})
    runtime_manifest = {key: {"path": str(path), "digest": identity(path)}
                        for key, path in sorted(runtime.items())}
    spec = {"schema_version": 1, "name": "development-pilot-2026-09-20",
            "comparison": "controlled", "repetitions": 1, "order_seed": ORDER_SEED,
            "budget": {"wall_time_ms": 3_600_000, "worker_time_ms": 3_600_000,
                       "checker_time_ms": 120_000, "output_bytes": 64 * 1024**2},
            "knowledge": {"network": "open", "runtime_fingerprint": sha256_digest(canonical_json_bytes(runtime_manifest)),
                          "description": "Linux development pilot, full research internet, identical answer-free "
                          "task inputs across four native same-model arms. Seed fixes task construction/order, not model "
                          "randomness. Runtime fingerprint covers named executables; frozen command bindings separately "
                          "pin source. Ambient packages, remote pages and model training data are not frozen. No target "
                          "certificate is supplied. This is not held-out or theorem-discovery evidence."},
            "tasks": task_records, "arms": arms}
    validate(spec)
    write_new(destination / "spec.json", spec)
    write_new(destination / "task-provenance.json", {
        "schema_version": 1, "development_only": True, "tasks": provenance,
        "no_target_solving_during_selection": True,
        "prior_overlap_check": "Before adding this pack, rg found neither exact spider profile in "
        "tracked source/tests/docs/problems/benchmarks nor vertex_count 46 or 62 in problems/benchmarks. "
        "Orders also differ from previous 30/44-vertex cubic manifests. This is a repository check, "
        "not a claim of universal literature/model-training novelty or exhaustive external-run exclusion.",
    })
    write_new(destination / "runtime-manifest.json", runtime_manifest)
    return spec


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    for name in ("codex", "bubblewrap", "shell", "lean", "cadical", "codex-home"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--runtime-root", type=Path, action="append", default=[])
    args = parser.parse_args()
    runtime = {name: getattr(args, name) for name in ("python", "codex", "bubblewrap", "shell", "lean", "cadical")}
    spec = build_spec(args.destination, args.source_root, runtime, args.codex_home, args.runtime_root)
    print(f"Prepared {len(spec['tasks'])} development tasks x {len(spec['arms'])} arms = 16 trials.")
    print(f"Spec: {args.destination.absolute() / 'spec.json'}")
    print("Nothing frozen or launched; freeze only after implementation qualification is complete.")


if __name__ == "__main__":
    main()
