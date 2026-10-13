"""Screen finite instances and edge-extension repairs in lenient width <= 3.

Requires z3-solver. The generated family is a subset of the proposed class.
SAT witnesses are checked with an independent union-find implementation.
UNSAT results are solver reports, not externally checked proof certificates.
"""

import argparse
import itertools as it
import json
import random
import time
from pathlib import Path

import z3


def graph(bags, seed):
    rng = random.Random(seed)
    edges = []
    for b in range(bags):
        edges.extend(it.combinations(range(3 * b, 3 * b + 3), 2))
    for b in range(bags - 1):
        permutation = rng.sample(range(3), 3)
        for u, v in it.product(range(3), repeat=2):
            if b % 2 == 0 or v != permutation[u]:
                edges.append((3 * b + u, 3 * b + 3 + v))
    # Retain K6 on vertices 0..5 and every edge at vertex 3 (degree seven).
    # Delete other edges at random to vary structure, not just vertex labels.
    edges = sorted(e for e in edges if max(e) < 6 or 3 in e or rng.random() >= 0.12)
    degree = [0] * (3 * bags)
    for u, v in edges:
        degree[u] += 1
        degree[v] += 1
        assert u // 3 == v // 3 or v // 3 == u // 3 + 1
    assert max(degree) == 7
    return 3 * bags, edges


def cycles(n, edges, colors):
    """Return explicit cycle edge indices, one per cyclic color component."""
    found = []
    for color in range(4):
        adjacency = [[] for _ in range(n)]
        for i, ((u, v), c) in enumerate(zip(edges, colors)):
            if c == color:
                adjacency[u].append((v, i))
                adjacency[v].append((u, i))
        unseen = set(range(n))
        while unseen:
            start = unseen.pop()
            stack, vertices, component_edges = [start], [start], set()
            while stack:
                u = stack.pop()
                for v, edge in adjacency[u]:
                    component_edges.add(edge)
                    if v in unseen:
                        unseen.remove(v)
                        vertices.append(v)
                        stack.append(v)
            if len(component_edges) == len(vertices):
                found.append((color, sorted(component_edges)))
    return found


def verify(n, edges, colors):
    assert len(edges) == len(colors)
    for color in range(4):
        parent, degree = list(range(n)), [0] * n

        def root(v):
            while parent[v] != v:
                v = parent[v]
            return v

        for (u, v), c in zip(edges, colors):
            assert 0 <= c < 4
            if c != color:
                continue
            degree[u] += 1
            degree[v] += 1
            assert max(degree[u], degree[v]) <= 2
            a, b = root(u), root(v)
            assert a != b
            parent[a] = b


def solve(n, edges, seed, prior=None, changes=None, frozen=None, seconds=5):
    started = time.perf_counter()
    solver = z3.Solver()
    solver.set(random_seed=seed)
    variables = [[z3.Bool(f"e{i}c{c}") for c in range(4)] for i in range(len(edges))]
    incidence = [[] for _ in range(n)]
    for i, (u, v) in enumerate(edges):
        solver.add(z3.PbEq([(x, 1) for x in variables[i]], 1))
        incidence[u].append(i)
        incidence[v].append(i)
    for indices in incidence:
        for c in range(4):
            if indices:
                solver.add(z3.PbLe([(variables[i][c], 1) for i in indices], 2))
    if prior is None:
        solver.add(variables[0][0])
    else:
        if changes is not None:
            solver.add(z3.PbLe([(z3.Not(variables[i][prior[e]]), 1)
                                for i, e in enumerate(edges) if e in prior], changes))
        if frozen is not None:
            for i, e in enumerate(edges):
                if e in frozen:
                    solver.add(variables[i][prior[e]])
    cuts = 0
    while time.perf_counter() - started < seconds:
        solver.set(timeout=max(1, int(1000 * (seconds - (time.perf_counter() - started)))))
        status = solver.check()
        if status != z3.sat:
            return {"status": str(status), "seconds": time.perf_counter() - started, "cycle_cuts": cuts}
        model = solver.model()
        colors = [next(c for c in range(4) if z3.is_true(model[variables[i][c]]))
                  for i in range(len(edges))]
        bad = cycles(n, edges, colors)
        if not bad:
            verify(n, edges, colors)
            return {"status": "sat", "seconds": time.perf_counter() - started,
                    "cycle_cuts": cuts, "colors": colors}
        for color, indices in bad:
            solver.add(z3.Or([z3.Not(variables[i][color]) for i in indices]))
            cuts += 1
    return {"status": "unknown", "seconds": time.perf_counter() - started, "cycle_cuts": cuts}


def run(output):
    output.mkdir(parents=True, exist_ok=True)
    started, cpu_started = time.perf_counter(), time.process_time()
    records = []
    for bags in (4, 8, 16):
        for seed in range(6):
            n, edges = graph(bags, seed)
            degree = [sum(v in e for e in edges) for v in range(n)]
            choices = [e for e in edges if degree[e[0]] == degree[e[1]] == 7]
            missing = random.Random(20261012 + seed).choice(choices)
            old_edges = [e for e in edges if e != missing]
            partial = solve(n, old_edges, seed)
            full = solve(n, edges, seed)
            record = {"vertices": n, "seed": seed, "edges": edges, "missing": missing,
                      "partial": partial, "full": full, "repairs": []}
            if partial["status"] == "sat":
                prior = dict(zip(old_edges, partial["colors"]))
                for changed in range(5):
                    repair = solve(n, edges, seed, prior=prior, changes=changed)
                    record["repairs"].append({"max_changed_existing_edges": changed, **repair})
                    if repair["status"] == "sat":
                        break
            records.append(record)
            print(json.dumps({"n": n, "seed": seed, "full": full["status"],
                              "full_seconds": full["seconds"],
                              "repair_statuses": [x["status"] for x in record["repairs"]]}), flush=True)
    summary = {"instances": len(records), "full_solved": sum(r["full"]["status"] == "sat" for r in records),
               "full_seconds": [r["full"]["seconds"] for r in records],
               "repair_min_changes": [next((x["max_changed_existing_edges"] for x in r["repairs"]
                                             if x["status"] == "sat"), None) for r in records],
               "wall_seconds": time.perf_counter() - started,
               "cpu_seconds": time.process_time() - cpu_started,
               "solver": z3.get_version_string(),
               "scope": "18 graphs in a restricted disjoint-bag path family. Not the whole lenient-width-three class."}
    (output / "linear_witnesses.json").write_text(json.dumps(records, indent=2) + "\n")
    (output / "linear_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args().output)
