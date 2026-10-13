"""Exhaustive dense-leaf extension screen, modulo boundary/color symmetry.

Three new mutually adjacent vertices are joined to all three boundary vertices.
Existing color degrees at each boundary vertex sum to four. Enumerate every
such degree pattern and every compatible existing monochromatic connectivity
partition. A failed extension refutes this universal fixed-color gluing rule,
not the linear-arboricity conjecture. Uses the independent coloring checker.
"""

import argparse
import gzip
import itertools as it
import json
import time
from pathlib import Path

from linear_arboricity import verify, solve


def patterns():
    rows = [r for r in it.product(range(3), repeat=4) if sum(r) == 4]
    for matrix in it.combinations_with_replacement(rows, 3):
        forms = [tuple(sorted(tuple(row[c] for c in p) for row in matrix))
                 for p in it.permutations(range(4))]
        if matrix == min(forms):
            yield matrix


def partitions(degrees):
    positive = [i for i, d in enumerate(degrees) if d]
    yield [[v] for v in positive]
    for u, v in it.combinations(positive, 2):
        yield [[u, v]] + [[w] for w in positive if w not in (u, v)]
    if len(positive) == 3 and 2 in degrees:
        yield [positive]


def precursor(matrix, connectivity):
    edges, colors, next_vertex = [], [], 6
    for c, blocks in enumerate(connectivity):
        used = [0, 0, 0]
        for block in blocks:
            order = list(block)
            if len(block) == 3:
                middle = next(v for v in block if matrix[v][c] == 2)
                endpoints = [v for v in block if v != middle]
                order = [endpoints[0], middle, endpoints[1]]
            for u, v in zip(order, order[1:]):
                edges.extend([(u, next_vertex), (v, next_vertex)])
                colors.extend([c, c])
                used[u] += 1
                used[v] += 1
                next_vertex += 1
        for v in range(3):
            for _ in range(matrix[v][c] - used[v]):
                edges.append((v, next_vertex))
                colors.append(c)
                next_vertex += 1
    verify(next_vertex, edges, colors)
    return next_vertex, edges, colors


NEW_EDGES = list(it.combinations(range(3, 6), 2)) + list(it.product(range(3), range(3, 6)))


def extend(n, edges, colors):
    parent = [list(range(n)) for _ in range(4)]
    degree = [[0] * n for _ in range(4)]
    visited = 0

    def root(c, v):
        while parent[c][v] != v:
            v = parent[c][v]
        return v

    for (u, v), c in zip(edges, colors):
        degree[c][u] += 1
        degree[c][v] += 1
        parent[c][root(c, v)] = root(c, u)
    assigned = [-1] * len(NEW_EDGES)

    def search(pending):
        nonlocal visited
        visited += 1
        if visited > 250000:
            return "unknown"
        if not pending:
            return "sat"
        candidates = []
        for i in pending:
            u, v = NEW_EDGES[i]
            available = [c for c in range(4) if degree[c][u] < 2 and degree[c][v] < 2
                         and root(c, u) != root(c, v)]
            if not available:
                return "unsat"
            candidates.append((len(available), i, available))
        _, i, available = min(candidates)
        u, v = NEW_EDGES[i]
        for c in available:
            a, b = root(c, u), root(c, v)
            parent[c][b] = a
            degree[c][u] += 1
            degree[c][v] += 1
            assigned[i] = c
            result = search([j for j in pending if j != i])
            if result != "unsat":
                return result
            parent[c][b] = b
            degree[c][u] -= 1
            degree[c][v] -= 1
            assigned[i] = -1
        return "unsat"

    status = search(list(range(len(NEW_EDGES))))
    if status == "sat":
        verify(n, edges + NEW_EDGES, colors + assigned)
    return status, assigned, visited


def run(output):
    output.mkdir(parents=True, exist_ok=True)
    started, cpu_started = time.perf_counter(), time.process_time()
    summary = {"degree_patterns": 0, "boundary_states": 0, "sat": 0, "unsat": 0,
               "unknown": 0, "max_search_nodes": 0, "obstructions": []}
    with gzip.open(output / "linear_boundary_witnesses.jsonl.gz", "wt") as handle:
        for matrix in patterns():
            summary["degree_patterns"] += 1
            choices = [list(partitions([matrix[v][c] for v in range(3)])) for c in range(4)]
            for connectivity in it.product(*choices):
                n, edges, colors = precursor(matrix, connectivity)
                status, assigned, visited = extend(n, edges, colors)
                summary["boundary_states"] += 1
                summary[status] += 1
                summary["max_search_nodes"] = max(summary["max_search_nodes"], visited)
                if status != "sat":
                    record = {"matrix": matrix, "connectivity": connectivity,
                              "vertices": n, "edges": edges, "colors": colors,
                              "status": status, "search_nodes": visited}
                    # Check the first failed state with a separate SAT encoding.
                    if not summary["obstructions"]:
                        prior = dict(zip(edges, colors))
                        record["independent_fixed_check"] = solve(n, edges + NEW_EDGES, 0,
                                                                  prior=prior, frozen=set(edges))
                        record["repair"] = solve(n, edges + NEW_EDGES, 0, prior=prior, changes=1)
                    summary["obstructions"].append(record)
                handle.write(json.dumps({"matrix": matrix, "connectivity": connectivity,
                                         "status": status, "extension": assigned if status == "sat" else None},
                                        separators=(",", ":")) + "\n")
            if summary["degree_patterns"] % 20 == 0:
                print(json.dumps({k: v for k, v in summary.items() if k != "obstructions"}), flush=True)
    summary["wall_seconds"] = time.perf_counter() - started
    summary["cpu_seconds"] = time.process_time() - cpu_started
    summary["scope"] = "Dense leaf K3 completely joined to a three-vertex boundary, fixed incoming color degrees summing to four at each boundary vertex."
    (output / "linear_boundary_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "obstructions"}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args().output)
