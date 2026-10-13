"""Check published cages, exhaustive tiny excisions, and nearby cyclic lifts.

Standard library only. Searches are deliberately narrow and do not prove
nonexistence of smaller (4,9)-graphs.
"""

import argparse
import hashlib
import itertools as it
import json
import time
from collections import deque
from pathlib import Path


def decode_graph6(line):
    raw = [b - 63 for b in line.strip().removeprefix(b">>graph6<<")]
    if raw[0] == 63:
        n = (raw[1] << 12) + (raw[2] << 6) + raw[3]
        raw = raw[4:]
    else:
        n, raw = raw[0], raw[1:]
    bits = ((byte >> shift) & 1 for byte in raw for shift in range(5, -1, -1))
    adjacency = [set() for _ in range(n)]
    for v in range(n):
        for u in range(v):
            if next(bits):
                adjacency[u].add(v)
                adjacency[v].add(u)
    return adjacency


def girth(adjacency, reject_below=None):
    best = len(adjacency) + 1
    for root in range(len(adjacency)):
        distance, parent = [-1] * len(adjacency), [-1] * len(adjacency)
        distance[root] = 0
        queue = deque([root])
        while queue:
            u = queue.popleft()
            if 2 * distance[u] + 1 >= best:
                continue
            for v in adjacency[u]:
                if distance[v] < 0:
                    distance[v], parent[v] = distance[u] + 1, u
                    queue.append(v)
                elif parent[u] != v:
                    best = min(best, distance[u] + distance[v] + 1)
                    if reject_below is not None and best < reject_below:
                        return best
    return best


def matchings(vertices):
    if not vertices:
        yield []
    else:
        u = vertices[0]
        for i in range(1, len(vertices)):
            for rest in matchings(vertices[1:i] + vertices[i + 1:]):
                yield [(u, vertices[i])] + rest


def excisions(adjacency, deleted_sets):
    result = {"deletions": 0, "pairings": 0, "distance_feasible": 0, "successes": []}
    for deleted in deleted_sets:
        deleted = set(deleted)
        base = [neighbors - deleted if v not in deleted else set()
                for v, neighbors in enumerate(adjacency)]
        deficient = sorted(u for v in deleted for u in adjacency[v] if u not in deleted)
        assert len(deficient) == len(set(deficient))
        admissible = set()
        for u in deficient:
            seen, queue = {u}, deque([(u, 0)])
            while queue:
                v, distance = queue.popleft()
                if distance == 7:
                    continue
                for w in base[v] - seen:
                    seen.add(w)
                    queue.append((w, distance + 1))
            admissible.update(tuple(sorted((u, v))) for v in deficient if v not in seen)
        result["deletions"] += 1
        for pairs in matchings(deficient):
            result["pairings"] += 1
            if not all(tuple(sorted(e)) in admissible for e in pairs):
                continue
            result["distance_feasible"] += 1
            candidate = [set(ns) for ns in base]
            for u, v in pairs:
                candidate[u].add(v)
                candidate[v].add(u)
            if girth(candidate, reject_below=9) >= 9:
                assert all(len(ns) == (0 if v in deleted else 4) for v, ns in enumerate(candidate))
                result["successes"].append({"deleted": sorted(deleted), "new_edges": pairs})
    return result


def cyclic_lift(order, voltages):
    # Figure 4(d) in arXiv:2511.07247. Tree edges carry voltage zero.
    base_edges = [(0, 1, 0), (1, 3, 0), (2, 3, 0), (3, 4, 0), (3, 5, 0)]
    base_edges += [(2, 0, voltages[0]), (4, 0, voltages[1]), (5, 0, voltages[2]),
                   (1, 1, voltages[3]), (2, 2, voltages[4]),
                   (4, 4, voltages[5]), (5, 5, voltages[6])]
    adjacency = [set() for _ in range(6 * order)]
    for u, v, voltage in base_edges:
        for x in range(order):
            a, b = u * order + x, v * order + (x + voltage) % order
            adjacency[a].add(b)
            adjacency[b].add(a)
    return adjacency


def run(source, output):
    started, cpu_started = time.perf_counter(), time.process_time()
    output.mkdir(parents=True, exist_ok=True)
    graphs = [decode_graph6(line) for line in (source / "k4_g9_n270.g6").read_bytes().splitlines()]
    report = {"source": "https://houseofgraphs.org/data/cages/k4_g9_n270.g6",
              "source_sha256": hashlib.sha256((source / "k4_g9_n270.g6").read_bytes()).hexdigest(),
              "graphs": []}
    for i, adjacency in enumerate(graphs):
        assert len(adjacency) == 270 and all(len(ns) == 4 for ns in adjacency)
        value = girth(adjacency)
        assert value == 9
        edges = [(u, v) for u, ns in enumerate(adjacency) for v in ns if u < v]
        record = {"index": i, "vertices": 270, "edges": len(edges), "girth": value,
                  "remove_one": excisions(adjacency, [(v,) for v in range(270)]),
                  "remove_adjacent_two": excisions(adjacency, edges)}
        report["graphs"].append(record)
        print(json.dumps(record), flush=True)
    control = decode_graph6((source / "k4_g10_n320.g6").read_bytes().splitlines()[0])
    assert len(control) == 320 and all(len(ns) == 4 for ns in control) and girth(control) == 10
    report["positive_control"] = excisions(control, [(0,)])
    assert report["positive_control"]["successes"]
    voltages = [1, 9, 24, 5, 38, 28, 42]
    original = cyclic_lift(45, voltages)
    assert all(len(ns) == 4 and v not in ns for v, ns in enumerate(original))
    assert girth(original) == 9
    lifts = {"base_reproduced": True, "orders": list(range(27, 45)), "tested": 0,
             "simple_four_regular": 0, "successes": []}
    for order in range(27, 45):
        seen = set()
        for index in range(7):
            for value in range(order):
                candidate = [v % order for v in voltages]
                candidate[index] = value
                if tuple(candidate) in seen:
                    continue
                seen.add(tuple(candidate))
                adjacency = cyclic_lift(order, candidate)
                lifts["tested"] += 1
                if not all(len(ns) == 4 and v not in ns for v, ns in enumerate(adjacency)):
                    continue
                lifts["simple_four_regular"] += 1
                if girth(adjacency, reject_below=9) >= 9:
                    lifts["successes"].append({"order": order, "voltages": candidate})
    report["cyclic_lifts"] = lifts
    report["wall_seconds"] = time.perf_counter() - started
    report["cpu_seconds"] = time.process_time() - cpu_started
    report["scope"] = "Tiny excisions of two published graphs and one-coordinate changes of one cyclic lift family."
    (output / "cage_summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.source, args.output)
