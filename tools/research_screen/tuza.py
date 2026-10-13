"""Finite screening of the proposed K8 / three-neighborhood-type target.

This is a heuristic witness search, not a proof of the unrestricted target.
Only the explicitly listed multiplicities are screened. Python standard library.
"""

import argparse
import gzip
import itertools as it
import json
import random
import time
from pathlib import Path


def compositions(total, size):
    if size == 1:
        yield (total,)
        return
    for first in range(total + 1):
        for rest in compositions(total - first, size - 1):
            yield (first,) + rest


def neighborhood_triples():
    permutations = list(it.permutations(range(3)))
    maps = [[sum(((cell >> p[j]) & 1) << j for j in range(3))
             for cell in range(8)] for p in permutations]
    for cells in compositions(8, 8):
        relabelings = []
        for mapping in maps:
            transformed = [0] * 8
            for cell, count in enumerate(cells):
                transformed[mapping[cell]] = count
            relabelings.append(tuple(transformed))
        if cells != min(relabelings):
            continue
        sets = [[], [], []]
        vertex = 0
        for cell, count in enumerate(cells):
            for _ in range(count):
                for j in range(3):
                    if cell & (1 << j):
                        sets[j].append(vertex)
                vertex += 1
        if min(map(len, sets)) >= 2 and len({tuple(s) for s in sets}) == 3:
            yield sets


def instance(neighborhoods, multiplicities):
    edges = list(it.combinations(range(8), 2))
    centers = []
    for neighbors, multiplicity in zip(neighborhoods, multiplicities):
        for _ in range(multiplicity):
            v = 8 + len(centers)
            centers.append((v, neighbors))
            edges.extend((u, v) for u in neighbors)
    edge_ids = {edge: i for i, edge in enumerate(edges)}
    triangles = list(it.combinations(range(8), 3))
    triangles.extend((u, v, x) for x, neighbors in centers
                     for u, v in it.combinations(neighbors, 2))
    masks = [sum(1 << edge_ids[e] for e in it.combinations(t, 2))
             for t in triangles]
    return edges, edge_ids, centers, triangles, masks


def cover(neighborhoods, multiplicities, edge_ids, centers):
    best_cost, best_split, best_mode = 28, 0, "all_clique"
    shadow = {e for ns in neighborhoods for e in it.combinations(ns, 2)}
    for split in range(128):
        a = {v for v in range(8) if split & (1 << v)}
        internal = 28 - len(a) * (8 - len(a))
        spoke_cost = sum(m * min(len(set(ns) & a), len(set(ns) - a))
                         for ns, m in zip(neighborhoods, multiplicities))
        if internal + spoke_cost < best_cost:
            best_cost, best_split, best_mode = internal + spoke_cost, split, "spokes"
        clique_cost = internal + sum((u in a) != (v in a) for u, v in shadow)
        if clique_cost < best_cost:
            best_cost, best_split, best_mode = clique_cost, split, "shadow"
    a = {v for v in range(8) if best_split & (1 << v)}
    selected = []
    for u, v in it.combinations(range(8), 2):
        if best_mode == "all_clique" or (u in a) == (v in a) or (
            best_mode == "shadow" and (u, v) in shadow
        ):
            selected.append(edge_ids[u, v])
    if best_mode == "spokes":
        for x, ns in centers:
            sides = [set(ns) & a, set(ns) - a]
            for u in min(sides, key=len):
                selected.append(edge_ids[u, x])
    assert len(selected) == best_cost
    return selected


def check(edges, triangles, selected, packing):
    # Reconstruct graph edges and triangle edge sets without the search bit masks.
    edge_set = set(edges)
    covered = {edges[i] for i in selected}
    used = set()
    for i in packing:
        tri_edges = set(it.combinations(triangles[i], 2))
        assert tri_edges <= edge_set and not (used & tri_edges)
        used.update(tri_edges)
    assert all(covered.intersection(it.combinations(t, 2)) for t in triangles)
    assert len(covered) <= 2 * len(packing)


def run(output, trials):
    started = time.perf_counter()
    cpu_started = time.process_time()
    output.mkdir(parents=True, exist_ok=True)
    multiplicities = sorted({(1, 1, 1), (2, 2, 2), (3, 3, 3), (28, 28, 28),
                             *it.permutations((1, 2, 3)), *it.permutations((1, 7, 28))})
    families = list(neighborhood_triples())
    summary = {"seed": 20261012, "canonical_neighborhood_triples": len(families),
               "multiplicities": multiplicities, "attempts_per_case": trials,
               "tested": 0, "certified": 0, "unresolved": [], "attempt_histogram": {}}
    with gzip.open(output / "tuza_witnesses.jsonl.gz", "wt") as witnesses:
        for family_id, ns in enumerate(families):
            for ms in multiplicities:
                case_id = summary["tested"]
                edges, ids, centers, triangles, masks = instance(ns, ms)
                selected = cover(ns, ms, ids, centers)
                rng = random.Random(20261012 + case_id)
                best = []
                for attempt in range(trials):
                    order = list(range(len(triangles)))
                    rng.shuffle(order)
                    used, packing = 0, []
                    for i in order:
                        if not used & masks[i]:
                            used |= masks[i]
                            packing.append(i)
                    if len(packing) > len(best):
                        best = packing
                    if 2 * len(best) >= len(selected):
                        break
                summary["tested"] += 1
                if 2 * len(best) >= len(selected):
                    check(edges, triangles, selected, best)
                    summary["certified"] += 1
                    key = str(attempt + 1)
                    summary["attempt_histogram"][key] = summary["attempt_histogram"].get(key, 0) + 1
                    record = {"case": case_id, "neighborhoods": ns, "multiplicities": ms,
                              "cover": [edges[i] for i in selected],
                              "packing": [triangles[i] for i in best]}
                    witnesses.write(json.dumps(record, separators=(",", ":")) + "\n")
                else:
                    summary["unresolved"].append({"case": case_id, "neighborhoods": ns,
                                                   "multiplicities": ms,
                                                   "cover_size": len(selected), "packing_size": len(best)})
            if family_id % 100 == 0:
                print(json.dumps({"families_done": family_id + 1, "tested": summary["tested"],
                                  "unresolved": len(summary["unresolved"])}), flush=True)
    summary["wall_seconds"] = time.perf_counter() - started
    summary["cpu_seconds"] = time.process_time() - cpu_started
    summary["scope"] = "All canonical triples, only the sixteen listed multiplicity triples. No global theorem."
    (output / "tuza_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps({k: v for k, v in summary.items() if k != "unresolved"})
          + " unresolved=" + str(len(summary["unresolved"])), flush=True)


def run_boxes(output, trials):
    """Certify boxes via tau(m) <= cover(high) <= 2*packing(low) <= 2*nu(m)."""
    started, cpu_started = time.perf_counter(), time.process_time()
    output.mkdir(parents=True, exist_ok=True)
    summary = {"families": 0, "boxes": 0, "corner_searches": 0,
               "covered_multiplicity_triples": 0, "unresolved_singletons": []}
    with gzip.open(output / "tuza_boxes.jsonl.gz", "wt") as cert:
        for family_id, ns in enumerate(neighborhood_triples()):
            cache = {}

            def corner(ms):
                if ms in cache:
                    return cache[ms]
                edges, ids, centers, triangles, masks = instance(ns, ms)
                selected = cover(ns, ms, ids, centers)
                best = []
                rng = random.Random(20261012 + family_id * 21952
                                    + (ms[0] - 1) * 784 + (ms[1] - 1) * 28 + ms[2] - 1)
                for _ in range(trials):
                    order = list(range(len(triangles)))
                    rng.shuffle(order)
                    used, packing = 0, []
                    for i in order:
                        if not used & masks[i]:
                            used |= masks[i]
                            packing.append(i)
                    if len(packing) > len(best):
                        best = packing
                    if len(best) >= 14:
                        break
                cache[ms] = ([edges[i] for i in selected], [triangles[i] for i in best])
                summary["corner_searches"] += 1
                return cache[ms]

            # Zero multiplicities include the cases with fewer than three types.
            pending = [((0, 0, 0), (28, 28, 28))]
            while pending:
                low, high = pending.pop()
                upper_cover, _ = corner(high)
                _, lower_packing = corner(low)
                if len(upper_cover) <= 2 * len(lower_packing):
                    volume = 1
                    for a, b in zip(low, high):
                        volume *= b - a + 1
                    summary["boxes"] += 1
                    summary["covered_multiplicity_triples"] += volume
                    cert.write(json.dumps({"family": family_id, "neighborhoods": ns,
                                           "low": low, "high": high,
                                           "upper_cover": upper_cover,
                                           "lower_packing": lower_packing}, separators=(",", ":")) + "\n")
                elif low == high:
                    summary["unresolved_singletons"].append({"family": family_id, "neighborhoods": ns,
                                                             "multiplicities": low})
                else:
                    axis = max(range(3), key=lambda i: high[i] - low[i])
                    middle = (low[axis] + high[axis]) // 2
                    left_high, right_low = list(high), list(low)
                    left_high[axis], right_low[axis] = middle, middle + 1
                    pending.extend([(low, tuple(left_high)), (tuple(right_low), high)])
            summary["families"] += 1
            if family_id % 100 == 0:
                print(json.dumps(summary), flush=True)
    summary["wall_seconds"] = time.perf_counter() - started
    summary["cpu_seconds"] = time.process_time() - cpu_started
    summary["scope"] = "At most three distinct active neighborhood types on K8, multiplicities 0..28."
    (output / "tuza_boxes_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=16)
    parser.add_argument("--boxes", action="store_true")
    args = parser.parse_args()
    (run_boxes if args.boxes else run)(args.output, args.trials)
