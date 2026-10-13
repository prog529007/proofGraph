"""Check the box certificate without importing the witness generator."""

import argparse
import gzip
import hashlib
import itertools as it
import json
import math
import time
from collections import defaultdict
from pathlib import Path


def canonical(neighborhoods):
    return min(tuple(sum(1 for v in range(8) if
                         sum((v in neighborhoods[p[j]]) << j for j in range(3)) == cell)
                     for cell in range(8)) for p in it.permutations(range(3)))


def expected_families():
    keys = set()
    # Enumerate multisets of the eight possible vertex membership signatures.
    # This is a separate enumeration from the generator's integer compositions.
    for signatures in it.combinations_with_replacement(range(8), 8):
        ns = [{v for v, signature in enumerate(signatures) if signature & (1 << j)}
              for j in range(3)]
        if min(map(len, ns)) >= 2 and len({tuple(sorted(s)) for s in ns}) == 3:
            keys.add(canonical(ns))
    return keys


def graph(neighborhoods, multiplicities):
    edges = set(it.combinations(range(8), 2))
    triangles = list(it.combinations(range(8), 3))
    x = 8
    for neighbors, count in zip(neighborhoods, multiplicities):
        for _ in range(count):
            edges.update((u, x) for u in neighbors)
            triangles.extend((u, v, x) for u, v in it.combinations(neighbors, 2))
            x += 1
    return edges, triangles


def run(path):
    started = time.perf_counter()
    families, boxes = {}, defaultdict(list)
    with gzip.open(path, "rt") as handle:
        for line in handle:
            record = json.loads(line)
            family = record["family"]
            ns = record["neighborhoods"]
            key = canonical(ns)
            assert family not in families or families[family] == key
            families[family] = key
            low, high = record["low"], record["high"]
            assert all(0 <= a <= b <= 28 for a, b in zip(low, high))
            upper_edges, upper_triangles = graph(ns, high)
            lower_edges, _ = graph(ns, low)
            cover = {tuple(e) for e in record["upper_cover"]}
            assert len(cover) == len(record["upper_cover"]) and cover <= upper_edges
            assert all(cover.intersection(it.combinations(t, 2)) for t in upper_triangles)
            used = set()
            for triangle in record["lower_packing"]:
                assert len(set(triangle)) == 3
                triangle_edges = {tuple(sorted(e)) for e in it.combinations(triangle, 2)}
                assert triangle_edges <= lower_edges and not (used & triangle_edges)
                used.update(triangle_edges)
            assert len(cover) <= 2 * len(record["lower_packing"])
            boxes[family].append((low, high))
    expected = expected_families()
    assert len(set(families.values())) == len(families)
    assert set(families.values()) == expected
    for family_boxes in boxes.values():
        assert sum(math.prod(b - a + 1 for a, b in zip(low, high))
                   for low, high in family_boxes) == 29 ** 3
        for (lo1, hi1), (lo2, hi2) in it.combinations(family_boxes, 2):
            assert any(b < c or d < a for a, b, c, d in zip(lo1, hi1, lo2, hi2))
    summary = {"accepted": True, "families": len(families),
               "boxes": sum(map(len, boxes.values())),
               "covered_multiplicity_triples": len(families) * 29 ** 3,
               "wall_seconds": time.perf_counter() - started,
               "certificate_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
               "scope": "Finite multiplicities 0..28. Infinite extension uses the separately documented truncation argument."}
    path.with_name("tuza_verification.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("certificate", type=Path)
    run(parser.parse_args().certificate)
