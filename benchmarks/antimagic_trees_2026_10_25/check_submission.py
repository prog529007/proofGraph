#!/usr/bin/env python3
"""Check a finite antimagic tree labeling without executing submitted code."""

import argparse
import hashlib
import json
from pathlib import Path


def check(value):
    if type(value) is not dict or set(value) != {"n", "edges", "labels"}:
        raise ValueError("Expected exactly n, edges and labels fields")
    n, edges, labels = value["n"], value["edges"], value["labels"]
    if type(n) is not int or not 1 <= n <= 1_000_000:
        raise ValueError("This finite checker supports integer n in 1..1000000")
    if type(edges) is not list or len(edges) != n - 1:
        raise ValueError("A tree on n vertices must have n-1 input edges")
    if type(labels) is not list or len(labels) != len(edges):
        raise ValueError("Labels must be a list aligned with the edge list")
    if any(type(label) is not int for label in labels):
        raise ValueError("Every edge label must be an integer")
    if set(labels) != set(range(1, len(edges) + 1)):
        raise ValueError("Labels must be a bijection with 1..m")
    parent = list(range(n))
    size = [1] * n

    def find(v):
        while parent[v] != v:
            parent[v] = parent[parent[v]]
            v = parent[v]
        return v

    sums = [0] * n
    for edge, label in zip(edges, labels):
        if type(edge) is not list or len(edge) != 2:
            raise ValueError("Each edge must be a two-element list")
        u, v = edge
        if type(u) is not int or type(v) is not int or not 0 <= u < n or not 0 <= v < n:
            raise ValueError("Invalid vertex index")
        ru, rv = find(u), find(v)
        if ru == rv:
            raise ValueError("Input contains a loop, parallel edge or cycle")
        if size[ru] < size[rv]:
            ru, rv = rv, ru
        parent[rv] = ru
        size[ru] += size[rv]
        sums[u] += label
        sums[v] += label
    if size[find(0)] != n:
        raise ValueError("Input graph is disconnected")
    seen = {}
    collision = None
    for vertex, total in enumerate(sums):
        if total in seen and collision is None:
            collision = {"vertices": [seen[total], vertex], "sum": total}
        seen.setdefault(total, vertex)
    return {
        "valid": collision is None,
        "n": n,
        "m": len(edges),
        "tree_valid": True,
        "in_conjecture_domain": n != 2,
        "labeling_bijective": True,
        "vertex_sums": sums,
        "first_collision": collision,
        "witness_sha256": "sha256:" + hashlib.sha256(
            json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "universal_theorem_certified": False,
        "nonexistence_certified": False,
        "novelty_certified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", type=Path)
    args = parser.parse_args()
    try:
        with args.submission.open("rb") as stream:
            raw = stream.read(32 * 1024**2 + 1)
        if len(raw) > 32 * 1024**2:
            raise ValueError("Submission exceeds finite checker's 32 MiB input limit")
        result = check(json.loads(raw))
    except (OSError, ValueError) as exc:
        result = {"valid": False, "error": str(exc)}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
