#!/usr/bin/env python3
"""Independent exact Leech-tree witness check; never executes submitted code.

Default acceptance is Epoch's n >= 18 construction target. --minimum-order 2
is ONLY for testing the checker against known examples. Size bounds are checker
resource limits, not mathematical claims about larger trees. Not Epoch's verifier.
"""
import argparse
import hashlib
import json
from pathlib import Path

MAX_BYTES = 1024 * 1024
MAX_VERTICES = 4096


def check(edges, *, minimum_order=18):
    if type(minimum_order) is not int or minimum_order < 2:
        raise ValueError("minimum order must be at least two")
    if type(edges) is not list or not edges or len(edges) >= MAX_VERTICES:
        raise ValueError("need a nonempty edge array within the checker size bound")
    adjacency = {}
    unique = set()
    for edge in edges:
        if (type(edge) is not list or len(edge) != 3
            or any(type(value) is not int or value <= 0 for value in edge)):
            raise ValueError("each edge must contain three strictly positive integers")
        u, v, weight = edge
        key = tuple(sorted((u, v)))
        if u == v or key in unique:
            raise ValueError("loop or duplicate undirected edge")
        unique.add(key)
        adjacency.setdefault(u, []).append((v, weight))
        adjacency.setdefault(v, []).append((u, weight))
    order = len(adjacency)
    if order < minimum_order:
        raise ValueError("tree is below the requested minimum order")
    if order > MAX_VERTICES or len(edges) != order - 1:
        raise ValueError("wrong tree edge count or checker vertex limit exceeded")
    vertices = sorted(adjacency)
    visited = {vertices[0]}
    stack = [vertices[0]]
    while stack:
        for other, _ in adjacency[stack.pop()]:
            if other not in visited:
                visited.add(other)
                stack.append(other)
    if len(visited) != order:
        raise ValueError("graph is disconnected")
    # Connected simple graph with n-1 edges is a tree. Traverse every unique
    # path and count each unordered endpoint pair once, with exact integers.
    maximum = order * (order - 1) // 2
    distances = bytearray(maximum + 1)
    count = 0
    for source in vertices:
        stack = [(source, None, 0)]
        while stack:
            vertex, parent, distance = stack.pop()
            if vertex > source:
                if distance > maximum or distances[distance]:
                    raise ValueError("pair distances repeat or exceed n(n-1)/2")
                distances[distance] = 1
                count += 1
            for other, weight in adjacency[vertex]:
                if other != parent:
                    stack.append((other, vertex, distance + weight))
    if count != maximum or sum(distances) != maximum:
        raise ValueError("pair distances do not cover the required interval")
    return {"valid": True, "vertices": order, "edges": len(edges),
            "pair_distances": count, "minimum_order": minimum_order,
            "eligible_for_epoch_construction_target": order >= 18,
            "novelty_checked": False, "official_epoch_verifier": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", type=Path)
    parser.add_argument("--minimum-order", type=int, default=18)
    args = parser.parse_args(argv)
    try:
        with args.submission.open("rb") as stream:
            payload = stream.read(MAX_BYTES + 1)
        if len(payload) > MAX_BYTES:
            raise ValueError("submission exceeds checker byte limit")
        result = check(json.loads(payload), minimum_order=args.minimum_order)
        result["submission_sha256"] = hashlib.sha256(payload).hexdigest()
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"valid": False, "reason": str(exc)}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
