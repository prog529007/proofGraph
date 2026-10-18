#!/usr/bin/env python3
"""Exact finite book-graph witness check; never executes submitted algorithms.

Input is {"n": integer, "adjacency": column-major upper-triangle bit string}.
This is not Epoch's private verifier and makes no novelty or all-n proof claim.
"""
import argparse
import hashlib
import json
from pathlib import Path


def check(value):
    if type(value) is not dict or set(value) != {"n", "adjacency"}:
        raise ValueError("Expected exactly n and adjacency fields")
    n, bits = value["n"], value["adjacency"]
    if type(n) is not int or not 1 <= n <= 1000:
        raise ValueError("This finite checker supports integer n in 1..1000")
    vertices = 4 * n - 2
    if type(bits) is not str or len(bits) != vertices * (vertices - 1) // 2 or set(bits) - {"0", "1"}:
        raise ValueError("Wrong length or nonbinary adjacency string")
    red = [0] * vertices
    cursor = 0
    for v in range(1, vertices):
        for u in range(v):
            if bits[cursor] == "1":
                red[u] |= 1 << v
                red[v] |= 1 << u
            cursor += 1
    universe = (1 << vertices) - 1
    blue = [universe ^ (1 << u) ^ red[u] for u in range(vertices)]
    maxima = [-1, -1]
    bad = [0, 0]
    first = None
    for v in range(1, vertices):
        for u in range(v):
            color = 0 if red[u] & (1 << v) else 1
            rows = red if color == 0 else blue
            common = rows[u] & rows[v]
            count = common.bit_count()
            maxima[color] = max(maxima[color], count)
            if count > n - 2 + color:
                bad[color] += 1
                if first is None:
                    pages = n - 1 + color
                    first = {"color": "red" if color == 0 else "blue", "spine": [u, v],
                             "pages": [w for w in range(vertices) if common & (1 << w)][:pages]}
    return {"valid": not any(bad), "n": n, "vertices": vertices,
            "edges": sum(row.bit_count() for row in red) // 2,
            "max_red_edge_codegree": maxima[0], "max_blue_edge_codegree": maxima[1],
            "red_limit": n - 2, "blue_limit": n - 1,
            "red_violations": bad[0], "blue_violations": bad[1],
            "first_forbidden_book": first,
            "adjacency_sha256": "sha256:" + hashlib.sha256(bits.encode("ascii")).hexdigest(),
            "general_construction_certified": False, "novelty_certified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("submission", type=Path)
    args = parser.parse_args()
    try:
        with args.submission.open("rb") as stream:
            raw = stream.read(16 * 1024**2 + 1)
        if len(raw) > 16 * 1024**2:
            raise ValueError("Submission exceeds finite checker's 16 MiB input limit")
        result = check(json.loads(raw))
    except (OSError, ValueError) as exc:
        result = {"valid": False, "error": str(exc)}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
