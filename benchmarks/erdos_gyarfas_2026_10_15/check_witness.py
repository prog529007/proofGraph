#!/usr/bin/env python3
"""Exact positive-cycle check; never certifies absence, novelty or a theorem."""
import argparse
import json
from pathlib import Path


def check(value):
    if type(value) is not dict or set(value) != {'vertices', 'edges', 'cycle'}:
        raise ValueError('Expected exactly vertices, edges, and cycle')
    n, edges, cycle = value['vertices'], value['edges'], value['cycle']
    if type(n) is not int or not 4 <= n <= 256:
        raise ValueError('This finite checker supports 4..256 vertices')
    if type(edges) is not list or len(edges) > n * (n - 1) // 2:
        raise ValueError('Invalid edge list')
    adjacency = [set() for _ in range(n)]
    seen = set()
    for edge in edges:
        if type(edge) is not list or len(edge) != 2:
            raise ValueError('Edges must be two-element lists')
        u, v = edge
        if any(type(x) is not int or not 0 <= x < n for x in edge) or u == v:
            raise ValueError('Graph must be simple with labels 0..vertices-1')
        pair = tuple(sorted(edge))
        if pair in seen:
            raise ValueError('Duplicate undirected edge')
        seen.add(pair)
        adjacency[u].add(v)
        adjacency[v].add(u)
    if min(map(len, adjacency)) < 3:
        raise ValueError('Graph does not have minimum degree at least three')
    if type(cycle) is not list or not 4 <= len(cycle) <= n:
        raise ValueError('Cycle must contain 4..vertices distinct vertex labels')
    if any(type(x) is not int or not 0 <= x < n for x in cycle):
        raise ValueError('Invalid cycle label')
    if len(set(cycle)) != len(cycle) or len(cycle) & (len(cycle) - 1):
        raise ValueError('Cycle must be simple and have power-of-two length')
    if any(v not in adjacency[u] for u, v in zip(cycle, cycle[1:] + cycle[:1])):
        raise ValueError('Claimed cycle uses an absent edge')
    return {'valid': True, 'vertices': n, 'edges': len(seen),
            'minimum_degree': min(map(len, adjacency)), 'cycle_length': len(cycle),
            'scope': 'One positive finite instance only',
            'counterexample_absence_certified': False,
            'general_conjecture_certified': False, 'novelty_certified': False}


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('witness', type=Path)
    args = parser.parse_args()
    try:
        with args.witness.open('rb') as stream:
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError('Finite certificate exceeds 1 MiB')
        result = check(json.loads(data, object_pairs_hook=no_duplicate_keys))
    except (OSError, ValueError, TypeError) as exc:
        result = {'valid': False, 'error': str(exc)}
    print(json.dumps(result, sort_keys=True))
    return 0 if result['valid'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
