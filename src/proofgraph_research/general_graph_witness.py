"""Small exact finite witnesses for broad discovery benchmarks (stdlib only).

These checks say nothing about novelty or a theorem over all finite graphs.
The size bound is a checker resource bound, not a bound on research problems.
No submitted program is executed, and no optimization oracle is trusted.
"""

from itertools import combinations
import json

PROFILE = "proofgraph.general-graph-witness/1"
FAMILIES = ("fan_raspaud", "linear_arboricity", "tuza")
MAX_VERTICES = 256
MAX_BYTES = 1024 * 1024


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def parse(payload):
    _require(type(payload) is bytes and len(payload) <= MAX_BYTES, "certificate exceeds byte bound")

    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    return json.loads(payload, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def check(value):
    _require(type(value) is dict and value.get("profile") == PROFILE, "unsupported witness profile")
    family = value.get("family")
    _require(type(family) is str and family in FAMILIES, "unsupported problem family")
    fields = {"fan_raspaud": {"matchings"}, "linear_arboricity": {"forests"},
              "tuza": {"packing", "cover"}}[family]
    _require(set(value) == {"profile", "family", "vertex_count", "edges"} | fields,
             "unexpected witness fields")
    n, edges = value["vertex_count"], value["edges"]
    _require(type(n) is int and 0 <= n <= MAX_VERTICES, "vertex count outside checker bound")
    _require(type(edges) is list and len(edges) <= n * (n - 1) // 2, "invalid edge list")
    adjacency = [set() for _ in range(n)]
    edge_index = {}
    for index, edge in enumerate(edges):
        _require(type(edge) is list and len(edge) == 2 and all(type(v) is int for v in edge),
                 "edge must contain two integer endpoints")
        u, v = edge
        _require(0 <= u < v < n and (u, v) not in edge_index, "graph must be simple with ordered endpoints")
        edge_index[u, v] = index
        adjacency[u].add(v)
        adjacency[v].add(u)

    def indices(items):
        _require(type(items) is list and len(items) <= len(edges), "invalid edge-index list")
        _require(all(type(i) is int and 0 <= i < len(edges) for i in items), "invalid edge index")
        _require(len(set(items)) == len(items), "duplicate edge index")
        return set(items)

    if family == "fan_raspaud":
        _require(all(len(neighbors) == 3 for neighbors in adjacency), "graph is not cubic")
        for u, v in edge_index:
            seen, stack = {u}, [u]
            while stack:
                x = stack.pop()
                for y in adjacency[x]:
                    if (x == u and y == v) or (x == v and y == u) or y in seen:
                        continue
                    seen.add(y)
                    stack.append(y)
            _require(v in seen, "graph has a bridge")
        matchings = value["matchings"]
        _require(type(matchings) is list and len(matchings) == 3, "need three matchings")
        sets = []
        for matching in matchings:
            selected = indices(matching)
            vertices = [v for i in selected for v in edges[i]]
            _require(len(vertices) == n and len(set(vertices)) == n, "matching is not perfect")
            sets.append(selected)
        _require(not set.intersection(*sets), "triple intersection is nonempty")
    elif family == "linear_arboricity":
        forests = value["forests"]
        delta = max(map(len, adjacency), default=0)
        _require(type(forests) is list and len(forests) <= (delta + 2) // 2,
                 "too many linear forests")
        used = set()
        for forest in forests:
            selected = indices(forest)
            _require(not selected & used, "forests overlap")
            used.update(selected)
            parent, degree = list(range(n)), [0] * n

            def root(v):
                while parent[v] != v:
                    parent[v] = parent[parent[v]]
                    v = parent[v]
                return v

            for i in selected:
                u, v = edges[i]
                degree[u] += 1
                degree[v] += 1
                _require(degree[u] <= 2 and degree[v] <= 2, "forest degree exceeds two")
                ru, rv = root(u), root(v)
                _require(ru != rv, "forest contains a cycle")
                parent[ru] = rv
        _require(used == set(range(len(edges))), "edge partition is incomplete")
    else:
        packing = value["packing"]
        _require(type(packing) is list and len(packing) <= len(edges) // 3, "invalid triangle packing")
        packed_edges = set()
        for triangle in packing:
            _require(type(triangle) is list and len(triangle) == 3
                     and all(type(v) is int and 0 <= v < n for v in triangle)
                     and len(set(triangle)) == 3, "invalid triangle")
            pairs = list(combinations(sorted(triangle), 2))
            _require(all(edge in edge_index for edge in pairs), "packing contains a nontriangle")
            ids = {edge_index[edge] for edge in pairs}
            _require(not packed_edges & ids, "packing triangles share an edge")
            packed_edges.update(ids)
        cover = indices(value["cover"])
        _require(len(cover) <= 2 * len(packing), "cover is larger than twice this packing")
        for u, v in edge_index:
            for w in adjacency[u] & adjacency[v]:
                if w > v:
                    _require(bool({edge_index[u, v], edge_index[u, w], edge_index[v, w]} & cover),
                             "cover misses a triangle")
    return {"status": "checked", "family": family, "vertex_count": n,
            "edge_count": len(edges), "scope": "this finite graph only",
            "universal_theorem_proved": False, "novelty_assessed": False,
            "optimality_certified": False}
