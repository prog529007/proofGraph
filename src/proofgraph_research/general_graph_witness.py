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
WITNESS_FIELDS = {
    "fan_raspaud": {"matchings"},
    "linear_arboricity": {"forests"},
    "tuza": {"packing", "cover"},
}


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

    def reject_constant(_value):
        raise ValueError("nonfinite JSON")

    return json.loads(payload, object_pairs_hook=pairs, parse_constant=reject_constant)


def _edge_indices(items, edge_count):
    _require(type(items) is list and len(items) <= edge_count, "invalid edge-index list")
    _require(all(type(i) is int and 0 <= i < edge_count for i in items), "invalid edge index")
    selected = set(items)
    _require(len(selected) == len(items), "duplicate edge index")
    return selected


def _check_bridgeless(adjacency):
    """Find bridges by computing the earliest ancestor reachable from each subtree."""

    discovery = [-1] * len(adjacency)
    next_index = 0

    def visit(vertex, parent):
        nonlocal next_index
        discovery[vertex] = low = next_index
        next_index += 1
        for neighbor in adjacency[vertex]:
            if neighbor == parent:
                continue
            if discovery[neighbor] == -1:
                child_low = visit(neighbor, vertex)
                _require(child_low <= discovery[vertex], "graph has a bridge")
                low = min(low, child_low)
            else:
                low = min(low, discovery[neighbor])
        return low

    for vertex in range(len(adjacency)):
        if discovery[vertex] == -1:
            visit(vertex, -1)


def _check_matchings(adjacency, edges, matchings):
    _require(all(len(neighbors) == 3 for neighbors in adjacency), "graph is not cubic")
    _check_bridgeless(adjacency)
    _require(type(matchings) is list and len(matchings) == 3, "need three matchings")
    sets = []
    vertex_count = len(adjacency)
    for matching in matchings:
        selected = _edge_indices(matching, len(edges))
        vertices = [vertex for index in selected for vertex in edges[index]]
        _require(len(vertices) == len(set(vertices)) == vertex_count, "matching is not perfect")
        sets.append(selected)
    _require(not set.intersection(*sets), "triple intersection is nonempty")


def _component_root(parent, vertex):
    while parent[vertex] != vertex:
        parent[vertex] = parent[parent[vertex]]
        vertex = parent[vertex]
    return vertex


def _check_forests(adjacency, edges, forests):
    delta = max(map(len, adjacency), default=0)
    _require(type(forests) is list and len(forests) <= (delta + 2) // 2, "too many linear forests")
    vertex_count = len(adjacency)
    used = set()
    for forest in forests:
        selected = _edge_indices(forest, len(edges))
        _require(not selected & used, "forests overlap")
        used.update(selected)
        parent = list(range(vertex_count))
        degree = [0] * vertex_count
        for index in selected:
            left, right = edges[index]
            degree[left] += 1
            degree[right] += 1
            _require(degree[left] <= 2 and degree[right] <= 2, "forest degree exceeds two")
            left_root = _component_root(parent, left)
            right_root = _component_root(parent, right)
            _require(left_root != right_root, "forest contains a cycle")
            parent[left_root] = right_root
    _require(len(used) == len(edges), "edge partition is incomplete")


def _check_triangle_packing_and_cover(adjacency, edge_index, packing, cover):
    _require(type(packing) is list and len(packing) <= len(edge_index) // 3, "invalid triangle packing")
    packed_edges = set()
    vertex_count = len(adjacency)
    for triangle in packing:
        _require(type(triangle) is list and len(triangle) == 3
                 and all(type(v) is int and 0 <= v < vertex_count for v in triangle)
                 and len(set(triangle)) == 3, "invalid triangle")
        pairs = list(combinations(sorted(triangle), 2))
        _require(all(edge in edge_index for edge in pairs), "packing contains a nontriangle")
        indices = {edge_index[edge] for edge in pairs}
        _require(not packed_edges & indices, "packing triangles share an edge")
        packed_edges.update(indices)

    covered_edges = _edge_indices(cover, len(edge_index))
    _require(len(covered_edges) <= 2 * len(packing), "cover is larger than twice this packing")
    for left, right in edge_index:
        if edge_index[left, right] in covered_edges:
            continue
        for third in adjacency[left] & adjacency[right]:
            if third > right:
                _require(edge_index[left, third] in covered_edges or edge_index[right, third] in covered_edges,
                         "cover misses a triangle")


def check(value):
    _require(type(value) is dict and value.get("profile") == PROFILE, "unsupported witness profile")
    family = value.get("family")
    _require(type(family) is str and family in FAMILIES, "unsupported problem family")
    _require(set(value) == {"profile", "family", "vertex_count", "edges"} | WITNESS_FIELDS[family],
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

    if family == "fan_raspaud":
        _check_matchings(adjacency, edges, value["matchings"])
    elif family == "linear_arboricity":
        _check_forests(adjacency, edges, value["forests"])
    else:
        _check_triangle_packing_and_cover(adjacency, edge_index, value["packing"], value["cover"])
    return {"status": "checked", "family": family, "vertex_count": n,
            "edge_count": len(edges), "scope": "this finite graph only",
            "universal_theorem_proved": False, "novelty_assessed": False,
            "optimality_certified": False}
