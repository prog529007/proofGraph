"""Bounded exact certificates for local work on Wegner's degree-four problem.

This module is deliberately stdlib-only so its unchanged bytes can also be
provided to researchers as ``wegner_certificate_tools.py``. It checks finite
claims, not novelty, planarity, completeness of a patch's exterior, or the
universal eleven-colour theorem. It never executes supplied research code.
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import json
import os
import stat
import sys


GREEDY_PROFILE = "proofgraph.research.wegner-list-greedy/1"
EXTENSION_PROFILE = "proofgraph.research.wegner-fixed-extension/1"
RATIONAL_PROFILE = "proofgraph.research.wegner-rational-system/1"
CERTIFICATE_PROFILES = frozenset({GREEDY_PROFILE, EXTENSION_PROFILE, RATIONAL_PROFILE})
MAX_CERTIFICATE_BYTES = 2 * 1024**2
MAX_VERTICES = 256
MAX_VARIABLES = 128
MAX_CONSTRAINTS = 1024
MAX_INTEGER = 2**256 - 1


def _exact(value, fields, label):
    if type(value) is not dict or set(value) != set(fields):
        raise ValueError(f"{label}: wrong fields")
    return value


def _integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label}: expected integer in {low}..{high}")
    return value


def _digest(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def parse_graph(value):
    """Return adjacency of a simple degree-at-most-four labelled finite graph.

    No embedding or planarity assertion is inferred from these fields.
    """
    _exact(value, {"vertex_count", "edges"}, "source graph")
    count = _integer(value["vertex_count"], 1, MAX_VERTICES, "vertex count")
    edges = value["edges"]
    if type(edges) is not list or len(edges) > 2 * count:
        raise ValueError("graph edges must be a bounded array")
    adjacency = [set() for _ in range(count)]
    for edge in edges:
        if type(edge) is not list or len(edge) != 2:
            raise ValueError("edge must contain two vertex labels")
        left = _integer(edge[0], 0, count - 1, "edge endpoint")
        right = _integer(edge[1], 0, count - 1, "edge endpoint")
        if left >= right or right in adjacency[left]:
            raise ValueError("edges require u < v and no duplicates")
        adjacency[left].add(right)
        adjacency[right].add(left)
        if len(adjacency[left]) > 4 or len(adjacency[right]) > 4:
            raise ValueError("source graph exceeds maximum degree four")
    return adjacency


def square_edges(graph, vertices=None):
    """Compute G² *before* restricting to the selected vertices.

    In particular, a common neighbour outside ``vertices`` still creates a
    conflict. This is not the square of the induced subgraph G[vertices].
    """
    adjacency = parse_graph(graph)
    selected = (list(range(len(adjacency))) if vertices is None
                else _vertices(vertices, len(adjacency)))
    wanted = set(selected)
    result = set()
    for left in selected:
        conflicts = set(adjacency[left])
        for middle in adjacency[left]:
            conflicts.update(adjacency[middle])
        for right in conflicts & wanted:
            if left < right:
                result.add((left, right))
    return tuple(sorted(result))


def _vertices(value, count):
    if type(value) is not list or not 1 <= len(value) <= count:
        raise ValueError("vertices must be a nonempty bounded array")
    for vertex in value:
        _integer(vertex, 0, count - 1, "selected vertex")
    if len(value) != len(set(value)):
        raise ValueError("selected vertex labels must be distinct")
    return value


def _receipt(certificate, kind, scope, details):
    return {"status": "checked", "profile": certificate["profile"], "kind": kind,
            "claim_scope": scope["claim"], "scope_digest": _digest(scope),
            "certificate_digest": _digest(certificate), "details": details,
            "formal_kernel_theorem": False, "planarity_checked": False,
            "universal_11_proved": False, "novelty_assessed": False}


def check_greedy(certificate):
    """Validate a finite f-choosability proof, quantified over arbitrary lists.

    Delete vertices in the supplied order. A vertex's list lower bound must
    exceed its degree among the remaining vertices at deletion. Colouring in
    reverse order then works for every collection of lists meeting the bounds.
    The bounds' validity for an unknown planar exterior is NOT established.
    """
    _exact(certificate, {"profile", "source_graph", "vertices", "list_lower_bounds",
                         "deletion_order"}, "greedy certificate")
    if certificate["profile"] != GREEDY_PROFILE:
        raise ValueError("wrong greedy certificate profile")
    graph = certificate["source_graph"]
    adjacency = parse_graph(graph)
    vertices = _vertices(certificate["vertices"], len(adjacency))
    lower = certificate["list_lower_bounds"]
    if type(lower) is not list or len(lower) != len(vertices):
        raise ValueError("list lower bounds must align with vertices")
    for bound in lower:
        _integer(bound, 1, MAX_VERTICES, "list lower bound")
    order = _vertices(certificate["deletion_order"], len(adjacency))
    if len(order) != len(vertices) or set(order) != set(vertices):
        raise ValueError("deletion order must permute selected vertices")
    edges = square_edges(graph, vertices)
    conflicts = {vertex: set() for vertex in vertices}
    for left, right in edges:
        conflicts[left].add(right)
        conflicts[right].add(left)
    bounds = dict(zip(vertices, lower))
    remaining = set(vertices)
    degrees = []
    for vertex in order:
        degree = len(conflicts[vertex] & remaining)
        if bounds[vertex] <= degree:
            raise ValueError("list lower bound does not exceed remaining conflict degree")
        degrees.append(degree)
        remaining.remove(vertex)
    scope = {"claim": "Every list assignment on the specified finite conflict graph, "
                      "with list sizes at least the specified bounds, admits a proper colouring.",
             "source_graph": graph, "vertices": vertices, "list_lower_bounds": lower}
    return _receipt(certificate, "finite-arbitrary-list-choosability", scope, {
        "source_graph_digest": _digest(graph), "source_vertex_count": len(adjacency),
        "vertices": vertices, "list_lower_bounds": lower, "deletion_order": order,
        "remaining_conflict_degrees": degrees,
        "conflict_edges": [list(edge) for edge in edges],
        "exterior_completeness_checked": False,
        "bounds_for_all_planar_exteriors_checked": False})


def check_extension(certificate):
    """Check one fixed boundary's colouring extension, not every boundary."""
    _exact(certificate, {"profile", "source_graph", "vertices", "palette_size",
                         "boundary_colors", "vertex_colors"}, "extension certificate")
    if certificate["profile"] != EXTENSION_PROFILE:
        raise ValueError("wrong fixed-extension certificate profile")
    graph = certificate["source_graph"]
    adjacency = parse_graph(graph)
    count = len(adjacency)
    vertices = _vertices(certificate["vertices"], count)
    selected = set(vertices)
    palette = _integer(certificate["palette_size"], 1, MAX_VERTICES, "palette size")
    boundary, colors = certificate["boundary_colors"], certificate["vertex_colors"]
    if (type(boundary) is not list or type(colors) is not list
            or len(boundary) != count or len(colors) != count):
        raise ValueError("boundary and witness arrays must cover every source vertex")
    for vertex in range(count):
        _integer(colors[vertex], 0, palette - 1, "witness colour")
        if vertex in selected:
            if boundary[vertex] is not None:
                raise ValueError("selected vertices must be exactly the uncoloured boundary entries")
        else:
            _integer(boundary[vertex], 0, palette - 1, "boundary colour")
            if colors[vertex] != boundary[vertex]:
                raise ValueError("witness changes the fixed boundary")
    for left, right in square_edges(graph):
        if boundary[left] is not None and boundary[right] is not None:
            if boundary[left] == boundary[right]:
                raise ValueError("the fixed boundary is improper in the original graph square")
        if colors[left] == colors[right]:
            raise ValueError("the witness is improper in the original graph square")
    # Independent distance-two implementation, without the square edge builder.
    for left, neighbours in enumerate(adjacency):
        for right in neighbours:
            if colors[left] == colors[right]:
                raise ValueError("independent adjacency witness check failed")
        for middle in neighbours:
            for right in adjacency[middle]:
                if right != left and colors[left] == colors[right]:
                    raise ValueError("independent distance-two witness check failed")
    scope = {"claim": "This single specified partial square-colouring of the finite "
                      "source graph has an extension in the specified palette.",
             "source_graph": graph, "vertices": vertices, "palette_size": palette,
             "boundary_colors": boundary}
    return _receipt(certificate, "finite-fixed-boundary-extension", scope, {
        "source_graph_digest": _digest(graph), "source_vertex_count": count,
        "vertices": vertices, "palette_size": palette, "vertex_colors": colors,
        "all_boundary_assignments_checked": False, "exterior_completeness_checked": False})


def _rational(value):
    if type(value) is not list or len(value) != 2:
        raise ValueError("rational must be an exact [numerator, denominator] pair")
    numerator = _integer(value[0], -MAX_INTEGER, MAX_INTEGER, "rational numerator")
    denominator = _integer(value[1], 1, MAX_INTEGER, "rational denominator")
    return Fraction(numerator, denominator)


def check_rational_system(certificate):
    """Check exact feasibility of the supplied finite system, nothing global."""
    _exact(certificate, {"profile", "system", "solution"}, "rational certificate")
    if certificate["profile"] != RATIONAL_PROFILE:
        raise ValueError("wrong rational-system certificate profile")
    system = _exact(certificate["system"], {"variable_count", "constraints"}, "finite system")
    count = _integer(system["variable_count"], 1, MAX_VARIABLES, "variable count")
    solution = certificate["solution"]
    if type(solution) is not list or len(solution) != count:
        raise ValueError("solution must cover every variable")
    values = [_rational(value) for value in solution]
    constraints = system["constraints"]
    if type(constraints) is not list or not 1 <= len(constraints) <= MAX_CONSTRAINTS:
        raise ValueError("constraints must be a nonempty bounded array")
    for constraint in constraints:
        _exact(constraint, {"coefficients", "relation", "bound"}, "constraint")
        coefficients = constraint["coefficients"]
        if type(coefficients) is not list or len(coefficients) != count:
            raise ValueError("constraint coefficients must cover every variable")
        left = sum((_rational(coefficient) * value
                    for coefficient, value in zip(coefficients, values)), Fraction(0))
        right = _rational(constraint["bound"])
        relation = constraint["relation"]
        if type(relation) is not str or relation not in ("<=", ">=", "="):
            raise ValueError("constraint relation must be <=, >= or =")
        if not {"<=": left <= right, ">=": left >= right, "=": left == right}[relation]:
            raise ValueError("exact rational feasibility check failed")
    scope = {"claim": "The supplied exact vector satisfies every constraint in this "
                      "specific finite rational system.", "system": system}
    return _receipt(certificate, "finite-exact-rational-feasibility", scope, {
        "variable_count": count, "constraint_count": len(constraints),
        "solution": [[value.numerator, value.denominator] for value in values],
        "system_is_valid_global_discharging_argument_checked": False,
        "omitted_configurations_checked": False})


def check_certificate(certificate):
    if type(certificate) is not dict or type(certificate.get("profile")) is not str:
        raise ValueError("certificate requires a profile")
    profile = certificate["profile"]
    if profile == GREEDY_PROFILE:
        return check_greedy(certificate)
    if profile == EXTENSION_PROFILE:
        return check_extension(certificate)
    if profile == RATIONAL_PROFILE:
        return check_rational_system(certificate)
    raise ValueError("unknown Wegner finite-certificate profile")


def _unique_fields(items):
    value = {}
    for key, item in items:
        if key in value:
            raise ValueError("duplicate certificate JSON field")
        value[key] = item
    return value


def _reject_constant(value):
    raise ValueError(f"nonstandard JSON constant {value}")


def parse_certificate(payload):
    if type(payload) is not bytes or len(payload) > MAX_CERTIFICATE_BYTES:
        raise ValueError("certificate exceeds its byte bound")
    return json.loads(payload, object_pairs_hook=_unique_fields, parse_constant=_reject_constant)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: python3 wegner_certificate_tools.py CERTIFICATE.json", file=sys.stderr)
        return 2
    try:
        descriptor = os.open(argv[0], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CERTIFICATE_BYTES:
                raise ValueError("certificate must be a bounded regular file, not a symlink or pipe")
            payload = stream.read(MAX_CERTIFICATE_BYTES + 1)
        receipt = check_certificate(parse_certificate(payload))
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError) as error:
        receipt = {"status": "rejected", "reason": str(error)[:512]}
    print(json.dumps(receipt, sort_keys=True, allow_nan=False))
    return 0 if receipt["status"] == "checked" else 1


if __name__ == "__main__":
    raise SystemExit(main())
