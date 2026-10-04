"""Finite Kneser multicolouring inputs and a complete, unreduced SAT encoding.

This is a benchmark computational boundary. It introduces no verifier authority
and makes no unproved structural or symmetry assumptions about colour classes.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from itertools import combinations
import json
from pathlib import Path
from typing import BinaryIO

ENCODING_PROFILE = "proofgraph.stahl.membership-binary-count/1"
COLORING_PROFILE = "proofgraph.research.stahl-coloring/1"
UNSAT_PROFILE = "proofgraph.research.stahl-unsat/1"
MAX_VARIABLES = 2_000_000
MAX_CLAUSES = 6_000_000
MAX_FORMULA_BYTES = 128 * 1024**2


@dataclass(frozen=True)
class StahlInstance:
    n: int
    k: int
    multiplicity: int
    palette_size: int

    def __post_init__(self):
        bounds = ((self.n, 2, 12), (self.k, 1, 4),
                  (self.multiplicity, 1, 128), (self.palette_size, 1, 512))
        if any(type(value) is not int or not low <= value <= high
               for value, low, high in bounds) or self.n < 2 * self.k:
            raise ValueError("unsupported finite Kneser multicolouring instance")

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or set(value) != {
                "n", "k", "multiplicity", "palette_size"}:
            raise ValueError("invalid Stahl instance fields")
        return cls(**value)

    def to_dict(self):
        return {"n": self.n, "k": self.k, "multiplicity": self.multiplicity,
                "palette_size": self.palette_size}

    @property
    def vertices(self):
        return tuple(combinations(range(1, self.n + 1), self.k))

    @property
    def edges(self):
        vertices = self.vertices
        masks = [sum(1 << (point - 1) for point in vertex) for vertex in vertices]
        return tuple((left, right) for left in range(len(vertices))
                     for right in range(left + 1, len(vertices))
                     if not masks[left] & masks[right])


def verify_coloring(instance: StahlInstance, certificate) -> bool:
    """Direct palette check using sets and explicit four-subset adjacency."""
    if type(certificate) is not dict or set(certificate) != {
            "profile", "n", "k", "multiplicity", "palette_size", "vertex_colors"}:
        return False
    if certificate["profile"] != COLORING_PROFILE:
        return False
    try:
        supplied = StahlInstance.from_dict({key: certificate[key]
                                           for key in instance.to_dict()})
    except (ValueError, TypeError):
        return False
    if (supplied.n, supplied.k, supplied.multiplicity) != (
            instance.n, instance.k, instance.multiplicity):
        return False
    if supplied.palette_size > instance.palette_size:
        return False
    rows = certificate["vertex_colors"]
    vertices = instance.vertices
    if type(rows) is not list or len(rows) != len(vertices):
        return False
    palettes = []
    for row in rows:
        if (type(row) is not list or len(row) != instance.multiplicity
                or any(type(color) is not int or not 0 <= color < supplied.palette_size
                       for color in row) or len(set(row)) != len(row)):
            return False
        palettes.append(set(row))
    return all(not palettes[left] & palettes[right] for left, right in instance.edges)


def verify_coloring_independent(instance: StahlInstance, certificate) -> bool:
    """Second implementation groups vertices by colour and checks intersection.

    This does not call the primary predicate or its edge enumerator. Vertex
    enumeration, row validation and the colour-class test use distinct code.
    """
    if type(certificate) is not dict or set(certificate) != {
            "profile", "n", "k", "multiplicity", "palette_size", "vertex_colors"}:
        return False
    if certificate.get("profile") != COLORING_PROFILE:
        return False
    if any(type(certificate.get(key)) is not int
           or certificate[key] != getattr(instance, key)
           for key in ("n", "k", "multiplicity")):
        return False
    size = certificate.get("palette_size")
    if type(size) is not int or not 1 <= size <= instance.palette_size:
        return False
    masks = sorted((sum(1 << i for i in points), tuple(i + 1 for i in points))
                   for points in combinations(range(instance.n), instance.k))
    masks.sort(key=lambda item: item[1])
    rows = certificate.get("vertex_colors")
    if type(rows) is not list or len(rows) != len(masks):
        return False
    classes = [[] for _ in range(size)]
    for (mask, _), row in zip(masks, rows):
        if type(row) is not list or len(row) != instance.multiplicity:
            return False
        seen = 0
        for color in row:
            if type(color) is not int or not 0 <= color < size or seen & (1 << color):
                return False
            seen |= 1 << color
            if any(not mask & other for other in classes[color]):
                return False
            classes[color].append(mask)
    return True


def known_126_coloring():
    """Published upper construction, supplied only as an unscored calibration."""
    instance = StahlInstance(11, 4, 45, 126)
    rows = []
    for vertex in instance.vertices:
        colors = [11 * copy + point - 1 for copy in range(11) for point in vertex]
        colors.append(120 + min(vertex) if min(vertex) <= 4 else 125)
        rows.append(sorted(colors))
    return {"profile": COLORING_PROFILE, **instance.to_dict(), "vertex_colors": rows}


class _Formula:
    def __init__(self, membership_variables, sink=None):
        self.variables = membership_variables
        self.clauses = 0
        self.literals = 0
        self.sink = sink

    def fresh(self):
        self.variables += 1
        if self.variables > MAX_VARIABLES:
            raise ValueError("Stahl encoding exceeds the benchmark variable limit")
        return self.variables

    def add(self, *items):
        clause = []
        for value in items:
            if value is True:
                return
            if value is False:
                continue
            if -value in clause:
                return
            if value not in clause:
                clause.append(value)
        self.clauses += 1
        self.literals += len(clause)
        if self.clauses > MAX_CLAUSES:
            raise ValueError("Stahl encoding exceeds the benchmark clause limit")
        if self.sink is not None:
            self.sink(tuple(clause))

    @staticmethod
    def negate(value):
        return not value if type(value) is bool else -value

    def conjunction(self, left, right):
        if left is False or right is False:
            return False
        if left is True:
            return right
        if right is True or left == right:
            return left
        if left == -right:
            return False
        result = self.fresh()
        self.add(-result, left)
        self.add(-result, right)
        self.add(result, self.negate(left), self.negate(right))
        return result

    def disjunction(self, left, right):
        return self.negate(self.conjunction(self.negate(left), self.negate(right)))

    def exclusive_or(self, left, right):
        if left is False:
            return right
        if right is False:
            return left
        if left is True:
            return self.negate(right)
        if right is True:
            return self.negate(left)
        if left == right:
            return False
        if left == -right:
            return True
        result = self.fresh()
        self.add(-left, -right, -result)
        self.add(left, right, -result)
        self.add(left, -right, result)
        self.add(-left, right, result)
        return result

    def at_least(self, variables, threshold):
        if threshold > len(variables):
            self.add(False)
            return
        # A bounded binary increment circuit counts every membership bit.
        # Each gate is encoded in both directions. Counts never wrap: discarded
        # overflow carries are explicitly required to be false.
        bits = []
        for prefix, variable in enumerate(variables, 1):
            carry = variable
            incremented = []
            for bit in bits:
                incremented.append(self.exclusive_or(bit, carry))
                carry = self.conjunction(bit, carry)
            width = prefix.bit_length()
            if len(incremented) < width:
                incremented.append(carry)
            else:
                self.add(self.negate(carry))
            bits = incremented
        greater, equal = False, True
        for position in reversed(range(len(bits))):
            bit = bits[position]
            if threshold & (1 << position):
                equal = self.conjunction(equal, bit)
            else:
                greater = self.disjunction(greater, self.conjunction(equal, bit))
                equal = self.conjunction(equal, self.negate(bit))
        self.add(self.disjunction(greater, equal))


def encode(instance: StahlInstance, sink=None):
    """Emit ordered clauses; membership variable(A,c) = index(A)*m+c+1.

    Every colouring extends to a satisfying count circuit. Every satisfying
    assignment supplies intersecting colour classes and at least r colours
    at each vertex; trimming each palette to r preserves disjointness. Thus
    SAT is equivalent to the stated finite colouring problem. The connection
    is computationally reviewed here; it is not an instantiated Lean theorem.
    """
    vertices = instance.vertices
    formula = _Formula(len(vertices) * instance.palette_size, sink)
    for left, right in instance.edges:
        for color in range(instance.palette_size):
            formula.add(-(left * instance.palette_size + color + 1),
                        -(right * instance.palette_size + color + 1))
    for vertex in range(len(vertices)):
        formula.at_least(tuple(vertex * instance.palette_size + color + 1
                               for color in range(instance.palette_size)),
                         instance.multiplicity)
    return {"profile": ENCODING_PROFILE, **instance.to_dict(),
            "vertex_count": len(vertices), "edge_count": len(instance.edges),
            "membership_variables": len(vertices) * instance.palette_size,
            "variables": formula.variables, "clauses": formula.clauses,
            "literals": formula.literals}


def write_cnf(instance: StahlInstance, stream: BinaryIO):
    """Two deterministic passes keep full-root CNF generation memory bounded."""
    facts = encode(instance)
    digest = hashlib.sha256()
    size = 0

    def put(payload):
        nonlocal size
        size += len(payload)
        if size > MAX_FORMULA_BYTES:
            raise ValueError("Stahl encoding exceeds the formula byte limit")
        digest.update(payload)
        if stream.write(payload) != len(payload):
            raise ValueError("Stahl formula sink performed a short write")

    put(f'p cnf {facts["variables"]} {facts["clauses"]}\n'.encode("ascii"))

    def clause(items):
        put((" ".join(map(str, items)) + (" " if items else "") + "0\n").encode("ascii"))

    second = encode(instance, clause)
    if second != facts:
        raise ValueError("nondeterministic Stahl encoder")
    return {**facts, "formula_digest": "sha256:" + digest.hexdigest(),
            "formula_bytes": size}


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--n", type=int, default=11)
    parser.add_argument("--k", type=int, default=4)
    parser.add_argument("--multiplicity", type=int, default=45)
    parser.add_argument("--palette-size", type=int, required=True)
    args = parser.parse_args(argv)
    instance = StahlInstance(args.n, args.k, args.multiplicity, args.palette_size)
    with args.output.open("xb") as stream:
        facts = write_cnf(instance, stream)
    print(json.dumps(facts, sort_keys=True))


if __name__ == "__main__":
    main()
