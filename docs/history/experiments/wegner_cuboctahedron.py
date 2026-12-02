"""Reproduce the blog's finite counting counterexample, with no dependencies.

This checks the finite example and a corrected identity at each of its vertices.
It does not certify the general reductions or the campaign's universal target.
"""

cube_edges = [
    (v, v ^ (1 << b))
    for v in range(8)
    for b in range(3)
    if v < (v ^ (1 << b))
]
G = [
    {
        j
        for j, other in enumerate(cube_edges)
        if i != j and set(edge) & set(other)
    }
    for i, edge in enumerate(cube_edges)
]


def check_vertex(v: int) -> tuple[int, int, int]:
    neighbours = G[v]
    square_neighbours = (
        neighbours | set().union(*(G[x] for x in neighbours))
    ) - {v}
    outside = set(range(len(G))) - neighbours - {v}
    internal_edges = sum(len(G[x] & neighbours) for x in neighbours) // 2
    incidences = [len(G[z] & neighbours) for z in sorted(outside)]
    lhs = sum(len(G[x]) for x in neighbours) - len(square_neighbours)
    wrong = 2 * internal_edges + sum(n - 1 for n in incidences)
    corrected = 2 * internal_edges + sum(max(n - 1, 0) for n in incidences)
    if lhs != corrected:
        raise AssertionError("Corrected finite identity failed")
    return lhs, wrong, corrected


if __name__ == "__main__":
    if len(G) != 12 or any(len(neighbours) != 4 for neighbours in G):
        raise AssertionError("Wrong cuboctahedron construction")
    for vertex in range(len(G)):
        if check_vertex(vertex) != (6, 5, 6):
            raise AssertionError("Expected counting counterexample was not reproduced")
    print(*check_vertex(0))
    print("All 12 vertices checked; no universal colouring claim is made.")
