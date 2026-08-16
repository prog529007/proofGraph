# The diagonal Ramsey number `R(3,3)` is six

For a natural number `n`, let `Ramsey33At(n)` mean that every red/blue
coloring of every edge of the complete graph `K_n` contains three distinct
vertices whose three connecting edges all have the same color.

The target statement is:

```text
Ramsey33At(6) and, for every natural m < 6, not Ramsey33At(m).
```

Equivalently, six is the least complete-graph order at which every red/blue
edge-coloring has a monochromatic triangle.

Conventions:

- vertices of `K_n` are `0,...,n-1`;
- undirected edges are pairs `(u,v)` with `u<v`, in lexicographic order;
- assignment bit `i`, least-significant bit first, colors edge `i` red when it
  is one and blue when it is zero;
- triangle triples are lexicographic;
- each triangle contributes first the clause forbidding all red edges, then
  the clause forbidding all blue edges; and
- vertex labels and the names red/blue are representation choices, not extra
  mathematical structure.

This is a known theorem used to calibrate ProofGraph. It is not an open or
novelty claim.
