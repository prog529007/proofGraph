# R(3,3) boundary assembly

Let `Ramsey33At(n)` mean that every red/blue coloring of the edges of `K_n`
contains a monochromatic triangle. The two child obligations are:

1. there exists a red/blue coloring of `K5` with no monochromatic triangle;
   and
2. `Ramsey33At(6)`.

Together they imply that six is the least Ramsey `(3,3)` order. The second
child supplies `Ramsey33At(6)`. For any natural number `m < 6`, we have
`m <= 5`; restricting the first child's fixed `K5` coloring to its first `m`
vertices preserves the absence of a monochromatic triangle. Hence
`not Ramsey33At(m)` for every `m < 6`.

The package-local Lean theorem

```text
ProofGraphRamseyR33Calibration.operationalBoundary_to_leastOrder
```

checks exactly this implication from `Ramsey33OperationalBoundary` to
`IsLeastRamsey33Order 6`. This bridge does not claim that the independent
structural Lean proof replays the Python branching-tree certificate; those
artifact bytes are validated through their separately locked executable
checker paths.
