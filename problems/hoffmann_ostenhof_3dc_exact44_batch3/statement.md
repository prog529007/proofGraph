# Frozen finite statement

For each of the three exact labeled graphs in `instances.json`, construct an
edge coloring

```text
c : E(G) -> {G, R, B}
```

in the lexicographically sorted `SimpleGraph.edges` order such that:

- the green edges form a spanning tree;
- the red edges form a possibly empty vertex-disjoint union of cycles; and
- the blue edges form a possibly empty matching.

The root claim is exactly the conjunction of the three singleton claims for
House of Graphs 31149, 31151, and 31153. A result for one graph does not
discharge another. This finite statement neither proves nor refutes the
universal Hoffmann--Ostenhof 3-Decomposition Conjecture.
