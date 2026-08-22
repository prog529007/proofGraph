# Frozen statement

For each exact labeled graph in `instances.json`, construct an edge coloring

\[
  c : E(G) \to \{G,R,B\}
\]

such that the green edges form a spanning tree of `G`, the red edges form a
possibly empty collection of vertex-disjoint cycles, and the blue edges form
a possibly empty matching.

The accepted edge universe and order are exactly the lexicographically sorted
edges obtained by decoding the bound graph6 text into `SimpleGraph`.  A result
for one graph id does not discharge either of the other two exact claims.
