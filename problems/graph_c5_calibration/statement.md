# Triangle-free finite simple graphs are bipartite (known false)

Target statement: for every finite simple undirected graph `G`, if `G` is
triangle-free, then `G` is bipartite.

Conventions:

- a graph has a finite vertex set, no loops, and a symmetric Boolean adjacency
  relation;
- triangle-free means that no three vertices have all three cycle edges;
- bipartite means that vertices admit a Boolean two-coloring whose endpoints
  differ on every edge;
- vertex labels are representation data, not mathematical structure;
- the logical scope contains graphs of every finite nonnegative order.

Exact negation: There exists a finite simple undirected graph G such that G is triangle-free and G is not bipartite.

The frozen calibration witness is a canonically labeled C5. Its composite
counterexample carries the graph, an odd-cycle witness bound to its payload
digest, a global exhaustive canonicalization certificate, and exhaustive
vertex-minimality evidence for all graphs of orders zero through four.

This is a known-false calibration statement, not an open or novel claim.
