# Exact order-30 cubic 3-decomposition experiment

This package freezes three labeled connected cubic graphs from House of
Graphs: 30869, 30871, and 30873.  The experiment asks for a separate
Hoffmann--Ostenhof 3-decomposition certificate for each exact graph.  It does
not claim the universal conjecture or an exhaustive result for order 30.

`instances.json` is canonical JSON followed by one repository text-file LF.
Each record binds the graph id and API
URL, the `entity.canonicalForm` graph6 text returned by House of Graphs, the
SHA-256 digest of those exact ASCII bytes, and the digest of the deterministically
decoded `proofgraph_graphs.models.SimpleGraph` payload.  Volatile API fields
such as view counts are deliberately excluded.

A certificate assigns one of `G`, `R`, or `B` to every edge in the graph's
sorted `SimpleGraph.edges` order:

- `G` edges must form a spanning tree;
- `R` edges must form a vertex-disjoint collection of cycles; and
- `B` edges must form a matching.

The Python domain contains a direct checker and a structurally independent
checker using local color patterns and a disjoint-set tree test.  No discovered
certificate, solver output, or generated proof source is stored in this
problem package, so a later model-visible source snapshot remains result-free.

This is an additive research POC and is not registered in the frozen
`proofgraph.graphs@1` domain pack.
