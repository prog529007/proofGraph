# Exact order-44 cubic 3-decomposition experiment, batch 2

This package freezes three labeled connected cubic graphs from House of
Graphs: 25159, 31145, and 31147. The experiment asks for a separate
Hoffmann--Ostenhof 3-decomposition certificate for each exact graph. It does
not claim the universal conjecture, an exhaustive result at order 44, or a
new mathematical frontier.

## Objective, result-free selection

The selection was frozen on 2026-08-22 before any decomposition finder,
checker, certificate construction, or Lean proof search was run on the three
selected graphs.

`selection_query.json` is the exact canonical request body sent to
`POST https://houseofgraphs.org/api/enquiry`, with parameters `page=0`,
`size=1000`, `sort=graph_id`, `sortDir=asc`, `offset=0`, `lastPageOffset=0`,
`fullSearch=true`, and `timeout=60`. Its canonical body digest, excluding the
repository final LF, is
`sha256:c8862e7f241138d33062dab7574e3ab028b67582fbc9a6f1cc841843b82e3033`.
The House of Graphs invariant identifiers in that request mean:

- number of vertices (15) = 44;
- minimum degree (12) = 3 and maximum degree (10) = 3;
- girth (9) at least 5 and chromatic index (20) = 4;
- edge connectivity (8) and vertex connectivity (30) at least 3;
- treewidth (39) at least 4; and
- connected (class 6), not Hamiltonian (29), not planar (36), and not
  traceable (40).

Those database fields are provenance for selection, not trusted acceptance
facts. Local result-free preprocessing decoded each graph6 value with the
repository decoder and recomputed simplicity, 44 vertices, 66 edges,
cubicity, connectivity, girth 5, and zero triangles. An exact injective
ordinary-subgraph check excluded hosts containing the Petersen graph with one
vertex deleted. Every host edge was also checked to be the center edge of an
induced six-vertex path. Girth 5 excludes the other five small reducible
configurations considered in the preparation because each contains a
triangle or a 4-cycle.

`selection_pool.json` freezes the resulting ascending 31-ID projection. Its
canonical body digest, excluding the final LF, is
`sha256:b8651d7043e41e0bfae15af334752a7c0268b1d40229cbcfc4cf0f021e0f6630`.
The objective rule is: sort eligible survivors by House of Graphs ID and take
the first three, without replacement and without substituting a graph based
on any later proof outcome. That rule yields exactly 25159, 31145, and 31147.

## Exact runtime inputs

`instances.json` is canonical JSON followed by one repository text-file LF.
Each record binds the graph ID and API URL, the `entity.canonicalForm` graph6
text returned by House of Graphs, the SHA-256 digest of those exact ASCII
bytes, and the digest of the deterministically decoded
`proofgraph_graphs.models.SimpleGraph` payload. Its canonical manifest digest
is `sha256:978e9031076568b9132c1c442be6e43c5149134b4577e45fbe67b63ccb93e4eb`.
Volatile API fields such as view counts, comments, embeddings, and the full
query response are deliberately excluded.

A certificate assigns one of `G`, `R`, or `B` to every edge in the graph's
sorted `SimpleGraph.edges` order:

- `G` edges must form a spanning tree;
- `R` edges must form a vertex-disjoint collection of cycles; and
- `B` edges must form a matching.

The Python domain has direct and structurally independent checkers. No
discovered certificate, solver output, result annotation, or generated proof
source is stored in this package, so the source snapshot remains result-free.

## Leakage and scope caveats

House of Graphs is a curated searchable database, not an exhaustive census;
its contents and computed invariants can change. The exact query, survivor
projection, graph bytes, digests, retrieval date, and deterministic selection
rule are frozen so the input decision can be audited without rerunning the
live service. The CP 2025 public repository contains solver and result
material and is intentionally not snapshotted here. Later internet-enabled
agents can still discover public code or prior results, so this campaign must
not be described as a closed-book originality test.

This remains an additive research POC and is not registered in the frozen
`proofgraph.graphs@1` domain pack.
