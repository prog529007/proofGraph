# Exact order-44 cubic 3-decomposition experiment, batch 3

This package prospectively freezes House of Graphs 31149, 31151, and 31153 for
a second full ProofGraph discovery campaign. It contains no decomposition
certificate, solver output, generated proof, or result annotation.

## Selection rule

The source population is the 31-ID result-free projection committed for batch
2 at commit `beb58879d3f2af6fbfe15667aa262bd8539c5059`. Its canonical query
digest is
`sha256:c8862e7f241138d33062dab7574e3ab028b67582fbc9a6f1cc841843b82e3033`
and its canonical candidate-pool digest is
`sha256:b8651d7043e41e0bfae15af334752a7c0268b1d40229cbcfc4cf0f021e0f6630`.

Batch 2 consumed the first three ascending IDs: 25159, 31145, and 31147. The
prospective batch-3 rule is "take the next three unused ascending IDs, without
replacement or outcome-based substitution." It therefore selects exactly
31149, 31151, and 31153. `selection_ancestry.json` freezes that rule and its
ancestry.

The canonical `instances.json` body digest is
`sha256:b3df3799d5ce5711c91430de2027fcf048db9b533d816d36e9e40d9bf9044dcc`.

## Retrieval and local checks

On 2026-08-23 the three `entity.canonicalForm` values were retrieved twice
from their official `https://houseofgraphs.org/api/graphs/<id>` records. The
repository graph6 decoder recomputed the exact `SimpleGraph` payloads. Before
this package was committed, result-free checks established for every input:

- 44 vertices and 66 unique simple edges;
- degree exactly three at every vertex;
- connectedness, girth five, and zero triangles;
- no ordinary subgraph isomorphic to the Petersen graph with one vertex
  removed; and
- every edge is the center of an induced six-vertex path.

No decomposition finder, bounded certificate search, certificate renderer,
Lean leaf generator, or model worker was run on these three targets before the
freeze commit. Fetching, decoding, hashing, and checking the stated selection
predicates are input validation, not result search.

## Scope

Success establishes only three exact finite labeled instances. Search failure,
timeout, or budget exhaustion is unresolved, never a counterexample. The
universal conjecture remains a separate claim and this package is not
registered in the frozen `proofgraph.graphs@1` domain pack.
