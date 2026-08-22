# Literature snapshot

The Hoffmann--Ostenhof 3-Decomposition Conjecture states that every connected
cubic graph admits an edge decomposition into a spanning tree, a collection
of cycles, and a matching.

The experiment uses the edge-color formulation described by Tianwei Zhang and
Stefan Szeider in *The 3-Decomposition Conjecture: A SAT-Based Approach with
Specialized Propagators* (CP 2025), DOI
[`10.4230/LIPIcs.CP.2025.39`](https://doi.org/10.4230/LIPIcs.CP.2025.39).
In a cubic graph, the permitted incident color patterns are `GGG`, `BGG`, and
`GRR`, provided the green edges form a spanning tree. The paper reports
verification of all connected cubic graphs through order 28.

Small reducible configurations are discussed by Bachtler and Heinrich in
[*On a decomposition conjecture for cubic graphs*](https://arxiv.org/abs/2104.15113).
The result-free selection preprocessing used girth and an exact subgraph test
to avoid those immediate structural reductions. This is a benchmark design
choice, not evidence that any selected graph is a counterexample or that it
lies beyond every known theorem or computation.

The public CP 2025 implementation and other internet sources may contain
solver or result information. They are literature context only and are not
copied into the frozen problem input. Exact selection provenance and graph
identities are recorded in this package without a decomposition witness.
