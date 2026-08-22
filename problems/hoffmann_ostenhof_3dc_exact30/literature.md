# Literature snapshot

The Hoffmann--Ostenhof 3-Decomposition Conjecture states that every connected
cubic graph admits an edge decomposition into a spanning tree, a collection
of cycles, and a matching.

The experiment uses the edge-color formulation described by Tianwei Zhang and
Stefan Szeider in *The 3-Decomposition Conjecture: A SAT-Based Approach with
Specialized Propagators* (CP 2025), DOI
[`10.4230/LIPIcs.CP.2025.39`](https://doi.org/10.4230/LIPIcs.CP.2025.39).
In a cubic graph, the permitted incident color patterns are `GGG`, `BGG`, and
`GRR`, provided the green edges form a spanning tree.  The paper reports
verification of all connected cubic graphs through order 28.

The three selected order-30 records each contain a triangle.  Triangle
reducibility, together with the verified order-at-most-28 base, already
implies their decomposability; see Bachtler and Heinrich,
[*On a decomposition conjecture for cubic graphs*](https://arxiv.org/abs/2104.15113).
Accordingly, this experiment targets blind recovery and formal checking of
new explicit certificates.  It is a calibration beyond the enumerated input
order, not a claim to extend the conjecture's mathematical frontier.

Exact graph inputs and their retrieval endpoints are frozen in
`instances.json`; this file records mathematical context only and contains no
decomposition witness.
