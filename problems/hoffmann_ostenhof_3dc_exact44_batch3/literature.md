# Literature snapshot

Checked: 2026-08-23. This is a research-input snapshot, not a novelty or
priority opinion.

The Hoffmann--Ostenhof 3-Decomposition Conjecture states that every connected
cubic graph admits an edge decomposition into a spanning tree, a collection
of cycles, and a matching.

The experiment uses the edge-color formulation in Zhang and Szeider,
[*The 3-Decomposition Conjecture: A SAT-Based Approach with Specialized
Propagators*](https://doi.org/10.4230/LIPIcs.CP.2025.39) (CP 2025). For a
cubic graph, local permitted incidence patterns are `GGG`, `BGG`, and `GRR`,
with the additional global requirement that the green edges form a spanning
tree. That paper reports verification of all connected cubic graphs through
order 28.

Bachtler and Heinrich discuss reducible configurations in
[*On a decomposition conjecture for cubic graphs*](https://arxiv.org/abs/2104.15113).
The already frozen selection preprocessing used girth and an exact ordinary
subgraph test to avoid the immediate configurations described in the package
README. This is a benchmark-design choice, not evidence that the selected
graphs are counterexamples or beyond every known computation.

Internet access is enabled for live workers. Public implementations or result
information may therefore be discovered during the run. The campaign tests
prospective finite-instance work and causal handoff, not closed-book
originality.
