# Exact negation

There exists a finite loopless simple undirected graph `G` with maximum degree
at most six such that **every** assignment of eight colors to `V(G) ∪ E(G)`
has at least one of these conflicts:

- adjacent vertices of the same color;
- adjacent edges of the same color; or
- an incident vertex and edge of the same color.

Finding no counterexample in a bounded census is not this negation and is not
a proof of the theorem. Conversely, a solver's `UNSAT` status for one local
extension formula has no force without proof replay and an exact semantic
bridge for that formula.
