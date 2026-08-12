# Exact counterexample shape

There exists a finite simple undirected graph G such that G is triangle-free and G is not bipartite.

For this calibration package, an accepted executable counterexample must also
have exactly five vertices and carry all four bound evidence components:

1. the graph in its global canonical labeling;
2. a valid canonical odd-cycle witness;
3. a valid exhaustive graph-canonicalization certificate;
4. a valid certificate that exhaustive replay of all 76 labeled graphs on
   fewer than five vertices finds no smaller counterexample.

These additional representation and minimality conditions strengthen the
certificate format; they do not change the logical negation above.
