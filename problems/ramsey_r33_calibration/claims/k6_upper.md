# K6 upper-bound claim

Every red/blue coloring of `K6` contains a monochromatic triangle.

The executable negation is the exact K6 triangle-avoidance CNF. The fixed
certificate is a complete false/true branching tree over all fifteen
lexicographically ordered edges. It has these mandatory semantics:

- root node `0`;
- dense array-index node identifiers in false-first preorder;
- split variable exactly `depth+1`;
- both false and true children at every split;
- one parent for every non-root node and no unreachable padding;
- leaf only when an exact clause is fully falsified by the path; and
- the named leaf clause is the least falsified clause in canonical CNF order.

This establishes UNSAT for the exact regenerated formula. Search exhaustion or
a node limit is not negative evidence.

The Lean package also proves the K6 claim by the standard structural
pigeonhole argument. That proof is independent mathematical assurance; it
does not parse, bind, or claim to replay the Python refutation artifact.
