# ProofGraph graceful-spider SAT bridge (isolated incubator)

This local Lean 4 package formalizes the exact bounded SAT encoding generated
by `proofgraph_spiders.sat_encoding`. It is deliberately outside the approved
artifact registry and does not authorize any campaign or closure.

The generic theorem
`ProofGraphSpiderSAT.certificateValuation_satisfies` constructs a Boolean SAT
valuation from `ProofGraphSpiders.IsGraceful`. Its existential wrapper is
`graceful_has_sat_model`; the campaign-facing contrapositive is
`encoding_unsat_implies_not_graceful`.

The encoding order is exact: X variables, D variables, the four exactly-one
families, then endpoint-label links. `spider-sat-render` emits canonical DIMACS.
The Python test compares all 71,534 bytes for `S(2,2,2,2,2,2)`, not copied
counts or a digest. The same fixture kernel-checks 313 variables, 5,690
clauses, and 13,778 literal occurrences.

The audit forbids project axioms, `sorry`, `admit`, `unsafe`, and
`native_decide`. Campaign-facing proofs depend only on Lean's standard
`propext`; bounded variable-map arithmetic additionally reports `Quot.sound`.
There is no `Classical.choice`, compiler-evaluation axiom, or project axiom.

Build offline with:

```text
lake build
```
