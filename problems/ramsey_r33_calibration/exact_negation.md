# Exact negation

The target is

```text
Ramsey33At(6) ∧ ∀ m < 6, ¬ Ramsey33At(m).
```

Its exact logical negation is

```text
(∃ a red/blue coloring of K6 with no monochromatic triangle)
∨
(∃ m < 6, every red/blue coloring of K_m has a monochromatic triangle).
```

The first disjunct has a compact witness: a satisfying assignment for the
exact K6 triangle-avoidance CNF. The second disjunct requires complete
negative evidence for some smaller order, represented by an exhaustive
assignment-to-falsified-clause coverage table in `counterexample.schema.json`.
Failure of a search procedure, including a node-limit outcome, proves neither
disjunct.

The package's positive proof uses the opposite boundary evidence: a K5
satisfying assignment and a K6 refutation. Those artifacts are proof evidence
for the target, not counterexamples to it.
