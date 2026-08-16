# Exact positive spider certificate (authority-inert)

This isolated Lean package checks the exact labeling decoded from the pinned
CaDiCaL positive-control run for `S(2,2,2,2,2,2)`:

```text
(0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)
```

It proves both `IsGraceful` for that exact instance and satisfaction of the
existing exact SAT encoding by the certificate-derived valuation.  It also
proves that this witness differs from the older hand-authored UniformTwo
fixture `(0, 12, 1, 10, 2, 9, 7, 4, 11, 6, 5, 3, 8)`.

The package is evidence-only.  It defines no ProofGraph artifact, validator,
receipt, registry entry, approval, activation, negative result, or universal
six-arm claim.  Its theorem checks the decoded witness independently; it does
not establish provenance for the producer process.
