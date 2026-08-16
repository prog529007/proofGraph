# Ramsey `R(3,3)=6` preapproval package

Status: **PREAPPROVAL LOCKED PACKAGE**. This directory is a reviewable Phase 2
calibration package with deterministically generated manifest, policy,
validator registry, implementation lock, reproduction lock, and toolchain
lock. It is not an activated campaign and contains no semantic approval,
campaign activation, claim, evidence edge, or closure record.

The target is the conventional least-order statement for the diagonal Ramsey
number `R(3,3)`: six is the least natural number `n` such that every red/blue
edge-coloring of `K_n` contains a monochromatic triangle.

The package keeps the two operational obligations separate:

1. a complete satisfying assignment for the exact `K5` triangle-avoidance
   CNF establishes a coloring with no monochromatic triangle; and
2. a complete branching-tree refutation of the exact `K6`
   triangle-avoidance CNF establishes that no such coloring exists.

Restriction of the K5 witness to smaller initial segments supplies the rest of
the least-order statement. The package-local Lean proof assembles that bridge
explicitly.

## Current fixed evidence

- K5 assignment code: `220`
- K5 assignment certificate: 328 canonical bytes,
  `sha256:df2d507c3adb6d4accbd425c2de223caccb472d0e5ee0ecfcb71f33f0b3a433d`
- K5 DIMACS:
  `sha256:9777c3f26ee788b44c93167eeb0d675e8aeebf02d13080f29a31d885a08e4fe8`
- K6 refutation: 1,975 dense-preorder nodes and 99,439 canonical bytes,
  `sha256:0411f29007662887c23f26414ef73d3c8ed843b45b4f787450dd93844608aa45`
- K6 DIMACS:
  `sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e`

The K6 proof object is a problem-specific fixed-order decision tree, not LRAT
or a generic SAT proof format. Every leaf names the least exact CNF clause
already falsified by its root-to-leaf assignment. Every split covers false and
true, uses the next lexicographic variable, and has dense false-first preorder
children. A node-limit outcome is inconclusive and is not a refutation.

## Source-only commands

```bash
python3 problems/ramsey_r33_calibration/discover_lower.py > /tmp/r33-k5.json
python3 problems/ramsey_r33_calibration/discover_upper.py > /tmp/r33-k6.json

python3 problems/ramsey_r33_calibration/verify_direct.py /tmp/r33-k5.json
python3 problems/ramsey_r33_calibration/verify_cnf.py /tmp/r33-k5.json
python3 problems/ramsey_r33_calibration/verify_independent.py /tmp/r33-k5.json

python3 problems/ramsey_r33_calibration/verify_direct.py /tmp/r33-k6.json
python3 problems/ramsey_r33_calibration/verify_cnf.py /tmp/r33-k6.json
python3 problems/ramsey_r33_calibration/verify_independent.py /tmp/r33-k6.json

python3 problems/ramsey_r33_calibration/executable_model.py --sanity \
  problems/ramsey_r33_calibration/sanity/examples.json
(cd problems/ramsey_r33_calibration && lake build)
```

No command above confers campaign eligibility. The generated locks are
reproducible with `tools/lock_ramsey_r33_package.py`; a separate human-reviewed
semantic approval record is still required before any campaign run. The record
names its reviewer but does not cryptographically authenticate that identity.
