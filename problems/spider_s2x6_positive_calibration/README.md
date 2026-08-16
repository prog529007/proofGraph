# Exact `S(2,2,2,2,2,2)` positive calibration

Status: **SOURCE-ONLY PREAPPROVAL; INELIGIBLE**.

This directory describes one ground positive proposition: the exact labeling

```text
(0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)
```

gracefully labels the deterministic hub-zero realization of
`S(2,2,2,2,2,2)`.  It is not a statement about any other spider and does not
establish the universal six-nontrivial-arm graceful-spider conjecture.

The labeling was decoded from the checked-in CaDiCaL 3.0.1 positive-control
result.  CaDiCaL is an untrusted candidate producer: exit code `10` and its
output bytes are provenance facts, not ProofGraph validation or mathematical
authority.  The existing seven-role compound candidate binds the instance,
graph, encoding manifest, DIMACS formula, solver result, SAT model, and
graceful-labeling certificate.  The existing primary and independent semantic
routes replay that chain, while `spider_positive_lean_pack` proves the exact
labeling graceful and its certificate-derived valuation satisfying the exact
encoding.

The local adapter proposes exactly one compound artifact kind and an exact
singleton scope.  It does not register either with ProofGraph core.  Raw chain
components are not separately authoritative.

## Deliberately absent gates

This source package has no `problem.yaml`, policy, validator registry,
generated lock, execution receipt, semantic approval, campaign activation,
claim, evidence edge, or closure record.  `execution_receipt_issued=false` and
`proofgraph_authorized=false`.  The package loader must reject it as incomplete.

Before this source could become eligible, a separately reviewed runner and
offline receipt design would have to bind all three required validation
surfaces: primary semantic replay, independent semantic replay, and the exact
Lean theorem/build audit.  No such receipt is issued here.

## Source checks

```bash
PYTHONPATH=src python3 problems/spider_s2x6_positive_calibration/executable_model.py \
  --sanity problems/spider_s2x6_positive_calibration/sanity/examples.json

(cd spider_positive_lean_pack && lake build)
```

These commands check source semantics only and cannot activate a campaign or
close a claim.
