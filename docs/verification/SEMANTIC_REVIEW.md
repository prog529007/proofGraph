# Synthetic semantic-lock review

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

This is the review basis for the human gate required by `plan.md` before
either synthetic package is eligible for a real ProofGraph campaign. The
review basis is not itself an approval record. The resulting approval records
are stored separately from the package inventories under
[`approvals/v1/sha256/`](../../approvals/v1/sha256).

## Known-true package

- Problem: `proofgraph.synthetic.bounded-square-existence` version `1.0.0`
- Source statement: there exists a natural number `n` such that `n <= 8` and
  `n * n = 64`.
- Exact negation: for every natural number `n`, if `n <= 8`, then
  `n * n != 64`.
- Executable certificate predicate: `value` is an integer natural number,
  `value <= 8`, and `value * value == 64`.
- Lean target: `ProofGraphSynthetic.True.target :
  ProofGraphSynthetic.True.Target`, where `Target` is
  `∃ n : Nat, n ≤ 8 ∧ n * n = 64`.
- Semantic fingerprint:
  `sha256:8d4d2354ed4ffff530ab13fcc06d884552e765b3db3291d7b7df07df46a77bec`
- Acceptance policy:
  `sha256:687785354df6be28c61f105a64aec16288e77034349c21ce4359ce0fdeb0d508`
- Validator registry:
  `sha256:1545fe8153f93104f90f714640a587247fb21b026be390ea5a02c8346d1f54fe`

Review the exact bytes in:

- `problems/synthetic_true/statement.md`
- `problems/synthetic_true/executable_model.py`
- `problems/synthetic_true/lean/ProofGraphSynthetic/True/Spec.lean`
- `problems/synthetic_true/counterexample.schema.json`
- `problems/synthetic_true/sanity/examples.json`
- `problems/synthetic_true/problem.yaml`

## Known-false package

- Problem: `proofgraph.synthetic.bounded-square-universal` version `1.0.0`
- Source statement: for every natural number `n`, if `n <= 8`, then
  `n * n < 64`.
- Exact negation: there exists a natural number `n` such that `n <= 8` and
  not `n * n < 64`.
- Executable counterexample predicate: `value` is an integer natural number,
  `value <= 8`, and `value * value` is not less than `64`.
- Lean refutation: `ProofGraphSynthetic.False.not_target :
  ¬ProofGraphSynthetic.False.Target`, where `Target` is
  `∀ n : Nat, n ≤ 8 → n * n < 64`.
- Semantic fingerprint:
  `sha256:81d825c0ed63a4e1f0ea494781d5613861dd9c6be42019d82334ad5793e4d1c2`
- Acceptance policy:
  `sha256:501950d3f896ceb5132788848be24b893cefd620dc6976fcea3d1bebf05e0705`
- Validator registry:
  `sha256:a256b771e272290a47d57319b620801ddd3485493806ea1da83b75ba6a07798a`

Review the exact bytes in:

- `problems/synthetic_false/statement.md`
- `problems/synthetic_false/executable_model.py`
- `problems/synthetic_false/lean/ProofGraphSynthetic/False/Spec.lean`
- `problems/synthetic_false/counterexample.schema.json`
- `problems/synthetic_false/sanity/examples.json`
- `problems/synthetic_false/problem.yaml`

## Approval meaning

Approval confirms that, for the named package version and exact fingerprint,
the sourced statement, executable predicate, quantifier conventions, exact
negation/counterexample shape, sanity cases, and Lean theorem signature have
the same intended meaning. It does not assert that the theorem is true, that
the search result is valid, or that the implementation is novel.

Reviewer `abhi` explicitly approved both semantic locks on
`2026-08-11T23:49:48Z` and authorized successor records after the
non-semantic chronology repair. The current canonical
`proofgraph.semantic_lock.approval.v1` records, issued at
`2026-08-12T00:15:45Z`, are:

- known true:
  [`sha256:ca8154c1…dea1`](../../approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json)
- known false:
  [`sha256:db0d3d2e…7a9a`](../../approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json)

The reviewer identity is conversation-supplied and unsigned; the v1 record
schema validates content and exact bindings but does not cryptographically
authenticate the reviewer. Any later semantic byte drift invalidates the
binding. Because these records intentionally live outside the package trees,
the lock tool's defensive check for an in-package approval does not discover
them; a changed package instead fails closed when either record is loaded.
