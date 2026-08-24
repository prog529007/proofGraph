# Exact 41-edge six-arm graceful-spider experiment, fresh batch 2

This package prospectively freezes three previously untouched exact six-arm
spider profiles for a second full ProofGraph discovery campaign. It contains
no graceful labeling, search result, generated Lean proof, or result
annotation.

## Prospective selection

The candidate population is every nondecreasing six-tuple of integers at least
two and summing exactly to 41. There are 1,057 candidates. The compact pool
record commits to the generator and to the SHA-256 digest of each canonical
`SixArmSpiderInstance` followed by LF, ordered by its exact canonical bytes.

Each candidate is scored as:

```text
SHA256(
  ASCII("proofgraph-spider-exact41-fresh-batch2-v1") || NUL ||
  ASCII("be32ed29c2c6545c2b19524848aa32e374173428") || NUL ||
  canonical_instance_bytes
)
```

Sorting by `(score, canonical_instance_bytes)` and taking the first three
selects, in score order:

- `(2, 3, 4, 6, 12, 14)`;
- `(2, 2, 2, 3, 4, 28)`; and
- `(2, 2, 5, 8, 8, 16)`.

The canonical payload identities (excluding the single transport LF in the
checked-in files) are:

- selection pool: `sha256:b613eddf7f75942caef17f368f5fdab10246b695db9aa39295b82581e0f71f92`;
- selection ancestry: `sha256:1cfc608129e75432d950ef83bb0555da452b021bca2b3dccb619c45ed9028ae9`;
- finite manifest: `sha256:0cf55c06063604f4c8ba18a41c408918f41c69dd78a6c81aff6ddbf33debfd94`.

The source commit predates this package. Batch 2 was selected after batch 1
exposed an orchestration gap, but the new domain/hash rule does not use batch-1
outcomes, solver timings, known labelings, or measured hardness, and the three
selected instances are disjoint from batch 1. Before this freeze, only finite
input enumeration, serialization, hashing, and schema checks were performed.
No graceful-labeling finder, certificate renderer, model worker, or Lean goal
generator was run on the selected targets.

## Intended authority-inert workflow

Each leaf receives live mathematical exploration first. A byte-identical
candidate that passes the independent exact checkers can be promoted; otherwise
a precommitted bounded deterministic DFS may try to produce a candidate. One
checked causal refinement may consume an honest node-limit observation and
offer genuinely new traversal guidance. Each successful leaf is checked
through Lean, then the three leaves are assembled, challenged by a skeptic,
and audited. If every finite leaf route terminates without a complete chain,
the campaign emits an explicit authority-inert root inconclusive summary. No
research record creates ProofGraph proof status or a universal graceful-spider
conclusion.
