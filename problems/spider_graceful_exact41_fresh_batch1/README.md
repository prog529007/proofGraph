# Exact 41-edge six-arm graceful-spider experiment, fresh batch 1

This package prospectively freezes three exact six-arm spider profiles for a
fresh full ProofGraph discovery campaign. It contains no graceful labeling,
search result, generated Lean proof, or result annotation.

## Prospective selection

The candidate population is every nondecreasing six-tuple of integers at least
two and summing exactly to 41. There are 1,057 candidates. The compact pool
record commits to the generator and to the SHA-256 digest of each canonical
`SixArmSpiderInstance` followed by LF, ordered by its exact canonical bytes.

Each candidate is scored as:

```text
SHA256(
  ASCII("proofgraph-spider-exact41-fresh-v1") || NUL ||
  ASCII("76c7f0c53c9af7a0402928ce408787b066efa504") || NUL ||
  canonical_instance_bytes
)
```

Sorting by `(score, canonical_instance_bytes)` and taking the first three
selects, in score order:

- `(2, 3, 4, 5, 6, 21)`;
- `(2, 6, 6, 7, 7, 13)`; and
- `(2, 6, 6, 8, 9, 10)`.

The canonical payload identities (excluding the single transport LF in the
checked-in files) are:

- selection pool: `sha256:b613eddf7f75942caef17f368f5fdab10246b695db9aa39295b82581e0f71f92`;
- selection ancestry: `sha256:73aaaf3f63967d717ec41ae2970b53076f9e07b762f0505b1470e2aacf590186`;
- finite manifest: `sha256:620c055a5d3c34edbacb6c37da4219c3c57a90d888a0c14023e26cb5e441a293`.

The source commit predates this package and the selection does not use solver
timings, known labelings, prior outcomes, or measured hardness. Before this
freeze, only finite input enumeration, serialization, hashing, and schema
checks were performed. No graceful-labeling finder, certificate renderer,
model worker, or Lean goal generator was run on the selected targets.

## Intended authority-inert workflow

Each leaf receives live mathematical exploration first. A byte-identical
candidate that passes the independent exact checkers can be promoted; otherwise
a precommitted bounded deterministic DFS may try to produce a candidate. Each
successful leaf is checked through Lean, then the three leaves are assembled,
challenged by a skeptic, and audited. No research record creates ProofGraph
proof status or a universal graceful-spider conclusion.
