# Semantic-lock approvals

`v1/sha256/` contains immutable canonical-JSON
`proofgraph.semantic_lock.approval.v1` records. Each filename is the hexadecimal
part of the record's `sha256:` digest. The loader never discovers approvals
implicitly: callers must select the exact record with `problem check
--approval` or the equivalent campaign argument.

The current records bind the synthetic packages reviewed in
[`docs/SEMANTIC_REVIEW.md`](../docs/verification/SEMANTIC_REVIEW.md):

- `proofgraph.synthetic.bounded-square-existence`:
  `sha256:ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1`
- `proofgraph.synthetic.bounded-square-universal`:
  `sha256:db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a`

The original `2026-08-11T23:49:48Z` records remain at their immutable
addresses. They are historical decisions for the pre-chronology-fix registry
identities and correctly fail closed against the current packages. The records
above are explicit successors issued after the reviewer authorized the
non-semantic relock.

The reviewer identifier `abhi` was supplied in the project conversation.
These are unsigned bootstrap records: the schema checks their content digest
and exact package bindings, but does not cryptographically authenticate the
reviewer's identity.

The decision approves the reviewed semantic equivalence among the source
statement, executable model, negation/counterexample shape, sanity examples,
and Lean signature. It does not assert that either theorem is true or that any
proof, refutation, or novelty claim is valid.

Never overwrite a record in place. A new decision or changed binding creates a
new digest and a new file; changed package semantics make these records stale
and are rejected by the loader.

Prepare or issue a record with the dry-run-by-default tool:

```sh
PYTHONPATH=src python3 tools/issue_semantic_approval.py problems/PACKAGE \
  --approved-by REVIEWER \
  --approved-at YYYY-MM-DDTHH:MM:SSZ \
  --acknowledge-semantic-equivalence-only
```

Add `--write` only after the displayed package bindings and reviewer decision
have been checked.
