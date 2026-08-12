# ProofGraph

ProofGraph is a deterministic evidence engine for proving or disproving
computationally structured mathematical conjectures. Generators may propose
witnesses, certificates, and formal sources; only validators frozen by an
acceptance policy can make those artifacts eligible to close a claim.

The repository contains the Phase 0/1 foundation described by
[`plan.md`](plan.md), which remains the immutable design source of truth. The
exact Phase 1 roadmap exit has been demonstrated, and the first approved Phase
2 graph-domain calibration has now completed. Historical Phase 0 and broader
provenance/release gates remain open; graph-specific code still does not
belong in the domain-neutral core runtime.

## Current milestone

The first executable loop is intentionally narrow:

```text
locked synthetic problem
  -> exact campaign activation
  -> immutable artifacts and attempt events
  -> untrusted candidate generation
  -> Runtime-issued validation execution DAGs
  -> audit and LocalExecutor-issued offline reproductions
  -> policy-relative claim closure
```

Two synthetic packages exercise the loop: one known-true target and one
known-false target. The graph pack now also exercises the architecture on the
known-false C5 calibration: “every finite simple triangle-free graph is
bipartite.” Historical trace scaffolds for the Ramsey and Seymour projects are
tracked separately and do not count as graph-domain support.

The Phase 1 harness exercises both packages from semantic preflight through a
reopened durable closure, both in regression tests and in an explicitly
approved production rehearsal. Before any attempt can be scheduled, a
[`CampaignActivationRecord`](src/proofgraph/models.py) must resolve the exact
campaign, problem manifest, semantic approval, acceptance policies, validator
registry, and a recomputed equal-or-stronger policy comparison. Discovery
output remains quarantined until explicit import.

The approved C5 campaign adds graph-domain wire formats, exact logical scope,
canonical relabeling, independent witness checking, minimality evidence, and a
standalone axiom-free Lean bridge. It derived `disproved` for the elementary
calibration and passed durable reopen plus both offline reproductions. This is
framework evidence, not a novelty claim; see
[`docs/C5_APPROVED_REPLAY.md`](docs/C5_APPROVED_REPLAY.md).

A positive `ValidationRecord` is not sufficient evidence by itself.
[`RuntimeWorkspace`](src/proofgraph/runtime.py) executes every frozen validator
stage with the built-in local executor and issues an immutable
`ValidatorExecutionRecord`. Eligibility revalidates the exact command DAG,
attempt/event chain, input and result channels, executable identity,
configuration, environment, activation, policy, registry, and toolchain.

Lean-kernel validation uses three pinned stages: the exact `Spec.lean` is built
to `Spec.olean`; a trusted package `Audit.lean` imports that compiled module and
emits the theorem-type and axiom reports; and the final artifact binder ties
that report to the exact `Artifact` envelope and payload. The source under test
therefore cannot establish its own audit result by merely printing audit-like
text.

Offline acceptance likewise requires more than a successful-looking
`ReproductionRecord`. An actually verified bundle is bound to the exact
problem manifest, policy, graph route, and proof/disproof polarity. The exact
declared executable is run by `LocalExecutor`, which issues a
`ReproductionExecutionRecord` binding exit status, stdout, stderr, outputs,
environment, command, runner, and toolchain. Durable reopening reruns the
bundle and requires the stored record and receipt to match exactly.

The unit test suite uses conspicuously unauthenticated approval fixtures to
exercise these mechanisms. Those in-memory fixtures are distinct from the
conversation-approved, exact-package records used by the production rehearsal;
neither kind by itself makes a result publication-ready.

## Development

The runtime kernel has no third-party dependency, so its trust-sensitive
tests run in the offline bootstrap environment:

```sh
make check
PYTHONPATH=src python3 tools/lock_synthetic_packages.py --check
PYTHONPATH=src python3 tools/lock_graph_c5_package.py --check
```

Lean is pinned through `lean-toolchain`. Reproduction commands are stored in
the synthetic problem packages and are invoked by the runtime rather than by
the discovery process. Command and executable identities are checked exactly;
the complete installed Lean sysroot, imported standard-library objects, and
dynamic runtime dependencies remain part of the trusted host boundary.

Runtime state is written under an explicitly selected workspace. Content
blobs and immutable record envelopes are addressed by SHA-256; SQLite tables
are append-only and their derived indexes can be rebuilt. Every ledger record,
including runtime configuration and environment envelopes, carries the exact
supported integer `schema_version`.

## Semantic approval gate

Before a real campaign can run, a human must review the exact source,
executable predicate, sanity cases, negation shape, and Lean signature. The
synthetic review is in [`docs/SEMANTIC_REVIEW.md`](docs/SEMANTIC_REVIEW.md),
and the C5 binding is recorded in
[`docs/C5_APPROVED_REPLAY.md`](docs/C5_APPROVED_REPLAY.md). Reviewer `abhi` has
approved both current synthetic semantic locks and the exact C5 calibration
lock. The resulting canonical records are kept outside package inventories in
[`approvals/v1/sha256/`](approvals/v1/sha256/). Because approval selection is
always explicit, package inspection without `--approval` still reports that
search is ineligible:

```sh
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_true
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_false
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/graph_c5_calibration
```

Supplying the reviewed records makes the exact packages eligible:

```sh
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_true \
  --approval approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/synthetic_false \
  --approval approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json
PYTHONPATH=src python3 -m proofgraph.cli problem check problems/graph_c5_calibration \
  --approval approvals/v1/sha256/60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416.json
```

All three commands report `eligible_for_search: true`. These are unsigned bootstrap
records: they preserve the conversation-supplied reviewer identifier and exact
bindings, but do not cryptographically authenticate identity. The production
rehearsal consumes the same records explicitly and never manufactures them:

```sh
PYTHONPATH=src python3 tools/run_synthetic_campaign.py \
  --workspace /path/to/workspace \
  --approval synthetic_true=approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json \
  --approval synthetic_false=approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json
```

The first real invocation rejected activation before search because the fixed
fixture timestamp preceded the human approval. The timestamp chain was then
repaired and relocked, and the current records above were explicitly issued as
successors for the corrected identities. The successor-approved campaigns
subsequently completed:

- `synthetic_true` derived `proved`, with closure
  `sha256:03386c4e71d0d5aa62e005b47140c5cac62337f31eb3bcbcf4b51d73d01cf568`
  and campaign trace
  `sha256:94dd1ac3c468d1a477f43065df8e9b9167ad03137bcf1c11279092e5f49beb73`;
- `synthetic_false` derived `disproved`, with closure
  `sha256:b79af1b7efdf1fe30c5eb85580b294dbcd8257178538ebc3b77549ebfbb7beb6`
  and campaign trace
  `sha256:7ae61022cbede7224ee2e0c930e2b6df80bc670433ffa4d75872d85fa3740f29`.

Both workspaces passed close/reopen, fresh offline result/build replay, and the
standalone CLI integrity audit. The complete claim and bundle identities and
the audit boundary are recorded in
[`benchmarks/synthetic/APPROVED_REPLAY.md`](benchmarks/synthetic/APPROVED_REPLAY.md).

The C5 campaign separately derived `disproved`, with claim
`sha256:ecb2ee0cd27bb22c6288d2c5f962c4a55618f68d97cf4401bf5f979b01beb089`,
closure
`sha256:4695de9326b9eccbc4e13af9cfde20a1ae486800c026bd4a180d728298ee8e07`,
bundle
`sha256:4eee1fa72174f09d49672c9ce6aadb88c40d44cd92ff4c09b8c87cfa7a85dd6f`,
dossier
`sha256:ad1cc03c8d8addaafcc1a012e6abdfefcbf11b871c6f9de312ff95f6c6b25f23`,
and trace
`sha256:8e6fa5d2c51a3d0e453af3c503f2a300a6b5af62d9ccd6fb8629d10d12268e09`.
Its local ignored workspace audit passed with 117 records, 11 attempts, 23
events, 96 unique blobs, and 117 envelope mirrors.

Each successful run persists a typed campaign trace index, all mathematical
and policy records, validator and reproduction execution receipts, exact
package inputs, raw diagnostics, and reproduction bytes. The harness closes
and reopens the workspace, rebuilds its derived indexes, resolves every
reference, reruns the stored reproductions, and derives the fixture status
again.

## Trust boundary

Search programs, LLMs, and external solvers are proposal mechanisms. A
successful process exit is not mathematical evidence. Claim status is always
derived for an exact `(claim, scope, acceptance policy)` triple from eligible
closure, validation, audit, and reproduction records.

The exact Phase 1 roadmap exit demonstration is satisfied: one known-true and
one known-false campaign ran end to end, and their result verification and
pinned builds reproduced offline without an LLM. This is not a blanket claim
that Phase 1, either mathematical result, or the release is complete. Phase 0
historical inventories and withholding manifests remain drafts; fuller Section
10 Git/import/toolchain provenance and any release-grade reviewer
authentication required by policy also remain open.
Lifecycle workflows, a central artifact namespace, typed knowledge snapshots,
and a referee-ready publication layer also remain incomplete.

See [`IMPLEMENTATION_STATUS.md`](IMPLEMENTATION_STATUS.md) for implemented
surfaces and open gates, and [`docs/PHASE1_TRACEABILITY.md`](docs/PHASE1_TRACEABILITY.md)
for the requirement-by-requirement audit. The proposed calibration and golden
replay order is recorded in
[`docs/NEXT_CAMPAIGNS.md`](docs/NEXT_CAMPAIGNS.md); it is planning material,
not semantic approval for future targets. Its first C5 calibration is now the
completed approved replay documented above.
