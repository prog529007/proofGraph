# ProofGraph implementation record

This is the mutable implementation companion to [`plan.md`](plan.md). The plan
remains unchanged and authoritative.

The source-of-truth file currently has SHA-256
`d90abd32b6b2f288db34bb952eaa71d3cdcbbc3a44f169ea35d443e02033242d`
(55,292 bytes). Any change to that identity requires a fresh design review.

## Active boundary

- Phase 0: reconstruct historical traces for the Ramsey doubly saturated
  family and Seymour's Second Neighborhood Conjecture at degree 8.
- Phase 1: the runtime MVP's exact roadmap exit has been demonstrated, while
  the broader trust/release gaps below remain open.
- Phase 2: the graph-theory domain pack and its first approved C5 calibration
  are complete. Preserve the Section 16 extension boundaries, keep
  graph-specific code outside the domain-neutral core, and proceed to the
  `R(3,3)=6` calibration before the historical golden replays.

## Architectural decisions

- Canonical record bytes are compact, key-sorted UTF-8 JSON with non-finite
  numbers rejected. Record identities and payload identities use
  `sha256:<lowercase hex>`.
- Typed mathematical, policy, execution, audit, reproduction, lifecycle, and
  trace records are strict, immutable, and schema-versioned. Optional fields
  are omitted rather than serialized as `null`. The generic ledger boundary
  rejects every envelope without the exact supported integer `schema_version`;
  runtime configuration and environment mappings use typed outer envelopes.
- The bootstrap record kernel uses frozen standard-library dataclasses. This
  keeps offline verification runnable in the current environment, which has
  neither Pydantic nor a Python package installer. The storage and interface
  boundaries permit a future Pydantic/JSON-Schema adapter without changing
  canonical bytes or acceptance semantics.
- The content store and SQLite ledger are separate. SQLite holds immutable
  envelopes and rebuildable indexes; payload bytes live in the filesystem
  content-addressed store.
- Core interfaces are domain-neutral. Historical graph projects are inputs
  to Phase 0 traces, not imported implementation dependencies.
- A local executor fails closed when it cannot enforce a requested isolation
  or network policy. The bootstrap backend uses Linux Landlock, libseccomp,
  no-new-privileges, and resource limits. Its one-process profile permits
  threads but rejects `fork`, `vfork`, and process-forming `clone` calls.
- Lean is pinned to the already available `leanprover/lean4:v4.32.2`.
- Scheduling requires a valid `CampaignActivationRecord`. Runtime validation
  recomputes its exact manifest, semantic-approval, baseline/campaign-policy,
  non-weaker comparison, and validator-registry chain before accepting the
  activation or any attempt that names it.
- Validator success is execution-derived. Frozen command workflows run through
  `RuntimeWorkspace`; exact `ValidatorExecutionRecord` DAGs bind the activated
  campaign, executable, inputs, upstream channels, attempt/event records, raw
  result channels, and policy/registry/toolchain identities.
- Lean-kernel validation is a pinned three-stage workflow: build exact
  `Spec.lean` to `Spec.olean`, run trusted `Audit.lean` over that compiled
  module, then bind the audit result to the exact artifact envelope and
  payload.
- Reproduction success is also execution-derived. An exact verified bundle is
  bound to a `ClosureRouteSubject` that includes polarity and
  `ProblemManifest`; `LocalExecutor` issues a `ReproductionExecutionRecord`,
  and durable replay requires every stored record and receipt field to match a
  fresh run.
- Graph-package implementation and reproduction locks use interface
  `proofgraph.package-lock/2` and rederive file-set closure, descriptor,
  registry, runner, command, and toolchain identities from source bytes.

## Phase 1 acceptance checklist

- [x] Strict schemas and canonical digest tests
- [x] Immutable filesystem store, quarantine, and tamper detection
- [x] Append-only SQLite records/events and index rebuild
- [x] Evidence graph and execution DAG integrity validation
- [x] Acceptance-policy comparison and frozen validator resolution
- [x] Activation-gated scheduling with exact approval and non-weaker-policy chain
- [x] Runtime-issued validator execution receipts required for eligibility
- [x] Policy-relative closure derivation with exact dependency checks
- [x] Sandboxed local executor with cache, resume, limits, and telemetry
- [x] Three-stage Lean build, trusted audit, and exact artifact binding
- [x] Synthetic proof-route fixture exercises exact Lean validation
- [x] Synthetic refutation-route fixture exercises independent witness checking
- [x] Offline result and build fixtures issue execution receipts without discovery or an LLM
- [x] Durable reproduction reruns match persisted records and receipts exactly
- [x] Mutation and fail-closed audit tests reject seeded corruptions
- [x] Human semantic approval records for the current exact package identities
- [x] Approved production replay after chronology-safe relock and successor approval
- [x] Standalone CLI integrity audits of both approved campaign workspaces
- [ ] Phase 0 inventories reviewed and withholding manifests frozen
- [ ] Complete Section 10 Git, dirty-patch, import-closure, and native toolchain provenance

The harness covers the intended execution path, including exact
artifact-to-theorem binding and durable reproduction. The first approved run
failed closed before search when its deterministic activation timestamp
predated the approval. The timestamp chain was repaired, all
implementation-bound package identities were relocked, and reviewer `abhi`
explicitly authorized the successor records rather than having the earlier
decision silently carried forward:

- true:
  [`sha256:ca8154c1…dea1`](approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json);
- false:
  [`sha256:db0d3d2e…7a9a`](approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json).

The successor-approved run completed close/reopen and fresh offline
result/build reproduction. It derived true trace
`sha256:94dd1ac3c468d1a477f43065df8e9b9167ad03137bcf1c11279092e5f49beb73`
with closure
`sha256:03386c4e71d0d5aa62e005b47140c5cac62337f31eb3bcbcf4b51d73d01cf568`,
and false trace
`sha256:7ae61022cbede7224ee2e0c930e2b6df80bc670433ffa4d75872d85fa3740f29`
with closure
`sha256:b79af1b7efdf1fe30c5eb85580b294dbcd8257178538ebc3b77549ebfbb7beb6`.
The late-approval end-to-end suite passed 18/18, and each standalone workspace
audit passed with 107 records, 10 attempts, 21 events, 41 unique non-envelope
blobs, and 107 envelope mirrors.

This satisfies the narrow Phase 1 roadmap exit demonstration, but Phase 1 is
not declared generally complete. These are elementary synthetic calibration
results, not accepted mathematical novelty. Fuller Section 10 provenance and
the release/publication gaps listed below remain visible rather than being
inferred from a passing harness. See
[`benchmarks/synthetic/APPROVED_REPLAY.md`](benchmarks/synthetic/APPROVED_REPLAY.md),
[`docs/SEMANTIC_REVIEW.md`](docs/SEMANTIC_REVIEW.md), and
[`docs/PHASE1_TRACEABILITY.md`](docs/PHASE1_TRACEABILITY.md).

## Phase 2 graph calibration

The first approved graph-domain campaign is complete. Reviewer `abhi` approved
semantic fingerprint
`sha256:5ed8eafce404a630f525dcfe53eae67e3f86c0ef1fc4e243dcc5e170e53b38b7`
through approval
[`sha256:60ca6209…e97416`](approvals/v1/sha256/60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416.json),
binding policy
`sha256:9f8ed49c7c49d9fbcc26c14ed48f7de532b7a457f894b0df32934ecedea8d6b4`
and registry
`sha256:7f0a5015884af8311e383524014554099c1aeee6d7d6bf107931223c11bc976c`.

The campaign derived `disproved` with claim
`sha256:ecb2ee0cd27bb22c6288d2c5f962c4a55618f68d97cf4401bf5f979b01beb089`,
closure
`sha256:4695de9326b9eccbc4e13af9cfde20a1ae486800c026bd4a180d728298ee8e07`,
bundle
`sha256:4eee1fa72174f09d49672c9ce6aadb88c40d44cd92ff4c09b8c87cfa7a85dd6f`,
dossier
`sha256:ad1cc03c8d8addaafcc1a012e6abdfefcbf11b871c6f9de312ff95f6c6b25f23`,
and trace
`sha256:8e6fa5d2c51a3d0e453af3c503f2a300a6b5af62d9ccd6fb8629d10d12268e09`.
Its exact Lean route is build `Verification.lean` to `Verification.olean`,
audit that compiled object with fixed trusted `Audit.lean`, then bind the audit
result to the artifact. The ignored local workspace audit passed with 117
records, 11 attempts, 23 events, 96 unique blobs, and 117 envelope mirrors.

This is the familiar C5 counterexample, not mathematical novelty or an open
problem result. Exact replay details and trust boundaries are in
[`docs/C5_APPROVED_REPLAY.md`](docs/C5_APPROVED_REPLAY.md).

## Phase 0 status

Trace inventories and withholding manifests live under
[`benchmarks/historical/`](benchmarks/historical/). They remain drafts until
their completeness checklists and reconstructed/contemporaneous labels have
been reviewed. A draft manifest is never silently treated as a frozen replay
benchmark.

The provisional v0 checker now enforces exact chronology labels, selected
artifact identities, explicit event-predecessor edges, trace/manifest
cross-links, decisive and known-later withholding coverage, source-snapshot
identity, and explicit unresolved blocks for later refinements, planted-false
controls, leakage-free snapshots, parameter sets, allowed knowledge, budgets,
and success thresholds. Opt-in source validation streams the selected bytes
and rechecks Git HEAD/history/metadata, status, tracked patch, changed HEAD
blobs, and declared complete-HEAD inventories. The current records include a
successful isolated tracked-HEAD replay of Ramsey's
executable certificate suite and successful current-workspace SSNC final-input
and axiom audits. Ramsey's Lean build, a clean SSNC build, and SSNC's external
95-pair LRAT replay were not rerun; neither partial check is a frozen replay or
Phase 0 completion claim.

## Known environment constraints

- No Python package installer or Pydantic/pytest installation is present;
  bootstrap validation uses `unittest` and the standard library.
- No container daemon is present. Linux Landlock and libseccomp are available
  and covered by adversarial isolation tests; a portable non-Linux backend is
  not part of this milestone.
- No SAT/SMT/ILP command-line solver is installed. Phase 1 synthetic
  generators therefore use exact finite programs and Lean; solver adapters
  belong to later gated work.
- The Lean executable and declared source/toolchain files are digest-bound,
  but the complete installed Lean sysroot, imported standard-library objects,
  dynamic libraries, and host kernel remain in the trusted computing base.

## Remaining framework gaps

- The theorem audit does not yet carry the complete Section 10 Git commit,
  dirty patch, imported dependency closure, certificate/solver, and native
  compiler/platform provenance.
- Correction, fork, supersession, and retraction records exist, but there is no
  complete end-to-end lifecycle workflow yet.
- Artifact-kind syntax is strict, but a central namespace/collision registry is
  not implemented. `CampaignSpec.knowledge_snapshot` is not yet a separately
  typed, activated knowledge-snapshot record.
- The runnable reproduction bundle cannot contain its own later reproduction
  receipt or final closure without a digest cycle. The outer campaign trace
  retains those records, but a referee-ready release/export layer that packages
  all layers, implementation-closure bytes, and explicit lifecycle metadata is
  still incomplete.
