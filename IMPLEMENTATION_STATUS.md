# ProofGraph implementation record

This is the mutable implementation companion to [`plan.md`](plan.md). The plan
remains unchanged and authoritative.

The source-of-truth file currently has SHA-256
`d90abd32b6b2f288db34bb952eaa71d3cdcbbc3a44f169ea35d443e02033242d`
(55,292 bytes). Any change to that identity requires a fresh design review.

## Active boundary

- Mainline campaign integration (2026-09-19): the native-macOS and comparative
  experiment branches are incorporated alongside the existing shared network
  runtime and worker-routing work. Native Darwin profiles can qualify and enroll
  as network workers using a stable hashed host identity. The campaign operator
  entry points are `proofgraph-adaptive`, `proofgraph-network`, and
  `proofgraph-experiment`; start with [the current local guide](docs/RUNNING_PROOFGRAPH.md)
  or [the network guide](docs/NETWORK_CAMPAIGNS.md). Network service observations
  now distinguish active, waiting, paused, settled, blocked, and exhausted
  research and retain an explicitly stale offline-readable snapshot. macOS uses
  sampled resource supervision, not Linux cgroups. Apple Silicon has retained
  native command/Lean evidence; Intel and live mixed-OS campaign qualification
  still require the corresponding hardware. Historical records below retain
  their original scope; production verifier approval is separate from research
  readiness.
- Discovery handoff integration (2026-09-19): long adaptive nodes reserve ten
  percent of their existing wall allowance, capped at five minutes, for one
  same-model finalization after research timeout. Original context, retained
  workspace, aggregate budgets, protected inputs, packet checking, and exact
  interrupted-attempt evidence remain bound. This is not an automatic proof
  acceptance or an extra research budget. Incremental packet/progress notes and
  a checked continuation regression cover the previous timeout-without-handoff
  failure mode.
- Adaptive research POC: checked node results now create immutable successor
  proposals and deterministic expansion decisions in a replayable exploration
  DAG. Dependencies and joins wait for exact terminals, substantial nodes run
  as separately leased child campaigns, continuations reconstruct
  content-addressed workspaces, and the local UI renders graph, evidence,
  activity, failure, and resource state. The full live profile pins
  `gpt-5.6-sol` at maximum reasoning with hosted search, command networking,
  Python, Lean, CaDiCaL, and identity-bound C/C++, all within finite node cgroups
  and one immutable campaign deadline. The V8-to-V9 Hajós package demonstrates
  a fresh continuation from accepted outputs plus explicitly unaccepted
  recovery material. These records remain authority-inert; see
  [`docs/ADAPTIVE_PROOFGRAPH_V1.md`](docs/ADAPTIVE_PROOFGRAPH_V1.md) and
  [`docs/RUNNING_PROOFGRAPH.md`](docs/RUNNING_PROOFGRAPH.md).
- Distributed POC: static topology/runtime reconciliation, replaceable backend
  seams, private leaf-pinned mTLS, durable control recovery and controlled
  claims, dynamic join/drain, pause/resume/priority steering, distributed
  activity/fleet UI, restart-safe worker outboxes, pinned single-VM launch
  supervision, archive/reopen, and authority-inert child-campaign joins are
  implemented and locally integration-tested. The adaptive local launcher uses
  this machinery over loopback on one host; the fixed Total Coloring path has a
  separate four-worker single-VM operator flow. The networked collaboration
  checkpoint adds S3 object storage, a pinned external-worker factory,
  authenticated enrollment, recovery admission gates, collaboration views,
  and audited node steering. The opt-in network infrastructure adds shared
  PostgreSQL transactional state/CAS, database-clock fencing, a coordinator
  service, private enrollment and revocation, and pinned endpoint failover.
  A three-node live-model campaign on two independently qualified ARM64 Linux
  VMs passed late enrollment, coordinator SIGKILL/recovery, checkpoint handoff,
  authenticated steering and retained revocation. Both VMs used one physical
  Mac and one active node at a time; production load, database HA, long
  partitions and physical-host failover remain unqualified. See the
  [live acceptance record](docs/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md).
  Recovery assumes the same
  build and environment; existing run roots are not migrated by this merge.
  See [`docs/DISTRIBUTED_CONTROL_PLANE.md`](docs/DISTRIBUTED_CONTROL_PLANE.md)
  and [`docs/NETWORKED_ADAPTIVE_RUNTIME.md`](docs/NETWORKED_ADAPTIVE_RUNTIME.md).
- Production verifier V2: generation-separated Linux x86-64/ARM64, native
  Darwin ARM64/x86-64, and Mac-hosted Linux VM executor, qualification,
  deployment-review, approval/state, execution-evidence, archive, reproduction,
  and closure surfaces are implemented as an additive subsystem. The composed
  branch retains the networked collaboration runtime and worker protocol
  without verifier-specific changes; their records remain authority-inert.
  ARM64 Darwin has the first concrete generated-GF(2) canary; Intel Darwin has
  generic framework tests and a configured native CI lane, with native runs
  still outstanding for this revision and no equivalent workload-specific
  canary. Local checks support an experimental merge: native ARM64 Linux V2,
  live ARM64 qualification, native ARM64 Darwin V2, historical Linux, and
  Mac/Linux portable suites passed. Native x86-64 Linux V2, Intel macOS,
  remaining legacy Linux/Lean/solver lanes, and hosted CI remain verification
  follow-ups; see the [merge verification report](docs/NETWORK_RUNTIME_MERGE_VERIFICATION.md).
  No exact V2 deployment currently has the complete live external
  review, owner approval, and authenticated enablement chain. See
  [`docs/CROSS_PLATFORM_VERIFICATION.md`](docs/CROSS_PLATFORM_VERIFICATION.md).
- Target selection: the frozen 2026-08-29 evidence tournament ranked 18
  prospective finite graph-theory targets, with Total Coloring at maximum
  degree six and Tuza at maximum degree eight in its top tier. The subsequent
  adaptive experiment series selected Hajós at maximum degree six to exercise
  theorem-scale branching, causal repair, formalization, and continuation.
  Tournament rankings are historical selection evidence, not a constraint on
  the current campaign; see
  [`docs/PROBLEM_TOURNAMENT_2026_08_29.md`](docs/PROBLEM_TOURNAMENT_2026_08_29.md).

- Phase 0: reconstruct historical traces for the Ramsey doubly saturated
  family and Seymour's Second Neighborhood Conjecture at degree 8.
- Phase 1: the runtime MVP's exact roadmap exit has been demonstrated, while
  the broader trust/release gaps below remain open.
- Phase 2: the graph-theory domain-pack foundation and its first approved C5
  calibration are complete. The `R(3,3)=6` calibration is now a frozen,
  replay-ready PREAPPROVAL package, but has no human semantic approval or
  activation and remains ineligible for search. The full Phase 2 exit is not
  complete. Preserve the Section 16 extension boundaries and keep
  graph-specific code outside the domain-neutral core. The exact
  `S(2,2,2,2,2,2)` discovery calibration is now a locked,
  repository-withheld production-mode technical calibration but remains
  PREAPPROVAL. The generated GF(2) positive/negative pair and PHP(5,4)
  external-solver calibration are also locked technical PREAPPROVAL packages;
  none has external semantic approval, production preflight, activation, or
  durable campaign authority. The universal six-arm target has twelve durable,
  authority-inert PREAPPROVAL campaign checkpoints (the first plus rounds two
  through twelve). Later isolated Lean/report checkpoints extend through round
  35 but do not become authority-bearing campaigns.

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
- The historical V1 local executor fails closed when it cannot enforce a
  requested isolation or network policy. Its bootstrap backend uses Linux
  Landlock, libseccomp, no-new-privileges, and resource limits, but its approved
  launcher starts the Python worker before those controls and its parent-side
  handling is not the bounded V2 design. Those historical bytes remain frozen;
  the additive V2 executors address the implementation shape under new
  identities and require fresh platform-specific qualification and approval.
- Generic production discovery uses the exact built-in
  `BoundedLocalCampaignExecutor` authority, bounded stdout/stderr and output
  files, and a durable `CampaignExecutionReceipt` binding the terminal event,
  policy, backend, channel digests and lengths, and sorted output manifest.
  The protocol-typed executor seam by itself remains non-authoritative.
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

## Six-arm spider development exposure

The eventual six-arm graceful-spider target is being used to identify the
capabilities ProofGraph must acquire; it is not being attacked as a one-off
proof problem. The current new-file-only incubator provides strict sorted
six-arm instances, deterministic graph realization, digest-bound positive
labeling certificates, two separately implemented checkers, bounded producer
search with explicit `found`/reported-`exhausted`/`node_limit` telemetry, and
an axiom-free standalone Lean checker/soundness bridge for the known
`S(2,2,2,2,2,2)` fixture. A bounded encoding slice deterministically maps
each instance to an exact one-hot DIMACS formula, regenerates those bytes by a
second implementation, and round-trips checked graceful labelings through
complete SAT models. The fixture formula has 313 variables, 5,690 clauses,
13,778 literal occurrences, and digest
`sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c`.
An isolated `spider_sat_pack` now proves generically that every
`ProofGraphSpiders.IsGraceful` certificate induces a satisfying valuation of
that exact encoding, and proves the campaign-facing contrapositive that
semantic UNSAT rules out graceful certificates. Its `S(2^6)` renderer matches
all 71,534 canonical DIMACS bytes produced by Python.

A separate locked package now calibrates repository-withheld production discovery
for the exact singleton `S(2,2,2,2,2,2)`. Its bounded producer receives only
the canonical instance and node budget and has no package read path from which
to obtain a witness. The discovered certificate is checked by primary and
independently implemented validators and by a candidate-specific Lean source,
build, audit, and artifact-binding workflow. The campaign retains the full
typed validator trace, passes result and Lean-build reproduction, reaches
genuine `ClosureRepository` eligibility, resumes deterministically, and
reopens durably with `proved` rederived. The focused package/end-to-end suite
passes 12/12. Its offline verifier also rejects a fully rebound
approval-to-rejection lifecycle downgrade after approval, preflight,
activation, and referee mirrors are propagated.

The producer's digest-bound isolation receipt records empty artifact inputs,
kernel-enforced network denial, and exact repository/package withholding. It
also records `ambient_runtime_content_frozen=false` and
`originality_claimed=false`: the trusted Python runtime remains readable and
this is not a fully capsulated or originality experiment. The precise
calibration taxonomy is in
[`docs/CALIBRATION_INTEGRITY.md`](docs/CALIBRATION_INTEGRITY.md).

The stable package identities are:

- semantic fingerprint:
  `sha256:02b12ebb8aa70e2f73e4a22a75b7518c2b334a74e64bd050f4c2df96d58529f6`;
- manifest bytes:
  `sha256:6a441992a2f32f3381b9e69c72749965eaae2b569ced0fd2b709abf3f94fe00f`;
- acceptance policy:
  `sha256:4d1fd21df3656cdf7e5a1ea60f94abe63189c8b929a38d91538b409c90ca8b57`;
- validator registry:
  `sha256:c7fa39c14d42fa07680cfefd0c4e6b557c249b56d2f69990c26289536b4f6cfa`;
- validator implementation lock:
  `sha256:ab3691b94d5132c37ecc0ae816e8c79e30c4124fbbf192dbc6af425f21544102`;
- reproduction lock:
  `sha256:f798bd4e0c7c61dc088c1c8c50e6b6b616515fe64453c4e3a033d63ec159f8b8`;
- discovery command:
  `sha256:a11d40d843788f9891d2b12faf455c17f1c601cfe91f68516cd8ddfd7c5b0e61`;
- production profile:
  `sha256:b84c96fe8ae8d5ad2647deaed22382f1181bebb5d7441d42c5f4d2be59a948c8`;
- production campaign-executor authority:
  `sha256:c961f036e03addb01e56456de0943f149bd0527f7347f2b6b252aa8547ac9532`.

The package itself contains no approval, preflight, or activation record and
therefore remains PREAPPROVAL. A retained `/tmp` run used explicitly test-only
external gate records to exercise the technical production path; those
records are not semantic approval and create no approved campaign result.
This proves only the exact singleton existential proposition and no universal
six-arm statement.

The source-only `problems/spider_six_arm_universal/frontier.seed.json` seed now
starts the next structured-discovery layer without crossing that boundary.
`src/proofgraph_spiders/universal_frontier.py` validates its exact canonical
bytes under profile `proofgraph.spiders.universal.frontier/1`. The strict
authority-inert model separates the unresolved universal root,
literature and conditional-reduction subregions, planning dependencies, exact
singleton candidate scopes, bounded observations, a future negative compound
shape, and five budgeted LLM-facing strategy actions. There is no
`problem.yaml`, policy, validator registry, generated lock, lifecycle
authority, runtime receipt, core claim/evidence/closure record, or
`ClaimStatus`. The locally double-checked finite observations and the
literature-reported finite range remain non-authoritative; the universal target
is unresolved. The focused seed suite passed 9/9 and the related combined suite
passed 29/29, including rejection of mutable planning-list inputs.

The next layer is now implemented without upgrading that status:

- `src/proofgraph/research.py` is a generic opaque research-node boundary.
  The LLM's internal reasoning and output formats remain open; the framework
  binds exact arbitrary output bytes, worker/envelope/context identities,
  declared budgets and tool/network policy, honest measured-or-unmeasured
  telemetry, and deterministic non-core transcripts. Every authority,
  claim-status, and core-record field is closed false/none.
- `src/proofgraph_spider_universal/` and
  `problems/spider_six_arm_universal_campaign/` freeze codec-only scopes,
  exact unresolved statements, one free-form retention envelope, downstream
  typed promotion targets, and an ineligible source blueprint. They contain no
  frozen runtime problem, policy, lifecycle gates, or authority.
- `spider_universal_lean_pack` now kernel-checks all four Safe-Zone
  parity/`ExactRange` obligations, proves `SafeZoneAssemblyObligation`, and
  exposes
  `universal_of_hubZeroFive : FiveArmHubZeroPremise -> UniversalSixArmGraceful`.
  Its direct audit reports exactly `[propext, Classical.choice, Quot.sound]`.
  The five-arm hub-zero premise remains the sole formal premise; this Lean
  result is not a ProofGraph validation or promotion.
- `tools/run_spider_universal_research.py` retained three actual open-ended
  node outputs in the ignored local
  `runtime/spider_universal_first_campaign/`, wrapped them in three
  submissions/artifacts, and materialized three claims, one conditional
  `formalizes` route, two `tests` edges, and zero closure records. Each node is
  an `unmeasured_external_import`: declared budget/tool/network envelopes are
  retained, but no enforcement receipt or complete execution reconstruction
  is claimed. The exact
  snapshot is 4,787 bytes with SHA-256
  `2a505279125bcadf4a5e4565d09e94b1be4c82d871cd77cb19b9d86ab2f8739e`.
- `tools/run_spider_universal_research_round2.py` materialized an additive
  successor in the ignored local
  `runtime/spider_universal_second_campaign/`. It imports the exact first
  workspace and adds three research submissions, reaching 63 cumulative
  records and zero attempts. The snapshot is 6,655 bytes with SHA-256
  `sha256:82e4819bf8a979b9d7c4dce6702247a29b4f4a3049f5e2c34fe6f63f5996ac8d`.
  All imported worker telemetry remains `unmeasured_external_import`; all
  authority flags are false, and there is no activation, validation, closure,
  or claim-status authority.
- The successor's 9,565-byte `frontier.routing.json`, SHA-256
  `sha256:5708d4593a1957e16232681e3df1cae5710b1973c50f048baafac88b58feec1f`,
  canonically records seven downstream routes. It is source-only,
  authority-inert, and execution-ineligible. It constrains which exact
  obligations orchestration should target, not the reasoning or output format
  of a research worker.
- `tools/run_spider_universal_research_round3.py` materialized the next
  additive, authority-inert successor in the ignored local
  `runtime/spider_universal_third_campaign/`. It selected route indices
  `0,1,2,3,6` from the exact round-two plan and imported two new
  `unmeasured_external_import` nodes. The cumulative ledger has 84 records,
  33 CAS objects, and zero attempts. Its 7,969-byte snapshot has SHA-256
  `sha256:1d4e75a8d764938acb94d559f8668bf5511a842476e7d5d2b88b9a8dc10a6e13`;
  the replay input is
  `sha256:61453d8b77411ac5de0ddfb03f767697525bc889d35aab777dfa206891d26d45`,
  and the exact cumulative record set is
  `sha256:2d15e67681ff40c114f19a9c8f8aece4193da999f812e80cc5226614e6cac262`.
  Authority remains false, with no activation, validation, closure, or
  claim-status record.
- `tools/run_spider_universal_research_round4.py` materialized seven
  `unmeasured_external_import` nodes at routing indices `[6,6,5,5,5,4,4]`
  in `runtime/spider_universal_fourth_campaign/`. The cumulative ledger has
  140 records, 58 CAS objects, and zero attempts. Its 24,826-byte snapshot is
  `sha256:80290c44ee3b6f753e4902ae0f8b189be3a2e80a726d1d23d65aaff9933ebf69`;
  the replay input is
  `sha256:e6cc4bc64c9902c4f73cdcce786ea2a64278aca6be927882c24687df319e0710`,
  and the exact cumulative record set is
  `sha256:35884285bd0c528e317e22a999736acaafe9d6d0877db2f40af60339d902fd34`.
- `tools/run_spider_universal_research_round5.py` materialized five more
  `unmeasured_external_import` nodes at routing indices `[5,5,5,5,4]` in
  `runtime/spider_universal_fifth_campaign/`. The cumulative ledger has 182
  records, 75 CAS objects, and zero attempts. Its 24,391-byte snapshot is
  `sha256:8c391b97cb885bd0e88ca92d3c5d69dddff859e755081ddeefd688fbc71182f2`;
  the replay input is
  `sha256:19c5d9c8d085957606de54437bc6f73f282b7c3a7dcdc29536bfbaf90f0c348a`,
  and the exact cumulative record set is
  `sha256:5926ab48dc39a588482fabf2e2b333e23e6643bc5ca4bd12bf2aa3b67c111c08`.
  This successor remains fully authority-inert: no activation, attempt,
  validation, closure, claim-status, or other authority record exists, and
  declared worker envelopes have no enforcement receipts.
- `tools/run_spider_universal_research_round6.py` materialized five
  `unmeasured_external_import` nodes at routing indices `[4,4,4,4,5]` in
  `runtime/spider_universal_sixth_campaign/`. The cumulative ledger has 224
  records, 92 CAS objects, and zero attempts. Its 19,931-byte snapshot is
  `sha256:dc01d0b14328b14eb12283b8926c06a02e8acd9d173f0209ae4b5d4bbb0ccca0`;
  the replay input is
  `sha256:7b47a3768448db3cacc863072ec621c78528abaea3c72335aa7fa54d257fe19f`,
  and the exact cumulative record set is
  `sha256:7b0b6aac68234109a700b99f32d76fef5272312ed1e07c231d7277f285b7a1f9`.
  Its telemetry is wholly unmeasured and it likewise creates no activation,
  attempt, validation, closure, claim-status, successor-classification, or
  authority record.
- `tools/run_spider_universal_research_round7.py` materialized four
  `unmeasured_external_import` nodes, all at route index `4`, in
  `runtime/spider_universal_seventh_campaign/`. The first three are
  independent current-round imports and the fourth depends on their exact
  output groups of sizes `[3,1,1]`, producing four outputs of its own. The
  cumulative ledger has 259 records, 106 CAS objects, and zero attempts. Its
  exact 17,362-byte snapshot is
  `sha256:6aa4378d38be631145e9fcb01a35bdedb0fd3757ad4fd95e2cb7b1b1e66bec8f`;
  the 3,805,184-byte ledger is
  `sha256:5af593d0cd1ca85379fcfeb38a87d508d79a543612613beb0cb6066c3e584a65`;
  the replay input is
  `sha256:51de232923115325bc37f7d4acbc6feb7f61a295ee86a2bf95a5cbb2c55d964a`;
  the exact cumulative record set is
  `sha256:bd9a4bfb892cdbc44480d910dda71f9cb6ad8f3a2936a6261c8f3c1bfa81447a`;
  and the 106-object CAS inventory is
  `sha256:358bfa8629dab97176e899edb1b7385523c51881a960541621965ce1605d97f9`.
  Byte-identical replay passed. The topology retains eight inherited
  round-six dependency groups, three current-round predecessor groups into
  the synthesis node, and four new non-closing `tests` edges.
- `tools/run_spider_universal_research_round8.py` materialized five
  `unmeasured_external_import` nodes, all at route index `4`, in
  `runtime/spider_universal_eighth_campaign/`. Their output groups have sizes
  `[3,3,1,3,4]`. The cumulative ledger has 301 records, 126 CAS objects, and
  zero attempts. Its exact 20,870-byte snapshot is
  `sha256:ac237bf051314ea9a96d232a066d2da0f1251002a50099ef35991e3deb0ca569`;
  the replay input is
  `sha256:38cc2f3870c70f4af41aba5d7f53a34eb2ff34857a93af38e4d9ef700d611595`;
  the exact cumulative record set is
  `sha256:ead45bdcce26f942ea3fbfa9bac44412ea0c9a79fb1aace467a014f1272bb322`;
  and the 126-object CAS inventory is
  `sha256:3fd0831b98039a2dda9654ae732749c9e2494f003d660f4c18bbf674d6f0eaf3`.
  Byte-identical replay passed. The topology retains six inherited parent
  dependency groups, five current-round predecessor groups, and five new
  non-closing `tests` edges.
- `tools/run_spider_universal_research_round9.py` materialized four
  `unmeasured_external_import` nodes, all at route index `4`, in
  `runtime/spider_universal_ninth_campaign/`. Their output groups have sizes
  `[1,3,1,3]`: K discovery, K formalization, the complement-refresh
  obstruction together with J discovery, and J formalization. The cumulative
  ledger has 336 records, 139 CAS objects, and zero attempts. Its exact
  17,660-byte snapshot is
  `sha256:3ca1b40e3c525fb05f1b8795b4ae05286feced4333efd0538f5add4371454303`;
  the replay input is
  `sha256:be345131889857bc12ca0e42ff1c1dcdd47e14e47ccc7d3717cda8e440b4f1d7`;
  the exact cumulative record set is
  `sha256:e70d02cb564547084d4b33bb93cf31079289e18dc84516f70eccd3c74b17f872`;
  and the 139-object CAS inventory is
  `sha256:0bf723bfaf95c1168a86149cd155297a8f805709dd0dd779ab3c47fb8cbf9e9e`.
  Byte-identical replay passed. The topology retains seven inherited parent
  dependency groups, four current-round predecessor groups, and four new
  non-closing `tests` edges. No revised typed frontier was created: the latest
  retained typed-frontier artifact remains the round-eight
  `R \ (F ∪ E ∪ G ∪ H)` positive-witness model.

The retained research has now discharged one formal branch in Lean without
resolving the global target. A separately hostile-reviewed Safe-Zone result
kernel-checks the four routed exact-range obligations and proves
`SafeZoneAssemblyObligation` in Lean. A separate, independently reviewed
paper-level result proves `Q(q)` for all `q >= 7`, using explicit certificates
for `7 <= q <= 23` and a symbolic construction from Gvozdjak's endpoint lemma
for `q >= 24`. Its exact 12,047-byte report has SHA-256
`sha256:9a639a0febf9eb7769322333b2a39e786ebea513d53f65969450619e402b97a8`.
Together with the previously retained and checked alternate spider
certificates for `3 <= q <= 6`, this removes the `S(2,2,2,3,q)` slice
mathematically. These results remain unvalidated and unpromoted, so they create
no ProofGraph status or authority.

At the second-round checkpoint, the representation layer kernel-checked
arbitrary-permutation transport and candidate assembly but left four
combinatorial gaps: complementary-label and primary-difference `ExactRange`
proofs for both candidates. Round three has now discharged all four and proved
the assembly obligation in Lean.

The primary-literature node rechecked the two reported hub-zero regions: five
near-uniform arms (`a4 <= a0 + 1`) and `(2,2,2,2,L)`. Within the sorted
minimum-two five-arm scope their uncovered complement is exactly
`a4 >= a0 + 2 and a3 >= 3`; that complement is an untrusted routing
interpretation pending formal source-to-representation promotion. The
residual node derived the sufficient two-block completion target `C(p,q)` for
`S(2,2,2,p,q)` and the one-outlier path target `Q(q)` for the `p=3` slice.
Round two supplied only transient finite checks; the reviewed round-three
paper proof now establishes the full `Q(q)` family for `q >= 7`. It remains
outside the authority graph pending formal or otherwise accepted validation.

Rounds four and five substantially narrowed that premise without discharging
it. At hostile-reviewed mathematical-report level, their combined
constructions establish `C(p,q)` for every `4 <= p <= q`. At the round-five
checkpoint, unconditional Lean covered exactly `p` in
`{4,5,6,7,8,10,11,12,13}` for every `q >= p`, while the general large-`p`
lift retained the explicit ordinary premise
`InteriorEndpointGracefulPathFamily`.

Removing the reviewed literature regions, the complete triple-two route, and
the kernel-checked Walecki families A--E leaves the exact research region

```text
R = {2 <= a0 <= a1 <= a2 <= a3 <= a4,
     a2 >= 3, a4 >= a0+2} minus Walecki A--E.
```

The round-five `TopFivePathCover` formalization proves that this
stronger rooted five-path normal form yields a hub-zero graceful certificate,
and proves a converse only within its fixed five-block representation. The
complete bounded search found covers for all 982 profiles in `R` with total
edge count at most 30. That bounded evidence does not close `R`.

Round six adds two exact reductions and one research-level subfamily, without
closing the remaining premise. The reviewed literature audit proves a
reversible mathematical identification between `TopFivePathCover` and a
rooted optimal strong-beta labeling of the corresponding five-path linear
forest; its endpoint condition is essential, and the audit found no published
theorem closing it on `R`. The recurrence report defines a five-generator
branching family `F` from base `(2,4,6,8,11)` and seams
`(15,13,12,14,11)`, proves at research level that `TopFivePathCover` holds
throughout `F` and that `F` is a subset of `R`, and leaves the exact successor

```text
R \ F.
```

At the round-six checkpoint, the reviewed `TopFiveZipper` Lean formalization
promoted only the fifth
one-generator ray `(2,4,6,8,11+22t)`. It does not formalize the other four
generators, arbitrary branching words, all of `F`, `R`,
`FiveArmHubZeroPremise`, or the universal root.

The reviewed `InteriorEndpointFamily` Lean module proves the full
`InteriorEndpointGracefulPathFamily` equivalent to the normalized central
band

```text
1 <= e,  2e < n <= 3e+2.
```

That band remains open. The module proves endpoint one for every `n >= 3` and
makes `C(p,q)` unconditional for `p` in `{14,15,18,19}` and every `q >= p`.
Current unconditional Lean `C` coverage is therefore exactly `p` in
`{4,5,6,7,8,10,11,12,13,14,15,18,19}`; the research-report result for all
`4 <= p <= q` remains strictly broader.

Round seven advances the `F` formalization while adding two reviewed positive
families. `TopFiveZipperAll` kernel-checks exact raw ordered-block alpha-cover
data after every finite word over all five generators of `F`. It provides
explicit whole-block sorting witnesses for the first four pure rays and
combines them with the inherited fifth ray, so all five have unconditional
sorted `TopFivePathCover` theorems. At that checkpoint it did not provide the
generic sorting witness for an arbitrary mixed word, so the round-seven module
alone did not prove every sorted profile generated in `F`; round eight closes
that sorting layer below.

At reviewed research-report level, the all-even family `E` (distinct from
Walecki family E) begins at arms
`(2,4,6,8,10)` and seams `(13,11,15,14,12)`, uses the same five-generator
alpha recurrence, lies in `R`, and is disjoint from `F`. The repeatable
complement-refresh family is

```text
G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t),  t >= 0.
```

It lies in `R` and satisfies `G intersection F = {G_0}`. Because `G` includes
the shared base at `t=0`, the chosen stronger sufficient-route successor is
the single union subtraction

```text
R \ (F ∪ E ∪ G).
```

The accompanying source-only typed frontier is positive-witness-only. It
accepts exact `F`, `E`, and `G` removal witnesses, rederives them, recomputes
all dependent fields, and canonicalizes family ordering and deduplication. An
in-`R` profile without a supplied positive witness stays `None`/unresolved;
this is not proof that the profile lies in the successor or outside any
family. The model does not constrain worker output and is ineligible for
execution or authority.

Round eight promotes three construction surfaces in Lean without closing the
residual. `TopFiveZipperSortedAll` supplies the generic whole-block sorting
interpretation, so every finite generator word of `F` now has a sorted
`TopFivePathCover` and a hub-zero graceful certificate. The generic
complement-refresh theorem yields the same conclusions for every

```text
G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t),  t >= 0,
```

and the even-base application yields them for every

```text
H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t),  t >= 0.
```

The independently reviewed paper argument, rather than those Lean family
theorems, establishes `H subset R`, `H intersection F = empty`,
`H intersection E = {H_0}`, and `H intersection G = empty`. The round-eight
typed frontier consequently accepts exact positive `F`, `E`, `G`, or `H`
removal witnesses and names the chosen sufficient-route successor

```text
R \ (F ∪ E ∪ G ∪ H).
```

It still treats a missing positive witness as unresolved, never as evidence of
successor membership or family nonmembership.

A retained round-nine authority-inert report gives a further paper-level
family

```text
K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t),  t >= 0.
```

It proves on paper that `K subset R` and that `K` is disjoint from `F`, `E`,
`G`, and `H`, suggesting the exploratory successor
`R \ (F ∪ E ∪ G ∪ H ∪ K)`. The exact 22,880-byte report has SHA-256
`sha256:bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84`.
An independently reviewed Lean instantiation now proves
`topFivePathCover_complementRefreshK` and
`complementRefreshK_hubZeroGraceful` for every natural `t`; its explicit
whole-block order has regimes `t <= 14`, `15 <= t <= 16`, and `t >= 17`.
The exact frozen outputs are `TopFiveComplementRefreshK.lean` (10,009 bytes,
SHA-256
`sha256:26d07951ae9be189c50eaca7824f6c710db9226632649c4faf9b612421647086`),
`TopFiveComplementRefreshKAudit.lean` (5,586 bytes, SHA-256
`sha256:00d84bf3f620edc97cad981a9c996f9963f0e65b25c522df3acd0331b6eda719`),
and `topfive_complement_refresh_k_formalization.md` (8,372 bytes, SHA-256
`sha256:1fa65a1d7081fadabe872a146b2f14da910ceca3b297134f3804b37872dcc319`).
The Lean theorem is exactly the positive TopFive/hub-zero result for each
`K_t`; the discovery report's `K subset R` and disjointness claims remain
paper-level. These exact artifacts are retained by round nine, but their
authority-inert research records are not a ProofGraph promotion. No revised
typed frontier was created, so the retained typed-frontier artifact remains
`R \ (F ∪ E ∪ G ∪ H)`, while the exploratory mathematical successor includes
`K`; neither is exhausted or closed.

The third round-nine node retains the independently reviewed authority-inert
report
[`topfive_refresh_exhaustion.md`](runtime/spider_universal_round10/topfive_refresh_exhaustion.md).
It is an exact paper-level obstruction to using complement refresh as the sole
induction. Its 18,069 bytes have SHA-256
`sha256:072fe4d8113dee5edd7b83981473005060f45a63fa773ceaee0a1e50eb1fe48c`.
For sorted profiles, the image of the length update is characterized exactly
by `a0 >= 3` and `a1 >= 4`; hence its infinite terminal boundary is
`a0=2` or `a0=a1=3`. At certificate level the exact inverse signature requires
four oriented blocks of length at least four ending in `1,2,3,4`, a remaining
block of length at least three, second label `N+5-h` after each head `h`, and
penultimate label `N-4-z` before each low leaf `z`; deleting those nine
endpoints and reflecting by `x |-> N-4-x` recovers the precursor.

The report also identifies

```text
J_t = (2,2,3,3,24+32t),  t >= 0,
```

as a TopFive-positive ray lying in the post-`K` frontier, disjoint from `F`,
`E`, `G`, `H`, and `K`, and never a refresh image. Those set-theoretic and
refresh-inverse claims remain paper-level. The old
`AlphaTopFivePathCoverData` cannot carry the exact J base because its
four-low/one-high leaf orientation is stronger than the base's actual
three-low/two-high orientation. The fourth round-nine node retains an
independently reviewed Lean formalization that introduces
`AlphaFixedLowPathCoverData`, requiring
only the designated block-four low seam, and proves `topFivePathCover_J` and
`J_hubZeroGraceful` for every natural `t`. The exact frozen outputs are
`TopFiveZipperJ.lean` (28,276 bytes, SHA-256
`sha256:4e010f2c6f2b2353efbd035ace32890d809c7baa4cbe728d53a1898c2654c798`),
`TopFiveZipperJAudit.lean` (4,468 bytes, SHA-256
`sha256:cf66846137235159bbfd903c3b47f8240158e51a6a6b6169b5baa0ae50a6d685`),
and
[`topfive_zipper_j_formalization.md`](runtime/spider_universal_round11/topfive_zipper_j_formalization.md)
(8,722 bytes, SHA-256
`sha256:a0ea2471b60d0ab9bbbfdef29393ee004ae4e98e4a27f1ebdfb0f64387e3244e`).
The Lean theorem does not prove J containment, separation, a refresh
obstruction, or the census. The complete paper-level post-`K` census in `R`
with `M <= 30` still has exactly 980 profiles: 759 arithmetic inverse-UNSAT,
189 refresh SAT, and 32 exact-solver UNSAT; the run had zero cutoffs and
entered 378,127,223 states. At the round-nine checkpoint, the resulting
research target was a uniform construction on the terminal boundary plus a
compatible lift. These outputs are retained in round nine as authority-inert
research nodes; retention does
not promote their paper set separations, refresh obstruction, census, or
successor. They do not alter the retained typed-frontier artifact
`R \ (F ∪ E ∪ G ∪ H)` or the root status. Both the post-`K` and post-`J`
successors remain exploratory mathematical frontiers.

The subsequent independently reviewed, post-round-nine theorem closes the
complete long-tail ray `L_n=(2,2,3,3,n)` for every `n>=4` at the hub-zero
level. The exact 12,268-byte discovery report is
[`topfive_terminal_boundary_long_tail.md`](runtime/spider_universal_round11/topfive_terminal_boundary_long_tail.md),
SHA-256
`sha256:5588a075450ab3a794d9acb3a67365491af18eeced33be72a804f4aa6854e6ba`.
It uses fifteen finite certificates for `4<=n<=18` and, for `n>=19`, a fixed
crack completed by the endpoint-seven family. The independently reviewed
Lean outputs are
[`TerminalBoundaryLongTail.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTail.lean)
(23,789 bytes, SHA-256
`sha256:71eeb2feeedb5fd02dc1578e32b6665906c9e7c53bd834ae137d6dab1f294094`),
[`TerminalBoundaryLongTailAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalBoundaryLongTailAudit.lean)
(4,512 bytes, SHA-256
`sha256:83d998c85091e3ac64d191cf98e9c26655a0258f415813d6a7b4b5cae376c232`),
and
[`terminal_boundary_long_tail_formalization.md`](runtime/spider_universal_round12/terminal_boundary_long_tail_formalization.md)
(5,844 bytes, SHA-256
`sha256:ce19977b72eb8f36fb29cb363594d51246ac8d99af32fc25498a650a48b32c29`).
The symbolic large branch proves hub-zero gracefulness, not
`TopFivePathCover`. The report's `L` separation and mixed-frontier statements
remain paper-level research. This work is retained by the first two
authority-inert nodes of durable round ten and creates no authority, revised
typed frontier, terminal-boundary exhaustion, `FiveArmHubZeroPremise`, or
universal-root closure. That round additionally retains the following
independently reviewed artifacts:

- The 17,934-byte
  [`topfive_terminal_j_alpha_forest.md`](runtime/spider_universal_round12/topfive_terminal_j_alpha_forest.md),
  SHA-256
  `sha256:abe797ec5258ef644730670900d5d72577f3a366cc73e73da4c0a233eabb6687`,
  gives the paper construction from the `LLHHL` `J_0` base. Every finite word
  over raw selectors `{1,2,3,4}` is TopFive after sorting. The corrected Lean
  formalization proves that exact all-word TopFive statement and its hub-zero
  consequence in
  [`TopFiveTerminalJAlphaForest.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForest.lean)
  (68,300 bytes, SHA-256
  `sha256:a20e9af11f79ef6f554621a34c45b53c8f955b2eacf06fb7b675cab5761cbef8`),
  [`TopFiveTerminalJAlphaForestAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveTerminalJAlphaForestAudit.lean)
  (8,548 bytes, SHA-256
  `sha256:1919dfcaad9358d7b2e151095668dd6067f83c4b1bdddfb24a0dc8bac29e35e1`),
  and
  [`topfive_terminal_j_alpha_forest_formalization.md`](runtime/spider_universal_round13/topfive_terminal_j_alpha_forest_formalization.md)
  (8,403 bytes, SHA-256
  `sha256:895b6a48bc8eccfacd70a8893c84552091e90c58ef5f055837dd8c1f29e490f9`).
- The 20,800-byte paper report
  [`terminal_a0_inverse_and_threshold_bases.md`](runtime/spider_universal_round13/terminal_a0_inverse_and_threshold_bases.md),
  SHA-256
  `sha256:df6f68077ab300c6f7a6e5ec9118bb8ff7bf0a403bde0ee989e733da23fb000e`,
  gives the exact unique-minimum-seam inverse and at-most-120-assignment
  recognizer for a fixed mixed forest. Its ray
  `U_n=(2,2,3,4,n)`, `n>=4`, proves nonmembership in the current forest union,
  not nongracefulness. It supplies paper-level four-generator bases
  `B_0=(2,2,4,6,16)`, `B_3=(2,3,3,3,28)`, and
  `B_4=(2,3,3,3,35)`. The exact `a0=2`, `M<=100` census has 142,044
  residual profiles, 117 old-union members, 25 new hits, and 141,902
  profiles still remaining, so it records nonexhaustion rather than closure.
- The 19,493-byte paper report
  [`terminal_a0a1a2_three_complete.md`](runtime/spider_universal_round13/terminal_a0a1a2_three_complete.md),
  SHA-256
  `sha256:919af479b07d5154c6daa8350dfbdd0c293b1863caf240e4c49a4e5159ed04ec`,
  proves that every `S(3,3,3,d,n)` with `3<=d<=n` is hub-zero graceful,
  using 71 finite certificates and four quantified cracks. This is the
  complete `c=3` subface only, not the whole `a0=a1=3` stratum. The reviewed
  Lean outputs are `TerminalA0A1A2ThreeComplete.lean` (119,959 bytes,
  `sha256:3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377`),
  `TerminalA0A1A2ThreeCompleteAudit.lean` (14,407 bytes,
  `sha256:aa696f87c2f9f59aa798148f2e171be3d08cd5f43b9349b26b996f3a78035d69`),
  and
  [`terminal_a0a1a2_three_complete_formalization.md`](runtime/spider_universal_round13/terminal_a0a1a2_three_complete_formalization.md)
  (7,459 bytes,
  `sha256:4887fc0e56a1cc9e368d9107d64ecb6dafd1d2684079354aba857c80bd127068`).
  Lean proves all `d=3,4,5,6` rows unconditionally, along with all 71 finite
  rows, the ten seam-five cores and recurrence, and the local witness bridge.
  The aggregate theorem for every `3<=d<=n` remains conditional on
  `InteriorEndpointGracefulPathFamily`.

### Durable round-ten through round-twelve checkpoint

`runtime/spider_universal_tenth_campaign/` has seven route-index-4 nodes with
output arities `[1,3,1,3,1,1,3]`, seven inherited-parent dependency groups
selecting eight outputs, eight predecessor groups, and 21 static-context
occurrences. It retains the L paper/Lean pair, terminal-J forest paper/Lean
pair, inverse report, and complete-c3 paper/Lean pair. Its exact snapshot is
29,503 bytes,
`sha256:c4e56b3991bb958d1b844a675ea1753cecdb10713381a1ad2cd73ac29226b623`;
replay input 31,680 bytes,
`sha256:6c7c7c35240a3ba748e25d8ed25cf592f772b2e28144cbb401571ad3cc89e6a5`;
ledger 6,082,560 bytes,
`sha256:f671a5ebd3938c194640c0e9b2a4f9ab4f8973ab0d5aa396a6e93797e8f7687e`;
record set 392,
`sha256:2b2e5146fab488a98d884b12348875d2eba70e7cb293edd82e2c8a4da1d6b63a`;
and CAS inventory 160,
`sha256:47b944de973eb888cc8816ecdc16a466be245ced9d29085c3c29eae4fef1204b`.

`runtime/spider_universal_eleventh_campaign/` has six route-index-4 nodes with
output arities `[1,1,1,1,3,1]`, nine inherited groups selecting eleven
outputs, four predecessor groups, and eleven static-context occurrences. Its
exact snapshot is 24,291 bytes,
`sha256:51e92f0171100f7b9658b2521065cd03721ff5c9d94fed52703eb47e22f55122`;
replay input 26,282 bytes,
`sha256:a7518773ba7a5393cfcf9eca8b04f2b06ad191aabd67a5977db374977d8dbf3a`;
ledger 6,565,888 bytes,
`sha256:0fdf577525cb40bd5cad13cd07ec4f03f22019455b7cc0dffc549bea2a8c6559`;
record set 441,
`sha256:93719c25057e5bccece1e651ea2abcbf51a25f6ec154fb718252fc31a64b0a6e`;
CAS inventory 175,
`sha256:55ff29f0e8a1840880273020103c7a35859e9e04e7e8fb3ecf8ac1a6a3cb6a96`;
and sorted relative-file manifest
`sha256:5afc93befd68581d2bfcbc68708cd3cd2c7614e93f6e3bc0e3aac4502a268430`.

`runtime/spider_universal_twelfth_campaign/` is materialized by the frozen
78,258-byte
[`run_spider_universal_research_round12.py`](tools/run_spider_universal_research_round12.py),
`sha256:71c827cacfca6143bf65140656b9a4b63117d75d3ee998532daed2cd863597a1`,
and guarded by the 52,929-byte
[`test_spider_universal_research_round12.py`](tests/test_spider_universal_research_round12.py),
`sha256:b0ddee4ff7e12f60d5288fbd985d72f379f621a39a1b77845158a9369622b173`.
Its exact snapshot is 5,629 bytes,
`sha256:b21c62dfae2ec70029d2eadefa3c9e964cb0e62a06e046ce400f5ccf66006a50`;
replay input
`sha256:42980b1012d9e09db3f17ab11df71ba828f6f95d55f5589968231515d4c5d1f6`;
ledger 6,680,576 bytes,
`sha256:72056f31a3609d4c04cd59d95433f6babb53ce37f67c66d98ad063d65072770a`;
455-record set
`sha256:e379be6dc74daa0aa65213e08e3a594c5addef3426601afc5484e90f81043a5b`;
and 178-object CAS inventory
`sha256:92ca5257b768fd5c7269f658ab0fca7e3f41e1b159aece6bf49f52f46a79a615`
over 13,173 canonical bytes.

Round eleven retains these exact reviewed results:

- corrected fixed-endpoint seam-five obstruction, 13,135 bytes,
  [`terminal_c3_seam5_fixed_endpoint_obstruction.md`](runtime/spider_universal_round14/terminal_c3_seam5_fixed_endpoint_obstruction.md),
  `sha256:5f6529a1ac456e975bf55f63e7b9fce889d6b41f39cbc035eecef8476f4ba938`;
  it rules out fixed endpoints `7/10/12` past `d=18/24/28`, not varying
  endpoints or other bridges;
- four sparse `c>=4` three-generator forests and the complete 237-profile
  TopFive census through `M=35`, 21,491 bytes,
  [`terminal_a0a1_three_cge4_alpha_forests.md`](runtime/spider_universal_round14/terminal_a0a1_three_cge4_alpha_forests.md),
  `sha256:3f2d6e6b87040cbf5b71fde08070478f3f991d39bf718ca1bb8c909c06ff7aef`;
- finite-carrier noncofiniteness, 14,010 bytes,
  [`terminal_cge4_finite_carrier_obstruction.md`](runtime/spider_universal_round15/terminal_cge4_finite_carrier_obstruction.md),
  `sha256:fdd0dbf2edf35d294c610286e4f7d6500b84b44360592cb4475cdfccacb453f3`;
  every finite fixed-base union misses balanced diagonals, the four forests
  satisfy the sharp `e>=c+d+6`, and the nine old `M=36` timeouts now have
  hub-zero certificates but unknown TopFive status;
- unconditional hub-zero gracefulness of `U_n=(2,2,3,4,n)` for all `n>=4`:
  paper report 13,330 bytes,
  [`terminal_u_ray_hubzero.md`](runtime/spider_universal_round15/terminal_u_ray_hubzero.md),
  `sha256:2faf5052424e06d77cd161a09f90e82a5a5c58181891c783fd83143a67c08d8c`;
  formal report 8,707 bytes,
  `sha256:4b0c203286367658554beac88837debd06ce7712551149451281917a8316592b`;
  `TerminalURay.lean` 21,825 bytes,
  `sha256:1cf23addd235c0a5c23c2aa6415155caf62540b88bcbc4bfd251d9f204e7ff06`;
  and `TerminalURayAudit.lean` 4,021 bytes,
  `sha256:a0249f4da52234ee7bc2acf13e136aea3d5adc9682b5e41bef26932e45cfe87c`;
  the large branch is hub-zero rather than TopFive; and
- final corrected balanced-orbit obstructions, 17,940 bytes,
  [`terminal_balanced_cross_cone_obstructions.md`](runtime/spider_universal_round16/terminal_balanced_cross_cone_obstructions.md),
  `sha256:7bfede42885e88c1550943b1791ddfe9f84d605f4239c5fe1b918fb7e0932455`;
  these delimit only the defined direct alpha-gap and retained-tail
  reflection classes, with `p=4` the unique repeatable reflection template.

The independently reviewed recenter note is
24,808 bytes,
[`hub_zero_recenter_transformations.md`](runtime/spider_universal_round17/hub_zero_recenter_transformations.md),
`sha256:7b9a8afe43578210da4069d644dc8c91b8002512c85f1888dd65d61514a3568a`.
It is now the one authority-inert output retained by round twelve. It gives
the flexible-root forest iff, the exact cyclic
crossing-spectrum-complement criterion, and the unit-multiplier paired-wrap
iff. For the exact HKR amalgamation, positive rotation works iff `P=2` and
reflected rotation iff `Q=3`; both are unit-leg successes outside the current
minimum-two scope, where `P>=4` and `Q>=6`. The 13,554-byte checker is
`sha256:14165b562c491776192c7519823620c238da8dcb976d3117d5b7913bea75e14f`
with result
`sha256:b3212572829234b46b58abc6d83efdc0d7a475097762b8601e1bce71087bbce8`.
It produces no premise or root progress.

Round twelve has exactly one route-index-4 node/output, seven static contexts,
zero inherited-parent groups, and zero predecessor groups. The one new
telemetry record is `unmeasured_external_import` and the one new zero-child
`tests` edge is structurally nonclosing; all 52 cumulative telemetry rows are
unmeasured. There are zero attempts, activation, validation, status, closure,
successor-classification, proof-receipt, or other authority records, every
authority flag is false, and the root observational status is `unresolved`.
ProofGraph retained exact provenance and bytes without validating or promoting
the report. The typed frontier remains `R \ (F ∪ E ∪ G ∪ H)`.

### Reviewed post-round-twelve mathematical state

The newer reviewed artifacts are authority-inert and are not round-twelve
ProofGraph outputs. The 11,678-byte
[`shifted_equal_spider_amalgamation.md`](runtime/spider_universal_round18/shifted_equal_spider_amalgamation.md),
`sha256:40f2111588d564b1dd2734f361306535dc238e8b36c04696094612d28aaa0708`,
proves at paper level the arbitrary-`r` shifted/gapped equal-arm block from the
published arbitrary-endpoint path theorem and its alpha-gap splice from a
hub-zero alpha carrier. Its paper consequences include every sorted
`S(a,b,n,n,n)`, `2<=a<=b<=n`; those external inputs and that full family are
not formalized in Lean.

The exact reviewed Lean specialization is
[`ShiftedThreeEqualAmalgamation.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean)
(38,589 bytes,
`sha256:93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5`),
[`ShiftedThreeEqualAmalgamationAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamationAudit.lean)
(3,632 bytes,
`sha256:059679a3f5d5612498e402b0df3ecd9184f6c94a6761beea867dc0d581a7d19d`),
and
[`shifted_three_equal_lean_formalization.md`](runtime/spider_universal_round18/shifted_three_equal_lean_formalization.md)
(6,341 bytes,
`sha256:30a2bfe6d3afaf30e4a987261a5800ae212a38d6b1b44c26549ed718d8b2ab91`).
It kernel-checks the three-equal-arm block conditional on a supplied endpoint
witness, the explicit two-arm alpha-carrier splice, and unconditionally every
`S(3,3,n,n,n)` for `n>=3`. It does not prove arbitrary `r`, Cattell's or
Rosa's source theorems, every `S(a,b,n,n,n)`, or the universal premise.

The 10,754-byte
[`three_arm_alpha_cone.md`](runtime/spider_universal_round19/three_arm_alpha_cone.md),
`sha256:35eb8bc608b1c1fb9a982f7249c261c917946fb4a51efb809de64c8a68f3a36b`,
proves at paper level the sorted `S(a,b,c,N,N)` cone. Writing
`k=floor(a/2)+floor(b/2)`, its exact source-core alternatives are
`(a,b)!=(2,2)`, `c>2*k`, `c!=4*k+1`, or `(a,b)=(2,2)` with `c=5` or
`c>=7`; every `N>=c` is then covered. It neither characterizes hub-zero-alpha
three-arm spiders nor proves the complementary five-arm profiles.

The 11,751-byte
[`iterated_alpha_outer_cone.md`](runtime/spider_universal_round20/iterated_alpha_outer_cone.md),
`sha256:505246f773dc10aef50ab9fb57bd90fea0ab72b91d66614b770d72eb27d672c5`,
adds the first genuinely full-dimensional five-arm cone in the sorted scope
`2<=a<=b<=c<=d<=e`. For
`K2=floor(a/2)+floor(b/2)` and `K3=K2+floor(c/2)`, the regular branch requires
`(a,b)!=(2,2)`, `c>2*K2`, `c!=4*K2+1`, `d>2*K3`, and
`d!=4*K3+1`; the exceptional branch uses `(a,b)=(2,2)`, `c=5` or `c>=7`,
and the same conditions on `d`. Sortedness alone handles the last arm
`e>=d`. The reviewed Shan--Zhong comparison proves no containment in either
direction; it compares sufficient conditions only, and neither route's
excluded profiles are nonexistence results. The cone is materially broad but
leaves the balanced interior open.

The independently reviewed 10,486-byte round-21 report
[`balanced_walecki_signed_splice_strip.md`](runtime/spider_universal_round21/balanced_walecki_signed_splice_strip.md),
`sha256:c5933cd1421e20fa24d9685696bb9d8cf23d94a51be4261bb0da7ab82a5b4e2a`,
proves the hub-zero graceful strip `S(a,b,c,c,c+t)` under the exact conditions
`2<=a<=b<=c`, `(a,b)!=(2,2)`,
`floor(a/2)+floor(b/2)=c-1`, and
`0<=t<=ceil(c/2)-1`, with `t=s` excluded when `c=4s+1`. Its transient
10,990-byte checker
`/tmp/proofgraph_balanced_signed_splice_strip_audit.py` has SHA-256
`sha256:c2237434582ff0e5704d57e986a779f2c6315b931e6dcf374a2c443df7907cc5`
and replayed `PASS construction_instances=124 interval_rows=192
exception_rejections=3 mutation_rejections=3`. This is an authority-inert,
unretained paper result, not a Lean theorem or durable campaign node. It
revises no typed frontier and proves neither arbitrary `d>c`, profiles outside
the strip, the excluded endpoint, `FiveArmHubZeroPremise`, nor the root.

Rounds 22 and 23 add the paper-level six-block route. The 11,461-byte
[`shifted_three_arm_six_block_packing.md`](runtime/spider_universal_round22/shifted_three_arm_six_block_packing.md),
`sha256:7907d2b12cd0e992afbaab0879c69434000ef259466e56f298e7b578bfe2202c`,
is a generic conditional shifted-three-arm packing theorem with exact LOW/HIGH
label and difference bands. Its corrected five-arm corollary is the
10,323-byte
[`alpha_gap_six_block_five_arm_corollary.md`](runtime/spider_universal_round23/alpha_gap_six_block_five_arm_corollary.md),
`sha256:58d32150734833f30b9f6cce522adfc8ba16d0a59b94915f85f3ea64012450de`.
These are sufficient constructions, not endpoint-witness existence theorems,
universal characterizations, or Lean results.

Round 24 kernel-checks only the supplied-witness packing step. Its exact set is
the 17,003-byte
[`ShiftedThreeArmSixBlockPacking.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPacking.lean),
`sha256:b786edd7fd068c31d6c8a991cf5fba7df49dfadebff32e5eafbc1246702a56c4`;
the 6,300-byte
[`ShiftedThreeArmSixBlockPackingAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeArmSixBlockPackingAudit.lean),
`sha256:fd8d65505c44f6b001b55d8f6e97b75f179f3a2f3fdb09f00ff2870738c73d51`;
and the 8,808-byte
[`shifted_three_arm_six_block_lean_formalization.md`](runtime/spider_universal_round24/shifted_three_arm_six_block_lean_formalization.md),
`sha256:c5d17680fd8ab8f999cb378087c0ff0e7bc78114b7e78b1987efd3d60a13a6be`.
Lean constructs `ShiftedThreeArmBlock` from three `EndpointAlphaPathWitness`
values plus the two packing hypotheses. It does not prove those witnesses or
the LOW/HIGH bands exist, nor any five-arm or universal theorem.

The 12,585-byte round-25 report
[`shifted_three_arm_long_tail_cone.md`](runtime/spider_universal_round25/shifted_three_arm_long_tail_cone.md),
`sha256:d52559429a245ca1f4fec0d7cb535e394b2b45f9ba119c525dd69d5357679764`,
proves a shifted-alpha long-tail recurrence. Under its canonical five-arm
split, its coverage is contained in the round-20 outer cone, so it adds no new
five-arm profile. The 10,628-byte round-26 paper
[`shifted_22e_start_two_three_completion.md`](runtime/spider_universal_round26/shifted_22e_start_two_three_completion.md),
`sha256:ffec9f69b2c9a0042967e823a5e99aa4ab9dea810ac349cfbefd9d8a7e2ce4dc`,
proves the shifted `S(2,2,e)` block at starts 2 and 3 for every `e>=2`.

Round 27 formalizes generic LOW/HIGH tail extension and that `(2,2,e)`
completion. The 34,193-byte
[`ShiftedTwoTwoCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletion.lean),
`sha256:3ac98126b1827f1a0380f68fa0f7cecef9d6e8d285d02c7cd4caf2069fd76f13`;
7,399-byte
[`ShiftedTwoTwoCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoCompletionAudit.lean),
`sha256:4a18c8c41159b5f0af9fbf4048d087d7319e61de07c7a2ba765242f45cfe8b89`;
and corrected 9,569-byte
[`shifted_22e_lean_formalization.md`](runtime/spider_universal_round27/shifted_22e_lean_formalization.md),
`sha256:5d5298797bb563e083e2e2426363abe702b73fab238304266586138f4bafa06d`,
prove start 2 unconditionally; start 3 still assumes
`EndpointNineGracefulPathFamily` (or the stronger interior-endpoint family).

Round 28 closes exactly that dependency. The 14,651-byte
[`EndpointNineFamily.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean),
`sha256:2d42e730630e38dac31f52d862e8359cf609ecaff99daca7eb83c88e223e8643`;
3,330-byte
[`EndpointNineFamilyAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamilyAudit.lean),
`sha256:0f52d5ef00dba129208a449441697c36659687e5ffc3e70e19c061ad8d48afa7`;
and corrected 7,257-byte
[`endpoint_nine_lean_formalization.md`](runtime/spider_universal_round28/endpoint_nine_lean_formalization.md),
`sha256:bf3a5481709d84320183dff5f5f7ce0220a1c55378d1a1cdc16789dd3efb97a0`,
prove `endpointNineGracefulPathFamily_closed` and hence unconditional start 3.
This is dependency closure for the round-26 family; rounds 26 and 28 add no
new five-arm profile theorem.

Rounds 29 and 30 add two new unconditional hub-zero rays. The round-29 set is
the 16,748-byte
[`ShiftedThreeThreeCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean),
`sha256:61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a`;
5,658-byte
[`ShiftedThreeThreeCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletionAudit.lean),
`sha256:d7d90eaf164d5e028fa31e9c6711ba80cd84dd1f7a10610ad324122e3a9e54de`;
and 10,191-byte
[`shifted_333_start_three_completion.md`](runtime/spider_universal_round29/shifted_333_start_three_completion.md),
`sha256:1ff2b54e54b320a83081cabd884c140c5917d2272a2ab641631c86a756f3ab02`.
It proves `shiftedThreeThree_startThree_all` and
`twoThreeThreeThree_hubZero_all`, closing `S(2,3,3,3,e)` for every `e>=3`.
The round-30 set is the 8,455-byte
[`ShiftedThreeFourCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletion.lean),
`sha256:198bc50f08726b5946a74939ddf2804e3b174faa23f6d8764957321fa82ad4db`;
5,477-byte
[`ShiftedThreeFourCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletionAudit.lean),
`sha256:0ca683b3d30d10ff12f226a300504581e4d3df1038f173eb7468e495374aaa9b`;
and 11,633-byte
[`shifted_34e_start_three_completion.md`](runtime/spider_universal_round30/shifted_34e_start_three_completion.md),
`sha256:7b1a951f86b9f17c6baecde2364579b928f4aaf295052b353218061294d27d71`.
It proves `shiftedThreeFour_startThree_all` and
`twoThreeThreeFour_hubZero_all`, closing `S(2,3,3,4,e)` for every `e>=4`.

Round 31 adds a generic interleaved alpha-gap bridge and a third new ray. Its
exact artifacts are the 20,132-byte
[`ShiftedTwoTwoThreeFiveCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletion.lean),
`sha256:517f0a768743a02ad76cecfef3b6e54139ce8585e79c3b785ac2793e2ea0bb9b`;
the 6,672-byte
[`ShiftedTwoTwoThreeFiveCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletionAudit.lean),
`sha256:0354e22c765a412c367c6044aab7190b46b2f430acadd09bc8e7ddf47a42a00b`;
and the 12,111-byte
[`shifted_2235e_start_four_completion.md`](runtime/spider_universal_round31/shifted_2235e_start_four_completion.md),
`sha256:dd5ff471c588af88903a607d165f75e186e21c5e685cf7d86358d12b73c887e4`.
The proof combines 29 finite blocks for `5<=e<=33` with a seam-13,
endpoint-12 tail for `e>=34`; `shiftedTwoTwo_startFour_all` and
`twoTwoThreeFive_hubZero_all` close `S(2,2,3,5,e)` for every `e>=5`. The
transient 8,831-byte checker `/tmp/proofgraph_shifted_2235e_audit.py`,
`sha256:2235bebb2d026faf3c32f9e2ce86c97f56b5046af8b9b6b65f7d45ef974b9326`,
replayed the construction. It proves no broader minimality, all-start,
five-arm-premise, or universal claim.

Rounds 32–35 add the final frozen spider batch before the framework-testing
pivot. Round 32 is bound to the 18,130-byte
[`EndpointSixteenFamily.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamily.lean),
`sha256:630d767ebafa30aab6dd7bcc563426b6d884ba969cdb442773c8222146dff084`;
2,842-byte
[`EndpointSixteenFamilyAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamilyAudit.lean),
`sha256:7950b152f081c9564d8c71bc03a8dfc01ed91d21dbf1e0604e61c60f877c2146`;
18,487-byte
[`ShiftedTwoTwoStartFiveCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletion.lean),
`sha256:5136bb13638518a8f56542afa509f39f091281d9f055cf4c116e4c6e33974d15`;
8,911-byte
[`ShiftedTwoTwoStartFiveCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletionAudit.lean),
`sha256:5b886aefdb529b7a3147abad42cea55f8e73c1a5d0a1deaa9c08819bfb55d0b3`;
and 12,850-byte
[`shifted_22ab_e_start_five_completion.md`](runtime/spider_universal_round32/shifted_22ab_e_start_five_completion.md),
`sha256:82ae6fc301528499ef8d4d8ca1291d10048336a6c334e3e1d9331414ed3f9bd1`.
It closes the endpoint-sixteen family for `n>=17`, shifted `(2,2,e)` at start
five for `e>=5`, and exactly the hub-zero rays `S(2,2,3,6,e)` for `e>=6`,
`S(2,2,3,7,e)` for `e>=7`, and `S(2,2,4,4,e)`, `S(2,2,4,5,e)`, and
`S(2,2,5,5,e)` for `e>=5`.

Round 33 is bound to the 6,453-byte
[`ShiftedThreeFiveCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletion.lean),
`sha256:401d0cff54a2b70dfbce602ce97e44426d2f7aedc06b37d31970d4adacf89ea0`;
4,667-byte
[`ShiftedThreeFiveCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletionAudit.lean),
`sha256:60f7bc8ef53d604ccf2e0fd871147bc89dbc9c9cf3e12179bb78237442c7948d`;
7,226-byte
[`ShiftedFourFourCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletion.lean),
`sha256:cae77087792fd9c3baf0b90617e7d814a070869467daca03833208275379a87c`;
4,574-byte
[`ShiftedFourFourCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletionAudit.lean),
`sha256:7af9b1c62aa5f8a8b172afb5926b4587341813804db1bf5bb3f00134e20e1b1b`;
and 11,441-byte
[`shifted_35_44_start_three_completion.md`](runtime/spider_universal_round33/shifted_35_44_start_three_completion.md),
`sha256:369c70e62b04f12f26f1c9c807864b95c524e9cf5b606d05a29dcc98d8f4fc97`.
It proves shifted `(3,5,e)` for `e>=5` and `(4,4,e)` for `e>=4` at start
three, giving exactly `S(2,3,3,5,e)` and `S(2,3,4,4,e)` on those domains.

Round 34 is bound to the 14,123-byte
[`ShiftedThreeSixFourFiveCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletion.lean),
`sha256:7e34558a53d55cc28b817ad2088a0141ee76018004ab02c641fa1e00ffc22eb8`;
12,021-byte
[`ShiftedThreeSixFourFiveCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletionAudit.lean),
`sha256:699650d12596d34836115264fb56c0a9ae307536ebe385b9a9a29ebdd739ca3e`;
and 11,789-byte
[`shifted_36_45_start_three_completion.md`](runtime/spider_universal_round34/shifted_36_45_start_three_completion.md),
`sha256:43c926a2c5efae9f1565e869f8fc8402c1a34ec69f1ce94c5001783d1a456b6c`.
It proves shifted `(3,6,e)` for `e>=6` and `(4,5,e)` for `e>=5` at start
three, giving exactly `S(2,3,3,6,e)` for `e>=6` and the nonredundant rays
`S(2,3,4,5,e)` and `S(3,3,4,5,e)` for `e>=5`. It intentionally adds no
duplicate `S(3,3,3,6,e)` API.

Round 35 is bound to the 10,380-byte
[`ShiftedFourFiveStartFourCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletion.lean),
`sha256:1a307ce37c0fd210bd65f38ad7e585292058e5cbb8b4a863d1f0a89758d1c6f5`;
6,249-byte
[`ShiftedFourFiveStartFourCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFiveStartFourCompletionAudit.lean),
`sha256:feea55dc417df8a7a13404459f1a0642fc3537d04af97e75015e621ae2a66a60`;
9,861-byte
[`ShiftedFourFourStartFourCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletion.lean),
`sha256:df70f43a75b560429577b709d664b40c8a138753634efb0a21d1eb2e63d3d373`;
5,595-byte
[`ShiftedFourFourStartFourCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourStartFourCompletionAudit.lean),
`sha256:e60cc18bf222b4d4deebf4963dc03ce504ef40952740fde38947f05351266ae8`;
18,052-byte
[`ShiftedTwoSixAlternatingCompletion.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletion.lean),
`sha256:e089e9b762d6a6f472a6c47c709cb172e3727c1fda01a60f4be2ee8178ad5419`;
5,442-byte
[`ShiftedTwoSixAlternatingCompletionAudit.lean`](spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoSixAlternatingCompletionAudit.lean),
`sha256:7435585f5860507963f21be7f1a887c5c98b9496dbd06b041668be0679723117`;
and 18,802-byte
[`shifted_start_four_residual_completion.md`](runtime/spider_universal_round35/shifted_start_four_residual_completion.md),
`sha256:f63afb03fe2cbf64e235b2d7a1e48cb7485459fd7b857f2e8159967be8fc10ed`.
It proves shifted `(4,5,e)` for `e>=5`, `(4,4,e)` for `e>=4`, and `(2,6,e)`
for `e>=6` at start four. The bridges give exactly `S(2,4,4,5,e)` and
`S(3,4,4,5,e)` for `e>=5`; `S(2,4,4,4,e)` and `S(3,4,4,4,e)` for `e>=4`;
and `S(2,2,4,6,e)` for `e>=6`. The alternating certificate orders lifted
core arm zero, block arm zero, lifted core arm one, block arm one, and block
arm two, and its theorem assumes exactly `2<=a<=n0<=b<=n1<=n2`.

These results are unconditional only on their displayed arithmetic domains.
They do not establish arbitrary shifted triples, classify carrier orderings,
prove `FiveArmHubZeroPremise`, or exhaust either bounded classifier universe.
The four reports and their transient checkers are replay evidence, not
ProofGraph authority. Durable round twelve remains the latest retained
campaign checkpoint, and the universal root remains open.
Rounds 34 and 35 are the final spider checkpoint for now. This is a
project-priority boundary, not mathematical exhaustion.
Active development pivots to known-answer framework calibrations. This lets
complete proposal, verification, authority, reproduction, and closure flows
be tested without requiring another open problem to fall. The calibration
levels and nonclaims are fixed in
[`docs/CALIBRATION_INTEGRITY.md`](docs/CALIBRATION_INTEGRITY.md).

The first calibration matrix is implemented at technical-rehearsal scope:
`R(3,3)=6` remains a golden compound replay; exact `S(2^6)` exercises a
repository-withheld positive route; two generated 17-by-16 GF(2) systems
exercise `PROVED` and `DISPROVED`; and PHP(5,4) exercises an untrusted external
solver, native nonzero UNSAT exit, quarantined LRAT output, two independent
semantic replays, and a negative closure. The generated producers do not
receive their seed, oracle, commitment, or expected answer. Every
repository-withheld receipt keeps ambient runtime freezing and originality
claims false. Failure calibrations lock timeout, exhaustion, malformed output,
and validator disagreement to unresolved or quarantined states.

The exact Lean source gate covers the frozen spider batch and passes
`4/4` with the 99,227-byte
[`tests/test_spider_universal_lean.py`](tests/test_spider_universal_lean.py),
`sha256:a1b47c85b9d270f54c151d6dd65388bb8ee70c5e7190c6c5ef8aa083dac38040`.

Arbitrary shifted triples, start one and starts beyond the displayed fixed
starts, and an all-start recurrence remain open. No exploratory all-start
statement is a theorem; these directions are deferred, not closed.

The incubator's raw types remain outside `proofgraph.graphs@1` and are not
registered with ProofGraph core. The source-only `S(2^6)` positive calibration
now exposes one local proposed seven-role compound-kind registry and one exact
singleton scope, but it has no generated runtime `problem.yaml`, policy,
validator registry, locks, receipt, approval, activation, claim, edge, closure,
or campaign outcome. Its local registry must not be described as core
registration. Reported search exhaustion remains non-evidence, and the
encoding theorem remains unreceipt-bound.
The work is a pre-freeze development exposure and cannot later be described
as an untouched Phase 6 target. See
[`docs/SIX_ARM_SPIDER_PREPARATION.md`](docs/SIX_ARM_SPIDER_PREPARATION.md).
The exact DIMACS/model/LRAT evidence boundary and the required graph-to-CNF
soundness bridge are specified in
[`docs/SAT_LRAT_ADAPTER_DESIGN.md`](docs/SAT_LRAT_ADAPTER_DESIGN.md). Its
positive DIMACS/model foundation and two local strict Python LRAT replayers are
implemented. A separate clean-room C11 conformance executable is source-,
compiler-, build-argument-, and binary-digest locked and passed three-way
adversarial differential review; it is not yet a sandboxed validator receipt.
Negative-evidence authority, a runtime receipt for the independently strict
Lean byte/profile checker, validator-integrated streaming storage, concrete
per-instance parser/LRAT proof discharge, and promotion into a registered
root-scoped receipt-bound evidence role remain absent. An isolated Lean
composition bridge now proves
that strict-and-kernel acceptance for the exact canonical encoding bytes rules
out gracefulness of that specific spider and transports such a counterexample
to the negation of the explicit universal target. It does not contain a spider
UNSAT proof or authorize a campaign result. The local Lean checker and
encoding/composition/quantifier-transport theorems now exist; what remains
missing is their resource-governed executor, typed receipt, and authority
integration.

## Ramsey `R(3,3)=6` preapproval calibration

The second graph-domain conformance slice is frozen as the versioned
`proofgraph.ramsey.calibration.r33` PREAPPROVAL package. Its semantic
fingerprint is
`sha256:4f8e829913ab15c66ebb1f235e88f37f3f4881340c0e884cce9e3da70be12ae9`,
its policy is
`sha256:45788cdfa8cd29be31917877c095b5c765a4363133c2261eadce728d4c11c99e`,
and its registry is
`sha256:9e8cdea55348451663638b69844c191cc465a2329be61a29b39e7b92a18f34a3`.
The policy's minimum trust classification is `external_checked`.

The generated manifest, policy, registry, validator implementation lock,
reproduction lock, and toolchain lock are current. The package loader reports
`eligible_for_search=false`: there is no human semantic approval record,
campaign activation, accepted claim, or closure. A temporary
end-to-end rehearsal used an explicitly test-only approval and passed 11/11;
it exercised 16 validator workflows, three routes (K5 lower, K6 upper, and
their root assembly), and both result and Lean-build reproduction for every
route, for six reproductions total. The standalone adversarial offline
verifier suite passed 4/4. No provisional route or claim identity from that
rehearsal is a durable approved result.

Strict red/blue complete-graph bytes, exact DIMACS encoding, direct and CNF
checking, import-isolated independent replay, complete K5 assignment code 220,
the 1,975-node K6 branching-tree refutation, exact lower/upper coverage, and
the Lean 4.32.2 least-order assembly are locked into the package and replay
implementation closure. Node-limit outcomes carry no proof evidence.

The K6 proof remains a bespoke decision-tree certificate for one fixed
formula. It is not LRAT, a generic proof-producing SAT adapter, or evidence
that the framework can yet certify negative six-arm graceful-spider results.
Exact identities, commands, trust boundaries, and remaining encoding bridge
work are recorded in
[`docs/RAMSEY_R33_CALIBRATION.md`](docs/RAMSEY_R33_CALIBRATION.md).

## Generic SAT/LRAT conformance incubator

An isolated, unregistered `proofgraph_sat` namespace now implements the first
generic SAT boundary: byte-identical `strict-dimacs-cnf-v1` parsing, immutable
formula identity, exact complete bitstring model certificates, and two
separately implemented raw-byte model verifiers. Its in-memory resource caps
are absolute v1 maxima that callers may only tighten. The package is lazy,
stdlib-only, imports no ProofGraph authority modules, and explicitly exposes
`NEGATIVE_EVIDENCE_AUTHORIZED=false`.

The same namespace now also has primary and import-isolated independent local
replayers for the strict `dense-full-lrat-text-v1` subset. They independently
parse the exact DIMACS/LRAT bytes, enforce dense learned IDs and exact deletion
syntax, replay complete RUP/RAT hints, require a newly added final empty
clause, reject learned variables that Lean 4.32.2 cannot represent, and apply
fixed caller-tightenable byte, structural, and cumulative semantic-work caps.
Four exact RUP/RAT/deletion fixtures are byte-identical across the Python, C,
and Lean conformance slices. The Lean route independently binds and replays
the strict bytes, then intersects that result with its pinned mathematical
checker; this is a sound acceptance subset, not a claim that every profile
trace accepted by Python must be accepted by the kernel route.

An isolated clean-room C11 executable now independently enforces the same
profile. Its source digest is
`sha256:e46e1a493a633973867cb6b03a9284d0dcad24b2e259d9ce310dec3f74593c13`;
the locked GCC 15.2 build is 29,752 bytes with digest
`sha256:89fafd688d8d84abb73665b2e681505b860849a03f09ce69bb033523314d2813`.
The C path passed its focused tests plus hostile three-way differential and
sanitizer review. This is local conformance evidence only: no executor,
receipt, policy, or closure binds that binary yet.

The separate `sat_lrat_lean_pack` now parses the exact DIMACS/LRAT bytes,
independently replays the strict profile, and intersects that result with a
pinned Lean 4.32.2 kernel LRAT checker. Four closed fixture theorems retain the
embedded formula/proof bytes in their acceptance premises and derive CNF
unsatisfiability. Their audit is exactly `[propext, Classical.choice,
Quot.sound]`, with no `native_decide`, compiler-trust axiom, or escape hatch.
Combined acceptance is intentionally a sound subset/intersection, not claimed
equivalent to either Python profile; one unit-preload mismatch is explicitly
locked. This package is still a small local conformance route, not a
resource-governed production validator or receipt.

The separate source-only `proofgraph_sat_receipt` PHP(5,4) calibration now
models the next problem-specific boundary without activating it. Its sole local
compound kind binds the exact formula, CaDiCaL result, native LRAT, and
normalized LRAT as internal roles. The producer chain and exact standalone C
output replay locally while all receipt and authority flags remain false. A
generated Lean source embeds the same exact bytes and specifies the future
theorem/audit protocol, but a bounded kernel compilation did not finish
promptly; it is explicitly retained as unexecuted source, with no successful
build, audit, or receipt claim. The package has no `problem.yaml`, policy,
runtime registry or locks, approval, activation, claim, edge, closure, runner,
or offline verifier and is structurally ineligible.

The distinct successor
[`php54_sat_lrat_campaign_calibration`](problems/php54_sat_lrat_campaign_calibration/)
is a complete PREAPPROVAL technical rehearsal rather than that source-only
compound. Its Producer V2 command stages only the exact 437-byte public CNF and
resolves one digest-pinned external CaDiCaL executable. The raw execution fact
remains `failed/20`; declared semantic exit 20 permits import only after exact
stdout, stderr, path, size, and output-tree checks. The candidate then remains
quarantined until primary and independently implemented native normalization
and semantic LRAT replay both accept it. The exact `refutes` route derives
`DISPROVED`, passes result-only closure replay, reopens durably with the same
semantic-result identity, and separately passes a runtime-only exact-output
Reproduction V2 check. That V2 check is non-authorizing because predeclaring
the exact proof-output digest in the source package would leak a producer
oracle. No external semantic approval or production activation has been
issued.

The `proofgraph_sat` incubator itself has no domain-pack registration, policy entry, runtime node,
Artifact helper, authoritative UNSAT certificate type, solver route, or closure route. The
LRAT replay results are local recomputed facts, not ProofGraph evidence. It can
check positive SAT models and small strict LRAT traces locally, but cannot
close a claim or authorize negative evidence. The focused Python, C, and Lean
conformance suites pass. Validator-integrated large-proof streaming,
policy-enforced evidence-role/cardinality semantics, C/Lean runtime receipts,
an executor-issued build receipt for
the pinned proof-producing solver, concrete per-instance parser/proof
discharge, and root-scoped compound evidence/receipt binding remain gates; see
[`docs/SAT_LRAT_ADAPTER_DESIGN.md`](docs/SAT_LRAT_ADAPTER_DESIGN.md).

The isolated `spider_lrat_bridge_pack` supplies the missing generic
mathematical composition: after a concrete instance proves its finite wire
bounds, exact canonical-parser identity, and strict-plus-kernel LRAT
acceptance for the same bytes, Lean derives that the instance has no graceful
certificate. Its `S(2^6)` regression instead proves that no such accepted
UNSAT claim can exist for the known graceful fixture. The bridge has no
concrete spider UNSAT proof, runtime receipt, or registration. It does include
the explicit theorem lifting an exact counterexample into the negation of the
universal six-arm target, but no ProofGraph evidence route binds that theorem
to a root claim.

A separate authority-inert compound-candidate layer now fixes the intended
five internal roles—instance, deterministic graph, encoding manifest, exact
DIMACS formula, and normalized LRAT—and records the distinction between the
universal root scope and the singleton counterexample scope. Primary and
import-isolated independent checkers each regenerate the graph and formula and
replay the bound proof. Their result objects explicitly retain
`proofgraph_authorized=false` and `root_claim_established=false`. Hostile review
passed, including rebinding and scope-confusion attacks and fake UNSAT traces
against the known graceful fixture. This is a candidate envelope, not a core
Artifact, dual-replay receipt, Lean validation, or root-closing route.

An additional authority-inert `proofgraph_sat.streaming` slice stages regular
files into a local SHA-256 CAS through descriptor-pinned, symlink-free paths,
enforces caller-tightenable size/chunk caps, verifies a prebound expected
digest for evidence ingestion, and gives a consumer a private write-sealed
snapshot that is rehashed after use. Its tests exercise files beyond the 16
MiB in-memory LRAT boundary plus transient-source, path-replacement,
retained-writer, hard-link, FIFO, permission, and identity attacks. This is
only the storage primitive: no existing validator consumes that descriptor,
no execution receipt binds it, and storing a proof grants no evidence
authority.

The authority-inert `sat_cadical` producer slice pins CaDiCaL 3.0.1 at commit
`c60730422e758ef1cebe7aeddf2dda31c996bf04`, strictly parses solver outcomes,
and normalizes only CaDiCaL's deletion prefix/order while retaining every
addition line. Its PHP(5,4) and exact R33/K6 fixtures replay through both
Python paths, C, and a compiler-executed Lean conformance probe. A separate
offline build-conformance driver now verifies the complete materialized Git
tree, compiler/linker/runtime and header closure, then reproduces the exact
static solver binary through 95 fixed no-shell commands. A one-process,
file-capped launcher also produces the exact `S(2^6)` SAT control under
network-disabled/process-limited execution, whose model decodes to a labeling
accepted by both graceful checkers. The source verifier, independent snapshot,
and materializing copy now use bounded descriptor-relative traversal, reject
post-check sparse/FIFO substitution, and bind lock, header, and binary use to
the same capped descriptor snapshots. The source import and local build report
are not executor-issued receipts, the host kernel ABI remains outside the
lock, and no policy gives the producer authority.

The exact positive control is also represented by an unregistered seven-role
candidate binding the singleton instance, deterministic graph, encoding
manifest, DIMACS formula, pinned exit-10 result, complete SAT model, and
decoded labeling
`(0,1,4,11,3,9,5,7,2,10,8,12,6)`. Primary and import-isolated independent
routes replay the chain and permanently report no ProofGraph, negative, or
universal authority. A separate Lean package proves that exact solver-derived
certificate graceful and satisfying, while proving it differs from the older
UniformTwo fixture. This is positive calibration scaffolding only; it is not
an approved artifact, execution receipt, claim closure, or result about every
six-arm spider.

That exact ground proposition also has a separate source-only PREAPPROVAL
package and proposed one-kind domain,
`proofgraph.spiders.positive.s2x6@1`. Its singleton scope fixes the instance,
graph, solver-derived labels, and frozen seven-role compound identity. Hostile
review confirmed that role/digest/size, UniformTwo, scope-widening, and
authority mutations fail closed. It has no generated runtime manifest,
policy, registry locks, receipt, approval, activation, claim, edge, or closure;
the core package loader therefore rejects it as ineligible.

## Generic onboarding, discovery, and observation foundation

The framework now has an additive, domain-neutral path from a supported source
package to bounded proof-graph discovery. `ProblemProfile` and its explicit
registry define the accepted source roles, artifact kinds, validator
capabilities, strategies, and implementation/reproduction lock inputs.
`build_campaign_package` deterministically produces a `CampaignPlan`, complete
`PackageLockRoot`, and `SemanticReviewRequest`; atomic publication creates no
approval or activation. Loading becomes `execution_ready` only when an
external `SemanticReviewApproval`, an exact complete successful
`CampaignPreflightReceipt`, and `CampaignActivationRecordV2` all bind the same
bytes and occur in order.

`DomainPackRegistry` provides explicit, collision-free domain and artifact
codec registration without auto-imports. `CampaignRunner` then schedules a
frozen action frontier under exact attempt, retry, and wall-time budgets,
quarantines process output, requires its declared role and canonical domain
bytes, imports it as an artifact, and constructs a leaf proof-graph route.
It reports `proved` or `disproved` only after an exact `ClosureRepository`
revalidates the eligible closure; storing a plausible `ClosureRecord` cannot
confer authority. Exhausted strategies, node limits, and budgets remain
`unresolved`. Durable scheduling decisions and output bindings support exact
resume without rerunning completed attempts.

The generic runner validates the reviewed request, command identity, declared
network/resource policy, deterministic durable trace, and final mathematical
closure. Its production policy now binds the built-in sandboxed executor and
its exact implementation identity, caps stdout, stderr, each output file,
aggregate output, and entry count, and retains independently checkable durable
execution receipts. Test executors remain possible only through the explicit
unverified-test path and confer no production authority.

An observation-owned sidecar assigns a gap-free global append cursor without
changing the schema or bytes of the append-only canonical ledger. The
non-authoritative `CampaignObserver` exports deterministic campaign snapshots,
typed schema-owned links, grouped evidence hyperedges, orthogonal claim and
attempt status views, typed dossiers, and resumable change pages. It never
guesses links from digest-shaped fields and derives claim truth only when
given an exact ledger-matched `ClosureRepository`. Read/build/check surfaces
are available through the CLI.

An explicit graceful-spider discovery registration and the locked exact
`S(2,2,2,2,2,2)` package exercise the whole generic seam in production mode.
The zero-node control remains unresolved and registers no exhaustion or
negative artifact kind. The passing technical rehearsal used external
test-only lifecycle records because the package intentionally carries none;
it is production-infrastructure evidence, not semantic approval or progress
on the universal theorem.

For compatibility, the approved C5 package and its role ordering remain
byte-frozen, and `runtime.py` stays at the approved v1 behavior. S2x6 v1
avoids the ordering issue by choosing package fan-in role names in canonical
order. Migrating the generic runtime itself requires an explicit runtime-v2
change in the future; this calibration does not silently relock C5.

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
- No SAT/SMT/ILP solver is available through ordinary `PATH`. The
  authority-inert `sat_cadical` slice can verify/import and exactly rebuild
  pinned CaDiCaL 3.0.1, but its build/run are not production-receipted or
  policy-authorized.
- The Lean executable and declared source/toolchain files are digest-bound,
  but the complete installed Lean sysroot, imported standard-library objects,
  dynamic libraries, and host kernel remain in the trusted computing base.

## Remaining framework gaps

- The theorem audit does not yet carry the complete Section 10 Git commit,
  dirty patch, imported dependency closure, certificate/solver, and native
  compiler/platform provenance.
- Correction, fork, supersession, and retraction records exist, but there is no
  complete end-to-end lifecycle workflow yet.
- Artifact-kind syntax is strict and the explicit `DomainPackRegistry` now
  rejects pack-identity, artifact-namespace, and codec collisions without
  ambient imports. A reviewed installed-profile/driver catalog is not yet
  available. `CampaignSpec.knowledge_snapshot` is not yet a separately
  typed, activated knowledge-snapshot record.
- The runnable reproduction bundle cannot contain its own later reproduction
  receipt or final closure without a digest cycle. The outer campaign trace
  retains those records, but a referee-ready release/export layer that packages
  all layers, implementation-closure bytes, and explicit lifecycle metadata is
  still incomplete.
