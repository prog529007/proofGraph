# Experimental distributed research runtime

Status: experimental design and local-emulator milestone as of 2026-08-25.

This document defines the first distributed shape for ProofGraph. It extends
the canonical pre-transport seam in `DISTRIBUTED_READINESS.md`; it does not
replace the research journal, graph semantics, checker boundaries, or
quarantine/promotion rules.

This work is isolated on `dev/framework-performance`, whose name predates the
experiment. The branch is not an integration base. Its distributed interfaces
may change incompatibly, and none of the design below is a production-readiness
claim.

## Decision

Use a single authority-owning coordinator and a pull-based pool of
authority-inert workers. Make the local prototype durable with SQLite and the
existing filesystem content-addressed store. Map the same control and data
planes to PostgreSQL and S3-compatible storage for a future multi-host
deployment.

```text
                        control plane
  one coordinator  <->  durable broker  <->  authority-inert execution pool
         |                    |                    |
         |                    +--- lease only ----+
         |
         +----------- digest-addressed CAS ----------------+
         |
  single-writer research journal
  coordinator derivation and terminal append
```

Only the coordinator owns campaign state. A broker decides who may attempt an
immutable order for a bounded time, but a lease has no mathematical authority.
A worker never receives a `ResearchJournal`, never derives a graph delta, and
never appends or promotes campaign state.

The coordinator's configured verification boundary is distinct from a worker's
execution environment, but the emulator does not yet bind that configuration to
the process that performs replay. Linux x86-64 remains the historical locked
certification reference. The legacy native Darwin shadow remains
authority-ineligible; a separate native Darwin V2 baseline path is now
authority-integrated but has no live reviewed and enabled deployment. See
[`CROSS_PLATFORM_VERIFICATION.md`](CROSS_PLATFORM_VERIFICATION.md). No host,
image, VM, or remote management service has a live platform-specific deployment
review, V3 approval, or authenticated state enablement because of this branch.

## Implemented local milestone

The private `ExperimentalSQLiteResearchBroker` implements the single-machine
control-plane emulator. It is deliberately not exported as a stable
`proofgraph_research` API. It provides durable `publish`, atomic `claim`,
conditional `heartbeat`, exact `complete`, coordinator `acknowledge`, result and
state inspection, counts, and integrity checks over SQLite, canonical broker
components, ordinary work inputs, and quarantined submissions. Journal-owned
terminal ordinary/derived references remain the journal replay's
responsibility.

Its persisted lifecycle is
`pending -> leased -> completed -> acknowledged`; an expired final delivery
becomes `dead_letter`. Configured work routes on the exact worker, checker, and
stable worker-environment identities. Each delivery increments its generation
and uses a random lease capability whose hash, rather than the capability
itself, is stored in SQLite. Completion requires a submitted, checked attempt
and a worker-declared environment claim bound to the requirement, consumer, and
lease generation. For configured work, telemetry must be explicitly unmeasured
with null counters. It writes and revalidates worker output payloads in
quarantine, but persists no post-replay acceptance material. Acknowledgement
retains the completion rather than deleting it. The broker cannot independently
prove that a journal terminal was appended, and its state carries no
mathematical authority.

The private version-4 `ExperimentalDistributedResearchCoordinator` is the
supported local composition for publication and import. Construction requires
a worker environment and a separate configured verification boundary. Import
first asks the broker to reconstruct the work, worker claim, completion,
attempt, inputs,
and quarantine bytes. It then reruns the bound checker from its own exact
component registry, requires byte-identical canonical check facts, and calls
the coordinator-owned journal acceptance seam. The current emulator does not
have an identity-bearing isolated verifier runner, so the configured boundary
is not execution evidence. Only after that call returns does it construct a
post-acceptance receipt and
atomically acknowledge with the journal terminal and receipt. A crash retry
repeats these independently idempotent operations in the same order.

SQLite transactions arbitrate concurrent broker objects and local processes;
the existing filesystem CAS supplies digest-verified input and quarantine
bytes. The broker never opens a journal, derives a delta, promotes an object, or
appends a terminal. It is a durable protocol emulator, not an HTTPS service or
a multi-host runtime.

## Deployment mapping

| Concern | Single-machine experiment | Intended production mapping |
| --- | --- | --- |
| campaign authority | one coordinator process | one operator-selected coordinator deployment |
| broker/control state | SQLite | PostgreSQL |
| ordinary and quarantine bytes | filesystem CAS | S3 or MinIO, with distinct ordinary and quarantine access paths |
| worker transport | direct local calls or local processes | worker-pull HTTPS API |
| service identity | local test identity | mTLS workload identity plus application authorization |
| concurrency | workers across independent campaigns | horizontally scaled pull workers across campaigns |

SQLite is the emulator, not the proposed multi-host database. Filesystem CAS is
the emulator, not a shared-filesystem dependency. The production control plane
should use PostgreSQL transactions for claim, lease, completion, and
idempotency state. Large inputs and outputs should travel through S3-compatible
object storage, while broker rows and HTTPS messages carry bounded canonical
records and digests rather than arbitrary payloads.

Workers should pull work. This avoids public inbound worker endpoints, lets
workers advertise a supported worker identity, and makes capacity and
backpressure explicit. Every pull, heartbeat, object grant, and completion must
be authenticated over HTTPS with mTLS. Authorization must independently check
the tenant or campaign scope and the exact worker and checker identities bound
by the work order. A valid service identity or lease is never evidence that a
mathematical result is valid.

## Authority and byte flow

The existing order/completion contract remains the semantic boundary:

1. The coordinator appends a `ResearchStepDecision`, then publishes the exact
   canonical `ResearchWorkOrder` and stripped persisted action together with a
   worker-environment requirement and configured verification boundary.
2. A worker claims an order only if it supports the bound worker and stable
   worker-environment identities. It resolves every input by digest from
   ordinary CAS and verifies the received bytes before execution.
3. Worker-produced output payload bytes enter the quarantine namespace. Upload
   success does not promote a blob and does not change the graph.
4. The authority-inert worker/checker path produces the bound checked attempt,
   completion, and explicitly unauthenticated lease-bound environment claim.
   Configured completions report no trusted counters; later acceptance charges
   the action's full reserved wall budget.
   The broker retains those canonical components for coordinator import; it
   does not interpret the result as a graph delta or create a receipt.
5. The experimental coordinator import path reconstructs the broker result and
   quarantine bytes, reruns the exact locally registered checker over ordinary
   inputs, and requires the same canonical result. The campaign runner then
   reconstructs the expected order from its durable decision, rechecks all
   identities and component bytes, invokes coordinator-owned derivation,
   promotes only explicitly accepted bytes, and appends the step terminal.
6. Only after coordinator acceptance returns does the coordinator construct
   the acceptance receipt and acknowledge the broker. The acknowledgement
   atomically persists the returned terminal and receipt.

Completion bytes therefore cross three gates: a worker-authored checked-attempt
claim, broker reconstruction/quarantine validation, and coordinator-side
checker replay plus derivation. Transport code, object storage, worker
declarations, and broker state remain non-authoritative.

## Delivery and lease semantics

The transport is at least once. It must never claim exactly-once execution or
exactly-once delivery.

The lifecycle is `pending -> leased -> completed -> acknowledged`, with
`dead_letter` as the terminal transport state after the configured delivery
budget is exhausted. Claim is an atomic conditional transition. Each
successful claim has a monotonically increasing generation and an unguessable
lease token.
Heartbeat, completion, and any lease release must match the exact work digest,
consumer, generation, and token. Expired or superseded leases cannot submit a
winning completion.

Lease expiry makes the same immutable order eligible for redelivery. It does
not create a new research action. A model-backed rerun can produce different
bytes, so competing attempts are not called byte-identical reproduction. The
first valid completion accepted under the active lease becomes the retained
broker result; an exact retry is idempotent and conflicting material fails
closed. Exhausted delivery attempts move the order to `dead_letter` for
diagnosis, not to a mathematical failure terminal.

Coordinator import and broker acknowledgement deliberately occur in that
order. If the coordinator crashes before journal acceptance, it retries the
retained completion. If it crashes after terminal append but before broker
acknowledgement, the existing idempotent completion-acceptance seam returns the
already committed terminal and the coordinator can then acknowledge the
broker. This is idempotent recovery around at-least-once delivery, not a
distributed transaction and not exactly once.

## Concurrency boundary

Initial throughput comes from running many campaigns concurrently. Each
campaign still has one causal frontier and at most one open decision. A worker
pool may therefore execute campaign A while another worker executes campaign
B, but it cannot execute multiple future actions from campaign A in parallel.

Within-campaign action waves would change the identity model: each current
action binds the mutable frontier established by its predecessor. Adding waves
requires a new versioned wave decision, immutable membership, deterministic
ordered commit, cancellation/replacement records, and replay rules. None of
that is part of this experiment.

## Coordinator availability boundary

There is one statically exclusive coordinator. The prototype has no true
coordinator lease, epoch, leader election, failover, or fencing. Operationally
starting two coordinators is unsupported; a broker lease cannot fence writes to
a separate SQLite journal.

Production coordinator failover must not be simulated with an expiring row in
the broker. It requires a versioned journal successor whose coordinator epoch
and compare-and-append transition are enforced in the same PostgreSQL
transaction. Until that exists, PostgreSQL and S3/MinIO improve worker
distribution and durability but do not make the coordinator highly available.

## Security and resource requirements

Before any untrusted or Internet-reachable deployment, the transport must add:

- mTLS service identity and authorization scoped to campaign, worker identity,
  checker identity, and permitted object operations;
- short-lived, least-privilege object grants, with separate ordinary-read and
  quarantine-write permissions and no worker promotion permission;
- digest and size verification after every upload and download;
- replay protection bound to the lease generation/token and canonical profile;
- bounded request and object sizes, admission control, rate limits, queue
  quotas, and tenant resource accounting;
- schema/profile negotiation that never reinterprets an existing digest; and
- audit logs and metrics for claim age, lease loss, redelivery, dead letters,
  CAS mismatch, identity mismatch, rejection, import, and acknowledgement.

Worker sandboxing remains necessary. Network authentication protects the
service boundary; it does not make worker code, model output, solver output, or
checker output trusted.

In particular, the current completion record proves exact structural binding;
it is not cryptographic evidence that the named checker process executed. The
coordinator must rerun the exact bound check over quarantined worker bytes
before coordinator derivation or promotion. Moving
that authoritative replay behind a genuinely remote boundary requires a new
two-stage protocol or independently verified execution attestation. It cannot
be smuggled into the current completion profile as an optional transport flag.

The version-4 experimental coordinator enforces the local form of this gate.
Construction requires an exact component registry, a worker environment, and a
separate configured verification boundary. Publication refuses work unless the
registered checker declares the same canonical identity as the action and the
configuration binds that checker. Import reconstructs the broker-owned inputs,
reruns the checker, and requires an exact canonical match to the worker-side
result before campaign acceptance. A mismatch leaves the work completed but
unacknowledged and the journal unchanged, so import can be retried after the
trusted checker is repaired.

This is checker replay, not proof that the declarative configuration describes
the running callable or host. An identity-bearing isolated verifier runner is
still absent. Source/toolchain closure must eventually be bound by that runner
and deployment configuration; the structural records do not prove either.

## Worker environment and configured verification boundary

The experimental environment contract adds authority-inert companion records
around the unchanged version-2 work/completion exchange:

- `WorkerExecutionEnvironmentIdentity` is a reusable routing identity over the
  worker runtime and policies;
- `WorkerExecutionEnvironmentRequirement` binds it to one order;
- `DeclaredWorkerEnvironmentClaim` is the worker's unauthenticated statement
  about one lease;
- `ConfiguredVerificationBoundary` pins the coordinator and intended checker
  runner identities together with the OS, runtime, toolchain, sandbox, checker
  set, and policies; it does not establish that they executed; and
- `CoordinatorAcceptanceReceipt` links the worker records, configured
  verification boundary, trusted replay result, and journal terminal after
  acceptance.

The private SQLite schema/interface version 4 persists the worker requirement
and configured verification boundary at publication. Configured and
no-environment orders use disjoint claim routes. Completion of configured work
requires the exact
lease-bound worker claim, a submission/check result, and
`unmeasured_external_import` telemetry with null counters. This makes campaign
acceptance charge the full action wall-time reservation instead of a
worker-authored duration. Completion stores no terminal or receipt. Configured
acknowledgement requires the original configuration plus the terminal and
receipt, and atomically stores the latter two. Exact retries remain idempotent; conflicts, partial
acceptance, stale/cross-consumer claims, and tampered canonical payloads fail
closed.

Execution or checker setup failures remain transport failures until retry,
lease expiry, or dead-letter handling. A submitted configured completion always
spends its full reserved wall budget; worker-authored measured counters are
rejected at broker ingress.

The no-environment mode remains only for direct local broker rehearsal. The
version-4 coordinator cannot use it, an environment-bound worker cannot claim
it, and it cannot carry a configured boundary, terminal, or acceptance
provenance.

These database checks establish record consistency, not image measurement,
remote execution, journal existence, or resistance to a coherent rewrite by a
database writer. The acceptance receipt is created by the supported
coordinator composition after replay and journal acceptance. Standalone
validation rejects terminal outcome/promotion/quarantine/wall-charge facts that
contradict the supplied attempt, but cannot prove adapter delta/frontier facts,
journal existence, or execution location. No signature, authenticated
principal binding, freshness challenge, measured boot, or attestation proves
its origin.

Schema version 4 intentionally has no migration from the private version-1,
version-2, or version-3 emulators. Drain and archive an old database with its
matching code, then create a fresh version-4 database. Never backfill
environment or acceptance provenance onto historical rows.

Linux x86-64 remains the historical locked verifier reference. Fresh Linux
qualification must also replace the locked executor's pre-sandbox module
launcher with an isolated absolute helper; this branch does not mutate approved
source bytes. The additive Linux V2 low-level executor implements that startup
boundary and bounded parent handling and remains non-authorizing by itself. A
separate production runtime, exact execution-evidence generations, authority
resolver, and V2 closure path now exist; they remain inert without the live
qualification evidence, exact `ReviewedVerifierDeploymentV4`, owner-issued
`VerifierApprovalV3`, and authenticated approval enablement/lifecycle chain in
[`EXECUTOR_V2_MIGRATION.md`](EXECUTOR_V2_MIGRATION.md). Native Darwin now has
two explicitly separate paths: the unchanged authority-ineligible research
shadow and the native Darwin V2 baseline candidate. The latter has its own
executor, qualification, review, runtime, archive, and reproduction identities
and can enter the common authority lifecycle only after external review, owner
approval, and authenticated enablement. It is not a high-assurance profile or
a worker attestation. “Appliance” is not a ProofGraph role or authority term;
use “Mac-hosted Linux verifier VM” for that separate deployment design.

## Rollout sequence

1. **Contract preservation.** Keep the existing canonical work/completion and
   coordinator-acceptance tests green.
2. **Local durable emulator.** Implement SQLite broker state and filesystem CAS
   on one machine, including restarts, concurrent claims, expiry, redelivery,
   conflicts, dead letters, and integrity revalidation. This is the current
   experimental milestone.
3. **Process split.** Run coordinator and workers as separate local processes
   with no shared journal access. Test crashes and restarts at every boundary.
4. **Verifier-environment evidence and review.** Keep Linux x86-64 V1 as the
   historical locked reference; review Linux V2 and native Darwin V2
   deployments independently against their retained platform-specific
   qualification evidence. Keep the older Darwin research executor in
   shadow/differential mode. Review the reproducible read-only Linux VM plus
   its Mac host/runner as a separate Mac deployment path; neither the VM nor
   the host becomes a new ProofGraph role.
5. **Private multi-host canary.** Replace the emulator with PostgreSQL,
   S3/MinIO, and authenticated pull HTTPS. Run disposable campaigns only.
6. **Operational hardening.** Add quotas, observability, backup/restore,
   rolling-version negotiation, and deliberate fault injection before longer
   campaigns.
7. **Separate future protocol work.** Design coordinator fencing/failover and
   within-campaign action waves as versioned successors, not incremental flags
   on this prototype.

Each phase must preserve exact local-versus-transported terminal/frontier
parity for deterministic fixtures. Passing a later phase does not broaden the
mathematical authority of workers or transport components.

## Crash and fault matrix

| Interruption or fault | Required outcome |
| --- | --- |
| coordinator dies before publish | durable open decision remains; republish is idempotent |
| coordinator dies after publish | pending order survives broker restart |
| worker dies after claim | lease expires; same immutable order is redelivered or becomes `dead_letter` at its delivery limit |
| heartbeat races expiry | one conditional update wins; stale token/generation cannot revive the lease |
| input is missing or corrupt | execution does not start; claim rolls back and the order stays pending; durable error-event recording is not implemented yet |
| worker dies while uploading | partial/unverified bytes are unusable; retry must verify complete content |
| process dies after quarantine write but before completion commit | unreferenced CAS bytes remain non-authoritative; the active lease can expire and redeliver |
| completion is retried | exact material is idempotent; conflicting material fails closed |
| stale worker completes after redelivery | stale lease is rejected even if its bytes would otherwise validate |
| coordinator dies before journal import | retained completion is imported again |
| coordinator dies after terminal append but before acknowledgement | idempotent acceptance finds the terminal, then acknowledgement finishes |
| broker dies at any state transition | transaction is wholly before or after; restart reconstructs the same state |
| quarantine object is missing or corrupt | the supported coordinator import path fails during broker reconstruction, before promotion or journal append |
| schema or implementation identity changes in flight | old completion fails closed under the new coordinator build |
| delivery budget is exhausted | order becomes `dead_letter`; no mathematical negative result is inferred |
| two coordinators are started | unsupported configuration; no failover or fencing claim is made |
| verifier host or local VM sleeps | stop import on wake, requalify and integrity-check, then let ordinary generation-fenced lease expiry recover work |
| wall clock jumps backward | future production broker must fail closed on regression; workers never extend authority by comparing local clocks |
| VM snapshot is restored or cloned | unsupported while state is open; without a coordinator epoch/fence it could resurrect state or create two coordinators |
| configured verification boundary differs | refuse publish/import; a successful sandbox probe cannot downgrade an identity mismatch |

The current emulator suite covers durable publish and live-lease reopen,
concurrent claims, deterministic routing order, heartbeat and expiry,
redelivery and stale generations, dead letters, input loss/corruption rollback,
missing quarantine bytes, completion conflict/retry, schema/profile tampering,
exact local-versus-broker terminal/frontier parity, and a real journal
accept/crash/replay/acknowledge cycle. Before the local process-split phase it
still needs an actual heartbeat/expiry race, corrupt-quarantine coverage, and
durable transport error events. The PostgreSQL/S3/HTTPS phases need the same
matrix plus connection loss, clock skew, credential expiry, database failover,
object-store inconsistency/error, and rolling-version tests.

## Explicit nonclaims

This experiment does not claim:

- a production distributed service or tested multi-machine deployment;
- exactly-once work, deterministic reruns of stochastic workers, or a global
  transaction spanning journal, broker, and object store;
- coordinator failover, fencing, leader election, or multi-writer safety;
- parallel actions within one campaign frontier;
- worker, checker, broker, transport, database, or object-store authority over
  ProofGraph claims;
- automatic trust from mTLS identity, a successful upload, or a completed
  lease;
- compatibility guarantees for the experimental persistence or wire schema;
- remote solver/toolchain interchangeability without a versioned,
  toolchain-bound component identity;
- a live reviewed, approved, and enabled native Darwin deployment, production
  equivalence from hosted CI, or immutable-VM qualification from Docker/Colima;
- proof that the named checker executed merely because a checked completion is
  canonically well formed; or
- suitability of this branch as a base for mainline or other agents.

The milestone is narrower: lock down a recoverable transport control plane
without moving the discovery and certification moat out of the coordinator and
its existing independent verification boundaries.
