# Experimental distributed research runtime

Status: experimental design and local-emulator milestone integrated into
`dev/distributed-poc-integrated` as of 2026-08-28.

This document defines the first distributed shape for ProofGraph. It extends
the canonical pre-transport seam in `DISTRIBUTED_READINESS.md`; it does not
replace the research journal, graph semantics, checker boundaries, or
quarantine/promotion rules.

This work originated on the isolated `dev/framework-performance` branch and is
now the starting substrate for the integrated distributed POC. Its distributed
interfaces may still change incompatibly, and none of the design below is a
production-readiness claim.

## Decision

Use a single authority-owning coordinator and a pull-based pool of
authority-inert workers. Make the local prototype durable with SQLite and the
existing filesystem content-addressed store. Map the same control and data
planes to PostgreSQL and S3-compatible storage for a future multi-host
deployment.

```text
                        control plane
  one coordinator  <->  durable broker  <->  worker/checker pool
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

## Implemented local milestone

The private `ExperimentalSQLiteResearchBroker` implements the single-machine
control-plane emulator. It is deliberately not exported as a stable
`proofgraph_research` API. It provides durable `publish`, atomic `claim`,
conditional `heartbeat`, exact `complete`, coordinator `acknowledge`, result and
state inspection, counts, and a full integrity check.

Its persisted lifecycle is
`pending -> leased -> completed -> acknowledged`; an expired final delivery
becomes `dead_letter`. Claims route on both the exact worker and checker
identity. Each delivery increments its generation and uses a random lease
capability whose hash, rather than the capability itself, is stored in SQLite.
Completion strictly reconstructs the canonical attempt, writes and revalidates
worker output payloads in quarantine, and retains replayable completion
components. Acknowledgement retains that material rather than deleting it.
Acknowledgement is transport bookkeeping reported by the coordinator; the
broker cannot independently prove that a journal terminal was appended, and
the acknowledgement itself carries no mathematical authority.

The private `ExperimentalDistributedResearchCoordinator` is the supported
local composition for publication and import. Its import path first asks the
broker to reconstruct and revalidate the work, completion, attempt, and
quarantine bytes; it then calls the existing coordinator-owned journal
acceptance seam and acknowledges only after that call returns. A retry after a
crash repeats those two independently idempotent operations in the same order.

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
   canonical `ResearchWorkOrder` and stripped persisted action.
2. A worker claims an order only if it supports the bound worker identity. It
   resolves every input by digest from ordinary CAS and verifies the received
   bytes before execution.
3. Worker-produced output payload bytes enter the quarantine namespace. Upload
   success does not promote a blob and does not change the graph.
4. The authority-inert checker produces the bound checked attempt and
   completion. The broker retains the canonical completion components for
   coordinator import; it does not interpret the result as a graph delta.
5. The experimental coordinator import path reconstructs the broker result and
   quarantine bytes. The campaign runner reconstructs the expected order from
   its durable decision, rechecks all identities and component bytes, invokes
   coordinator-owned derivation, promotes only explicitly accepted bytes, and
   appends the step terminal.
6. Only after coordinator acceptance returns does the coordinator composition
   acknowledge the broker completion.

Completion bytes therefore cross two gates: worker/checker validation and
coordinator reconstruction/derivation. Transport code, object storage, worker
attestation, and broker state remain non-authoritative.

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

## Rollout sequence

1. **Contract preservation.** Keep the existing canonical work/completion and
   coordinator-acceptance tests green.
2. **Local durable emulator.** Implement SQLite broker state and filesystem CAS
   on one machine, including restarts, concurrent claims, expiry, redelivery,
   conflicts, dead letters, and integrity revalidation. This is the current
   experimental milestone.
3. **Process split.** Run coordinator and workers as separate local processes
   with no shared journal access. Test crashes and restarts at every boundary.
4. **Private multi-host canary.** Replace the emulator with PostgreSQL,
   S3/MinIO, and authenticated pull HTTPS. Run disposable campaigns only.
5. **Operational hardening.** Add quotas, observability, backup/restore,
   rolling-version negotiation, and deliberate fault injection before longer
   campaigns.
6. **Separate future protocol work.** Design coordinator fencing/failover and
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
  toolchain-bound component identity; or
- suitability of this branch as a base for mainline or other agents.

The milestone is narrower: lock down a recoverable transport control plane
without moving the discovery and certification moat out of the coordinator and
its existing independent verification boundaries.
