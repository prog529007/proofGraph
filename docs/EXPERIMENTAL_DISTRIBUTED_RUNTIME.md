# Experimental distributed research runtime

Status: experimental design and local-emulator milestone as of 2026-08-23.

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

The experimental Mac host contract keeps that coordinator authority inside a
qualified Linux x86-64 appliance. Native macOS may supervise and observe it,
but it may not open the journal or act as a verifier. See
[`MAC_PRODUCTION_VERIFIER.md`](MAC_PRODUCTION_VERIFIER.md). The current branch
defines role and identity scaffolding only; no qualified appliance or remote
management service exists yet.

## Implemented local milestone

The private `ExperimentalSQLiteResearchBroker` implements the single-machine
control-plane emulator. It is deliberately not exported as a stable
`proofgraph_research` API. It provides durable `publish`, atomic `claim`,
conditional `heartbeat`, exact `complete`, coordinator `acknowledge`, result and
state inspection, counts, and a full integrity check.

Its persisted lifecycle is
`pending -> leased -> completed -> acknowledged`; an expired final delivery
becomes `dead_letter`. Legacy claims route on the exact worker and checker
identity; appliance-bound claims additionally require the exact appliance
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
broker to reconstruct and revalidate the work, appliance companions,
completion, attempt, and quarantine bytes. It then reruns the bound checker
from its own exact component registry over broker-reconstructed ordinary inputs
and requires byte-identical canonical check facts before calling the existing
coordinator-owned journal acceptance seam. It acknowledges only after that
call returns. A retry after a crash repeats those independently idempotent
operations in the same order.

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
   quarantine bytes, reruns the exact locally registered checker over ordinary
   inputs, and requires the same canonical result. The campaign runner then
   reconstructs the expected order from its durable decision, rechecks all
   identities and component bytes, invokes coordinator-owned derivation,
   promotes only explicitly accepted bytes, and appends the step terminal.
6. Only after coordinator acceptance returns does the coordinator composition
   acknowledge the broker completion.

Completion bytes therefore cross three gates: worker-side checker validation,
broker reconstruction/quarantine validation, and coordinator-side checker
replay plus derivation. Transport code, object storage, worker attestation, and
broker state remain non-authoritative.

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
it is not cryptographic evidence that the named checker process executed. For
the initial Mac-supervised topology, a checker inside the qualified Linux
appliance must rerun the exact bound check over quarantined worker bytes before
coordinator derivation or promotion. Splitting that checker outside the
appliance requires a new two-stage protocol or independently verified execution
attestation. It cannot be smuggled into the current completion profile as an
optional transport flag.

The version-2 experimental coordinator now enforces the local form of this
gate. Construction requires an exact component registry and appliance identity;
publication refuses work unless the registered checker object declares the
same canonical identity as the action; and import reconstructs the broker-owned
inputs, reruns that checker, and requires an exact canonical match to the
worker-side result before calling campaign acceptance. A mismatch leaves the
work completed but unacknowledged and leaves the journal unchanged, so the
trusted checker can be repaired and import retried. This is checker replay, not
proof that the declared identity names the callable's actual source closure or
that the supplied appliance observation came from a measured machine.

## Mac controller and verifier-appliance boundary

The experimental appliance contract adds authority-inert identity, work
binding, observation, and run-receipt records around the existing version-2
work/completion exchange. It deliberately does not add fields to or reinterpret
those existing canonical records. Appliance/component upgrades therefore obey
the existing drain rule: an open decision remains bound to the implementation
that created it.

The experimental SQLite broker's schema version 2 can optionally publish an
order with one exact appliance identity. Publication derives and persists the
companion work binding. Appliance-bound and legacy orders occupy disjoint claim
routes: an appliance consumer must name the exact appliance digest, while a
legacy consumer cannot claim appliance-bound work. Completion of bound work
requires the matching observation, deterministically constructs the run
receipt, and persists all four canonical appliance components. Exact retries
remain idempotent, conflicts fail, and result/integrity reads reconstruct and
cross-check every indexed digest, lease consumer, and lease generation. The
legacy no-appliance path remains available only as the existing local
rehearsal; it is not silently upgraded.

Appliance-bound execution/checker failures cannot be completed as research
failures. They remain live transport failures until lease expiry/redelivery or
dead-letter handling, so an authority-inert claimant cannot consume the
campaign's failure or wall-time budget merely by asserting a failed attempt.

These database checks prove record consistency, not image measurement, remote
execution, or resistance to a coherent rewrite by a database writer. The
caller currently supplies the consumer label, appliance identity, and
capability-report digest; no authenticated principal binding, collector,
signature, freshness challenge, attestation, or allowlist proves their origin.
The current broker-created run receipt is only a structural completion link and
is created before coordinator checker replay. A production successor needs a
separate coordinator-owned post-replay acceptance record.

Schema version 2 intentionally has no migration from the private version-1
emulator. Drain and archive a version-1 database with its matching old code,
then create a fresh version-2 database. Never backfill appliance provenance
onto historical rows.

The appliance identity binds the immutable Linux x86-64 execution environment,
including image and kernel material, sandbox/runtime/toolchain manifests,
executor authority, checker identities, and resource/network policies. A
runtime observation says what a particular boot actually supplied. A run
receipt cross-links those facts to one exact work/completion pair without
granting authority. Volatile Mac, hypervisor, boot, timing, and resource facts
remain run provenance rather than changing mathematical output identity.

An Intel Mac can eventually supervise the pinned x86-64 appliance through a
full hardware-virtualized VM. Apple Silicon initially supervises a remote
native x86-64 appliance; local x86 emulation is shadow-only until unchanged
budgets and all differential/adversarial gates pass. Docker, Colima, and a
pinned `linux/amd64` container are useful development tools but share a host or
VM kernel and cannot issue appliance qualification.

The native Mac controller has no direct journal, promotion, checker, or
verifier role. It receives read-only observations through a future narrow
management interface. The appliance receives no shared checkout or host-home
mount. Its immutable root image, persistent journal/CAS state, and disposable
attempt scratch are separate storage concerns.

## Rollout sequence

1. **Contract preservation.** Keep the existing canonical work/completion and
   coordinator-acceptance tests green.
2. **Local durable emulator.** Implement SQLite broker state and filesystem CAS
   on one machine, including restarts, concurrent claims, expiry, redelivery,
   conflicts, dead letters, and integrity revalidation. This is the current
   experimental milestone.
3. **Process split.** Run coordinator and workers as separate local processes
   with no shared journal access. Test crashes and restarts at every boundary.
4. **Verifier-appliance rehearsal.** Build a reproducible, read-only x86-64
   Linux VM image, bind its complete identity, and qualify it from a fresh boot
   without shared host paths. Run only shadow/disposable work.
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
| Mac or local VM sleeps | stop import on wake, requalify and integrity-check, then let ordinary generation-fenced lease expiry recover work |
| wall clock jumps backward | future production broker must fail closed on regression; workers never extend authority by comparing local clocks |
| VM snapshot is restored or cloned | unsupported while state is open; without a coordinator epoch/fence it could resurrect state or create two coordinators |
| appliance identity or boot observation differs | refuse work/import; a successful boot or sandbox probe cannot downgrade an identity mismatch |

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
- native macOS verifier authority, production equivalence from hosted macOS CI,
  or appliance qualification from Docker/Colima;
- proof that the named checker executed merely because a checked completion is
  canonically well formed; or
- suitability of this branch as a base for mainline or other agents.

The milestone is narrower: lock down a recoverable transport control plane
without moving the discovery and certification moat out of the coordinator and
its existing independent verification boundaries.
