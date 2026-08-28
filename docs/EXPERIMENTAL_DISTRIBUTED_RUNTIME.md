# Experimental distributed research runtime

Status: the first single-host, process-split distributed POC is implemented on
`dev/distributed-poc-integrated` as of 2026-08-28. Its interfaces and SQLite
state remain experimental and private; this is not a multi-host or production
readiness claim.

This document defines the first distributed shape for ProofGraph. It extends
the canonical pre-transport seam in `DISTRIBUTED_READINESS.md`; it does not
replace the research journal, graph semantics, checker boundaries, or
quarantine/promotion rules.

This work originated on the isolated `dev/framework-performance` branch and is
now the starting substrate for the integrated distributed POC. Its distributed
interfaces may still change incompatibly, and none of the design below is a
production-readiness claim.

## Decision

Use a single authority-owning, process-fenced coordinator and a pull-based pool
of authority-inert workers. The implemented POC keeps the coordinator journal,
broker, and ordinary/quarantine stores on one Linux host; workers cross an
authenticated HTTP boundary and use independent local caches and completion
spools. SQLite and the filesystem CAS are deliberate single-host choices. A
future multi-host experiment may map the same control and data planes to a
network database and object store without changing mathematical authority.

```text
                          loopback HTTP
  fenced coordinator  <->  durable broker  <->  worker processes
         |                      |                     |
         |                      +---- lease only -----+
         |                                            |
         +--- coordinator filesystem CAS     cache + durable spool
         |
  single-writer research journal
  coordinator derivation, promotion, and terminal append
```

Only the coordinator owns campaign state. A broker decides who may attempt an
immutable order for a bounded time, but a lease has no mathematical authority.
A worker never receives a `ResearchJournal`, never derives a graph delta, and
never appends or promotes campaign state.

## Implemented single-host milestone

The private `ExperimentalSQLiteResearchBroker` implements the durable work
state. It is deliberately not exported as a stable `proofgraph_research` API.
It provides durable `publish`, atomic `claim`, conditional `heartbeat`, exact
`complete`, coordinator `acknowledge`, result and state inspection, counts, and
a full integrity check.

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

The private `ExperimentalDistributedResearchCoordinator` composes publication
and import. `FencedDistributedResearchCoordinator` wraps both operations in a
`CoordinatorFence`: an exclusive POSIX process lock, acquiring-PID check,
opaque lifetime capability, and durable monotonically advancing SQLite epoch.
Restart reconciliation reconstructs the one durable open decision and
idempotently republishes it. Completion import first asks the broker to
reconstruct and revalidate the work, completion, attempt, and quarantine bytes;
it then calls the existing coordinator-owned journal acceptance seam and
acknowledges only after that call returns. A retry after a crash repeats those
two independently idempotent operations in the same order. The fence rejects a
second live coordinator and stale lifetime/worker credentials, but it does not
elect or automatically start a successor.

`WorkBundle` and `CompletionBundle` implement the canonical network aggregates.
The work bundle carries the exact work order, stripped action, and a sorted
digest/size input manifest; input bytes transfer separately and are rehashed.
The completion bundle carries every submission, telemetry, checker, and
completion component needed to reconstruct the checked attempt. Both profiles
are authority-inert, enforce byte and structural caps before strict canonical
JSON parsing, reject duplicate or extra fields, and cross-check all nested
identities against the originating work.

`FencedBrokerService`, `DistributedHTTPClient`, and the small HTTP server expose
claim, input fetch, heartbeat, and completion. Every work operation requires a
bearer-authenticated managed principal whose server-side configuration records
a bootstrap-manifest digest and allowlists the advertised worker/checker
identity pair. The bearer proves possession of the configured token; the POC
does not remotely attest that the process actually booted the recorded
manifest. Plain HTTP is accepted only on loopback. A caller may inject an
`SSLContext`, and the server refuses a non-loopback bind without TLS;
client-certificate identity and mTLS authorization are not implemented.

`DistributedWorkerAgent` has no journal, coordinator store path, broker handle,
or adapter. It claims a supported route, rehashes every cache hit and download,
runs the pinned attempt executor/checker, fsyncs the exact completion bundle to
its own spool, heartbeats while executing, and retries transient completion
submission. The current spool deliberately stores completion bytes only. It
does not persist the lease credential or scan/resubmit old entries on process
restart, so a crash after spooling but before receipt still relies on lease
expiry and a fresh execution. Spool names include the lease generation, so a
stochastic redelivery retains both attempts without conflict, but the original
completion still cannot be resubmitted automatically. Restart-safe
credential/outbox handling is a known gap before expensive work.

The no-model process smoke keeps the coordinator/service in its parent process
and starts three independently spawned worker processes, each with a distinct
cache and spool. The workers claim three separate campaigns concurrently,
durably stage their completions, and the fenced coordinator imports all three.
Every imported terminal and frontier is compared with a local acceptance path
before the broker rows become `acknowledged`. This is real same-host process
isolation and transport, not a claim about three VMs or three failure domains.

A domain integration regression also advances the Exact-Spider adapter to a
real Lean-preparation action, executes that action with the adapter's synthetic
test executor behind the authenticated HTTP worker boundary and an independent
CAS, imports the returned source archive, and proves that the next exact Lean
action resolves those transported bytes. This closes the domain payload and
causal-handoff seam without claiming that a live Codex/Lean campaign has yet
run through the process launcher.

The read-only fleet projection and web UI expose exact campaign-filtered counts,
bounded deterministic delivery rows, observed consumer labels, retries,
expired-but-not-yet-transitioned leases, and dead letters. The observer opens
SQLite in `mode=ro`, never performs lease expiry, reports persisted status
separately from `lease_expired`/`expiry_transition_due`, and omits credentials,
hashes, payloads, paths, and diagnostics. The journal snapshot and broker view
come from separate stores and are explicitly reported as non-atomic and
authority-inert.

SQLite transactions arbitrate broker state across threads and processes; the
coordinator filesystem CAS supplies digest-verified ordinary and quarantine
bytes. The broker never opens a journal, derives a delta, promotes an object, or
appends a terminal. The implemented service is a single-host POC, not a
multi-host runtime.

The integration merge `f72d6db` reconciled the green research line with the
reviewed `dev/framework-performance` line without deleting either source
branch. It retains the measured research/observer/Ramsey/cubic hot-path work
and the Linux/Darwin peak-memory conversion fix. The separate compatibility and
calibration branches remain preserved rather than being merged wholesale; the
current distributed runtime itself is intentionally Linux/POSIX scoped.

## Deployment mapping

| Concern | Implemented single-host POC | Later multi-host mapping |
| --- | --- | --- |
| campaign authority | one POSIX-locked coordinator with durable epoch | one operator-selected, fenced coordinator deployment |
| broker/control state | SQLite | PostgreSQL |
| ordinary and quarantine bytes | coordinator filesystem CAS; per-worker filesystem cache/spool | S3 or MinIO, with distinct ordinary and quarantine access paths |
| worker transport | bearer-authenticated loopback HTTP; injectable TLS context | authenticated HTTPS worker-pull API |
| service identity | managed principal plus allowlisted bootstrap and worker/checker routes | mTLS workload identity plus application authorization |
| concurrency | three spawned workers across three independent fixture campaigns | horizontally scaled pull workers across campaigns |
| operations view | campaign-filtered read-only SQLite fleet projection in the existing UI | authenticated metrics/event projection |

SQLite is the single-host control database, not a proposed shared multi-host
database. The filesystem CAS is coordinator-local; workers obtain inputs over
the service and do not share its path. A later multi-host control plane will
need a network-transactional broker and shared object service. Large inputs and
outputs should then travel through digest-addressed object storage while broker
rows and HTTPS messages retain bounded canonical records and references.

Workers already pull work. This avoids inbound worker endpoints, lets workers
advertise a supported identity pair, and makes an empty queue explicit. The POC
authenticates every work operation with a bearer principal and independently
checks its allowlisted worker/checker route. Before a multi-host run, transport
must use authenticated TLS with deliberate certificate and principal handling;
the present injectable TLS context is transport encryption support, not an
mTLS identity implementation. A valid service identity or lease is never
evidence that a mathematical result is valid.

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

There is one statically exclusive coordinator. The implemented
`CoordinatorFence` takes a process-lifetime POSIX lock, advances a durable
epoch on each acquisition, verifies its acquiring PID and opaque lifetime
capability, and guards supported publication, broker service, completion
acceptance, and journal import operations. A second process cannot acquire the
same coordinator directory while the owner is live; a successor gets the next
epoch after release, and credentials from an earlier epoch fail closed.

This is stale-process fencing, not high availability. There is no leader
election, health-based takeover, automatic failover, replicated journal, or
multi-writer transition. Code that bypasses the supported fenced composition
is outside the POC contract. A future failover protocol cannot be simulated by
adding an expiring broker row: it needs a versioned journal successor whose
coordinator epoch and compare-and-append transition share one durable
arbitration boundary.

## Security and resource boundary

The POC already enforces strict canonical request profiles, exact content
lengths, bounded control/completion bodies, bearer authentication, route
authorization, lease generation/token checks, coordinator epoch checks, and
TLS for any non-loopback bind. Errors return bounded reason codes without
reflecting internal exceptions. These controls are sufficient for managed
same-host logical workers; they are not a public-service security claim.

Before any untrusted or Internet-reachable deployment, the transport must add:

- mTLS service identity and authorization scoped to campaign, worker identity,
  checker identity, and permitted object operations (the current generic TLS
  context and bearer allowlist do not provide this);
- short-lived, least-privilege object grants, with separate ordinary-read and
  quarantine-write permissions and no worker promotion permission;
- admission control, rate limits, queue quotas, and tenant resource accounting
  beyond the current message and object byte caps;
- schema/profile negotiation that never reinterprets an existing digest; and
- audit logs and metrics for claim age, lease loss, redelivery, dead letters,
  CAS mismatch, identity mismatch, rejection, import, and acknowledgement.

Worker sandboxing remains necessary. Network authentication protects the
service boundary; it does not make worker code, model output, solver output, or
checker output trusted.

## Rollout sequence

1. **Contract preservation -- complete.** Canonical work/completion and
   coordinator acceptance remain the authority boundary.
2. **Local durable broker -- complete.** SQLite and filesystem CAS cover
   restart, concurrent claims, expiry, redelivery, conflicts, dead letters,
   reconstruction, and integrity revalidation.
3. **Fenced single-host process split -- complete for a no-model fixture.** The
   coordinator lifetime is fenced; canonical bundles cross authenticated
   loopback HTTP; three spawned workers use independent caches/spools; imports
   reproduce local terminal/frontier results; the UI projects fleet state.
4. **Research campaign rehearsal -- next.** Wire the pinned exact-spider
   executor into this topology and run a bounded inexpensive campaign on this
   host. The generic coordinator/worker launch harness is still test-level, so
   this step also needs a small explicit launcher/configuration surface.
5. **Private multi-host canary -- later.** Add a shared transactional broker,
   shared digest-addressed object service, and fully configured authenticated
   TLS. Run disposable campaigns before longer research.
6. **Separate protocol work -- later.** Design automatic coordinator failover,
   multi-writer semantics (if ever needed), and within-campaign action waves as
   versioned successors rather than flags on this prototype.

Each phase must preserve exact local-versus-transported terminal/frontier
parity for deterministic fixtures. Passing a later phase does not broaden the
mathematical authority of workers or transport components.

## Local verification and UI attachment

The complete distributed POC gate, including the three-worker process smoke,
Exact-Spider source handoff, broker/fence/wire adversarial tests, and fleet UI,
runs without a model or external service:

```bash
make check-distributed-poc
```

For a persisted campaign, the existing read-only UI accepts the broker SQLite
database through `--distributed-state`:

```bash
PYTHONPATH=src python3 -m proofgraph_research.web_ui \
  --ledger CAMPAIGN_LEDGER.sqlite3 \
  --store CAMPAIGN_STORE \
  --campaign "$PROOFGRAPH_CAMPAIGN_DIGEST" \
  --distributed-state BROKER.sqlite3
```

The UI opens the broker in SQLite `mode=ro`; attaching it cannot claim, expire,
retry, import, or acknowledge work. The test harness is currently the runnable
distributed entry point. There is not yet a general-purpose service/worker CLI
or deployment manifest, and this document does not invent one.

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
| worker dies after fsynced spool but before completion receipt | completion bytes survive locally, but the current spool lacks the lease credential/restart replay loop; lease expiry redelivers the order into a new generation, retaining both attempt spools if bytes differ |
| completion is retried | exact material is idempotent; conflicting material fails closed |
| stale worker completes after redelivery | stale lease is rejected even if its bytes would otherwise validate |
| coordinator dies before journal import | retained completion is imported again |
| coordinator dies after terminal append but before acknowledgement | idempotent acceptance finds the terminal, then acknowledgement finishes |
| broker dies at any state transition | transaction is wholly before or after; restart reconstructs the same state |
| quarantine object is missing or corrupt | the supported coordinator import path fails during broker reconstruction, before promotion or journal append |
| schema or implementation identity changes in flight | old completion fails closed under the new coordinator build |
| delivery budget is exhausted | order becomes `dead_letter`; no mathematical negative result is inferred |
| two coordinators are started | the second lock acquisition fails; after release a successor advances the epoch and earlier credentials are stale; no automatic failover is claimed |

The current suite covers durable publish and live-lease reopen, concurrent
claims, deterministic routing order, heartbeat and expiry, redelivery and
stale remote generations, dead letters, input loss/corruption rollback,
missing quarantine bytes, completion conflict/retry, schema/profile tampering,
exclusive locking and epoch advance across spawned processes, strict/capped
wire decoding, authentication and route rejection, independent worker
cache/spool behavior, exact local-versus-broker terminal/frontier parity, a
real journal accept/crash/replay/acknowledge cycle, the three-worker-process
smoke, and non-mutating fleet observation. It still needs a deliberately raced
heartbeat/expiry test, a restart replay protocol for spooled credentials and
completion bytes, durable transport error events, and crash injection in the
actual HTTP/process harness at every matrix boundary. Multi-host storage and
transport later need connection loss, clock skew, credential expiry, database
failover, object-store error/consistency, certificate, and rolling-version
tests.

## Explicit nonclaims

This experiment does not claim:

- a production distributed service or tested multi-machine deployment;
- exactly-once work, deterministic reruns of stochastic workers, or a global
  transaction spanning journal, broker, and object store;
- coordinator failover, leader election, high availability, replicated state,
  or multi-writer safety (single-host stale-process fencing is implemented);
- more than one open decision or parallel future actions within one campaign
  frontier;
- worker, checker, broker, transport, database, or object-store authority over
  ProofGraph claims;
- automatic trust from bearer/TLS identity, a successful upload, or a
  completed lease;
- compatibility guarantees for the experimental persistence or wire schema;
- restart resubmission of a spooled completion after its in-memory lease
  credential is lost;
- remote solver/toolchain interchangeability without a versioned,
  toolchain-bound component identity.

The milestone is narrower: lock down a recoverable transport control plane
without moving the discovery and certification moat out of the coordinator and
its existing independent verification boundaries.
