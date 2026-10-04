# Experimental distributed research runtime

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

The follow-on multi-host research and first implementation checkpoint are
tracked in [`NETWORKED_ADAPTIVE_RUNTIME.md`](../../reference/NETWORKED_ADAPTIVE_RUNTIME.md).
That checkpoint preserves the boundaries in this document and does not turn
the single-host POC into a production or high-availability claim.

Status: the first single-host, process-split distributed POC, its pinned
Exact-Spider campaign launcher, restart-safe worker completion outbox, and
focused crash-boundary regressions were implemented by 2026-08-28. The
2026-08-29 checkpoint additionally implements a canonical static private
topology, real mTLS workload identity, replaceable backend seams, distributed
activity, a fenced dynamic control protocol, typed UI steering, and
child-campaign portfolio joins. See
[`DISTRIBUTED_CONTROL_PLANE.md`](DISTRIBUTED_CONTROL_PLANE.md) for that current
surface and its exact nonclaims. The earlier launcher has been exercised by two
retained live model-backed Exact-Spider runs; their results are in
[`SPIDER_EXACT41_DISTRIBUTED_POC.md`](../experiments/SPIDER_EXACT41_DISTRIBUTED_POC.md).
The 2026-08-30 theorem-launch integration adds durable SQLite control,
multi-campaign scheduling, portfolio selection, a pinned eight-vCPU process
foundation, a live model/auth/network gate, target onboarding, and a bounded
archive/reopen surface. These are implementation surfaces, not new run
authority. A focused working-tree checkpoint has exercised durable recovery,
launcher restart, process portfolio, browser, live model/source, and archive
regression paths, but no theorem-scale target campaign is claimed. Their
go/no-go checklist is
[`THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md`](../experiments/THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).
This remains a locally integration-tested POC, not a physical multi-host or
production-readiness claim.

This document defines the first distributed shape for ProofGraph. It extends
the canonical pre-transport seam in `DISTRIBUTED_READINESS.md`; it does not
replace the research journal, graph semantics, checker boundaries, or
quarantine/promotion rules.

This work originated on the isolated `dev/framework-performance` branch and is
now the starting substrate for the integrated distributed POC. Its distributed
interfaces may still change incompatibly, and none of the design below is a
production-readiness claim.

The later production-verifier V2 stack composes beside this runtime rather than
through it. The research broker retains mainline's schema and backend-neutral
coordinator contract; it does not persist verifier deployment reviews,
approvals, or authority state. Linux V2, native Darwin V2, and Mac-hosted Linux
VM selection use the separate qualification and authority pipeline described
in [`CROSS_PLATFORM_VERIFICATION.md`](../../verification/CROSS_PLATFORM_VERIFICATION.md). This
separation prevents an authority-inert research worker identity or completion
from being treated as an approved verifier deployment.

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

For a long-running single-VM composition,
`ExperimentalDistributedControlPlane` persists membership, worker credential
digests, campaign policy, accepted audits, idempotency receipts, and its global
revision in the exact same SQLite database. `FencedBrokerService` rejects a
durable control plane wired to another path. Controlled claim admission reads
the lifecycle and priority rows and mutates the broker lease under one
transaction, so a committed pause/drain wins over a later claim while an
already committed lease may finish. Reopen requires the exact frozen operator,
static-worker, coordinator, and campaign configuration plus independent broker
and control integrity checks. The state remains operational and
authority-inert.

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
claim, input fetch, heartbeat, activity, completion, and worker lifecycle
routes. Every work operation requires a bearer-authenticated managed principal
whose server-side configuration records a bootstrap-manifest digest and
allowlists the advertised worker/checker identity pair. The bearer proves
possession of the configured token; the POC does not remotely attest that the
process actually booted the recorded manifest. Plain HTTP remains loopback-only.
The private static path now requires CA-verified mutual TLS, pins the server
leaf at the client and each worker leaf at the coordinator, and additionally
binds bearer, bootstrap, enrollment, route, coordinator, backend, and campaign
identities to a secret-free canonical topology.

`DistributedWorkerAgent` has no journal, coordinator store path, broker handle,
or adapter. It claims a supported route, rehashes every cache hit and download,
runs the pinned attempt executor/checker, heartbeats while executing, and
atomically writes and fsyncs a canonical credential-bound completion outbox
record before network submission. The record binds the coordinator origin,
exact lease credential and grant material, exact work bundle, and exact
completion bundle. On every worker-loop entry the agent scans a bounded
`pending` namespace before claiming new work, reconstructs and cross-validates
the canonical material, and resubmits the exact retained completion without
rerunning the executor. An identical completion already durable at the broker
returns the same idempotent receipt. Successful records move byte-for-byte to
`acknowledged/durably_completed`; stale generations or epochs, authorization
rejection after launcher credential rotation, origin/consumer/capability
mismatch, malformed records, and conflicting material move to explicit
retained quarantine reasons. Owner-only spool directories and files protect
the lease material. Generation-specific names allow a later stochastic
redelivery to retain different completion bytes without overwriting or
conflicting with the stale generation.

The no-model process smoke keeps the coordinator/service in its parent process
and starts three independently spawned worker processes, each with a distinct
cache and spool. The workers claim three separate campaigns concurrently,
durably stage their completions, and the fenced coordinator imports all three.
Every imported terminal and frontier is compared with a local acceptance path
before the broker rows become `acknowledged`. This is real same-host process
isolation and transport, not a claim about three VMs or three failure domains.

The pinned Exact-Spider launcher applies the same split to one real campaign
shape. The invoking process exclusively owns the fence, journal, coordinator
CAS, broker, HTTP service, scheduling, import, and acknowledgement. It uses
Python's `spawn` context (never inherited fork state) for a fixed fleet of
worker processes with independent caches, completion outboxes, and runtime
activity paths. A durable, exact-match topology manifest binds those paths,
budgets, polling/lease settings, coordinator endpoint, bootstrap digest, and
worker count before execution. Each worker reconstructs the result-free
executor bootstrap and advertises the same 11-route Exact-Spider inventory:
the frozen static routes, live exploration, skeptic, and deterministic Lean.
The launcher reconciles an already-open decision and any completed broker
result before advancing, so a new invocation can resume coordinator-side
durable state without rewriting journal history.

The theorem-run foundation generalizes the operator-owned machine composition
without becoming a deployment platform. `PinnedSingleVMLaunchRequest` and
`provision_pinned_single_vm_launch` freeze a secret-free topology/manifest,
owner-only generated mTLS and bearer material, all routes and campaigns, fixed
ports 8443/8787, paths below `/root/proofgraph-runs`, internet-enabled model
policy, and an exact eight-CPU role plan: four one-CPU workers, two coordinator
CPUs, one UI CPU, and one host reserve. Preflight rejects another visible CPU
set, less than 16 GiB available memory, less than 40 GiB free run storage,
missing binaries/auth, occupied ports, path overlap, route gaps, or a reused run
root.

`PinnedSingleVMProcessSupervisor` accepts only six exact secret-free argv
vectors supplied by the target package. It starts the coordinator before four
workers and the portfolio UI, applies CPU affinity before `exec`, requires both
listeners, records owner-only per-generation command/lifecycle/log evidence,
and stops whole process groups in a fixed order with bounded terminate/kill
fallback. It supplies no target adapter, secret injection, daemonization, or
automatic restart policy; those boundaries keep the launcher direct and
auditable enough for this POC.

Immediately before worker admission, the operator-invoked live readiness
canary spends two concurrent Codex turns using the internet-enabled production
boundary. Both must complete with measurable overlap, and one must record a
hosted web-search event plus a public HTTPS source. Its create-once canonical
report is authority-inert launch evidence, not a mathematical node. The Total
Coloring onboarding lane similarly supplies exact target certificates, two
independent semantic replayers, deterministic SAT proposals, and a downstream
digest-consuming handoff. Its candidate/check/handoff domain adapter is
present, but the target remains a pilot until its full distributed driver and
formal checker-soundness gates are complete.

Real experiment configuration must choose and retain a fixed nonzero loopback
port before the topology is prepared. Port `0` is reserved for collision-free
tests, where the operating system chooses an ephemeral endpoint. An ephemeral
endpoint is intentionally unsuitable for restart identity: worker outboxes
bind the exact coordinator origin, and the durable topology refuses a changed
port. The launcher creates fresh bearer tokens per invocation; after a full
coordinator restart the fence epoch has advanced, so pending records authorized
only by the old invocation are retained as stale/authorization quarantine and
the worker proceeds to a fresh claim.

A domain integration regression also advances the Exact-Spider adapter to a
real Lean-preparation action, executes that action with the adapter's synthetic
test executor behind the authenticated HTTP worker boundary and an independent
CAS, imports the returned source archive, and proves that the next exact Lean
action resolves those transported bytes. This closes the domain payload and
causal-handoff seam without claiming that a live Codex/Lean campaign has yet
run through the process launcher.

The read-only fleet projection and web UI expose exact campaign-filtered counts,
bounded deterministic delivery rows, observed consumer labels, retries,
expired-but-not-yet-transitioned leases, and dead letters. An independent
activity observer adds authenticated worker phase/tool/network progress and a
collaboration map. A bounded campaign selector and `/api/v1/portfolio` summary
let one UI follow independently journaled child, lemma, control, and parent
campaigns. The observers open their SQLite sources in `mode=ro`, never perform
lifecycle changes, and omit credentials, hashes, payloads, paths, and
diagnostics. An explicitly co-located control plane adds scoped pause/resume,
priority, and drain commands plus membership/audit state; the standalone UI CLI
remains read-only. Journal, broker, activity, portfolio, and control views are
explicitly non-atomic and authority-inert.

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
| broker/control state | one SQLite lease/control database with restart-durable membership, policy, audits, receipts, and atomic controlled claims | shared transactional broker/control store, likely PostgreSQL |
| ordinary and quarantine bytes | coordinator filesystem CAS; per-worker filesystem cache/spool | S3 or MinIO, with distinct ordinary and quarantine access paths |
| worker transport | pinned loopback path plus canonical static HTTPS/mTLS worker-pull composition | deploy the same private API across physical hosts |
| service identity | CA-verified and leaf-pinned mTLS, unique bearer, enrollment/bootstrap, and route authorization | managed issuance, rotation, revocation, and remote attestation if required |
| concurrency | pinned four-worker spawn fleet; fair advancement across independently journaled campaigns; failover/claim competition within one campaign | horizontally scaled pull workers across campaigns or a separately versioned action-wave protocol |
| operations view | portfolio selector plus fleet/activity projections and optional authenticated fenced control panel | durable authenticated metrics/event/control projection across hosts |

SQLite is the single-host broker/control arbitration database, not a proposed
shared multi-host database. The filesystem CAS is coordinator-local; workers
obtain inputs over the service and do not share its path. A later multi-host
control plane will need a network-transactional broker and shared object
service. Large inputs and outputs should then travel through digest-addressed
object storage while broker rows and HTTPS messages retain bounded canonical
records and references.

Workers already pull work. This avoids inbound worker endpoints, lets workers
advertise a supported identity pair, and makes an empty queue explicit. The POC
authenticates every private-static work operation with mTLS, an exact worker
leaf pin, a unique bearer principal, and its allowlisted worker/checker route.
The physical multi-host canary still needs operator-installed certificates and
secrets plus concrete shared backends. A valid service identity or lease is
never evidence that a mathematical result is valid.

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

Each campaign still has one causal frontier and at most one open decision. The
three-process smoke demonstrates throughput across three independent fixture
campaigns. The pinned Exact-Spider launcher currently owns only one campaign,
so its worker fleet normally sees one claimable order at a time. Those workers
provide lease-expiry failover and compete to claim whichever of the 11 routes
the coordinator selected; they do not execute several nodes or future actions
from that campaign concurrently. Increasing `worker_count` therefore adds
redundancy and route/dispatch competition under the present journal semantics,
not within-campaign speedup.

`ExperimentalDistributedCampaignFleet` is the bounded multi-campaign
coordinator loop used for useful concurrency. One tick first imports all
retained completions and then advances every campaign exactly once, publishing
at most one order per campaign. A slow child therefore cannot serialize an
unrelated campaign, while the single-writer and causal-frontier invariants stay
unchanged. The child-portfolio process canary requires two overlapping leases
before exact dossiers and coverage feed a checked parent join.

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

Before any untrusted or Internet-reachable deployment, the system must add:

- managed certificate and credential issuance, rotation, revocation, and
  durable enrollment state beyond the current operator-installed mTLS files;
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
3. **Fenced single-host process split -- complete.** The coordinator lifetime
   is fenced; canonical bundles cross authenticated loopback HTTP; spawned
   workers use independent caches/outboxes; imports reproduce local
   terminal/frontier results; and the UI projects fleet state. No-model
   fixtures cover isolation and concurrency, while the two live Exact-Spider
   runs cover failed and successful model outcomes.
4. **Pinned Exact-Spider launcher and restart recovery -- implemented and
   live-exercised.** One coordinator invocation owns a fixed spawn-based fleet,
   all 11 routes, exact topology, bounded loop, credential-bound worker outbox,
   and coordinator decision/completion reconciliation. Focused injected-restart
   tests cover the durable commit boundaries. V1 and V2 exercised the launcher
   without claiming that their clean invocations tested restart recovery.
5. **Research campaign rehearsal -- complete.** V1 retained a checked
   authentication failure without losing transport parity; V2 used a fixed
   nonzero port, attached the separate read-only UI, completed its reachable
   Exact-Spider workflow, and retained broker, journal, CAS, per-invocation
   telemetry, and exact local-shadow evidence. See the
   [experiment report](../experiments/SPIDER_EXACT41_DISTRIBUTED_POC.md).
6. **Private-fleet protocol -- complete as a local POC.** Canonical static
   topology, backend/object protocols, leaf-pinned mTLS, distributed activity,
   dynamic join/drain, controlled claims, typed UI steering, and explicit
   child-campaign joins are implemented and tested over real loopback TLS.
7. **Theorem-scale single-VM integration -- current gate.** Durable control,
   the fair campaign fleet, portfolio UI, pinned four-worker supervisor, live
   readiness canary, target onboarding, and archive/reopen surfaces are
   implemented or being integrated. Focused durable-control,
   launcher-lifecycle/restart, process-portfolio, real-browser, live
   model/source, and archive regressions are green. Target, capacity, and
   actual-run restore gates must still pass on one retained launch commit.
8. **Physical multi-host and later protocols -- later.** Implement a network
   transactional broker/object service and credential lifecycle for another
   host. Design automatic coordinator failover, multi-writer semantics (if ever
   needed), and within-campaign action waves only as versioned successors.

Each phase must preserve exact local-versus-transported terminal/frontier
parity for deterministic fixtures. Passing a later phase does not broaden the
mathematical authority of workers or transport components.

The protocol order has been exercised locally: static authority and mTLS
identity precede typed join/drain, and UI steering delegates to canonical
coordinator-owned commands rather than writing broker rows. The immediate
evidence gap is a complete pinned target rehearsal and theorem-scale launch on
this VM. A real network and concrete shared services are the following
multi-host milestone, not a reason to delay this campaign.

## Local verification and UI attachment

The complete distributed POC gate, including the three-worker process smoke,
Exact-Spider source handoff and pinned-launcher fixtures, restart/fault
regressions, broker/fence/wire adversarial tests, and fleet UI, runs without a
model or external service:

```bash
make check-distributed-poc
```

For a persisted campaign, the existing read-only UI accepts the broker SQLite
database through `--distributed-state` and an optional activity database
through `--distributed-activity`:

```bash
PYTHONPATH=src python3 -m proofgraph_research.web_ui \
  --ledger CAMPAIGN_LEDGER.sqlite3 \
  --store CAMPAIGN_STORE \
  --campaign "$PROOFGRAPH_CAMPAIGN_DIGEST" \
  --portfolio-campaign "$PROOFGRAPH_CHILD_CAMPAIGN_DIGEST" \
  --distributed-state BROKER.sqlite3 \
  --distributed-activity ACTIVITY.sqlite3
```

The UI opens broker/activity SQLite in `mode=ro`; attaching them cannot claim,
expire, retry, import, or acknowledge work. The default CLI has no control
plane. A live coordinator may instead construct the UI through the library API
with its durable control-plane object to expose authenticated pause/resume,
priority, and drain commands. The historical runnable campaign surface is the
pinned `prepare_exact_spider_distributed_launch` /
`run_exact_spider_distributed_launch` library API. The theorem-run foundation
is `PinnedSingleVMLaunchRequest`, `provision_pinned_single_vm_launch`, and
`PinnedSingleVMProcessSupervisor`; a target-specific command driver must still
supply the exact campaign adapters and process argv. Real-run code uses fixed
ports 8443 and 8787; test-only launchers may use port `0`.

An attached distributed activity store now aggregates bounded lease-bound
worker sidecars into active/finishing/stale UI summaries. This is disposable
summary telemetry, not a complete event stream. Likewise, a persisted lease
deadline earlier than the observation time is historical data: an
`acknowledged` row is terminal transport history and must not be presented as
operationally `lease_expired`. Operational expiry applies only to a currently
leased order whose conditional lease transition is still relevant.

## Launcher lifetime and operational limits

The launcher owns one bounded invocation. Its loopback HTTP service exists only
inside `run_exact_spider_distributed_launch`; cleanup stops the workers and
closes the server before the returned `ExactSpiderDistributedRunResult` is
available. Consequently `service_base_url` in that result records which
endpoint was used, but is not a post-run connection URL. Worker completion and
idle counters, exit codes, clean-shutdown flags, and failure types also describe
only that spawned fleet invocation. They are not a durable worker registry and
are unavailable if the launcher process itself dies before returning. The
journal, broker, topology, CAS data, worker caches/outboxes, and broker-retained
delivery attribution are the restart-persistent evidence.

Normal shutdown asks the worker loop to stop, then joins the whole fleet under
one bounded deadline. The abnormal fallback terminates and finally kills
surviving worker processes. The Codex sandbox uses Bubblewrap's parent-death
option. The remaining concrete process-tree gap is the deterministic Lean
route, whose subprocess starts in a separate session: forced death of its
worker parent does not yet guarantee immediate descendant termination and
reaping. Action-level timeouts remain necessary. This limitation is not
evidence of a leak in a completed fixture run, and the current tests do not
claim to prove descendant cleanup under `SIGKILL`.

The historical pinned Exact-Spider launcher still freezes membership and
credentials when its invocation starts and does not attach the newer control
plane. The theorem-run foundation can attach the durable broker/control
composition and separately supports certificate-and-bearer-bound dynamic
join/activation, lease-safe drain, pause/resume, priority, aggregated activity,
and a collaboration/control view. Its pinned supervisor still starts four
pre-enrolled workers; elastic certificate issuance and secret delivery are not
part of that launcher. There is no credential rotation/revocation,
cancel/preemption, browser join form, or arbitrary per-node research steering.

## Archive and reopen boundary

`proofgraph_research.distributed_archive` defines a bounded secret-free archive
for one pinned run. It captures the exact clean Git commit/tree, public launch
manifest/topology, online SQLite backups, and a digest/path-checked ordinary
and quarantine CAS inventory. It excludes secrets and worker scratch/outboxes,
rejects symlinks and unmanifested paths, reopens every database read-only with
SQLite integrity and foreign-key checks, and exercises the public restore path
before atomically publishing the archive.

The focused archive creation/verification/restore regressions are green. A
retained operator drill over the actual provisioned run remains a launch gate;
the module and synthetic fixture are not that evidence. Each SQLite backup is
transactionally consistent, but there is no atomic snapshot spanning several
database files. Pause campaign mutations before archiving. The surface does
not provide retention, encryption, off-host upload, process resurrection, or
disaster recovery automation. See
[`DISTRIBUTED_CAMPAIGN_ARCHIVE.md`](DISTRIBUTED_CAMPAIGN_ARCHIVE.md).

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
| worker dies after fsynced outbox but before completion request | startup reconstructs the exact current lease grant and resubmits the unchanged completion before claiming or executing new work |
| coordinator commits completion but the worker loses the receipt | exact outbox replay receives the broker's idempotent durable receipt; the executor is not rerun |
| outbox credential is stale, superseded, unauthorized, foreign-origin, or malformed | exact evidence is retained under an explicit quarantine reason and scanning continues; a new generation may execute without colliding with the stale stochastic bytes |
| completion is retried | exact material is idempotent; conflicting material fails closed |
| stale worker completes after redelivery | stale lease is rejected even if its bytes would otherwise validate |
| coordinator dies before journal import | retained completion is imported again |
| coordinator dies after terminal append but before acknowledgement | idempotent acceptance finds the terminal, then acknowledgement finishes |
| broker dies at any state transition | transaction is wholly before or after; restart reconstructs the same state |
| quarantine object is missing or corrupt | the supported coordinator import path fails during broker reconstruction, before promotion or journal append |
| schema or implementation identity changes in flight | old completion fails closed under the new coordinator build |
| delivery budget is exhausted | order becomes `dead_letter`; no mathematical negative result is inferred |
| two coordinators are started | the second lock acquisition fails; after release a successor advances the epoch and earlier credentials are stale; no automatic failover is claimed |

The current suite covers durable decision-before-publish reconciliation,
pending publication reopen, broker-completion-before-journal-import recovery,
terminal-before-broker-acknowledgement replay, and a deliberately concurrent
heartbeat-expiry/redelivery race. Worker tests cover exact current-lease outbox
replay after restart, already-durable receipt loss, stale stochastic generation
quarantine followed by a nonconflicting delivery, and explicit retention of
malformed, foreign-origin, and authorization-rejected entries. The wider suite
also covers concurrent claims, deterministic routing, dead letters, input
loss/corruption rollback, missing quarantine bytes, completion conflicts,
schema/profile tampering, exclusive fence/epoch behavior across spawned
processes, strict capped wire decoding, independent caches/outboxes, exact
local-versus-transported terminal/frontier parity, the three-worker process
smoke, pinned Exact-Spider launcher cleanup seams, and non-mutating fleet
observation.

The named coordinator crash boundaries are tested by injecting exceptions at
the supported seam, closing the ledger/broker/fence objects, and reopening
their durable paths under the next coordinator epoch. This is precise logical
restart coverage, not a `SIGKILL`/power-loss test of an actual coordinator at
every instruction boundary. The process smoke proves spawned isolation, but
the fault matrix does not yet exercise abrupt kernel process death, torn host
storage, orphan descendants, or launcher resurrection. Durable transport error
events are also not implemented. Multi-host storage and transport later need
connection loss, clock skew, database failover, object-store
error/consistency, certificate, and rolling-version tests.

Every restart fixture reopens state with the same source and schema
implementation; these are recovery tests, not upgrade or migration tests.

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
- compatibility guarantees, hot or rolling upgrades, mixed-version operation,
  or automatic migration for experimental persistence, wire, or projection
  schemas;
- remote solver/toolchain interchangeability without a versioned,
  toolchain-bound component identity;
- a universal or root-conjunction proof merely because V2 completed its
  reachable model-backed workflow;
- automated credential lifecycle, cancellation/preemption, a network-durable
  multi-host control registry, or a production operator service (single-VM
  membership/control/audit recovery is durable);
- automatic lemma decomposition or authoritative closure from a portfolio join
  receipt (frozen child campaigns can be scheduled fairly); or
- arbitrary per-node research steering or within-campaign action waves.

The milestone is narrower: lock down a recoverable transport control plane
without moving the discovery and certification moat out of the coordinator and
its existing independent verification boundaries.
