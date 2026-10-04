# Distributed control-plane POC checkpoint

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: the seven research-facing protocol steps were implemented and locally
integration-tested on 2026-08-29. The 2026-08-30 theorem-launch integration
adds a restart-durable SQLite control registry, fair multi-campaign coordinator
loop, portfolio UI selector, pinned eight-vCPU launch/supervisor foundation,
live model/auth/network canary, target-onboarding lane, and archive/reopen
surface. Focused evidence for those mechanics and the remaining target/final
launch gates are separated below. See the
[`theorem-scale operator runbook`](../experiments/THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).

The checkpoint is deliberately short of a production platform. It defines and
tests the topology, authority boundary, secure transport, control semantics,
worker behavior, operator view, and parallel-lemma handoff needed for the first
theorem-scale campaign on one managed VM. It does not implement PostgreSQL,
S3/MinIO, a general deployment service, physical multi-host storage, or
coordinator failover. Those are not prerequisites for this single-host
campaign.

## Outcome of the seven steps

| Step | Implemented outcome | Evidence boundary |
| --- | --- | --- |
| 1. Static private topology | A canonical, secret-free topology pins one coordinator endpoint/build identity, broker and object-service configuration identities, exact campaign scope, and unique certificate-bound worker enrollments with bootstrap and route capabilities. Runtime constructors reconcile installed certificates, secrets, fence, campaigns, backends, and optional control state against that topology. | Real generated-CA mTLS tests; no physical second host or secret distributor. |
| 2. Replaceable backends | Structural lease-broker, controlled-claim, drain-aware broker, coordinator broker, and immutable object-service protocols remove SQLite/filesystem types from the HTTP composition boundary. | SQLite and filesystem CAS remain the only concrete backends. PostgreSQL and object-store adapters are not implemented. |
| 3. Workload identity | The private HTTPS path requires CA-verified mutual TLS, pins the coordinator leaf certificate at the client, pins each worker leaf certificate at the server, and separately requires its unique bearer and allowlisted worker/checker route. | Identity proves admission only. It does not attest the remote process, model, solver, or mathematical result. |
| 4. Distributed activity and fleet UI | Workers relay bounded runtime sidecar records through the authenticated lease; a disposable coordinator SQLite store keeps one monotone report per worker/lease generation; a read-only observer classifies active, finishing, and stale work using coordinator time. The UI combines this with broker rows into a collaboration map and can select among a bounded portfolio of campaigns. | Activity is replaceable telemetry, non-atomic with journal/broker/control state, and has no authority. Portfolio aggregation is also a non-atomic observer projection. |
| 5. Dynamic lifecycle | Typed join, activation, drain request, and drain acknowledgement records are fenced, revision-checked, expiry-bounded, idempotent, authenticated, audited, and authority-inert. The long-run composition persists membership, policy, audits, and idempotency receipts in the broker SQLite database; controlled claim admission and control mutation share one transaction boundary. The worker loop activates itself, finishes an existing lease after a drain request, and acknowledges drained only when no lease remains. | Durable recovery is implemented for one fenced coordinator on one managed VM. Certificate issuance, secret delivery/rotation/revocation, schema migration, network-database deployment, and HA remain operator or later responsibilities. |
| 6. Typed steering | The UI shows campaign state/priority, worker membership, and recent accepted control audits. It can pause/resume new claims, reprioritize campaigns, and request a worker drain through strict canonical commands and scoped operator bearer authentication. A network-error retry reuses the byte-identical idempotency key and body. | The default CLI stays read-only. The interactive panel is campaign/fleet-level, not arbitrary per-node research steering, and it has no join form. |
| 7. Child-campaign portfolios | Canonical shard plans, terminal child dossiers, exact coverage validation, coordinator join handoffs, parent checked-output consumption, and replayable join receipts provide an explicit way to parallelize related lemmas without changing the one-open-decision journal. | A join receipt records a checked operational handoff, not theorem closure. Core ProofGraph evidence and closure policy remain authoritative. |

Every new record either has no mathematical authority or is merely a
configuration identity. Workers, transport, TLS, broker state, control votes,
activity reports, shared CAS bytes, child dossiers, and join receipts cannot
close a claim.

## Static private-fleet composition

`proofgraph_research.distributed_static` defines the canonical public records:

- `StaticCoordinatorEndpoint` pins one canonical HTTPS origin, coordinator
  identity, and server leaf-certificate digest;
- `StaticWorkerEnrollment` pins one delimiter-safe principal, bootstrap
  manifest, client leaf-certificate digest, and sorted route capabilities; and
- `StaticDistributedTopology` binds those records to backend identities and an
  exact sorted campaign scope.

Private keys and bearer credentials never enter those records. The operator
installs them out of band and calls the constructors in
`proofgraph_research.distributed_static_runtime`:

- `create_static_coordinator_server(...)` verifies the topology, installed
  coordinator certificate, backend/campaign identities, exact worker-secret
  coverage, and optional control-plane reconciliation before binding; and
- `build_static_worker_client(...)` verifies the enrolled bootstrap and client
  certificate before creating a server-verifying, certificate-pinned mTLS
  client.

When a control plane is attached, it must share the exact `CoordinatorFence`.
Its coordinator ID, epoch, campaign set, and every frozen static enrollment
must match the topology. For a restart-safe single-VM run it also receives the
broker's exact SQLite path; `FencedBrokerService` rejects another path. Extra
dynamically enrolled workers are allowed; they do not rewrite the static
topology.

The service authenticates three independent bindings for every ordinary lease
request:

1. the TLS chain and pinned client leaf certificate;
2. the worker bearer credential; and
3. the advertised worker/checker capability pair.

The client also verifies the coordinator hostname/CA and exact pinned server
leaf. Redirects are rejected so a bearer cannot silently change origin.

## Control semantics

`ExperimentalDistributedControlPlane` owns one bounded fleet and campaign
policy under the same coordinator fence as the broker service. Operator
credentials carry explicit scopes for join, drain, pause, resume, and
prioritize. Credentials are process-private; canonical requests, receipts,
audits, and snapshots contain public identities and credential-free digests
only.

The theorem-run composition supplies `database_path` equal to the
`ExperimentalSQLiteResearchBroker` path. Membership, worker credential
digests, campaign policy, accepted audits, idempotency receipts, and the global
revision then survive process restart. Startup reconciles the exact frozen
operator/static-worker/campaign configuration and fails closed on drift. The
broker's durable controlled claim reads worker lifecycle and campaign priority
and mutates `pending -> leased` under the same `BEGIN IMMEDIATE` transaction;
a pause or drain that commits first prevents the claim, while a lease that
commits first remains valid and may finish. See
[`DURABLE_DISTRIBUTED_CONTROL.md`](DURABLE_DISTRIBUTED_CONTROL.md).

Each accepted mutation requires:

- the current coordinator ID and epoch;
- an exact expected revision;
- a bounded issue/expiry window;
- a typed command and authorized operator scope; and
- an actor-scoped idempotency key whose replay bytes must match.

Dynamic membership follows this state machine:

```text
absent --operator join--> pending --worker mTLS activation--> active
active --operator drain--> drain_requested --worker lease-free ack--> drained
```

The join command registers a unique principal, client-certificate digest,
bootstrap identity, capabilities, and an out-of-band bearer. The pending worker
must possess both its certificate and bearer to activate. A draining worker
cannot claim again, but heartbeat and completion remain available for its
already-issued lease. The broker rejects drain acknowledgement while any lease
for that exact principal is still active. Drained credentials cannot use lease
traffic.

Campaign pause and priority affect only new claims. Existing leases may finish.
The controlled SQLite claim transaction first expires due leases, then selects
only active campaigns by descending priority, campaign digest, and work digest.
An empty active policy grants no work but still performs due-lease expiry.

The worker-facing control routes are `/v1/activate`, `/v1/control-state`, and
`/v1/drain-ack`. Client code validates that each returned receipt or status binds
the original coordinator, epoch, worker, enrollment, idempotency key, request
digest, revisions, and transition. A syntactically valid but swapped receipt
fails closed.

## UI and telemetry

An attached `ExperimentalDistributedActivityStore` receives a worker's
existing `ResearchRuntimeActivityRecord` through `/v1/activity` only after the
service binds it to the exact lease, principal, consumer, work, generation,
campaign, action, and node. Reports are monotone by sequence; exact repeats are
idempotent and conflicting bytes at one sequence are rejected. The independent
SQLite observer is query-only and derives staleness from coordinator time.

The portfolio UI can render three distinct views without conflating them:

- the canonical journal graph;
- the non-atomic broker/fleet lifecycle projection; and
- disposable distributed activity, including worker-to-action edges and live
  phase/tool/network counters.

The `?campaign=<digest>` selector and `/api/v1/portfolio` summary switch among
the exact bounded campaign inventory while retaining one shared broker and
activity view. Journal snapshots remain campaign-specific; the aggregate is
explicitly non-atomic and authority-inert.

If an in-process control plane is explicitly attached through the library API,
the UI also exposes `POST /api/v1/control`. The browser keeps the operator
bearer only in the input field's memory; it is not placed in local storage or
rendered into the DOM. All writes use strict bounded canonical JSON. The panel
implements pause/resume, priority, and drain; the protocol and HTTP adapter
also support typed joins, but the browser intentionally does not collect or
deliver new worker credentials.

The standalone `python -m proofgraph_research.web_ui` command remains an
observer. It accepts repeated `--portfolio-campaign` arguments and can add
`--distributed-activity` to display the activity database. Durable control
state can be reopened, but the standalone observer intentionally receives no
operator credentials and cannot mutate it. A controlled UI is therefore
composed by the live coordinator through
`create_server(..., control_plane=...)`.

## Parallel research without multi-writer journals

The current campaign journal still permits one open decision. Physical workers
therefore compete for that action; adding cores improves availability and
portfolio throughput, not latency of a single claimed model call.

`proofgraph_research.distributed_portfolio` supplies useful parallelism without
weakening this invariant. A coordinator freezes child lemma scopes and exact
coverage, runs each child as an ordinary independently journaled campaign, and
replays their terminal dossiers. It can then prepare exactly one normal parent
join action. A receipt is issued only after the pinned parent checker accepts
the exact join output and the parent adapter actually consumes it in a
journaled delta. See [DISTRIBUTED_PORTFOLIO.md](DISTRIBUTED_PORTFOLIO.md) for
the API and authority details.

`ExperimentalDistributedCampaignFleet` is the coordinator loop for that
shape. On each bounded tick it first imports all retained completions, then
advances every configured campaign once and publishes at most one order per
campaign. A slow child therefore does not serialize unrelated child/control
campaigns, while every journal still has one writer and at most one open
decision. The process-level portfolio regression requires two child leases to
overlap before their dossiers feed one checked distributed parent join.

This is deliberately unlike a blockchain consensus protocol. A common pool or
shared CAS makes artifacts discoverable, but only the single fenced
coordinator can schedule and import them, and only ordinary ProofGraph closure
validation can establish a theorem.

## What has actually been exercised

The deterministic suite covers canonical round trips and tampering; topology
ambiguity; certificate, bearer, route, coordinator, epoch, and enrollment
mismatches; real HTTPS with a generated CA and client/server leaf certificates;
static and dynamic claims; worker self-activation; pause/resume/priority;
drain-during-lease and lease-free acknowledgement; stale-fence UI behavior;
activity relay and read-only observation; child replay/coverage/join failures;
and a successful parent checked-and-consumed handoff.

These are real socket and TLS paths on loopback, plus independently spawned
worker-process coverage from the earlier POC. They are not evidence that a
second machine booted the exact worker, that a network database/object store
survived failure, or that a model-backed distributed theorem campaign has run.

The 2026-08-30 focused working-tree checkpoint is green for durable control
recovery and atomic controlled claims, pinned launcher lifecycle/restart,
concurrent child-to-parent portfolio handoff, the real portfolio browser lane,
the two-action live model/auth/network canary with hosted source retrieval, and
archive creation/restore regressions. The tree also contains the
three-campaign/four-process fleet and Total Coloring onboarding/campaign
surfaces. These results do not replace a rerun on the final clean launch commit
or the bounded distributed target rehearsal. Retain the exact evidence listed
in the operator runbook.

Run the focused gate with:

```sh
make check-distributed-poc
```

The portfolio and target-tournament code also run in `make check-portable`.

At the 2026-08-29 checkpoint, `make check-distributed-poc` passed all 112 tests in
114.071 seconds. An independent overlap review then ran 55 lifecycle,
transport, activity, portfolio, and UI tests both normally and under
`python -O`; all 110 invocations passed, JavaScript syntax checking passed, and
direct probes reproduced the four repaired edge cases before confirming their
fixes. The broader `make check-portable` integration lane then passed all 390
tests in 124.408 seconds. Those historical totals do not include every
2026-08-30 theorem-launch addition; the focused green checkpoint above is
reported separately without retroactively changing those counts.

## Direct next experiment

The next milestone is a theorem-scale campaign on the pinned eight-vCPU VM,
not a physical multi-host deployment. The direct integration gates are:

1. freeze the target statement/status, adapter routes, child/parent scopes,
   budgets, and stop/steering policy at one clean commit;
2. pass the portable, distributed, Linux, Lean, browser, target, normal/`-O`,
   restart/fault, process, and archive/reopen gates on that commit;
3. provision the canonical secret-free manifest/topology and owner-only mTLS
   and bearer material below `/root/proofgraph-runs`, using the pinned four
   workers and fixed ports;
4. run the two-action live model/auth/network canary, then the overlapping
   two-child/checked-parent portfolio canary while watching the selector and
   collaboration view;
5. run a bounded no-model and model-backed target rehearsal at intended
   concurrency and accept it only if it produces checked, causally consumed
   handoffs within the measured resource envelope; and
6. pause mutations, produce the secret-free SQLite/CAS archive, and complete an
   independent restore/reopen drill before promoting to theorem scale.

The exact commands and NO-GO conditions are in
[`THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md`](../experiments/THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).
The implemented Total Coloring positive semantic path and its remaining live
promotion/archive gates are in
[`TOTAL_COLORING_ONBOARDING.md`](../experiments/TOTAL_COLORING_ONBOARDING.md). Its
proof-producing UNSAT route remains required only before accepting negative
local claims. PostgreSQL, S3/MinIO, and a second host move back onto the
critical path only when the next milestone is a physical multi-host campaign.

## Explicit nonclaims

This checkpoint does not provide:

- an implemented PostgreSQL, S3, or MinIO backend;
- a one-command multi-host deployment or physical multi-host result;
- credential rotation, revocation, certificate issuance, or secret
  distribution (single-VM membership/control recovery is durable);
- coordinator election, automatic failover, multi-writer journals, or
  Byzantine consensus;
- public/untrusted contributor admission, tenant accounting, rate limits, or
  production service hardening;
- preemption or cancellation of a running claim;
- arbitrary UI steering of a node's research prompt or strategy;
- automatic lemma decomposition, authoritative portfolio closure, or general
  proof reuse across problem versions; or
- any mathematical authority from operational state or transport success.

Those boundaries keep the next work focused: run the bounded and then
theorem-scale single-VM campaign, learn from its checked causal handoffs and
failure evidence, and only then choose the multi-host and production features
that evidence justifies.
