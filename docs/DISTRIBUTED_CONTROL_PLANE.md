# Distributed control-plane POC checkpoint

Status: implemented and locally integration-tested on 2026-08-29. This is the
current handoff for the seven research-facing steps that follow the original
single-host Exact-Spider distributed POC. It supersedes older statements that
ProofGraph has no mTLS identity, activity aggregation, dynamic membership,
operator steering, or child-campaign join protocol.

The checkpoint is deliberately short of a production platform. It defines and
tests the topology, authority boundary, secure transport, control semantics,
worker behavior, operator view, and parallel-lemma handoff needed before the
first physical multi-host canary. It does not implement PostgreSQL, S3/MinIO,
a deployment service, durable control-plane recovery, or coordinator failover.

## Outcome of the seven steps

| Step | Implemented outcome | Evidence boundary |
| --- | --- | --- |
| 1. Static private topology | A canonical, secret-free topology pins one coordinator endpoint/build identity, broker and object-service configuration identities, exact campaign scope, and unique certificate-bound worker enrollments with bootstrap and route capabilities. Runtime constructors reconcile installed certificates, secrets, fence, campaigns, backends, and optional control state against that topology. | Real generated-CA mTLS tests; no physical second host or secret distributor. |
| 2. Replaceable backends | Structural lease-broker, controlled-claim, drain-aware broker, coordinator broker, and immutable object-service protocols remove SQLite/filesystem types from the HTTP composition boundary. | SQLite and filesystem CAS remain the only concrete backends. PostgreSQL and object-store adapters are not implemented. |
| 3. Workload identity | The private HTTPS path requires CA-verified mutual TLS, pins the coordinator leaf certificate at the client, pins each worker leaf certificate at the server, and separately requires its unique bearer and allowlisted worker/checker route. | Identity proves admission only. It does not attest the remote process, model, solver, or mathematical result. |
| 4. Distributed activity and fleet UI | Workers relay bounded runtime sidecar records through the authenticated lease; a disposable coordinator SQLite store keeps one monotone report per worker/lease generation; a read-only observer classifies active, finishing, and stale work using coordinator time. The UI combines this with broker rows into a collaboration map. | Activity is replaceable telemetry, non-atomic with journal/broker state, and has no authority. |
| 5. Dynamic lifecycle | Typed join, activation, drain request, and drain acknowledgement records are fenced, revision-checked, expiry-bounded, idempotent, authenticated, audited, and authority-inert. A controlled broker applies pause and priority only to new claims. The worker loop activates itself, keeps working while active, finishes an existing lease after a drain request, and acknowledges drained only when no lease remains. | Control state and audit history are currently process-local and restart-unsafe. Certificate issuance and secret delivery remain operator responsibilities. |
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
must match the topology. Extra dynamically enrolled workers are allowed; they
do not rewrite the static topology.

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

The campaign UI can render three distinct views without conflating them:

- the canonical journal graph;
- the non-atomic broker/fleet lifecycle projection; and
- disposable distributed activity, including worker-to-action edges and live
  phase/tool/network counters.

If an in-process control plane is explicitly attached through the library API,
the UI also exposes `POST /api/v1/control`. The browser keeps the operator
bearer only in the input field's memory; it is not placed in local storage or
rendered into the DOM. All writes use strict bounded canonical JSON. The panel
implements pause/resume, priority, and drain; the protocol and HTTP adapter
also support typed joins, but the browser intentionally does not collect or
deliver new worker credentials.

The standalone `python -m proofgraph_research.web_ui` command remains an
observer. It can add `--distributed-activity` to display the activity database,
but it cannot reconstruct the process-local control plane after the
coordinator exits. A controlled UI is therefore composed by the live
coordinator through `create_server(..., control_plane=...)`.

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

Run the focused gate with:

```sh
make check-distributed-poc
```

The portfolio and target-tournament code also run in `make check-portable`.

At this checkpoint, `make check-distributed-poc` passed all 112 tests in
114.071 seconds. An independent overlap review then ran 55 lifecycle,
transport, activity, portfolio, and UI tests both normally and under
`python -O`; all 110 invocations passed, JavaScript syntax checking passed, and
direct probes reproduced the four repaired edge cases before confirming their
fixes. The broader `make check-portable` integration lane then passed all 390
tests in 124.408 seconds.

## Direct next experiment

The protocol work needed before distributed experimentation is complete. The
next step is a bounded physical canary, not more abstract control-plane design:

1. implement one concrete shared transactional broker adapter and one shared
   digest-addressed object-service adapter behind the existing protocols;
2. add a small operator-owned coordinator/worker launch configuration that
   installs the already-frozen topology and secrets on the intended hosts;
3. run a no-model cross-host fixture and verify local-versus-transported
   terminal/frontier parity, mTLS rejection cases, dynamic join, and graceful
   drain;
4. run a bounded model-authentication canary, then a disposable two-campaign
   portfolio while watching the distributed UI; and
5. only then launch the measured target-onboarding bake-off described in
   [PROBLEM_TOURNAMENT_2026_08_29.md](PROBLEM_TOURNAMENT_2026_08_29.md).

For the first canary, durable process-restart recovery of the dynamic control
registry is not required if membership and campaign policy are refrozen after
a coordinator restart. It must remain an explicit limitation. Before a longer
or unattended run, persist control state and accepted audit/idempotency records
under the same transactional arbitration boundary as claim admission.

## Explicit nonclaims

This checkpoint does not provide:

- an implemented PostgreSQL, S3, or MinIO backend;
- a one-command multi-host deployment or physical multi-host result;
- durable dynamic membership/control recovery, credential rotation,
  revocation, certificate issuance, or secret distribution;
- coordinator election, automatic failover, multi-writer journals, or
  Byzantine consensus;
- public/untrusted contributor admission, tenant accounting, rate limits, or
  production service hardening;
- preemption or cancellation of a running claim;
- arbitrary UI steering of a node's research prompt or strategy;
- automatic lemma decomposition, authoritative portfolio closure, or general
  proof reuse across problem versions; or
- any mathematical authority from operational state or transport success.

Those boundaries keep the next work focused: prove the design across a real
host boundary, learn from a bounded research run, and only then decide which
durability and operator features the evidence justifies.
