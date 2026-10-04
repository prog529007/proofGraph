# Distributed Research Readiness

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: the single-writer pre-transport contract, finite causal research loop,
durable broker, and first fenced single-host process-split POC are implemented.
The 2026-08-29 follow-up also implements the seven pre-canary protocol steps:
canonical static topology/runtime reconciliation, injectable backend seams,
leaf-pinned mTLS workload identity, distributed activity and collaboration UI,
dynamic join/drain with controlled claims, typed operator steering, and
authority-inert child-campaign portfolio joins. Their current composition,
tests, and nonclaims are in
[`DISTRIBUTED_CONTROL_PLANE.md`](DISTRIBUTED_CONTROL_PLANE.md).
The two-run live gate closed successfully on 2026-08-24; the reviewed
performance/broker line was reconciled into `dev/distributed-poc-integrated` at
`f72d6db` on 2026-08-28; and the follow-up canonical wire, authenticated HTTP,
worker, three-worker-process smoke, and fleet UI seams are now present in that
worktree. The follow-up pinned Exact-Spider same-host launcher,
credential-bound restart outbox, and focused injected-restart fault matrix are
also implemented, fixture-tested, and live-exercised.
The 2026-08-30 theorem-launch working tree adds the missing single-VM
composition pieces: restart-durable control state on the broker SQLite
transaction boundary, a fair multi-campaign coordinator loop, a portfolio UI
selector, a pinned eight-vCPU launch and process supervisor, a two-action live
model/auth/network canary, Total Coloring target onboarding, and a
secret-free archive/reopen surface. Those additions are not declared ready by
their presence; the final launch commit must satisfy the gates in
[`THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md`](../experiments/THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).
Focused native-solver and remote source-handoff repairs prompted by the live
evidence and pre-transport review passed the required post-change repository
gate at `c4c94b6`: 1,776 tests in 4,394.719 seconds, `OK`, with two deliberate
opt-in skips. ProofGraph now provides the first same-host process-split
rehearsal and a problem-specific launch surface. On 2026-08-28, distributed
V1 retained an expired-token failure with exact transport parity, and V2 then
completed all reachable Exact-Spider routes with four authenticated Codex
calls, two checked candidates, two passing Lean leaves, and an honest
inconclusive root. The complete evidence and nonclaims are in
[`SPIDER_EXACT41_DISTRIBUTED_POC.md`](../experiments/SPIDER_EXACT41_DISTRIBUTED_POC.md).
ProofGraph does not yet provide a multi-host runtime, a general
deployment/worker CLI, high availability, or multi-writer campaign semantics.

The production-verifier V2 work on the reconciled performance line is a
separate, additive subsystem. It does not change this broker, wire protocol,
research-worker environment, or adaptive launcher, and a distributed research
completion does not become verifier approval or authenticated authority state.
Linux x86-64/ARM64, native Darwin, and Mac-hosted Linux VM qualification and
authority gates are documented in
[`CROSS_PLATFORM_VERIFICATION.md`](../../verification/CROSS_PLATFORM_VERIFICATION.md). None of
those platform candidates is enabled for live production authority merely by
being present or passing CI.

The topology has one state-writing campaign coordinator and any number of
authority-inert workers. Only the coordinator may hold a `ResearchJournal` or
append campaign records. The single-writer contract and a single-host
SQLite/filesystem-CAS transport for that topology are implemented and tested
with three spawned worker processes over authenticated loopback HTTP. The
readiness rule required both the non-pristine batch-1 recovery rerun and the
prospectively frozen, disjoint batch-2 run to complete without an
orchestration, binding, replay, or authority-boundary defect that invalidated
the retained evidence before work could begin on the first distributed POC.
They did. Batch 1 found one checked candidate and exercised the Lean leaf while
two other leaves reached their bounded search limits; batch 2 exercised
all three initial-search/refinement/second-search paths and ended honestly
inconclusive. Independent storage, causal-replay, mathematical, and authority
audits are the acceptance evidence, not merely the terminal status.
The full retained chronology, mathematical outputs, resource observations,
and digest inventory are in
[`SPIDER_EXACT41_EXPERIMENTS.md`](../experiments/SPIDER_EXACT41_EXPERIMENTS.md).
The experimental implementation and intended deployment mapping are specified
in [`EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](EXPERIMENTAL_DISTRIBUTED_RUNTIME.md).
The result is a tested process split on one Linux host, not a multi-host
deployment or three independent failure domains.

## Implemented single-writer contract

The supported boundary is:

1. The coordinator durably appends one `ResearchStepDecision` before publishing
   work.
2. `work_order_for_open_decision` receives the active adapter, requires its
   explicitly declared coordinator derivation identity, reconstructs the
   selected action, and emits a canonical, authority-inert `ResearchWorkOrder`.
   It resolves input references against the ordinary CAS before publication.
3. A worker receives only the exact action and digest-addressed input bytes. It
   never receives the journal and cannot derive or commit research graph state.
4. The worker/checker path returns a frozen `CheckedResearchAttempt`; the
   exchange binds its component digests into a canonical
   `ResearchWorkCompletion`.
5. The coordinator calls `ResearchCampaignRunner.accept_work_completion`.
   That method reconstructs the expected work from the durable decision,
   requires exact equality with the returned work and completion, checks the
   current adapter derivation identity, and only then derives a graph delta and
   appends the step terminal.

The following identities are transitively bound before acceptance:

- campaign, decision, ordinal, and semantic frontier;
- selected action and node envelope;
- worker and checker implementations;
- every required input blob;
- worker submission, telemetry, and check-result components; and
- the coordinator-side adapter derivation identity.

`ResearchStepDecision`, `ResearchWorkOrder`, and
`ResearchWorkCompletion` carry the same
`coordinator_derivation_identity_digest`. The decision and exchange profiles
were advanced to version 2 for this required field. A completion opened under
one adapter identity cannot be accepted by another identity, even when the
adapter ID and all worker output are unchanged.

Distributed-capable adapters must expose an exact
`coordinator_derivation_identity_digest` covering their derivation source and
semantic configuration. The Cubic 3DC adapter does so over its adapter source,
campaign plan, Lean base project, and boundary profile. Existing source-backed
adapters without an explicit field retain a compatibility digest over every
class module in their adapter MRO for synchronous local execution only. That
fallback does not cover instance configuration or imported semantic helpers,
so it cannot publish work or accept a distributed completion.

Historical `ResearchStepDecision` profile-1 records remain byte-identical and
readable for replay and UI inspection. New profile-1 decisions cannot be
appended, and an open profile-1 decision cannot become distributed work; it has
no coordinator derivation identity to bind. The current runner also refuses to
execute such an open decision. Complete it with its pinned legacy build before
upgrading, or retain it as unresolved historical state.

Completion acceptance is idempotent. An exact retry under the identity that
opened the decision returns the already committed terminal. A retry under a
different identity fails closed before coordinator derivation or journal
mutation.

## Upgrade rule

Adapter upgrades must drain open decisions before deployment. If a coordinator
is upgraded while work is in flight, the new build must reject that completion;
the old build can be restored to accept the exact result. There is currently no
durable abandon-and-reissue transition for an open decision, so silently
rebinding old work to a new adapter is intentionally impossible.

An eventual transport may add an explicit cancellation/replacement protocol,
but it must preserve the original decision and record the transition rather
than rewriting the work identity.

## What the local exchange proves

`LocalResearchWorkExchange` rehearses the protocol in one process. It provides:

- canonical work and completion serialization;
- CAS-only input resolution;
- atomic selection of one pending order for a matching worker identity;
- exact duplicate publication and completion handling; and
- conflict rejection when one immutable work identity is reused for different
  material. Completion attempts must carry the exact stripped action supplied
  by the claim, never coordinator-only proposal-construction blobs.

Its claims are deliberately permanent. It has no timeout, requeue, heartbeat,
or restart recovery. Therefore it is a contract test double, not a broker.

The exact-spider campaign additionally exercises the most important payload
boundary for remote proof work: Lean preparation emits the complete,
digest-bound source archive as a worker output before a later Lean action
consumes it. Component-level transport coverage originally used distinct
stores but manually preloaded returned bytes into coordinator ordinary CAS,
so it did not exercise distributed completion acceptance. The follow-up
regression runs preparation in a distinct worker store through
`accept_work_completion`, begins with both returned outputs absent from the
coordinator, and checks coordinator quarantine/materialization before the next
Lean action resolves the exact goal and source. No shared checkout, manual
ordinary-CAS preload, or hidden worker filesystem is needed. Component
identities cover the direct semantic source closure used to construct and
check those outputs.

## Implemented single-host distributed POC

`ExperimentalSQLiteResearchBroker` preserves the existing canonical work
boundary while adding atomic leases, heartbeat, expiry, redelivery,
restart-persistent idempotency, completion retention, acknowledgement,
dead-letter behavior, and durable state/CAS integrity checks. Worker outputs
are written and revalidated in quarantine. The coordinator composition keeps
the required order: broker-result reconstruction, journal acceptance, then
non-authoritative acknowledgement.

The same-host process split adds four deliberately narrow layers:

1. `CoordinatorFence` takes an exclusive POSIX process lock, advances a durable
   epoch, rejects forked/closed/superseded handles, and guards supported
   publication, request service, completion acceptance, and journal import.
2. `WorkBundle` and `CompletionBundle` carry the exact stripped action/input
   manifest and every checked-attempt component under bounded canonical JSON
   profiles. Input bytes transfer separately and are rehashed.
3. The pull HTTP service bearer-authenticates a managed principal, authorizes
   its configured worker/checker route, binds every lease credential to the
   coordinator epoch, and exposes claim, input, heartbeat, and completion.
   Plain HTTP is loopback-only. The newer private-static composition requires
   CA-verified mTLS, pins the coordinator and per-worker leaf certificates, and
   reconciles bearer, bootstrap, route, backend, campaign, and fence identities
   against a canonical topology. Remote bootstrap/toolchain attestation remains
   unimplemented.
4. `DistributedWorkerAgent` uses no journal or coordinator path. It downloads
   into an independently rehashed cache, heartbeats during the pinned
   executor/checker call, and atomically fsyncs a canonical outbox containing
   the exact lease grant, work bundle, completion bytes, and coordinator origin
   before submission. Startup scans bounded pending entries before claiming,
   replays current credentials byte-for-byte, accepts an already-durable
   idempotent receipt, and retains stale, unauthorized, foreign-origin,
   malformed, or conflicting records under explicit quarantine reasons.
   Generation-specific names keep a stochastic redelivery distinct.

The 2026-08-29 layer deliberately composes around those four original layers:
structural broker/object protocols; canonical static topology and installed
runtime reconciliation; private mTLS with exact client/server leaf pins;
lease-bound activity aggregation; fenced and audited join/drain/pause/resume/
priority control; worker lifecycle integration; and authority-inert
child-campaign portfolio handoffs. SQLite/filesystem CAS remain the only
concrete storage backends, and all integration evidence is still local.

The no-model smoke keeps the fenced coordinator/service in the parent and
spawns three worker processes with distinct caches and spools. They claim three
separate campaign orders, complete them through HTTP, and the coordinator
imports all three with exact local terminal/frontier parity before
acknowledgement. That closes the single-host process-split milestone; it does
not by itself test separate hosts, shared network storage, host-loss recovery,
or model research. The later V1/V2 Exact-Spider runs add live model evidence,
but remain clean same-host invocations and therefore do not broaden the other
claims.

The pinned Exact-Spider launcher now provides the problem-specific rehearsal
surface that was previously missing. The invoking process owns the fenced
coordinator, journal, coordinator CAS, SQLite broker, loopback service,
scheduling, import, and acknowledgement. It starts a fixed worker fleet with
the multiprocessing `spawn` context, independent cache/outbox/activity roots,
and an immutable result-free bootstrap. Its durable exact-match topology binds
the endpoint, paths, budgets, worker count, and complete 11-route inventory
(static routes, live exploration, skeptic, and deterministic Lean). It
reconciles an open journal decision and completed broker rows before advancing.
The launcher is fixture-tested and has now run two retained live campaigns.
V1 proved that failed live output remains safely checked and replayable; V2
completed its reachable workflow. Neither clean run exercised launcher
restart recovery, and neither is a multi-host result.

A real launch must pin a fixed nonzero loopback port in the topology before
preparation. Port `0` is for tests only. The actual service URL and bearer
tokens live for one launcher invocation; the server is closed before the run
result is returned, and fresh tokens are generated on a later invocation.
Worker counters and clean-shutdown/failure telemetry in that result describe
only the just-finished fleet, not a durable registry. Journal, broker, topology,
CAS, outbox, and retained delivery attribution are the durable evidence.

The web UI can attach the broker database with `--distributed-state` and the
disposable activity database with `--distributed-activity`. Both observers
open SQLite in `mode=ro`, filter to the viewed campaign, and display lifecycle
rows plus coordinator-time active/finishing/stale worker summaries and a
collaboration map. Repeated `--portfolio-campaign` arguments expose a bounded
campaign selector and authority-inert aggregate without pretending the
cross-store view is atomic. Observers cannot expire leases or expose
credentials. A live coordinator may additionally inject its fenced control
plane through the library API: the UI then displays membership and accepted
audits and offers authenticated pause/resume, priority, and drain commands.
The standalone CLI remains read-only.

The control protocol itself supports typed dynamic join, certificate-and-bearer
activation, active-to-draining transition, and lease-free drain
acknowledgement. The worker agent follows that lifecycle. For long-run wiring,
membership, campaign policy, audits, idempotency receipts, and worker
credential digests persist in the broker's exact SQLite database; controlled
claim admission reads that state under the same transaction boundary.
Configuration drift and broker/control path mismatch fail closed on reopen.
There is still no credential issuance/rotation/revocation,
cancellation/preemption, browser join form, or arbitrary per-node research
steering. The fleet projection interprets lease timestamps together with
lifecycle state: a past deadline on an `acknowledged` row is historical
attribution, not an operationally expired order. See
[`DURABLE_DISTRIBUTED_CONTROL.md`](DURABLE_DISTRIBUTED_CONTROL.md).

A physical multi-host mapping may use PostgreSQL for broker/control state and
S3/MinIO for digest-addressed ordinary and quarantine bytes. Structural broker
and object-service seams and the HTTPS/mTLS/application-authorization path are
implemented; concrete network database/object-store adapters and a physical
multi-host run are not.

## Live campaign evidence and the closed gate

The completed campaigns provide three deliberately distinct kinds of evidence.
They must not be described as interchangeable replications.

### Cubic v1: prospective, blind-at-launch partial evidence

The first Cubic 3-decomposition campaign was prospectively result-hidden at
launch. It discovered and promoted exact decompositions for all three selected
order-44 House of Graphs instances. It then stopped at the first Lean leaf
because execution resolved the package default instead of the selected problem
package. The preserved ledger is useful blind-at-launch discovery and seam
failure evidence, but it is not a complete end-to-end run and should not be
described as closed-book originality evidence.

### Cubic v2: complete infrastructure-recovery evidence

After binding execution to the selected package, the infrastructure-recovery
rerun completed 13 steps over the same three targets. It retained one rejected
model candidate, obtained three exact decompositions, passed all three Lean
leaves and the Lean assembly, received a clear skeptic report, and passed the
final audit. This is a complete exercise of the checked chain, not an
independent or blind reproduction of v1.

The terminal remains correctly authority-inert: its certification status is
`not_certified` and its mathematical status is `not_determined`. The final
audit's `ready_for_certification` assessment does not assert a universal claim
and does not itself create proof authority.

### Spider v1: pristine prospective inconclusive evidence

The pristine graceful-spider campaign ended honestly inconclusive. Live
exploration produced a structurally valid memo describing a near-labeling but
no certificate. The deterministic DFS then visited its full 10,000,000-node
allowance and returned `node_limit`, also without a certificate. No Lean leaf,
assembly, skeptic, or final-audit action ran, and no mathematical failure or
counterexample was claimed.

That run exposed two concrete orchestration gaps. First, a leaf-local node-limited
or failed fallback returned no actions for the whole campaign, so the two later
leaves were never attempted. Second, the memo digest was bound into the DFS
request, but the DFS worker did not consume the memo's mathematical content;
the handoff was causal in provenance only. Adding remote workers would not fix
either issue because the coordinator exposed no successor action.

### Implemented finite recovery path

The bounded POC research-loop changes are now implemented:

1. leaf-local failure no longer suppresses successor leaves, so every selected
   leaf can be attempted absent a global campaign bound or external
   interruption;
2. near-labelings have an independently checked, request-, workflow-, leaf-,
   and instance-bound hint record that guides deterministic DFS without
   changing its completeness;
3. an honest initial DFS node limit can trigger exactly one causal refinement
   over the exact prior memo and typed DFS observation; before another guided
   DFS is scheduled, any refined hint must pass its checker and have a
   complement-normalized early-entry key--the hub label and first vertex of
   arm 0--distinct from the earlier guidance;
4. full assembly remains fail-closed unless every required Lean receipt
   exists; and
5. a zero-tool replay checker emits one explicit authority-inert root
   inconclusive summary only after all three leaves have terminal records and
   at least one leaf remains blocked.

### Bound semantics

The configured deterministic DFS node allowance is enforced inside the search
and is a hard algorithmic cap. Its in-process wall-time and memory declarations
are bound into the execution contract and measured or accounted in telemetry,
but the current synchronous DFS finder is not preemptively interrupted when
either declaration is crossed. Campaign step, failure, charged-wall-time, and
output limits govern further scheduling at coordinator boundaries. A global
stop can therefore occur before all leaves terminate; such a run cannot be
described as full leaf coverage and cannot emit the root inconclusive summary
that requires three exact leaf-terminal records.

The Codex worker's `network_requests` telemetry field has a narrower meaning
than its historical name suggests: it counts hosted `web_search` tool events,
not network operations issued inside a command tool. Command events and their
raw output are retained. The wall limit and channel/event byte and count caps
are enforced while the process runs. Tool-call and hosted-search ceilings are
checked against parsed events after the CLI exits; exceeding them rejects the
attempt but does not preempt it at the Nth call. A `curl` download is not
incrementally request-metered by the hosted-search field. Distributed egress
accounting must not mistake it for a total network-request counter.

### Exact-41 batch-1 recovery result

Batch 1 used a separate ledger over the previously exposed frozen targets. It
is non-pristine, post-hoc recovery evidence, not a literal resume or an
independent discovery replication. Its 13-step retained chronology traversed
the intended causal path: leaves 0 and 1 each produced an initial checked
near-labeling, reached the exact 10,000,000-node DFS limit, produced a checked
refinement consuming the prior memo, hint, and typed DFS observation, and
reached a route-distinct second 10,000,000-node limit. Leaf 2 produced an exact
graceful labeling, passed its independent candidate checker, promotion,
digest-bound Lean-project preparation, and exact Lean theorem check. The root
then terminalized honestly inconclusive because two leaves remained blocked.

The campaign stopped with `no_actions` after every selected leaf had a terminal
record. Its root inconclusive report is
`sha256:e2bd4c2f8ce24d9d205419ddc99f5798df212269cb88e9145993beb85b798904`;
its campaign terminal is
`sha256:9544c9031391991ef3781fec2164581f7d9b87afb39a578e5c71281720cbadc7`.
Independent audits reproduced the candidate, all four bounded DFS results, the
Lean receipt, every selection and graph delta, CAS/index integrity, and the
authority-inert root terminal inventory.

### Exact-41 batch-2 prospective result

Batch 2 was frozen prospectively over three profiles disjoint from batch 1.
All three leaves traversed initial checked hint, exact 10,000,000-node DFS
limit, causal refinement, and a route-key-distinct second exact
10,000,000-node DFS limit. It found no candidate and correctly emitted no
promotion, Lean, assembly, skeptic, or final-proof-audit route. After 13 steps,
all three leaves were blocked and the root terminalized authority-inert and
inconclusive with `no_actions`, rather than claiming a disproof or stopping on
a budget.

Its root inconclusive report is
`sha256:ca34e08f517d72d67fcc1eaf3333cdcde38d31cfe742b9409ed8c21079bd5e89`;
its terminal and final-frontier digests are respectively
`sha256:cdaf0cd33b934b27e870c102c48312568ba58cc5ddc314eb8818d667c664e17a`
and
`sha256:177191d80f7fbf9a6f060943ed3c07bb80ae5aed542c2cdcea64e1e7a8f73f9c`.
Independent implementations reconstructed the three spiders, recomputed all
six hint collision profiles and route keys, replayed all six searches to their
exact node caps, replayed the full decision/delta prefix, and checked ordinary
and quarantine CAS integrity, permissions, UI projection, and root authority.

### Findings that do not reopen the live gate

The campaigns exposed research-efficiency evidence worth carrying into the
distributed scheduler. One refinement worsened its collision count solely to
enter a different early route. Another changed the present route key only by
swapping two equal-length arms, an automorphism of the spider. Both were honest
under the prospectively documented rule and neither is a replay, provenance,
or authority defect. Multi-worker task identities should nevertheless become
symmetry-aware, and scheduling should separate mathematical novelty from a
hint's local quality instead of treating any different early key as equally
useful.

Both batches encountered a concrete sandbox capability gap: workers downloaded
and manually unpacked the `z3-solver` wheel, but its native extension initially
could not load because the otherwise narrow runtime closure omitted
`libstdc++.so.6`. The follow-up mounts that one explicit host runtime library,
includes it in closure/dependency inspection, and advances the sandbox-probe
identity. The exact no-model nested-boundary probe now loads the C++ runtime in
addition to rechecking protected-state denial, workspace writes, socket
creation, and bundled ripgrep. This is a focused research-capability repair;
it does not expose package-management state or broaden filesystem policy.
As a direct post-campaign diagnostic, a fresh download from the same PyPI URL
and 5.1.0.0 manylinux Z3 filename used in batch 2 was imported inside the
repaired nested boundary. The batch-2 wheel bytes were not retained, so this
is not a byte-for-byte replay claim. It exited zero in 850 ms with empty stderr
and reported Z3 5.1.0;
the fixed stdout digest is
`sha256:f5ba07c8a61c692ff9cf3d4ab607d27991c64afa416a63978ad41fae5eee0cac`.
This diagnostic used no model and wrote no campaign state.

The final pre-transport review found a second, narrower seam defect. During a
genuine remote Lean-preparation completion, coordinator delta derivation ran
before returned outputs were persisted and therefore could not require the new
source archive to already exist in coordinator CAS. The old distinct-store
component test masked this by manually preloading both returned outputs. The
adapter now derives only from the checked submission payload and its
digest-bound `LeanGoal`; the runner subsequently quarantines and materializes
those exact bytes through its normal acceptance path. The new regression
exercises that ordering through `accept_work_completion` with distinct stores
and proves the next Lean action resolves the transported archive. It does not
pre-promote untrusted bytes or reorder coordinator persistence.

The pre-campaign implementation at `a8ea0bb` passed 1,775 default tests in
4,403.142 seconds with two deliberate opt-in skips. Both live campaigns pinned
the clean descendant `e12d8b6`. The native-runtime and remote-handoff findings
changed code and therefore the adapter's coordinator-derivation identity; the
post-repair checkpoint `c4c94b6` passed 1,776 default tests in 4,394.719 seconds
with the same two deliberate opt-in skips. The terminal live ledgers remain
readable and replayable as persisted history under current code; reproducing
their old derivation is pinned to `e12d8b6`, and any old open decision could
only be completed under that identity. These two ledgers have no open decision.
No third live campaign is required: the two fixes concern an exact no-model
boundary capability and the deterministically exercised completion-acceptance
seam, not stochastic research behavior.

## Current distributed boundary and next experiment

The validated threat model is managed logical workers on one trusted Linux
host, one coordinator, no public contributor service, no multi-writer journal,
no automatic failover, and no transport-created lemma authority. Within that
scope, the fence, durable SQLite lifecycle, decision-first idempotent
publication/import order, canonical work/completion bundles, separately
rehashed inputs, pinned worker loop, three-worker-process no-model smoke,
private mTLS composition, restart-durable control protocol,
activity/collaboration UI, fair multi-campaign loop, and portfolio joins are
implemented. The pinned four-worker launch/supervisor, live readiness canary,
target onboarding, and archive/reopen surface are now integration candidates;
their launch evidence is gated separately. The remote-capable path has real
loopback TLS coverage but has not run between physical hosts.

The static topology and runtime now require CA-verified mTLS, exact coordinator
and worker leaf-certificate pins, a unique bearer, bootstrap identity, and exact
worker/checker capabilities. This authenticates an enrolled workload boundary;
it does not attest that a remote process booted the named bytes. Certificate
issuance/rotation/revocation and remote bootstrap/toolchain attestation remain
deployment work. Likewise, fencing means rejecting stale supported mutations,
not automatic coordinator failover or multiple writers.

The expensive-worker restart gap is now closed at the POC boundary. Before
submission, the worker atomically persists and fsyncs the exact completion and
the canonical lease/grant material needed to submit it. A restarted agent scans
that bounded pending namespace before claiming work, reconstructs and checks
every binding, and retries the same bytes. Receipt loss after broker commit is
therefore an idempotent replay rather than a model rerun. Records that cannot be
current under the configured origin, epoch, generation, consumer,
authorization, or route are retained under explicit quarantine reasons and do
not block a fresh claim. A later stochastic generation uses a distinct name and
cannot overwrite the stale attempt. This is a small worker outbox, not a
general-purpose production queue or indefinite credential-retention policy.

The focused crash matrix covers decision-before-publish,
publication-before-claim, completion-before-journal-import,
terminal-before-broker-acknowledgement, and a concurrent heartbeat-expiry
redelivery race. It injects an exception at the supported boundary, closes the
authority objects, and reopens the same durable paths under a new fence epoch.
That proves logical restart and idempotent composition. It is not equivalent to
`SIGKILL`, VM loss, or power loss at arbitrary instructions, and the actual
HTTP/process launcher has not been killed at every boundary. In particular,
the launcher's bounded abnormal cleanup terminates and then kills a surviving
worker parent. The Codex sandbox already uses Bubblewrap's parent-death option,
but the deterministic Lean route starts its subprocess in a separate session;
forcibly killing that worker does not yet guarantee that the Lean descendant
is killed and reaped immediately. Action timeouts remain necessary, and
forced-kill cleanup for that route is an explicit POC limitation.

The branch reconciliation is also complete for the work needed here. Merge
`f72d6db` joins the green research checkpoint with the reviewed
`dev/framework-performance` history, including the measured observer,
campaign, Ramsey, cubic, and parser hot paths and the Linux/Darwin peak-memory
conversion fix. The source performance branch and the separate compatibility
and calibration branches remain preserved; no friend's branch was deleted or
silently flattened. Mac execution support is useful future work but is not a
dependency of this Linux/POSIX POC.

The current journal permits exactly one open `ResearchStepDecision` per
campaign, and the runner publishes only its selected action. The process smoke
gets parallelism from three independent campaigns, not three future nodes on
one frontier. The one-campaign Exact-Spider launcher therefore gives its
workers one claimable order at a time: because the fixed fleet advertises all
11 routes, workers compete for the selected route and provide lease-expiry
failover, but do not create within-campaign parallelism. More workers improve
redundancy/claim availability under the present semantics, not step latency
once one worker owns the action. The new portfolio layer supplies explicit
child shard specs, exact terminal dossiers, coverage validation, a coordinator
join handoff, checked parent evidence consumption, and a replayable join
receipt. These records remain authority-inert: a domain adapter and the
ordinary core closure path must still establish a parent theorem. Merely
sharing CAS bytes creates no lemma authority. A canonical batch of concurrent
decisions within one campaign is a later explicit journal-semantics change,
not something the queue may infer. See
[`DISTRIBUTED_PORTFOLIO.md`](DISTRIBUTED_PORTFOLIO.md).

`ExperimentalDistributedCampaignFleet` turns that portfolio design into one
fair coordinator loop: it imports every retained completion first, then
advances each independently journaled campaign once and publishes at most one
order per campaign per tick. Four workers can therefore hold child, lemma, or
control-campaign leases concurrently without adding a journal writer or
speculating beyond any campaign's causal frontier. The UI's campaign selector
exposes those journals through one explicitly non-atomic operational view.

The Cubic adapter's current declared coordinator digest does not enumerate an
imported semantic source closure as completely as the exact-spider adapter's
inventory. The first model-backed transport experiments were therefore
correctly scoped to Exact-Spider. Strengthen Cubic's declared closure before
advertising Cubic work as distributed-capable.

The seven protocol steps are complete at the local POC boundary. Before a
theorem-scale single-VM campaign, finish and retain this integration evidence:

1. freeze one clean commit, theorem statement/status snapshot, target adapter,
   route inventory, child/parent scopes, budgets, stop rules, and UI steering
   policy;
2. pass portable, distributed, Linux, Lean, browser, target, normal/`-O`,
   restart/fault, process-supervisor, portfolio, and archive/reopen gates;
3. provision the pinned eight-vCPU/four-worker manifest, mTLS material, shared
   broker/control SQLite database, filesystem CAS, fixed ports, and owner-only
   paths below `/root/proofgraph-runs`;
4. run two overlapping live model actions, including hosted source retrieval,
   followed by overlapping child campaigns and one checked parent join;
5. run bounded no-model and model-backed target rehearsals at intended
   concurrency, requiring useful checked causal handoffs and a stable resource
   envelope; and
6. pause mutations and prove the secret-free archive through an independent
   restore/reopen drill before promoting to the theorem budget.

The exact go/no-go conditions and commands are in
[`THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md`](../experiments/THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).
Total Coloring is the current default candidate. Its positive domain adapter,
exact certificate replay, Lean checker-soundness layer, and bounded no-model
rehearsals are implemented; the exact-commit live promotion rehearsal and
archive/restore drill remain launch gates in
[`TOTAL_COLORING_ONBOARDING.md`](../experiments/TOTAL_COLORING_ONBOARDING.md). A
proof-producing UNSAT route is still mandatory before a negative local claim
can be accepted, but is not a prerequisite for this positive discovery
campaign. A network database/object store and second physical host belong to
the later multi-host milestone, not this launch's critical path.

## Later production hardening

The first multi-VM experiment should not be blocked on multi-tenant or
high-availability infrastructure. Before presenting ProofGraph as a production
distributed service, later milestones should add:

- bounded message admission, rate limiting, backpressure, and per-tenant
  resource accounting;
- generalized version negotiation and a migration policy that never
  reinterprets an existing digest under another schema;
- automated coordinator crash failover, leader election, and continuity beyond
  the minimal stale-writer epoch fence;
- multi-writer journal design, if it is ever justified;
- public contributor-service authorization and abuse controls; and
- production operations, availability, and broader fault-injection coverage.

## Verification evidence

Focused regression coverage exercises:

- canonical work/completion round trips and authority invariants;
- concurrent local claims and conflicting completions;
- exclusive coordinator locking across spawned processes, durable epoch
  advance, and closed/forked/superseded-handle rejection;
- strict bounded work/completion wire decoding, manifest rehashing, and nested
  component/work substitution rejection;
- bearer authentication, principal route authorization, epoch-bound remote
  leases, loopback-only plaintext, and the non-loopback TLS requirement;
- independent worker caches, private atomic/fsynced credential-bound completion
  outboxes, current-generation replay, already-durable receipt recovery,
  explicit stale/malformed quarantine, heartbeat, and transient completion
  retries;
- three spawned workers completing three campaigns through the service, then
  exact coordinator import with local terminal/frontier parity;
- the pinned spawn-based Exact-Spider launcher, its immutable 11-route
  bootstrap/topology, independent worker roots, multi-publish polling, bounded
  cleanup after partial setup failure, and coordinator-side restart
  reconciliation;
- injected durable restart at decision/publish, completion/import, and
  terminal/acknowledgement boundaries, plus a raced heartbeat expiry and stale
  generation rejection;
- campaign-filtered `mode=ro` fleet observation that reports overdue leases
  without expiring them and does not disclose transport secrets or payloads;
- the web UI's operational queue/consumer projection and explicit
  non-authoritative, cross-store-non-atomic status;
- exact work reconstruction at the coordinator acceptance seam;
- rejection of an in-flight result after an adapter-identity upgrade without
  closing the open journal decision;
- successful retry and idempotent acknowledgement under the original adapter
  identity;
- rejection of an upgraded-identity retry after the original terminal is
  committed;
- byte-preserving replay of historical profile-1 decisions while refusing new
  profile-1 append/publication;
- rejection of source-only adapter identities at publication and completion;
- rejection of completion attempts that alias coordinator construction blobs;
- source-archive transport through distributed completion acceptance between
  distinct worker/coordinator stores, without preloading returned bytes; and
- plan-bound reconstruction of long-running deterministic DFS work, including
  its hard node limit and separately declared/accounted wall-time budget.

The current adapter, distinct-store transport, campaign/distributed-contract,
native-sandbox, and UI focused groups ran 61 tests and passed. An independent
overlapping distributed/journal/adapter gate ran 37 tests and also passed. At
post-repair commit `c4c94b6`, the repository-wide default gate ran 1,776 tests
in 4,394.719 seconds and reported `OK`, with two deliberate opt-in checks
skipped. The skipped checks are the exact mutable-host CaDiCaL toolchain
snapshot and the full offline CaDiCaL rebuild; both remain available
explicitly, and the exact-host verifier remains fail-closed when the recorded
snapshot differs from the current VM. The live spider gate was separate and is
closed by the independently audited batch-1 and batch-2 campaigns recorded
here.

On the experimental branch, 17 durable-broker tests cover restart persistence,
concurrent and deterministic claims, lease fencing at lock and CAS boundaries,
redelivery/dead-letter behavior, canonical/CAS/schema integrity, and real
coordinator accept/crash/replay/acknowledge recovery with exact local terminal
and frontier parity. Before the current launcher/outbox/fault additions, the
2026-08-28 `make check-distributed-poc` checkpoint ran 54 fence, wire, broker,
HTTP, worker, three-process-smoke, Exact-Spider transport, fleet-projection,
and web UI tests in 13.990 seconds and passed. On 2026-08-29 the expanded gate,
including static topology, mTLS, activity, dynamic control, portfolio,
distributed-fault, Exact-Spider launcher, and UI coverage, passed 112 tests in
114.071 seconds. The expanded post-integration portable lane then passed 390
tests in 124.408 seconds; the
Linux isolation/runtime lane passed 51 tests in 352.471 seconds, and the
combined Lean/Linux Cubic and Exact-Spider launcher lane passed 14 tests in
59.907 seconds. The browser lane was not run because this VM does not currently
have the optional Playwright package or Chromium profile. These working-tree
lanes supplement, rather than rewrite, the last 1,776-test repository-wide gate
recorded above.

Those counts are historical checkpoints and do not cover every 2026-08-30
theorem-launch addition named near the top of this document. A focused
working-tree checkpoint has since passed durable-control, pinned-launcher
lifecycle/restart, overlapping process-portfolio, real portfolio-browser,
two-action live model/auth/network with hosted source retrieval, and archive
creation/restore regression gates. No new aggregate count is assigned here,
and the final launch record must rerun and retain the applicable commands on
the clean launch commit. Target integration, bounded distributed target and
capacity rehearsals, and the actual-run archive/restore drill remain separate
NO-GO items.
