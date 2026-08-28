# Distributed Research Readiness

Status: the single-writer pre-transport contract, finite causal research loop,
and experimental local durable broker are implemented. The two-run live gate
closed successfully on 2026-08-24, and the broker/performance line was
integrated for the first distributed POC on 2026-08-28.
Focused native-solver and remote source-handoff repairs prompted by the live
evidence and pre-transport review passed the required post-change repository
gate at `c4c94b6`: 1,776 tests in 4,394.719 seconds, `OK`, with two deliberate
opt-in skips. ProofGraph is now implementing--but does not yet provide--the
first process-split or multi-host distributed POC.

The intended topology has one state-writing campaign coordinator and any
number of authority-inert workers. Only the coordinator may hold a
`ResearchJournal` or append campaign records. The single-writer contract and a
single-machine SQLite/filesystem-CAS transport emulator for that topology are
implemented and tested. The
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
[`SPIDER_EXACT41_EXPERIMENTS.md`](SPIDER_EXACT41_EXPERIMENTS.md).
The experimental implementation and intended deployment mapping are specified
in [`EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](EXPERIMENTAL_DISTRIBUTED_RUNTIME.md).
A local durable broker is not yet a tested process-split or multi-host runtime.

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

## Experimental broker and future transport work

The experimental branch implements `ExperimentalSQLiteResearchBroker` around
the existing canonical work boundary. It is a single-machine emulator for
atomic leases, heartbeat, expiry, redelivery, restart-persistent idempotency,
completion retention, acknowledgement, dead-letter behavior, and full durable
state/CAS integrity checks. Worker output payloads are written and revalidated
in quarantine. A private coordinator composition enforces broker-result
reconstruction, journal acceptance, then non-authoritative acknowledgement in
that order. It uses filesystem CAS and retains one statically exclusive
coordinator. It does not add network transport or coordinator fencing, and the
private APIs have no compatibility guarantee.

The intended production mapping is PostgreSQL for broker/control state,
S3/MinIO for digest-addressed ordinary and quarantine bytes, and pull-based
HTTPS workers authenticated with mTLS and explicit application authorization.
That mapping remains design work until it has a service implementation and
multi-host fault-injection evidence.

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

## First fenced-coordinator distributed POC

The next milestone is a research POC, not a production service. It should
preserve the implemented evidence boundary while adding only what the first
multi-VM experiment needs. Freeze its threat model first: managed trusted VMs,
the exact-spider adapter, one coordinator host, and no public workers,
multi-writer journal, automated failover, or shared global lemma authority.
An authenticated VM principal is not a worker/checker code digest; the
coordinator must map each principal to an allowlisted, pinned bootstrap,
repository, toolchain, and sandbox manifest.

The direct implementation sequence is:

1. Acquire an exclusive process-lifetime lock on the coordinator data
   directory and advance a durable coordinator epoch. Check the epoch and an
   opaque lease token on publication, completion acceptance, and journal append
   so a stale process cannot mutate state. This is operational transport
   metadata and must not silently rewrite canonical mathematical work identity.
2. Build a coordinator-owned SQLite work service behind authenticated HTTPS.
   `pending -> leased -> completed -> accepted/dead-letter` plus server-clock
   lease, heartbeat, expiry, redelivery, immutable conflict retention, and
   restart-persistent idempotency are enough for this POC; an external broker
   is unnecessary.
3. Add decision-first reconciliation: durably append the journal decision,
   then idempotently publish it; restart scans republish open decisions. Durably
   stage the complete inbound bundle and returned bytes before acknowledging
   receipt, accept it into the journal, then acknowledge the queue record.
   Exact completion retry after a committed terminal remains idempotent.
4. Define one canonical network bundle containing the work order, stripped
   action, and digest/size input manifest, and one containing the completion
   plus exact submission, telemetry, checker, and output components. Enforce
   wire byte limits before canonical parsing, exact hashes, replay protection,
   and immutable conflict rules. `ResearchWorkCompletion` alone contains
   references and is not a complete durable transport payload.
5. Serve ordinary coordinator inputs by digest. A worker cache rehashes every
   download; returned bytes enter only durable staging/quarantine and never
   ordinary CAS before acceptance. The existing acceptance/persistence path
   remains the only materialization boundary.
6. Build the pinned worker loop: advertise capability, claim, heartbeat,
   execute, check, and complete using scratch-only local state. A remote checker
   is acceptable only under this managed-VM threat model; untrusted contributor
   attestation is later work.
7. Fault-inject every state boundary: crash after decision/before publish,
   after inbound completion/before terminal, and after terminal/before queue
   acknowledgement; coordinator restart/fence loss; lease expiry/late
   duplicate; conflicting completion; CAS truncation/wrong digest; adapter
   identity mismatch; and worker death/heartbeat loss.
8. Run a deterministic two- or three-VM no-model smoke, then one inexpensive
   live routed campaign. Project queue, lease, worker, retry, and dead-letter
   state into the existing UI before the expensive full experiment.
9. Normalize advisory work keys for relevant graph automorphisms before the
   broad run so equal-arm spider symmetries do not duplicate VM effort. Keep
   equivalence, novelty, and hint-quality scheduling authority-inert.

The first distributed implementation should retain one fenced coordinator and
move only authority-inert execution across the transport. Fencing here means
rejecting stale coordinator mutations; it does not imply automatic coordinator
failover or multiple writers.

The current journal permits exactly one open `ResearchStepDecision` per
campaign, and the runner publishes only its selected action. The first
transport rehearsal can therefore be intentionally serial without changing
authority semantics. To use `N` VMs in the first genuine multi-worker
experiment, the recommended direct path is for the one coordinator to manage
multiple pinned child campaign or lemma shards under a coordinator-owned
portfolio manifest, each with one open order, over a shared immutable artifact
pool. Exact digest and semantic-scope checks govern reuse; a parent coordinator
action explicitly validates and joins checked child artifacts. Merely sharing
CAS bytes creates no lemma authority. Extending one campaign to a canonical
batch of concurrent open decisions is a later explicit journal-semantics
change, not something the queue may infer. Multi-writer journals, automated
coordinator failover, and transport-level mathematical authority remain
separate design problems.

The Cubic adapter's current declared coordinator digest does not enumerate an
imported semantic source closure as completely as the exact-spider adapter's
inventory. Scope the first transport POC to exact spider; strengthen Cubic's
declared closure before advertising Cubic work as distributed-capable.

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
and frontier parity. The broader research suite excluding host-specific Codex
worker fixtures passes 122 tests.
