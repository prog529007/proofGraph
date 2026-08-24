# Distributed Research Readiness

Status: single-writer pre-transport contract implemented and software-gated at
`a8ea0bb`; two bounded live research-loop campaigns remain as of 2026-08-24.

ProofGraph does not yet provide a distributed runtime, and distributed
implementation has not started. The intended topology has one state-writing
campaign coordinator and any number of authority-inert workers. Only the
coordinator may hold a `ResearchJournal` or append campaign records. The
single-writer contract for that topology is implemented and tested. Before
work begins on the first distributed POC, both the non-pristine batch-1
recovery rerun and the prospectively frozen, disjoint batch-2 run must complete
without an implementation, provenance, replay, or authority-boundary defect.
A correct mathematically inconclusive outcome may close this gate.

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
digest-bound source archive as an ordinary worker output before a later Lean
action consumes it. A regression test uses distinct worker and coordinator
stores, transfers only declared output blobs, and compiles the reconstructed
goal. No shared checkout or hidden worker filesystem is needed for that
handoff. Component identities cover the direct semantic source closure used to
construct and check those outputs.

## Live campaign evidence and the remaining gate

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

That run exposed two concrete orchestration gaps. First, a leaf-local exhausted
or failed fallback returned no actions for the whole campaign, so the two later
leaves were never attempted. Second, the memo digest was bound into the DFS
request, but the DFS worker did not consume the memo's mathematical content;
the handoff was causal in provenance only. Adding remote workers would not fix
either issue because the coordinator exposed no successor action.

### Implemented finite recovery path and remaining live gate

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

The post-change repository gate precedes the live campaigns. At commit
`a8ea0bb`, it ran 1,775 tests in 4,403.142 seconds and reported `OK`, with two
deliberate opt-in skips. The remaining live work is a batch-1 recovery rerun
and fresh disjoint batch 2. Each launch must pin a clean repository commit
containing the implementation gated at `a8ea0bb`; a documentation-only
descendant does not change that implementation evidence. The software gate
need only be repeated if a live finding changes code.

Batch 1 starts a separate ledger over the old frozen targets. It is a
non-pristine, post-hoc recovery rerun, not a literal resume or import of spider
v1. It counts as live causal-handoff evidence only if its retained action graph
actually traverses the exact causal branch. Batch 2 is the prospective,
disjoint test. A terminal alone is not the acceptance criterion: local route
failure must not suppress later leaves; causal inputs and refined guidance must
remain exactly bound; retained replay and UI inspection must agree with the
ledger; and every result must remain authority-inert. Honest mathematical
inconclusiveness is acceptable. Only after both runs behave correctly should
work start on the distributed POC below.

## First fenced-coordinator distributed POC after the gate closes

The next milestone is a research POC, not a production service. It should
preserve the implemented evidence boundary while adding only what the first
multi-VM experiment needs:

- a durable broker or queue with atomic claim, lease, heartbeat, expiry,
  redelivery, and dead-letter semantics;
- persistent idempotency and conflict detection across coordinator and broker
  restarts;
- authenticated coordinator/worker identities, authorization by worker and
  checker digest, transport encryption, and replay protection;
- a remote CAS protocol or immutable blob distribution layer with digest and
  size verification before execution;
- operational telemetry for queue age, lease loss, duplicate delivery,
  completion rejection, and identity mismatch; and
- focused fault-injection tests at the publish, claim, completion, CAS-write,
  derivation, and journal-append boundaries needed to trust the first
  experiment.

The first distributed implementation should retain one fenced coordinator and
move only authority-inert execution across the transport. Multi-writer journals,
coordinator failover, and transport-level mathematical authority are separate
design problems and are not implied by the pre-transport contract.

## Later production hardening

The first multi-VM experiment should not be blocked on multi-tenant or
high-availability infrastructure. Before presenting ProofGraph as a production
distributed service, later milestones should add:

- bounded message admission, rate limiting, backpressure, and per-tenant
  resource accounting;
- generalized version negotiation and a migration policy that never
  reinterprets an existing digest under another schema;
- coordinator crash failover and an explicit leader-election/fencing design if
  more than one coordinator process can exist;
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
- source-archive transport between distinct worker/coordinator stores; and
- plan-bound reconstruction of long-running deterministic DFS work, including
  its hard node limit and separately declared/accounted wall-time budget.

The focused distributed/campaign suite and the core journal/Cubic integration
suite pass with these invariants. At commit `a8ea0bb`, the repository-wide
default gate ran 1,775 tests in 4,403.142 seconds and reported `OK`, with two
deliberate opt-in checks skipped. The skipped checks are the exact
mutable-host CaDiCaL toolchain snapshot and the full offline CaDiCaL rebuild;
both remain available explicitly, and the exact-host verifier remains
fail-closed when the recorded snapshot differs from the current VM. This green
software gate supports the contract claims above; it does not erase the live
spider causal-handoff gate.
