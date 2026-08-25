# Distributed Research Readiness

Status: pre-transport contract ready; experimental local broker implemented on
an isolated branch as of 2026-08-23.

ProofGraph is ready to begin implementing distributed research-node transport,
but it does not yet provide a tested multi-host runtime. The ready topology has
one state-writing campaign coordinator and any number of authority-inert
workers. Only the coordinator may hold a `ResearchJournal` or append campaign
records.

The experimental implementation and intended production mapping are specified
in [`EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](EXPERIMENTAL_DISTRIBUTED_RUNTIME.md).
That work lives on an explicitly experimental branch and does not change this
readiness claim: a local durable broker is not a tested multi-host runtime.
The same limitation applies to the experimental Mac host and appliance-identity
scaffolding in
[`MAC_PRODUCTION_VERIFIER.md`](MAC_PRODUCTION_VERIFIER.md): it defines what a
future deployment must prove, not a production-equivalence claim.

## Ready single-writer topology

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

The exchange verifies canonical checker-result fields and their exact bound
identity, but those hashes are not an execution attestation. A consumer able to
construct arbitrary process memory can construct structurally valid fields.
For the first production-oriented topology, worker bytes therefore remain in
quarantine and the exact checker is rerun inside the qualified, coordinator-side
Linux appliance before derivation or promotion. A genuinely remote checker
requires a separately versioned two-stage protocol or independently verified
attestation; mTLS identity alone is insufficient.

The experimental coordinator implements that replay seam locally: it requires
the checker at publication, resolves digest-checked broker inputs at import,
reruns the checker, and requires the exact worker-side result before campaign
acceptance. Rejection occurs before journal mutation and remains retryable. The
runtime containing that coordinator is not yet a measured or qualified
appliance, so this closes the software trust seam without changing the overall
distributed-readiness status.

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

The following must be designed and tested before claiming multi-host runtime
readiness:

- production PostgreSQL equivalents of the locally rehearsed atomic claim,
  lease, heartbeat, expiry, redelivery, acknowledgement, dead-letter,
  idempotency, and conflict semantics;
- authenticated coordinator/worker identities, authorization by worker and
  checker digest, transport encryption, and replay protection;
- a remote CAS protocol or immutable blob distribution layer with digest and
  size verification before execution;
- an immutable verifier-appliance build and fresh-boot qualification path that
  binds image, kernel, sandbox, Python/libpython/loader, Lean,
  compiler/interposer, solver/checker, and policy closures;
- a trusted coordinator-side checker replay or a new attested two-stage checker
  protocol before remote checked-result fields influence promotion;
- bounded message sizes, admission control, rate limiting, backpressure, and
  per-tenant resource accounting;
- version negotiation for canonical profiles and a migration policy that never
  reinterprets an existing digest under another schema;
- coordinator crash recovery and a versioned journal/epoch/fencing design
  before more than one coordinator process can exist;
- operational telemetry for queue age, lease loss, duplicate delivery,
  completion rejection, and identity mismatch; and
- fault-injection tests covering process death at every publish, claim,
  completion, CAS-write, derivation, and journal-append boundary.

The first distributed implementation retains one statically exclusive
coordinator and moves only authority-inert execution across the transport. The
current protocol has no true coordinator failover or fence. Multi-writer
journals, coordinator failover, transport-level mathematical authority, and
parallel action waves within one campaign are separate design problems and are
not implied by this readiness milestone. Initial parallelism is across
independent campaigns.

## Mac-host readiness boundary

Native Darwin is a controller/observation environment, not the current verifier
environment. The reference verifier uses the versioned Linux x86-64
Landlock/seccomp backend. A Mac becomes production-equivalent only by
supervising an independently qualified Linux x86-64 appliance while authority,
the journal, checker replay, derivation, and promotion remain inside that
appliance.

The new experimental appliance records preserve the version-2 transport bytes:
an authority-inert appliance identity binds the stable image/kernel/runtime and
policy closure; an authority-inert work binding links that identity to one
existing work order; an observation records one boot's exact capabilities; and
a run receipt cross-links those records with the existing completion/attempt.
None grants authority, signs an image, attests execution, or qualifies the
current machine by itself.

Intel Macs may eventually use a full hardware-virtualized x86-64 guest. Apple
Silicon should initially supervise a remote native x86-64 appliance. Containers
and user-mode `linux/amd64` emulation do not supply an identity-bound guest
kernel and cannot be promoted into an appliance qualification. Full-system
emulation remains shadow-only unless it passes unchanged budgets and the same
fresh-boot, differential, recovery, and adversarial gates.

The native macOS GitHub jobs test only Mac-controller role diagnostics and
require the Linux-appliance/production-host profiles to remain unavailable.
They are not an executor interlock. A real qualification lane still requires a
dedicated physical Mac, a fresh appliance boot, no shared checkout or journal mount,
sleep/wake and power-loss injection, clock-discontinuity handling, semantic
parity against native x86-64 Linux, and upgrade/rollback drills. VM snapshots or
clones are unsupported while state is open because the current coordinator has
no epoch or fence.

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
  its separate wall-time budget.

On the experimental branch, the durable-broker suite covers restart persistence,
concurrent and deterministic claims, lease fencing at lock and CAS boundaries,
redelivery/dead-letter behavior, canonical/CAS/schema integrity, and real
coordinator accept/crash/replay/acknowledge recovery with exact local terminal
and frontier parity. The broader research suite excluding host-specific Codex
worker fixtures passes 122 tests.

The focused distributed/campaign suite and the core journal/Cubic integration
suite pass with these invariants. Before the experimental broker was added, the
repository-wide default gate was also green: it ran 1,746 tests in 4,318.922
seconds, with 1,744 passes and two deliberate opt-in skips. That run is retained
as pre-broker baseline evidence, not as verification of the new emulator. The
skipped checks are the exact mutable-host CaDiCaL toolchain snapshot and the
full offline CaDiCaL rebuild; both remain available explicitly, and the
exact-host verifier remains fail-closed when the recorded snapshot differs from
the current VM.
