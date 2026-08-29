# Distributed Research Readiness

Status: pre-transport contract ready; experimental local broker and
cross-platform verifier scaffolding implemented on an isolated branch as of
2026-08-25.

ProofGraph is ready to begin implementing distributed research-node transport,
but it does not yet provide a tested multi-host runtime. The ready topology has
one state-writing campaign coordinator and any number of authority-inert
workers. Only the coordinator may hold a `ResearchJournal` or append campaign
records.

The experimental implementation and intended production mapping are specified
in [`EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](EXPERIMENTAL_DISTRIBUTED_RUNTIME.md).
That work lives on an explicitly experimental branch and does not change this
readiness claim: a local durable broker is not a tested multi-host runtime.
The cross-platform verifier boundary, legacy native-Darwin shadow executor, and
separately versioned native Darwin V2 baseline path are described in
[`CROSS_PLATFORM_VERIFICATION.md`](CROSS_PLATFORM_VERIFICATION.md). The V2
framework can route an exactly approved native Mac verifier, but these records
and CI jobs do not themselves qualify, approve, or enable a host or deployment.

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
Worker bytes therefore remain in quarantine and the coordinator reruns the
exact checker before derivation or promotion. The current configured
verification boundary aggregates requirements; it does not establish where
that replay ran. A genuinely remote authoritative checker requires an
identity-bearing runner and a separately versioned two-stage protocol or
independently verified attestation; mTLS identity alone is insufficient.

The experimental coordinator implements the local replay seam: it requires an
exact checker and configured verification boundary at publication, resolves
digest-checked broker inputs at import, reruns the checker, and requires the
exact worker-side result before campaign acceptance. Rejection occurs before
journal mutation and remains retryable. The replay runner/runtime is not yet
identity-bound, isolated, measured, or qualified, so the record is
configuration provenance rather than execution evidence.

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
completion retention, acknowledgement, dead-letter behavior, and integrity
checks over SQLite, canonical broker components, ordinary work inputs, and
quarantined submissions. Journal-owned terminal references remain a journal
replay concern. Worker output payloads are written and revalidated in quarantine.
The private version-4 coordinator composition separates an
unauthenticated worker execution claim from the configured verification
boundary, then enforces broker-result reconstruction, trusted checker
replay, journal acceptance, post-acceptance receipt construction, and atomic
acknowledgement in that order. It uses filesystem CAS and retains one
statically exclusive coordinator. It does not add network transport or
coordinator fencing, and the private APIs have no compatibility guarantee.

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
- independently qualified verifier environments that bind OS, architecture,
  runtime, sandbox, Python/libpython/loader, Lean, compiler/interposer,
  solver/checker, coordinator/checker-runner, and policy closures;
- preservation of the trusted coordinator-side checker replay, or a new
  attested two-stage checker protocol, before any remote checked-result fields
  influence promotion;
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

## Cross-platform verifier readiness boundary

Linux x86-64 remains the historical locked certification reference. Darwin has
both the unchanged authority-ineligible research shadow and a separate native
Darwin V2 baseline candidate. The V2 lane performs real isolation/adversarial
tests and an operational semantic corpus, but
the checked-in Linux/Darwin differential tests currently compare synthetic
fingerprints rather than executing a joined cross-host corpus. Native Darwin V2
uses parent-monitored plus final peak-RSS acceptance rather than a kernel-atomic
aggregate memory quota, does not deny ordinary socket creation or local
socket-pair IPC, and relies on deprecated/private `sandbox-exec`/SBPL
interfaces. Those facts keep it baseline-only rather than high assurance.

The distributed contract is now platform-neutral without pretending those
gaps are solved. A stable worker execution environment is used only for
routing; the worker's lease-bound environment claim is explicitly
unauthenticated. A separate configured verification boundary is supplied by the
coordinator, and a post-acceptance receipt binds that aggregate only after
trusted replay and journal acceptance. The boundary record does not establish
where replay ran. An identity-bearing V2 verifier runtime now exists separately,
but the distributed coordinator must explicitly invoke it and retain its sealed
execution evidence; merely carrying its configured identity is insufficient.
The distributed records remain structural and authority-inert and do not attest
either machine.

Fresh Linux qualification must replace the locked executor's pre-sandbox
module launcher with an isolated absolute helper; the experimental branch does
not rewrite approved historical source identities. An additive,
authority-ineligible low-level Linux V2 executor now implements descriptor-bound
startup plus bounded parent capture/harvesting. The separate production runtime,
factory-sealed validation/audit/reproduction evidence, and generation-separated
closure route are implemented, but they resolve only through retained
qualification evidence, an exact platform-specific external review, one owner
`VerifierApprovalV3`, and authenticated V3 state that enables that approval.
The distributed worker and transport remain outside that authority route.
Native Darwin V2 now has the separate executor, OS/toolchain identity,
adversarial qualification, review schema, runtime, archive, and reproduction
integration needed to enter that same baseline lifecycle; no live deployment
has yet supplied and activated the external records. The Mac-hosted Linux VM
remains a separate, intact alternative. “Appliance” is not a role or authority
term, and containers or ordinary runtime probes are not VM qualification. See
`CROSS_PLATFORM_VERIFICATION.md` for the full gates.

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

On the experimental branch, the durable-broker suite covers restart
persistence, concurrent and deterministic claims, lease fencing at lock and
CAS boundaries, redelivery/dead-letter behavior, environment routing and claim
separation, trusted replay rejection, canonical/CAS/schema integrity, and real
coordinator accept/crash/replay/acknowledge recovery with exact local terminal
and frontier parity. On the current native ARM64 host, `make check-portable`
passes 338 tests, including the platform-conditioned Darwin module; the
dedicated Seatbelt target separately passes all 20 focused shadow-executor
tests.

The focused distributed/campaign suite and the core journal/Cubic integration
suite pass with these invariants. Before the experimental broker was added, the
repository-wide default gate was also green: it ran 1,746 tests in 4,318.922
seconds, with 1,744 passes and two deliberate opt-in skips. That run is retained
as pre-broker baseline evidence, not as verification of the new emulator. The
skipped checks are the exact mutable-host CaDiCaL toolchain snapshot and the
full offline CaDiCaL rebuild; both remain available explicitly, and the
exact-host verifier remains fail-closed when the recorded snapshot differs from
the current VM.
