# ProofGraph performance branch

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

`dev/framework-performance` began from
`origin/dev/research-poc-integrated` at `76c7f0c`. It began as an experimental,
standalone performance line for the current research framework and did not
merge the older local compatibility/calibration branches.

After the measured performance work, this branch merged the newer
distributed-ready research baseline and became the original home of the
experimental distributed-runtime prototype and cross-platform verifier V2
work. The shared distributed substrate was merged into mainline through
`f72d6db`. This branch now composes the 17 later verifier-bringup commits and
their subsequent CI-integrity and reconciliation follow-ups with mainline
through `30b2756` and `feat/networked-elastic-collaboration` through `46892aa`.
It is an integration line, not a stability or approval signal. See
[`EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](../design/EXPERIMENTAL_DISTRIBUTED_RUNTIME.md) and
[`CROSS_PLATFORM_VERIFICATION.md`](../../verification/CROSS_PLATFORM_VERIFICATION.md) for the exact
scope and nonclaims.

## Current integration disposition

The measured hot-path and compatible distributed substrate from this line are
already in mainline through `f72d6db`. The 17 bringup commits after `360a636`
that add the experimental verifier-V2 and native-Darwin authority work, plus
their subsequent integration follow-ups, remain additive on
`dev/framework-performance`; this reconciliation does not promote them into
mainline or confer production authority. The networked-collaboration branch's
backend-neutral research coordinator, broker schema, HTTP worker contract,
durable control plane, completion outbox, enrollment, recovery, collaboration,
and steering composition are retained without a verifier-specific overload.

The earlier branch experiment that attached worker-environment assertions and
acceptance receipts to the private research broker is intentionally left in
Git history. It predated the current transport and cannot compose with its
claim/completion wire or persisted schema. The production-verifier V2 stack
does not depend on that experiment: it uses separate qualification, deployment
review, approval, authenticated-state, execution-evidence, and closure records.
Any future remote verifier service needs its own versioned backend and wire
protocol rather than reinterpreting the active research broker.

This composition inherits the networked runtime's upgrade boundary: recovery
is for the same build and campaign identity, with no hot upgrades,
mixed-version traffic, or general persistence/projection migration. Existing
runs must retain their original build; drain and acknowledge their work or
archive it as unresolved before stopping that build and starting a fresh
campaign. See the [upgrade and rollout boundary](../../reference/NETWORKED_ADAPTIVE_RUNTIME.md#upgrade-and-rollout-boundary).

The earlier integration audit found that historical-source tests were being
applied to current source and that one real Linux V1 closure fixture was being
run on Darwin. The September 7 test-boundary follow-up separates them:

- Frozen synthetic components are read from exact commit `ca187cc`, and V1
  core/issuer bytes from `30b2756`. Missing Git history fails the test; it does
  not skip or fetch implicitly. Frozen locks and constants remain unchanged.
- The frozen parser test uses declared historical executable identities only
  as an explicit unit fixture. It does not qualify or execute those old
  Python/Lean binaries. Separate unmocked tests require current-source use of
  the old locks to fail closed.
- The pinned-Lean path fixture uses a canonical temporary directory on macOS.
- Portable CI now includes the source-boundary, campaign-runtime-support and
  campaign-observation modules. The one Linux closure execution test is
  guarded on other hosts and required by `make check-historical-runtime-linux`.
- That dedicated Linux CI target executes current-build V1 closure and V1/V2
  reproduction regressions and rejects every skip. It excludes only the
  original host-bound frozen receipt fixture, whose unchanged source and issuer
  constants are checked read-only. Reissuing that exact old receipt requires
  its original source and host runtime; explicit
  `PROOFGRAPH_RUN_FROZEN_V1_RECEIPT=1` refuses successor source bytes.

These tests preserve historical evidence without pretending that a current
checkout or a current Python executable is the old approved runtime. Passing
the selected CI matrix is not a claim that every legacy live-campaign fixture
can be executed on arbitrary hardware.

## Non-negotiable boundaries

Performance work must preserve canonical bytes, deterministic proposal order,
the causal frontier chain, independent verification, quarantine/promotion
boundaries, and research authority-inertness.  In particular, the current
campaign remains a single-writer coordinator.  Parallel action waves would
change action identity because every action binds the mutable frontier; they
require a versioned batch/lease protocol rather than an unreviewed thread pool.

The approved certification core is also historical source evidence. Historical
package locks bind `proofgraph` canonicalization, models, graph, closure,
bundle, manifest, storage, runtime, executor, and SAT/LRAT verifier sources.
Those retained packages and locks are unchanged. Current source files inherit
the networked branch's model-construction fixes and S3 CAS implementation;
their bytes are not the historical locked runtime. Do not relock old evidence
or reuse an old source-bound approval for this checkout. New V2 candidates
must bind the composed source/runtime closure and complete fresh qualification
and the normal review/approval chain.

## Implemented work

- Ramsey colour canonicalization compares fixed-width upper-triangle bitmasks,
  prunes monotone losing candidates, and constructs the canonical model once.
  The certificate and first lexicographic minimizing permutation are exact.
- The research observer caches private projection and event model templates for
  an already validated ledger prefix.  Public models are reconstructed through
  strict wire conversion with no shared `StrictModel` instances at any nesting
  depth, so even a forced model mutation through `object.__setattr__` cannot
  poison the cache.  Every request still synchronizes and validates the
  observation index and rechecks every ordinary and quarantined CAS payload used
  by the projection.  Empty-tail polls avoid semantic replay and event
  reconstruction.  The browser stops automatic polling only after its event
  cursor catches the immutable terminal snapshot prefix.
- A live campaign invocation carries its already verified semantic projection
  between steps.  Durable journal append APIs still cold-validate every
  transition, and startup, reopen, crash recovery, sealing, and explicit audit
  still use full replay.
- Codex JSONL facts are folded in one pass rather than retaining all parsed
  event objects.  C-backed `bytes.splitlines()` remains the framing primitive.
  Error precedence, tool accounting, token facts, and retained raw evidence are
  unchanged.
- The cubic research adapter builds one disposable, thread-local artifact and
  failure index per validated public call instead of repeatedly scanning the
  growing state.  The index is not persisted and has no authority role.
- Cubic observer/planning imports no longer eagerly import NumPy/SciPy.  The
  solver is loaded only if the deterministic fallback actually executes.  Its
  version-2 identity binds the adapter loader and local source closure; the
  loader hashes and executes the exact bound search bytes independently of a
  same-named module already present in `sys.modules`.
- Spider, FourTwos-v5, and cubic live Codex identities now bind the generic
  Codex worker implementation that parses their event streams.  The parser is
  folded in one pass without silently running changed code under an old worker
  identity.
- Research peak-memory telemetry now converts `ru_maxrss` correctly on both
  Linux and Darwin.
- An authority-ineligible native-Darwin shadow executor now runs real
  parameterized Seatbelt probes and bounded execution through an isolated
  absolute launcher. It rejects unsupported memory/process/network requests,
  requires finite timeouts and empty approved output roots, bounds diagnostic
  capture, monitors output quotas, rechecks target/configuration identities, and
  emits backend-neutral differential records. Its version-2 report permanently
  records deprecated/private sandbox interfaces, socket/socketpair,
  dynamic-library, memory, output-quota, TOCTOU, and attestation gaps; neither a
  green probe nor matching Linux behavior grants certification authority.
- A separate native Darwin V2 successor now implements the baseline candidate,
  live qualification, external-review, approval/state, runtime, archive, and
  closure surfaces under distinct ARM64/x86-64 identities. It explicitly binds
  Seatbelt's private/deprecated interface and monitored/final peak-RSS
  acceptance semantics. This is baseline-authority-capable framework work, not
  a live approved deployment or a high-assurance claim; the older shadow lane
  remains unchanged.
- The first concrete native-Darwin production target is the authority-inert
  ARM64 generated-GF(2) positive canary at the baseline tier. Its fresh
  successor corpus has five workflows, five commands, and 15 cases: primary
  and independent statement validation, primary and independent solution
  validation, and dependency audit, each with accepted, ordinary-rejected, and
  malformed/fail-closed coverage. The audit adapter independently recomputes
  the exact `DependencyClosure` from its root `Claim` and supporting
  `EvidenceEdge`; the registry binds current closure V2 and reproduction V3,
  including a materialized exact launcher and caller-supplied runtime-toolchain
  identity. The review-input publisher cross-binds those bytes and the corpus,
  and the native-Darwin candidate bridge reauthors, reconstructs, publishes,
  reopens, and recaptures the exact candidate. All of this remains
  authority-inert and leaves the historical PREAPPROVAL package unchanged.
  The corpus binds current model sources, including upstream compatibility
  fixes. Immutable deployment configuration, independent
  semantic/runtime review, live candidate capture and qualification, deployment
  review, owner approval, and authenticated state remain external gates in
  [`NATIVE_DARWIN_GF2_POSITIVE_CANARY.md`](../../verification/NATIVE_DARWIN_GF2_POSITIVE_CANARY.md).
- An independent, authority-ineligible Linux V2 executor candidate removes the
  historical launcher's request-working-directory import shape without
  changing its frozen bytes. It descriptor-binds the isolated helper and
  initial target launch, requires Landlock ABI 6 plus seccomp and explicit
  `RLIMIT_AS` semantics, bounds parent diagnostic capture, and harvests outputs
  through a bounded descriptor-relative walk. Its strict Linux CI lane and
  adversarial tests produce regression evidence and pre-approval qualification
  input only; authority migration remains gated by
  [`EXECUTOR_V2_MIGRATION.md`](../../verification/EXECUTOR_V2_MIGRATION.md).
  ABI 6 is retained because the worker installs both Landlock IPC scopes:
  external abstract-UNIX connections and signals are denied by the Landlock
  domain itself. Seccomp also denies socket creation, but deliberately permits
  threads and is not treated as a substitute for domain-aware signal scoping.
  ABI 3/4 hosts therefore remain useful development or VM-host environments,
  but they cannot execute this exact V2 authority profile.
- Research-only `StrictModel` classes resolve their postponed type annotations
  once at import.  The locked core decoder and every instance-level validation
  still run; only repeated schema reflection is avoided.  No parsed campaign
  models are cached because force-mutating a returned frozen dataclass could
  otherwise poison later replay.
- A journal integrity pass validates each `(namespace, digest)` CAS object once
  and retains only its byte length for repeated accounting.  The cache is local
  to that one pass, ordinary and quarantine remain separate, and the next
  public pass rereads every referenced object.
- K6 Ramsey coverage generation and both semantic replayers evaluate exact
  triangle masks directly over the 15-bit assignment.  The independent replay
  derives its own edge slots and masks.  The 32,768-entry certificate remains
  byte-for-byte identical.
- Independent Ramsey canonical replay uses its own closed-form upper-triangle
  slot calculation and monotone integer-mask pruning, distinct from the
  primary canonicalizer's weight matrix.
- The optional cubic MILP uses one signed net-flow variable per canonically
  oriented edge instead of two nonnegative directed flows.  The formulations
  have the same feasible binary colourings, and returned candidates still pass
  both exact semantic checkers.  A zero-objective solve may select a different
  valid colouring after this formulation change, so certificate bytes are not
  treated as stable across finder identities.

The original performance-pass source-closure changes intentionally rotate new
cubic finder/live/fallback identities and Spider/FourTwos-v5 live worker/checker
identities. Every pre-branch cubic plan fails closed if reopened for execution
because its plan identities name the historical implementation; read-only
observation remains available under that historical build. A Spider/FourTwos-v5
campaign with an old Codex action already open requires its historical code or
a new campaign, while a state with no open action could propose newly
versioned identities within that performance-pass
implementation. This historical compatibility description does not authorize
opening an old campaign with the composed networked build. The performance
branch does not rewrite or relock historical evidence.

The signed-flow MILP follow-up rotates the finder identity once more.  A plan
prepared by an earlier performance-branch commit therefore also fails closed
before fallback execution and must be prepared again under the current source
closure.

The finder identity deliberately remains a source-closure identity: it does
not yet bind Python, NumPy, SciPy, or HiGHS versions.  Planning, observation,
and promotion remain dependency-free; the optional `cubic3dc-solver` extra
provides the exact NumPy and SciPy versions exercised by CI for fallback
execution.  Solver output remains an untrusted candidate and must pass both
exact semantic checkers, so this reproducibility limitation does not grant
proof authority.  A distributed execution protocol should add a versioned,
toolchain-bound finder descriptor before remote fallback workers are
interchangeable.

## Measured results

Measurements compare `76c7f0c` with this worktree on the same host and inputs.

| Hot path | Before | After | Result |
| --- | ---: | ---: | ---: |
| Ramsey order-8 canonicalization, median | 0.468075 s | 0.012481 s | 37.50x faster |
| Mutation-safe cached exact-16 observer snapshot with CAS revalidation | 0.2160 s | 0.0419 s | 5.2x faster |
| Exact-16 empty-tail event poll with CAS revalidation | 0.2325 s | 0.0219 s | 10.6x faster |
| 40-step research campaign | 43.2984 s | 14.2629 s | 67.1% faster |
| Codex 10,000-event parse peak allocation | 4,117,451 B | 1,312,855 B | 68.1% lower |
| 200 adapter lookups over 200 artifacts | 3.3199 ms | 0.1378 ms | 24.1x faster |
| K6 coverage build | 1.3233 s | 0.0198 s | 67.0x faster |
| K6 primary / independent replay | 1.3365 / 1.3728 s | 0.0102 / 0.0098 s | 131x / 140x faster |
| Complete Ramsey calibration semantic replay | 2.80 s | 0.0615 s | 45.6x faster |
| Independent order-8 Ramsey canonical replay | 0.1550 s | 0.0342 s | 4.5x faster |
| Exact HoG44 cubic MILP fallback, three-instance aggregate | 1.662 s | 0.960 s | 42.2% faster |

Against the first performance commit (`a0714df`), a deterministic 15-step
research campaign fell from a 3.8527 s median to 2.5337 s, a further 34.2%
reduction.  The 40-step median fell a further 41.6% from 24.4304 s to
14.2629 s.  Its terminal and final-frontier digests were exact matches.  An
exact-16 journal replay reduced CAS reads from 40 to 20; four references to one
16 MiB object fell from 58.60 ms to 14.62 ms while retaining only an integer
size in the pass-local cache.

The exact-16 observer's private projection and 63-event cache retained 328,989
bytes under recursive `sys.getsizeof` accounting.  Keeping duplicate canonical
snapshot/event bytes instead measured 432,204 bytes, so private model templates
avoid 23.9% of retained cache memory while preserving fresh public model graphs.

Campaign terminal and final-frontier digests matched the old implementation at
2, 5, 10, 20, and 40 steps.  The 40-step run reduced ledger record reads from
41,213 to 28,013.  Journal append validation still scans prior campaign records,
so long campaigns remain quadratic; this change removes one semantic replay
per step without introducing an authoritative cache.

Ramsey differential tests compare the complete model and certificate against
the former implementation for all 1,100 colourings through order 5, plus
deterministic samples and symmetry/width edge cases through order 8.
The K6 coverage fast path is also compared exhaustively against both former
object-level semantics for all 32,768 assignments, with the golden certificate
digest unchanged at
`sha256:c868ab290e57c380cf175315fcbea8a7b82130a55daf869fcf08f675927d4f48`.
The cached observer snapshot and complete 63-event exact-16 feed are byte-for-
byte identical to the base implementation on the same retained ledger, while
fresh returned objects cannot mutate cache-owned state.

## Historical performance-pass verification snapshot

The counts below record the original performance-pass environment and are not
the current verifier-hardening branch test status. Focused research,
observer/UI, campaign/journal, optional-import, Codex event,
Ramsey differential, and complete cubic adapter state-machine suites pass.  A
repository-wide run with disposable NumPy/SciPy dependencies executed 1,569
tests: 1,200 passed, 103 skipped, 94 failed, and 172 errored.  All ten tests
added by the follow-up optimization pass are in the passing total.  The observed
failure families were already present on the base branch or are
environment-dependent: the repository-pinned Lean executable is absent,
Python 3.14 changes terminal process facts expected by the current runtime
fixtures, and historical lock/toolchain checks consequently fail.  They must
not be hidden by relocking approved packages.

## Coordinated follow-on work

1. Add a rebuildable per-campaign journal projection with explicit SQLite
   generation invalidation, prefix-by-prefix cold-replay parity, and crash and
   external-writer tests.  Never use it as evidence.
2. This branch carries the networked branch's experimental at-least-once
   distributed control plane with one epoch-fenced coordinator, authority-inert static and
   dynamic workers, a durable SQLite broker and control schema, controlled
   claims, idempotent completion outboxes, heartbeat/expiry/redelivery, drain,
   authenticated worker transport, and separate ordinary/quarantine storage.
   The networked checkpoint adds an S3-compatible CAS, external-worker factory,
   enrollment registry, recovery gate, trusted collaboration projection, and
   auditable node steering. The shipped launcher remains within one host
   failure domain. A production multi-host deployment still needs a shared
   transactional broker/ledger/fence, deployed storage and coordinator service,
   managed credential/enrollment lifecycle, and multi-host fault and failover
   validation. See [`NETWORKED_ADAPTIVE_RUNTIME.md`](../../reference/NETWORKED_ADAPTIVE_RUNTIME.md).
3. Qualify each versioned verifier deployment independently. Linux V1 remains
   the historical locked reference; the additive Linux V2 executor, authority
   runtime, evidence generations, and closure successor provide an isolated
   qualification path but do not themselves assert a live approved deployment.
   The older native Darwin research executor remains a Seatbelt differential
   shadow, while the separate native Darwin V2 baseline candidate has its own
   qualification/review/runtime path. The Mac-hosted Linux verifier-VM
   framework remains an intact alternative with exact image/toolchain
   identities and its own adversarial and resource-budget gates; it likewise
   requires live qualification, review, owner approval, and authenticated state
   for production authority. “Appliance” is not a ProofGraph role or authority
   term.
4. Version action-wave identities before parallelizing independent exploration
   or Lean leaves.  Keep the skeptic, final audit, and independent Lean replay
   as quality barriers.
5. Introduce fresh, versioned core successors for cached model schemas,
   one-pass canonical normalization, graph/closure indexes, bundle payload
   indexes, incremental semantic hashing, streamed LRAT parsing, and bounded
   executor output.  Fresh approvals must bind those successor sources.

The exact order-44 trace exposes roughly 555,638 ms (about 9m16s, or 34% of the
observed run) of ideal parallel-wave savings.  That is the largest future win,
but it belongs after the distributed identity and commit protocol is explicit.
