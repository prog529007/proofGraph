# ProofGraph performance branch

`dev/framework-performance` began from
`origin/dev/research-poc-integrated` at `76c7f0c`. It is an experimental,
standalone performance line for the current research framework. It does not
merge the older local compatibility/calibration branches.

After the measured performance work, this branch merged the newer
distributed-ready research baseline and became the isolated home of an
experimental distributed-runtime prototype and Mac/verifier-appliance contract
scaffolding. The branch name is therefore no longer a stability signal. Do not
use it as a base for mainline, proof campaign, approval, release, or unrelated
agent work. See the root
`EXPERIMENTAL_DISTRIBUTED_BRANCH.md` marker and
[`EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](EXPERIMENTAL_DISTRIBUTED_RUNTIME.md) and
[`MAC_PRODUCTION_VERIFIER.md`](MAC_PRODUCTION_VERIFIER.md) for the exact scope
and nonclaims.

## Non-negotiable boundaries

Performance work must preserve canonical bytes, deterministic proposal order,
the causal frontier chain, independent verification, quarantine/promotion
boundaries, and research authority-inertness.  In particular, the current
campaign remains a single-writer coordinator.  Parallel action waves would
change action identity because every action binds the mutable frontier; they
require a versioned batch/lease protocol rather than an unreviewed thread pool.

The approved certification core is also historical source evidence.  Current
package locks bind `proofgraph` canonicalization, models, graph, closure,
bundle, manifest, storage, runtime, executor, and SAT/LRAT verifier sources.
Those files remain byte-for-byte unchanged on this branch.  Their hot paths
should be optimized only in explicitly versioned successor modules and fresh
approved packages.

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
- Authority-inert experimental verifier-appliance records bind one immutable
  Linux x86-64 appliance identity, an existing version-2 work order, one
  declared runtime observation, and one completion/run receipt without changing
  the existing work/completion bytes or granting authority. Native ARM64 and Intel
  macOS CI exercise the controller-role diagnostics and require the Linux
  appliance/production-host profiles to remain unavailable. This is contract
  scaffolding, not an executor interlock, image, attestation, remote
  service, or production-equivalence claim.
- The version-2 experimental SQLite broker can route an order to an exact
  appliance identity, requires a matching observation at completion, persists
  and revalidates the appliance work binding and run receipt, and prevents
  appliance-bound and legacy consumers from claiming each other's work. This
  rotates only the private experimental broker schema/interface; the canonical
  version-2 research order/completion profiles stay unchanged.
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

These source-closure changes intentionally rotate new cubic finder/live/fallback
identities and Spider/FourTwos-v5 live worker/checker identities.  Every
pre-branch cubic plan fails closed if reopened for execution because its plan
identities name the historical implementation; read-only observation remains
available.  A Spider/FourTwos-v5 campaign with an old Codex action already open
requires its historical code or a new campaign, while a state with no open
action can propose newly versioned identities.  The performance branch does not
rewrite or relock historical evidence.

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

## Verification state

Focused research, observer/UI, campaign/journal, optional-import, Codex event,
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
2. This branch now rehearses the experimental at-least-once distributed control
   plane with one statically exclusive coordinator, authority-inert workers, a
   durable SQLite broker, idempotent completion import,
   heartbeat/expiry/redelivery, and filesystem-CAS inputs and quarantine. The
   production target is PostgreSQL plus S3/MinIO and pull-based HTTPS with mTLS
   and authorization. Coordinator fencing and failover are not implemented.
3. Build a reproducible, read-only x86-64 Linux verifier appliance and
   fresh-boot qualification harness around the experimental identity records.
   Keep journal, trusted checker replay, derivation, and promotion inside it;
   give native macOS only supervision and read-only observation. Test first on
   a dedicated physical Mac in shadow mode. Containers and hosted macOS CI do
   not qualify the appliance.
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
