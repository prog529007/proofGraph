# ProofGraph performance branch

`dev/framework-performance` is based on
`origin/dev/research-poc-integrated` at `76c7f0c`.  It is an experimental,
standalone performance line for the current research framework.  It does not
merge the older local compatibility/calibration branches.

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
- The research observer caches immutable projections and event tuples for an
  already validated ledger prefix.  Every request still synchronizes and
  validates the observation index and rechecks every ordinary and quarantined
  CAS payload used by the projection.  Empty-tail polls avoid semantic replay
  and event reconstruction.  The browser stops automatic polling only after
  its event cursor catches the immutable terminal snapshot prefix.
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

These source-closure changes intentionally rotate new cubic finder/live/fallback
identities and Spider/FourTwos-v5 live worker/checker identities.  Every
pre-branch cubic plan fails closed if reopened for execution because its plan
identities name the historical implementation; read-only observation remains
available.  A Spider/FourTwos-v5 campaign with an old Codex action already open
requires its historical code or a new campaign, while a state with no open
action can propose newly versioned identities.  The performance branch does not
rewrite or relock historical evidence.

The finder identity deliberately remains a source-closure identity: it does
not yet bind Python, NumPy, SciPy, or HiGHS versions, and the project currently
declares no solver extra.  Planning, observation, and promotion are therefore
dependency-free, while executing the optional fallback requires those packages
to be installed out of band.  Solver output remains an untrusted candidate and
must pass both exact semantic checkers, so this reproducibility limitation does
not grant proof authority.  A distributed execution protocol should add a
versioned, toolchain-bound finder descriptor before remote fallback workers are
interchangeable.

## Measured results

Measurements compare `76c7f0c` with this worktree on the same host and inputs.

| Hot path | Before | After | Result |
| --- | ---: | ---: | ---: |
| Ramsey order-8 canonicalization, median | 0.468075 s | 0.012481 s | 37.50x faster |
| Cached exact-16 observer snapshot with CAS revalidation | 0.2160 s | 0.0228 s | 9.5x faster |
| Exact-16 empty-tail event poll with CAS revalidation | 0.2325 s | 0.0230 s | 10.1x faster |
| 40-step research campaign | 43.2984 s | 24.4304 s | 43.6% faster |
| Codex 10,000-event parse peak allocation | 4,117,451 B | 1,312,855 B | 68.1% lower |
| 200 adapter lookups over 200 artifacts | 3.3199 ms | 0.1378 ms | 24.1x faster |

Campaign terminal and final-frontier digests matched the old implementation at
2, 5, 10, 20, and 40 steps.  The 40-step run reduced ledger record reads from
41,213 to 28,013.  Journal append validation still scans prior campaign records,
so long campaigns remain quadratic; this change removes one semantic replay
per step without introducing an authoritative cache.

Ramsey differential tests compare the complete model and certificate against
the former implementation for all 1,100 colourings through order 5, plus
deterministic samples and symmetry/width edge cases through order 8.
The cached observer snapshot and complete 63-event exact-16 feed are byte-for-
byte identical to the base implementation on the same retained ledger.

## Verification state

Focused research, observer/UI, campaign/journal, optional-import, Codex event,
Ramsey differential, and complete cubic adapter state-machine suites pass.  A
repository-wide run with disposable NumPy/SciPy dependencies executed 1,559
tests: 1,190 passed, 103 skipped, 94 failed, and 172 errored.  The observed
failure families were already present on the base branch or are
environment-dependent: the repository-pinned Lean executable is absent,
Python 3.14 changes terminal process facts expected by the current runtime
fixtures, and historical lock/toolchain checks consequently fail.  They must
not be hidden by relocking approved packages.

## Coordinated follow-on work

1. Add a rebuildable per-campaign journal projection with explicit SQLite
   generation invalidation, prefix-by-prefix cold-replay parity, and crash and
   external-writer tests.  Never use it as evidence.
2. Define the collaborator-owned distributed protocol: coordinator lease,
   atomic head compare-and-append, idempotent submission, deterministic ordered
   commit, heartbeat/cancel, and content-addressed worker inputs.
3. Version action-wave identities before parallelizing independent exploration
   or Lean leaves.  Keep the skeptic, final audit, and independent Lean replay
   as quality barriers.
4. Introduce fresh, versioned core successors for cached model schemas,
   one-pass canonical normalization, graph/closure indexes, bundle payload
   indexes, incremental semantic hashing, streamed LRAT parsing, and bounded
   executor output.  Fresh approvals must bind those successor sources.

The exact order-44 trace exposes roughly 555,638 ms (about 9m16s, or 34% of the
observed run) of ideal parallel-wave savings.  That is the largest future win,
but it belongs after the distributed identity and commit protocol is explicit.
