# SAT/LRAT adapter design for future spider evidence

Status: local SAT/LRAT conformance foundation implemented. The isolated,
unregistered `proofgraph_sat` incubator has strict canonical DIMACS bytes,
complete SAT-model certificates, two separate model replayers, and two
separately implemented strict Python LRAT replayers. A separate clean-room,
build-locked C11 implementation locally enforces the same small-trace profile;
it is not wired to a ProofGraph executor or receipt. An isolated Lean 4.32.2
package also performs its own exact-byte/profile replay, intersects it with a
pinned verified kernel checker, and derives four small closed UNSAT theorems.
An authority-inert CaDiCaL 3.0.1 producer profile, strict outcome parser, and
deletion-only native-LRAT normalizer pass local PHP and R33/K6 conformance.
No generic or ProofGraph-core SAT/LRAT artifact registration, receipt-bound
solver activation, or graceful-spider negative claim exists. A source-only
PHP(5,4) adapter now has one local problem-specific compound-kind registry;
that candidate registry is not core registration and grants no authority.

Checked: 2026-08-13.

## Purpose and boundary

ProofGraph needs a proof-producing SAT path before a finite search may support
a negative graceful-spider result. A solver exit status, timeout, heuristic
exhaustion, or failure of a restricted labeling normal form is not evidence
that a spider is nongraceful.

The intended negative chain is:

```text
exact spider instance and graph
  -> exact encoding manifest and canonical DIMACS
  -> normalized LRAT proof for that exact DIMACS
  -> source-pinned standalone LRAT replay
  -> independent Lean LRAT replay
  -> exact-CNF unsatisfiability
  -> graph-to-CNF soundness bridge
  -> nongracefulness of that exact spider
```

LRAT proves only that one byte-identical formula is unsatisfiable. The final
mathematical conclusion requires a separate theorem proving that every
graceful labeling of the selected graph induces a satisfying assignment of
the exact encoded formula.

This work should begin in an isolated `proofgraph_sat` incubator. It must not
be promoted into the domain-neutral core until the roadmap's multi-adapter
gate is met. The current R(3,3) branching-tree certificate remains a
problem-specific calibration and is not renamed or presented as LRAT.

The first implemented slice deliberately exports no ProofGraph Artifact,
policy, activation, or closure integration and sets
`NEGATIVE_EVIDENCE_AUTHORIZED=false`. This keeps syntax and positive-model
checking incapable of being mistaken for negative proof authority while the
remaining gates below are open.

The second incubator slice adds local conformance replay only. Its LRAT result
records are values recomputed by library calls; they are not certificate
models, registered artifacts, validator receipts, or claim-closing evidence.
The standalone C result line has the same boundary: until a campaign binds its
exact executable, input channels, sandbox, and output receipt, exit zero is
only local conformance evidence.
The same restriction applies to the local Lean theorem pack: its clean build
is formal assurance for embedded fixtures, not an issued ProofGraph validator
receipt.

## Exact formula identity

`proofgraph.sat/CanonicalDimacsCNF@1` should use the raw canonical DIMACS bytes
as the payload. Its SHA-256 digest is the formula identity. Logically
equivalent formulas with different clause or literal order deliberately have
different identities because initial LRAT clause identifiers depend on input
order.

The first wire profile, `strict-dimacs-cnf-v1`, should require:

- ASCII with LF line endings and exactly one final LF;
- first line exactly `p cnf V C`;
- no comments, blank lines, tabs, carriage returns, NULs, leading or trailing
  spaces, leading zeroes, `+`, or `-0`;
- exactly one complete clause and one terminating `0` per subsequent line;
- exact header counts and literals bounded by `1..V`;
- no repeated or complementary literal within one clause; and
- preservation of clause and literal order, with initial clause IDs `1..C`.

The parser must apply explicit positive limits to bytes, line length,
variables, clauses, total literals, and clause width. Exact integers must
reject booleans. Deep input, overflow, malformed UTF-8/ASCII, and trailing
material fail closed with a typed error.

## Positive evidence

`proofgraph.sat/SATModelCertificate@1` should contain exactly:

```json
{
  "assignment_encoding": "variable-index-ascending-bitstring-v1",
  "formula_payload_digest": "sha256:...",
  "schema_version": 1,
  "values": "0101...",
  "variable_count": 123
}
```

`values[i-1]` is the value of DIMACS variable `i`. The assignment is complete,
including unused declared variables. The certificate does not name a search
algorithm or claim to be a canonical/first model: acceptance means only that
this complete assignment satisfies this exact formula.

Two independent evaluators must parse the DIMACS bytes, recompute the digest,
and evaluate every clause. After SAT decoding for graceful spiders, the
existing primary and independent graceful-labeling validators must also check
the recovered labeling against the original instance and graph.

## Negative evidence

Solver DRAT or FRAT may be an untrusted intermediate, but accepted v1 evidence
should be normalized LRAT. A converter is never counted as a verifier.

`proofgraph.sat/LRATProofTrace@1` is the raw
`dense-full-lrat-text-v1` proof blob and is not sufficient evidence alone.
`proofgraph.sat/CNFUnsatCertificate@1` should bind at least:

```json
{
  "final_empty_clause_id": 234567,
  "formula_clause_count": 1000,
  "formula_payload_digest": "sha256:...",
  "formula_variable_count": 200,
  "initial_clause_ids": "dimacs-line-order-one-based-v1",
  "proof_byte_count": 1234567,
  "proof_format": "dense-full-lrat-text-v1",
  "proof_payload_digest": "sha256:...",
  "proof_step_count": 50000,
  "schema_version": 1
}
```

Both validators receive the certificate, exact CNF blob, and exact LRAT blob,
then recompute every duplicated digest and count.

The normalized LRAT profile should require canonical ASCII/LF tokenization,
dense never-reused addition IDs after the initial clauses, one exact deletion
syntax, sorted unique deletion targets, references only to earlier active
clauses, no extension variables, and complete RUP/RAT checking. The final
action must add the verified empty clause and be followed only by EOF.
Different valid proof traces remain distinct valid payloads rather than being
treated as one canonical mathematical proof.

The implemented local profile fixes the remaining details as follows:

- a flat positive hint list is RUP and must derive conflict;
- RAT uses the first learned literal as pivot and at least one negative group;
  vacuous-RAT-only additions are deliberately outside v1 because Lean 4.32.2
  parses a zero-group action as RUP;
- every active clause containing the negated pivot has exactly one group, in
  ascending clause-ID order;
- learned literals are bounded by the largest variable actually occurring in
  the initial clauses, not merely the DIMACS header, so Lean conversion cannot
  silently drop an unrepresentable action;
- deletion lines are exactly `1 d ID... 0`, contain at least one sorted unique
  active ID, and consume no learned-clause ID; and
- the in-memory Python profile caps cumulative semantic work at 67,108,864
  literal visits, charged before every clause scan, RAT assignment copy, and
  occurrence-index update, without refunds on an early conflict.

Both Python implementations accept exact initial-empty, two-step RUP, and
genuine non-vacuous RAT-plus-deletion fixtures that also return true in the
Lean 4.32.2 mathematical checker. They reject malformed IDs, hints, groups,
deletions, trailing actions, unused-header-variable learned literals, and
resource-boundary attacks. This is conformance evidence for small in-memory
traces, not yet the two trusted validator routes described next.

Future authoritative acceptance requires two genuinely different
implementations:

1. a source-pinned standalone strict process in the network-disabled,
   resource-limited executor; and
2. Lean 4.32.2 replay through a source-pinned `lrat-catcher` closure, with the
   exact CNF/proof inputs, theorem type, trust class, and axiom audit bound to
   the receipt.

Two wrappers around one checker do not satisfy independence. If Lean uses
`native_decide`, the result must be classified as trusting the native compiler;
a kernel replay is stronger but may be substantially more expensive.

The first implementation now exists as an authority-inert clean-room C11
incubator under `sat_lrat_c/`. Its machine-readable build lock pins source,
GCC version, complete build arguments, executable size, and executable digest;
it independently parses and replays the profile rather than calling either
Python path. Final adversarial review found three-way agreement on hostile and
generated conformant corpora and exact enforcement of the 67,108,864-visit
boundary. This closes the local C implementation checkpoint, not the future
executor/toolchain/CAS/receipt integration described above.

The second implementation now exists locally under `sat_lrat_lean_pack/`.
It uses its own strict raw-byte parser and guided replay before passing the
same parsed actions to a pinned verified kernel checker. Its public soundness
theorem and four exact-byte fixture theorems depend exactly on `propext`,
`Classical.choice`, and `Quot.sound`; no `native_decide` or compiler-trust
axiom is used. A no-initial-unit two-group RAT trace exercises combined RAT
acceptance, while a unit-preload trace is deliberately locked as strict-profile
true and combined false. Thus the route is a sound intersection/subset, not an
acceptance-equivalence claim. Its replay counters also do not yet govern all
work inside the pinned kernel checker, so production execution still needs
the runtime limits and receipts described here.

The Lean 4.32.2 standard-library LRAT path is not, by itself, a checker for the
strict byte profile above: its current parser/replayer does not enforce
addition labels or deletion prefixes. In particular, changing dense learned
IDs to unrelated labels can leave its sequential replay result unchanged.
It can also stop at the first empty addition, silently skip actions that fail
compact conversion, and preload units in ways that do not enforce the exact
guided-hint trace. An action using a variable declared in the DIMACS header
but absent from every initial clause is one concrete skipped-action case.
Therefore a shared Python prevalidator followed by Lean replay is not an
independent exact-byte check. The Lean route must itself parse and prove the
strict-profile predicate (including dense labels and deletion syntax) before
using the mathematical LRAT checker. The standalone C route must enforce the
same profile independently. Non-dense labels, malformed deletion prefixes,
post-empty actions, omitted guided hints, and unrepresentable learned literals
are mandatory reject fixtures for both routes.

## Core evidence-shape gate

The current core validates that every artifact on a leaf evidence edge is
policy-approved and correctly scoped, but it does not yet type artifact roles
or cardinalities per claim/edge. Artifact parent links are import provenance;
they are not recursively added to a `DependencyClosure`. Consequently raw
DIMACS and LRAT blobs must not be independently allowlisted as sufficient
closing evidence.

Until the core has typed evidence roles, the safe package-level pattern is one
problem-specific compound counterexample artifact plus an exact offline route
verifier. For six-arm spiders that compound must bind the selected instance
and graph, encoding manifest, exact CNF and LRAT bytes, both independent
replays, and the formal graph-to-CNF implication. The raw formula/proof remain
explicit validator inputs rather than stand-alone claim-closing artifacts.
Because a leaf `refutes` edge inherits the universal parent scope, the compound
artifact must also state and check the existential-instance-to-universal-
refutation transport; merely assigning the instance-scoped CNF to the root
scope is unsound.

The source-only PHP(5,4) calibration exercises this package-level shape with
exactly one compound kind and four internal roles. Its exact C checker is
compiled and run locally, but the binder returns
`execution_receipt_issued=false`. The generated exact-byte Lean theorem and
audit binder are only a protocol fixture: bounded `decide +kernel` compilation
did not finish and no compiler or audit output is retained. This is distinct
from the small compiler-executed Lean Boolean conformance probes above. The
package has no runtime manifest, policy, validator registry, locks, receipt,
approval, activation, claim, edge, or closure.

## Solver execution and outcomes

The producer pipeline should prefer a pinned solver that emits text LRAT
directly:

```text
canonical DIMACS
  -> pinned solver
  -> untrusted dense-LRAT normalizer
  -> strict boundary validation
  -> C replay and Lean replay
```

Ambient `PATH` lookup is forbidden. The runner must bind executable bytes,
source revision, build/toolchain identity, argv, allowlisted environment,
input/output roles, sandbox/network policy, limits, exit code/status, and raw
stdout/stderr/model/proof/normalized-proof digests.

Outcomes are semantically distinct:

- `found_assignment`: untrusted candidate until both model checks pass;
- `refuted`: untrusted candidate until both LRAT checks pass;
- `unknown`; and
- `resource_limit` or `tool_error`.

Timeout, out-of-memory, malformed output, interrupted conversion, a node
limit, or a missing proof is inconclusive and carries no negative evidence.
A solver receipt is provenance, not a proof.

The current host has no ordinary-PATH SAT solver, `drat-trim`, or
`lrat-check`. Lean's installed toolchain contains CaDiCaL 2.1.2, but that is
not the selected 3.0.1 producer and must not be silently substituted. The
local `sat_cadical` lock identifies the selected 3.0.1 source tree, complete
compiler/link/runtime/header inputs, fixed 95-command build, exact static
binary, and fixtures. Descriptor-capped source inspection/materialization and
an exact offline rebuild now pass. That local report remains receipt-ineligible:
source acquisition, a sandboxed executor-issued build/run receipt, and the host
kernel ABI are not yet bound by a production authority chain.
The SSNC tree contains vendored `lrat-catcher` sources and large retained proof
artifacts; their existence is useful implementation evidence, not
authorization to import their caches or trust claims.

## Storage and resource gate

Current core storage and validator interfaces are byte-oriented. That is
adequate for small conformance fixtures but cannot honestly support the
largest retained SSNC proofs, which reach hundreds of megabytes per trace.
Before claiming large-proof readiness, add versioned streaming boundaries such
as content-addressed `put_file`/`open_verified` and a path- or descriptor-based
validator interface. Hash and size must be checked while copying or reading,
with symlink, replacement, and time-of-check/time-of-use attacks rejected.

Every activated resource profile needs exact positive limits for formula and
proof bytes, lines/tokens, variables, clauses, literals, clause IDs, live
clauses/literals, assignment bits, wall time, memory, disk, stdout/stderr, and
process count. V1 should reject compressed proof input; a later compressed
profile would need to bind both compressed and expanded identities and cap the
expansion ratio.

The isolated `proofgraph_sat.streaming` incubator now implements the first
storage half of this boundary: a descriptor-pinned local SHA-256 CAS for
uncompressed regular files, with symlink-free component traversal, exact
size/digest identities, prebound-identity ingestion for evidence-facing calls,
and an 8 GiB absolute byte ceiling. Consumers read a private write-sealed
snapshot which is rehashed after use, rather than the mutable CAS inode. It has
a tested path above the small 16 MiB LRAT profile. It is not yet wired to
`Storage`, validator workflows, C/Lean file entry points, executor
disk/stdout limits, or receipts, so it does not by itself close the
large-proof gate described above.

## Spider encoding bridge

The eventual spider encoding manifest must bind:

- the exact six-arm instance and deterministic graph digests;
- encoding version and canonical DIMACS digest;
- deterministic variable and clause-family maps and order; and
- the semantics of every auxiliary variable.

A natural encoding can use vertex-label variables `X[v,l]`, edge-difference
variables `D[e,d]`, and explicitly specified cardinality auxiliaries. For a
negative result the crucial formal direction is:

```text
GracefulLabeling(instance)
  -> exists valuation, Satisfies(valuation, exact parsed CNF)
```

Combining that implication with checked CNF unsatisfiability proves that one
exact spider is not graceful. Full equivalence is desirable but not required
for this negative direction. Auxiliary assignments must be constructed or
proved to exist, not assumed.

The current spider incubator fixes a first exact encoding without auxiliary
cardinality variables. It orders `X[v,l]` vertex-major for `0 <= v,l <= M`,
then `D[e,d]` edge-major for `1 <= d <= M`. Pairwise exactly-one clauses are
emitted in this immutable family order: one label per vertex, one vertex per
label, one difference per edge, one edge per difference, then every ordered
endpoint-label-to-difference link. A second Python implementation regenerates
all clauses and raw DIMACS bytes without importing the primary encoder.
Checked graceful labelings construct complete models, and accepted models
decode back through both graceful-labeling validators.

An authority-inert compound-candidate schema now binds exactly the singleton
instance, deterministic graph, encoding manifest, DIMACS formula, and
normalized LRAT bytes, including their media/profile/digest/size identities.
Its two local validators independently regenerate the exact instance formula
and replay the proof while keeping the provisional universal root scope
separate from the singleton scope. Successful local facts deliberately say
neither that ProofGraph authorized them nor that the root claim is established.
Promotion still requires dual execution receipts, receipt-bound use of the
existing exact Lean composition, and an offline verifier that enforces the one
root-scoped compound role.

An isolated Lean package now proves the formal implication above generically,
proves semantic UNSAT implies absence of a graceful certificate, and renders
the `S(2^6)` formula byte-for-byte identically to all 71,534 Python DIMACS
bytes. A second isolated Lean package composes that implication with exact
canonical-DIMACS parser identity and strict-plus-kernel LRAT acceptance for the
same bytes. The executable encoding remains bounded to 32 edges, unregistered,
and has no concrete spider UNSAT outcome, runtime receipt, promotion into a
registered root-scoped receipt-bound evidence role, or negative-evidence
authority. The bridge also proves the elementary
quantifier transport from one exact nongraceful spider to negation of the
explicit universal target.

Cube-and-conquer is outside v1. Proofs under individual assumptions do not
refute the base formula without a separately checked cube-cover and
composition certificate.

## Adversarial test minimum

Tests must cover:

- malformed or reordered DIMACS, header/count lies, sign flips, CRLF/tabs,
  NUL/trailing bytes, huge lines/counts, and duplicate/complement literals;
- partial/extra/wrong-digest models and valid models for another formula;
- truncated/appended LRAT, future/reused/deleted IDs, bad hints/pivots,
  omitted RAT cases, fake empty clauses, extension variables, and whitespace
  parser differentials;
- contradictory solver markers, UNSAT without a proof, stale partial output
  after timeout, path traversal/symlinks/replacement, executable shadowing,
  and the same checker counted twice;
- constructor bypass, subclasses, bool-as-int, deep inputs, unknown fields,
  and public APIs that must reject rather than leak raw exceptions; and
- SAT, trivial empty-clause UNSAT, RUP, genuine RAT, deletion, unused-variable,
  and exact resource-boundary fixtures.

## Delivery order

1. Strict DIMACS parser plus complete-model records and two evaluators — done
   locally, without registration.
2. Strict small-trace Python LRAT conformance replay through two independent
   implementations — done locally, without negative authority.
3. Pinned solver producer profile and deletion-only native-LRAT normalizer —
   done locally with CaDiCaL 3.0.1 PHP and R33/K6 fixtures; offline source
   import verification, fixed toolchain/header closure, exact static rebuild,
   and sandboxed positive producer control are done; executor-issued build/run
   receipts and retained campaign inputs remain.
4. Independently strict, build-locked C replay — done locally without receipt
   or authority integration.
5. Independently strict Lean byte/profile replay, including genuine RAT and
   exact audit fixtures — done locally for small in-memory fixtures; runtime
   receipt and production resource integration remain.
   A source-only PHP(5,4) calibration now fixes a problem-specific compound and
   future C/Lean receipt protocol. Its exact C path executes locally; the
   generated PHP(5,4) Lean theorem did not complete the bounded kernel probe
   and remains explicitly unexecuted source rather than validation evidence.
6. Streaming storage/validation boundary before large-proof claims — a local
   descriptor-pinned SHA-256 CAS primitive is done; validator and receipt
   consumption remain.
7. Exact spider CNF generator plus independent semantics — executable bounded
   scaffold, isolated one-way embedding, and generic exact-byte LRAT
   composition plus universal quantifier transport done; concrete proof
   discharge, root-scoped receipt binding, and registration remain.
8. SAT and UNSAT spider control instances through the full campaign path —
   the exact pinned `S(2^6)` SAT producer result now has a seven-role
   authority-inert envelope, two executable replays, and an exact
   solver-witness Lean theorem; it still lacks executor receipts and an
   approved campaign. A source-only singleton PREAPPROVAL package now records
   only that fixed proposition; no honest nongraceful/UNSAT spider control is
   known.
9. Only then consider promotion beyond the isolated adapter.
