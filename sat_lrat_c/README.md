# Standalone C LRAT conformance replay

Status: isolated, authority-inert incubator implementation. This directory is
not imported by `proofgraph_sat`, registered with the core, named by policy,
or activated by any campaign. A successful run says only that two exact byte
buffers conform to the small `dense-full-lrat-text-v1` replay profile. It does
not create an UNSAT certificate, a validator receipt, or negative evidence.

## Source, license, and build lock

`checker.c` is a clean-room C11 implementation and contains no Python, Lean,
solver, or third-party checker code. It is MIT-licensed by `LICENSE`. The
machine-readable `BUILD_LOCK.json` pins:

- source SHA-256;
- `/usr/bin/gcc` and its exact Ubuntu GCC 15.2.0 version line;
- the complete ordered compiler/linker arguments; and
- the resulting ELF size and SHA-256 on this toolchain.

Build it with:

```text
make -C sat_lrat_c
```

The upstream MIT-licensed `marijnheule/drat-trim` repository's
`lrat-check.c` (release `v05.22.2023`, file last edited July 2023) was assessed
as an ecosystem reference, but it is not vendored, linked, wrapped, or copied.
Its permissive DIMACS/LRAT parsing, assertion-based assumptions, and different
label/deletion/resource behavior do not enforce this frozen byte profile.
There is therefore no upstream runtime dependency or upstream source that can
silently move. If a future route vendors an upstream checker instead, it needs
its own full commit and file-digest lock plus retained license text; it must not
replace this implementation while being counted as an independent route.

## Exact input boundary

Invocation is exactly:

```text
proofgraph-lrat-conformance-c FORMULA.cnf PROOF.lrat
```

Both arguments must resolve at open time to regular, non-symlink final path
components. The process opens each once with `O_NOFOLLOW | O_NONBLOCK`, so a
FIFO cannot stall before the type check, checks `fstat` before allocation,
reads the declared regular-file size completely, rejects growth/truncation,
and rechecks identity and size on the same descriptor. The bytes actually
replayed are then immutable in private bounded buffers.

This is deliberately an in-memory conformance profile:

- formula and proof buffers are each capped at 16 MiB before allocation;
- formula/proof lines are capped at 1 MiB/2 MiB by a complete raw scan before
  token or semantic allocations;
- only ASCII, canonical single spaces, LF, exactly one final LF, and no blank
  line, CR, tab, or NUL are accepted;
- formula limits are 1,000,000 variables, 1,000,000 clauses, 4,000,000
  literals, and width 100,000; and
- proof limits are 1,000,000 actions/additions/deletions, 16,000,000 tokens,
  clause ID 2,000,000, 2,000,000 live clauses, 4,000,000 learned literals,
  16,000,000 hints/group markers, and 8,000,000 deletion IDs.

All size multiplications are overflow-checked. Variable spans and token arrays
are allocated only after the applicable byte, line, token, literal, hint,
deletion, action, and live-clause caps pass. Allocation failure is a resource
rejection. Compressed inputs, streams, devices, FIFOs, and standard input are
outside v1.

The final-component symlink check is useful defense in depth, not a complete
content-addressed storage interface: parent-directory resolution and process
sandboxing belong to a future executor. Large solver proofs must wait for a
new versioned streaming CAS/file-descriptor boundary. The constants here must
not simply be enlarged to claim large-proof readiness.

## Frozen parser and replay semantics

DIMACS is one exact `p cnf V C` header followed by one canonical clause per
line. Header counts are exact. Every literal is in `1..V`; repeated and
complementary literals are rejected. Initial clause IDs are line-order
`1..C`. The checker separately derives the largest variable that actually
occurs in an initial clause. Every learned literal is bounded by that actual
maximum, not merely by header `V`, matching the no-skipped-action boundary
needed by the Lean route.

LRAT actions have exactly one of these forms:

```text
NEXT_ID LITERAL... 0 HINT_OR_GROUP... 0
1 d ACTIVE_ID... 0
```

Addition IDs are dense from `C+1`, never reused, and deletion consumes no
addition ID. Deletion targets are nonempty, strictly ascending, unique, and
active. Learned clauses have unique, noncomplementary literals and no
extension variable.

A flat all-positive hint list is guided RUP and must conflict on its final
hint. Any earlier conflict, satisfied clause, nonunit clause, missing conflict,
trailing hint, or inactive reference rejects. At least one negative group
marker is required to select RAT; v1 intentionally does not encode a
vacuous-RAT-only addition as a flat list.

For RAT, the first learned literal is the pivot. The positive prefix must
propagate without conflict (otherwise the line should have used RUP). Negative
group markers must cover every active clause containing the opposite pivot
exactly once and in ascending clause-ID order. For each partner `D`, replay
checks AT of `C union (D minus {-pivot})`: it negates all of learned `C`, copies
that complete assignment, negates the partner remainder, and then requires
the group's guided conflict. An immediate contradictory remainder permits no
trailing hints. A newly checked empty clause must be the last action and be
followed immediately by EOF, even when the initial formula already contains
an empty clause.

An insertion-ordered, doubly linked literal-occurrence index makes RAT
coverage independent of database scans and keeps surviving IDs ascending
through O(1) unlink operations. The RUP/RAT assignment representation uses
generation-stamped arrays and is unrelated to either Python implementation.

## Exact semantic-work accounting

The absolute cumulative budget is 67,108,864 literal visits. The checker
atomically charges the complete width before:

- initial or learned occurrence-index insertion;
- occurrence-index deletion;
- negating a learned clause;
- scanning any guided hint clause;
- scanning a RAT partner, including locating/skipping the opposite pivot; and
- copying the complete base RAT assignment for each group.

Early conflict does not refund the reservation. The locked PHP and genuine
RAT/deletion fixtures consume exactly 11 and 33 visits, respectively. The test
suite constructs a compact many-partner RAT action whose assignment-copy work
crosses the absolute cap, showing that byte and hint caps cannot be used as a
substitute for cumulative semantic-work accounting.

## Process result protocol

The process writes exactly one deterministic JSON line to stdout and nothing
to stderr. No input path or ambient error text is reflected. Exit codes are:

| Exit | JSON status | Meaning |
| ---: | --- | --- |
| `0` | `conformant` | Exact buffers passed this local profile |
| `2` | `rejected` / `wire` or `semantic` | Malformed or invalid trace |
| `3` | `rejected` / `resource` | An absolute cap/allocation bound fired |
| `64` | `rejected` / `usage` | Invocation shape was wrong |
| `66` | `rejected` / `input` | File open/type/stability/read failed |
| `70` | `rejected` / `internal` | A fail-closed invariant fired |

Success reports the exact formula/proof SHA-256 and byte counts, formula
dimensions, proof action/addition/deletion counts, final fresh empty-clause ID,
profile string, and consumed literal visits. Rejection intentionally reports
only a stable class. Callers must require both exit code and the one-line JSON;
truncated, duplicated, unknown-field, malformed, or contradictory output is a
tool error, never evidence.

## Tests and current evidence

`tests/test_sat_lrat_c.py` builds this source directly. The C process never
imports or executes either Python replayer. The test harness separately uses
the primary Python result as a differential oracle for hostile mutations; that
oracle is not linked to, called by, or shipped with the C route. The checker
accepts all four locked fixtures:

- initial empty formula plus a fresh empty addition;
- two-step `PHP(2,1)` RUP;
- genuine non-vacuous RAT plus deletion; and
- genuine two-group RAT coverage.

Hostile checks cover raw bytes, formula counts, dense/reused IDs, deletion
prefix/order/activity, guided RUP order and trailing hints, full RAT coverage,
bad partners/hints, the actual-initial-maximum rule, final-empty/EOF behavior,
symlinks, long lines, cumulative work, deterministic JSON, and differential
mutations against the frozen Python acceptance profile. GCC 15.2's
`-fanalyzer` is not a clean gate for this source under the locked `-Werror`
flags: it reports path-insensitive false positives in the SHA-256 schedule and
zero-width-clause paths, so no analyzer-clean claim is made. The four fixtures
and a mutation corpus are clean under AddressSanitizer and
UndefinedBehaviorSanitizer (leak detection is disabled on this ptrace-managed
host because LeakSanitizer cannot run there).

These checks are engineering evidence about this isolated executable. They
are not semantic approval and do not make it a trusted ProofGraph route.

## Future receipt integration boundary

No receipt integration exists yet. A future network-disabled executor may
consume this process only after separately binding all of the following:

- reviewed source lock, exact compiler/toolchain closure, build argv, and
  resulting executable digest;
- exact formula and proof CAS identities, safe opened descriptors, argv,
  environment allowlist, sandbox/network policy, and wall/memory/disk/process
  and stdout/stderr limits;
- exit code, raw one-line JSON digest, strict result-schema validation, and
  equality of every recomputed digest/count;
- a genuinely independent strict Lean byte/profile replay; and
- the problem-specific encoding manifest and formal graph-to-CNF implication.

Even after that, the raw CNF, LRAT, or this result must not be registered as a
stand-alone leaf-closing artifact. Core evidence-role/cardinality and recursive
dependency binding remain separate gates. Nothing in this directory activates
the six-arm spider campaign.
