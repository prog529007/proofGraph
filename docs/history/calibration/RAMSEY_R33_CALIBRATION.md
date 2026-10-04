# Ramsey `R(3,3)=6` calibration

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: **PREAPPROVAL locked package**. The Phase 2 calibration is frozen and
replay-ready, but it has no human semantic approval record or campaign
activation. The package loader reports `eligible_for_search=false`. This is a
known-result conformance calibration, not a novelty claim.

Checked: 2026-08-15.

## Package and lifecycle state

The versioned package is
[`problems/ramsey_r33_calibration/`](../../../problems/ramsey_r33_calibration).
Its six generated package records and locks are current: manifest, acceptance
policy, validator registry, validator implementation lock, reproduction
command lock, and toolchain lock. Their governing identities are:

| Boundary | Exact identity |
|---|---|
| Semantic fingerprint | `sha256:4f8e829913ab15c66ebb1f235e88f37f3f4881340c0e884cce9e3da70be12ae9` |
| Acceptance policy | `sha256:45788cdfa8cd29be31917877c095b5c765a4363133c2261eadce728d4c11c99e` |
| Validator registry | `sha256:9e8cdea55348451663638b69844c191cc465a2329be61a29b39e7b92a18f34a3` |
| Minimum trust classification | `external_checked` |

No approval record is stored for those identities. Consequently there is no
activation, discovery campaign, accepted claim, audit closure, or durable
campaign result. The campaign runner requires an explicit approval file and
fails closed before creating a workspace when none is supplied. The generated
locks therefore express reproducible implementation closure, not permission
to search.

The frozen standalone verifier is reviewer-neutral: like the core approval
model, it requires `approved_by` to be a nonempty trimmed string but does not
hardcode a reviewer identity. Its regression campaign uses an alternate valid
reviewer, while malformed empty, whitespace-padded, and non-string reviewer
values fail closed. This structural check still does not authenticate the
named reviewer.

## Exact boundary

The calibration keeps the lower and upper obligations separate and then
assembles them:

```text
(there exists a red/blue coloring of K5 with no monochromatic triangle)
and
(every red/blue coloring of K6 has a monochromatic triangle).
```

The standalone Lean project proves that conjunction structurally and includes
an explicit restriction/transport theorem to the conventional statement that
six is the least order with the Ramsey `(3,3)` property. The conjunction is
not merely renamed as an equality.

## Executable evidence

The isolated `proofgraph_ramsey` namespace fixes these conventions:

- vertices are `0,...,n-1`;
- complete-graph edges use lexicographic `(u,v)` order with `u<v`;
- assignment bit `i` is the least-significant-first red/blue value of edge
  `i`, with one meaning red;
- triangle witnesses use lexicographic triples, encoded as `2*i` for red and
  `2*i+1` for blue;
- CNF clauses are generated per triangle with the all-red-forbidding negative
  clause followed by the all-blue-forbidding positive clause; consequently a
  witness code is also its exact falsified-clause index; and
- canonicalization enumerates vertex permutations only. A global color swap
  is deliberately not a symmetry.

The exhaustive development checks supporting the package freeze establish:

- all 1,024 labeled `K5` colorings were evaluated;
- exactly 12 avoid a monochromatic triangle;
- `K5` has 34 color-preserving vertex-isomorphism orbits, with one avoiding
  orbit;
- all 32,768 labeled `K6` colorings were evaluated;
- none avoids a monochromatic triangle; and
- the complete ordered upper table replays through the primary semantics,
  the exact CNF, and a separately implemented checker.

Key byte identities at this checkpoint are:

| Item | Digest |
|---|---|
| Fixed labeled K5 coloring | `sha256:6ffcd9e7a9356a40f29af3a518dc69deac3026d888c25e635246de9327fcd403` |
| Canonical K5 coloring | `sha256:239523958c431559573d0f59ef3491f3b40ff896ce95d470a154ee3d514fe9e7` |
| K5 canonical DIMACS | `sha256:9777c3f26ee788b44c93167eeb0d675e8aeebf02d13080f29a31d885a08e4fe8` |
| K6 canonical DIMACS | `sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e` |
| K6 ordered coverage table | `sha256:c868ab290e57c380cf175315fcbea8a7b82130a55daf869fcf08f675927d4f48` |

The K6 table is 324,291 canonical bytes and contains one least witness for
every assignment code from 0 through 32,767. Truncation, reordering,
assignment substitution, and replacement by a later-but-valid witness all
fail closed. That table is a regression fixture, not one of the campaign's
persisted evidence artifacts; the locked upper-route artifact is the compact
branching-tree refutation below.

## Proof-producing branching rehearsal

The fixed CNF also has a separate, deterministic proof-producing search. It
branches on variables in exact lexicographic order, visits the false child
before the true child, and stops a branch only at the least exact CNF clause
already falsified by that partial assignment. Its persisted tree uses dense
preorder node identifiers, has exactly one parent for every non-root node, and
admits no sharing, cycles, padding, skipped variables, or one-sided branches.

For `K5`, the search visits 72 entered nodes and returns complete satisfying
assignment code 220. Its 328-byte assignment certificate has digest
`sha256:df2d507c3adb6d4accbd425c2de223caccb472d0e5ee0ecfcb71f33f0b3a433d`.
For `K6`, it visits 1,975 nodes and returns a 99,439-byte branching-tree
refutation with digest
`sha256:0411f29007662887c23f26414ef73d3c8ed843b45b4f787450dd93844608aa45`.
Its 988 leaves partition and close all 32,768 complete assignments.

Both public verifiers regenerate the exact CNF and canonical DIMACS identity,
derive assignments solely from root-to-node branch paths, and independently
replay every leaf. The second implementation imports neither the producer nor
the primary CNF/semantics modules. Mutation tests reject wrong formula and
encoding identities, malformed object fields even after constructor bypass,
early or nonleast leaves, branch swaps, repeated children, cycles, truncation,
padding, and deep or oversized wire payloads. The node counter increments
when a search state is entered: a limit of 1,974 is inconclusive and carries
no artifact, while 1,975 completes this exact refutation.

## Lean assurance and formal assembly

The package-local Lean project is pinned to Lean 4.32.2 and imports only `Std`.
It contains:

- a checked K5 cycle coloring;
- a structural pigeonhole proof that every K6 coloring contains a
  monochromatic triangle;
- executable triangle/avoidance checker soundness;
- an operational lower-and-upper assembly theorem; and
- an explicit bridge to standard natural-number `<` semantics and the
  conventional least-order theorem.

Every audited helper, checker-soundness theorem, structural K6 theorem, and
root theorem reports no axioms. The sources contain no `sorry`, `admit`,
project `axiom`, `unsafe`, or `native_decide`.

The package mechanically establishes the exact K5 assignment code 220 under
the Python lex-edge, least-significant-bit encoding. Its structural K6 theorem
is an independent mathematical proof and does not masquerade as parsing the
Python branching-tree artifact. The locked validation graph separately binds
the exact lower and upper evidence, formal statements, exact-union coverage,
and lower-plus-upper assembly to the conventional least-order root.

## Replay rehearsal

The frozen runner has three exact routes: K5 lower, K6 upper, and root
assembly. A complete run executes 16 validator workflows. Each route has one
offline result-verification reproduction and one silent Lean-build
reproduction, for six reproductions total.

A temporary end-to-end rehearsal with an explicitly test-only, unauthenticated
approval passed 11/11 tests and all six reproductions. The independent
adversarial offline-verifier suite passed 4/4, including malformed calendar
timestamps, inexact schema versions, altered child receipt authority, and a
nested child-approval split view. These are framework test results only. No
temporary route, claim, closure, trace, or bundle identity is recorded as a
durable approved mathematical result.

### Semantic result identity and run provenance

The campaign report includes a `claim_result_digest` for comparing the stable
semantic outcome of independently eligible runs. It commits only to the
problem manifest, claim, logical scope, and terminal polarity. It deliberately
does not replace the run-specific closure, dossier, bundle, or trace identities:
those retain every measured timing and execution-provenance byte and are
expected to differ across runs.

The semantic projection is non-authoritative. The runner derives it only after
the complete closure is eligible and after the repository-wide contradiction
check passes. In the durable trace it is stored as a canonical report blob,
not as a typed authority record. Possessing or constructing the projection
alone cannot prove a claim or satisfy closure eligibility.

## What this does not establish

The package is versioned and locked, but PREAPPROVAL is deliberately
ineligible. Replay readiness is not semantic approval, campaign activation, or
an accepted result. A future real run still needs a human-reviewed semantic
approval record whose three governing identities exactly match the table
above. The current approval-record schema identifies the reviewer but does not
cryptographically authenticate that identity.

The K6 table and branching tree are bespoke certificates for a tiny fixed
instance. The latter now binds an exact formula to a proof-producing search,
independently replays every branch, and keeps node-limit outcomes
inconclusive. It is still not LRAT, does not exercise RUP/RAT proof checking,
and is not a generic solver adapter. In particular, it does not make negative
graceful-spider results acceptable. Spider readiness additionally needs a
complete graph-to-CNF semantic bridge and a generic proof-producing SAT path
with independently replayable UNSAT evidence for variable instances. The
normal spider-specific package, policy, approval, activation, reproduction,
and closure path also remains absent.

## Commands

```bash
PYTHONPATH=src python3 -m unittest -v \
  tests.test_ramsey_r33_calibration \
  tests.test_graph_pack_ramsey_lean \
  tests.test_ramsey_r33_refutation \
  tests.test_ramsey_r33_domain \
  tests.test_ramsey_r33_package_semantics \
  tests.test_ramsey_r33_lock \
  tests.test_ramsey_r33_offline_verifier

(cd problems/ramsey_r33_calibration && lake build)
python3 tools/lock_ramsey_r33_package.py --check
```

The long campaign rehearsal is:

```bash
PYTHONPATH=src:. python3 -m unittest -v \
  tests.test_ramsey_r33_campaign_e2e
```

It creates only temporary workspaces and uses a clearly marked test-only
approval fixture; it does not issue or persist a semantic approval. A real
invocation of
[`tools/run_ramsey_r33_campaign.py`](../../../tools/run_ramsey_r33_campaign.py)
requires explicit `--approval` and `--workspace` arguments.
