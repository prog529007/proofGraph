# Proposed graph-campaign sequence

Status: planning only. No problem in this document is activated for search.
Every campaign still requires its own frozen semantic triangle, policy,
validator registry, literature snapshot, sanity cases, and explicit human
approval.

This sequence implements the user's requested progression from small
calibrations to the Ramsey and SSNC golden replays without treating an easier
problem as a substitute for either required historical trace.

## 1. Five-cycle counterexample calibration

Target a deliberately false statement: every finite simple triangle-free graph
is bipartite. The canonical counterexample is the five-cycle `C5`.

This is not a research claim. It is the smallest useful graph-domain exercise
for canonical serialization, predicate checking, witness minimization,
isomorphism reduction, logical scope, and refutation closure.

Exit evidence:

- canonical `C5` bytes and isomorphism-invariant identity;
- independently checked triangle-free, non-bipartite witness;
- verified minimality for graphs on fewer than five vertices;
- Lean theorem connecting the executable predicates to the mathematical
  statement;
- offline result and build reproduction.

## 2. Ramsey `R(3,3) = 6` calibration

Represent a red/blue coloring of the edges of a complete graph canonically.
The lower branch exhibits a coloring of `K5` with no monochromatic triangle;
the upper branch proves that every coloring of `K6` has one.

This remains a known-result calibration, not an open-problem campaign. It adds
color-preserving canonicalization, exhaustive finite coverage, positive and
negative certificates, and a small parametric-family interface.

## 3. Pinned-spine graceful full binary trees

For a rooted full binary tree on `n` vertices, choose a deepest root-to-leaf
path `v_0, ..., v_h` and require a graceful labeling with alternating pinned
values

```text
f(v_(2j))   = j
f(v_(2j+1)) = n - 1 - j.
```

The proposed benchmark first reproduces the reported exhaustive range through
order 23, with larger orders withheld. Only after the semantic and literature
locks are approved may it extend beyond that calibration range. The July 2026
source presents this as a fresh auxiliary conjecture, proves the comb case,
and reports the bounded computation:
[Dumitru--Nacu, 2026](https://arxiv.org/abs/2607.12597).

Artifacts are a canonical recursive tree, a selected deepest path, and a
vertex labeling. The independent checker verifies the tree/path relation,
bijection, pinned values, and exact edge-difference set. A negative result
requires a complete generator plus a checkable UNSAT certificate, not merely a
failed search.

## 4. Six-nontrivial-arm graceful spiders

For sorted integers `2 <= l_1 <= ... <= l_6`, join six paths of lengths `l_i`
at one common endpoint. With `M = sum l_i`, seek a bijection from vertices to
`{0, ..., M}` whose edge differences are exactly `{1, ..., M}`.

This is the first proposed open-frontier campaign. Five nontrivial legs are
covered in the existing literature, while the July 2026 reduction identifies
six arms as the next case:
[Panpa--Imnang--Wasuanankul, 2025](https://onlinelibrary.wiley.com/doi/10.1155/jama/5826777)
and [Dumitru--Nacu, 2026](https://arxiv.org/abs/2607.12597).
Those exact source versions must be archived and hashed, and open status must
be refreshed, before activation.

The tuple itself is the canonical instance. Positive certificates are integer
vertex labelings. Negative certificates require an independently replayable
SAT encoding and proof of unsatisfiability. A meaningful outcome is a
Lean-checked new infinite family, a complete theorem, or a certified
counterexample; a larger finite search bound remains partial evidence.

## 5. Golden replay: doubly saturated Ramsey graphs

The intended target is the general proof described in `/root/ramsey/PROOF.md`,
as clarified by the author. Replay remains blocked until its historical
withholding manifest, allowed-knowledge snapshot, budgets, success criteria,
and source/dependency capsule are frozen.

## 6. Golden replay: SSNC at outdegree eight

The intended target is the exact minimum-outdegree-eight case described in the
proof material under `/root/ssnc`, as clarified by the author. It follows the
Ramsey replay and has the same manifest/replay gate, including clean replay of
the retained CNF/LRAT and Lean trust path.

## Sequencing rule

The first two items are graph-pack conformance tests. Items 3 and 4 are
separate problem versions with separate approvals. Items 5 and 6 remain the
first and second golden historical replays. Passing a calibration never
changes a golden replay's completion status.
