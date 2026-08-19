# Round-7 untrusted discovery node: a sharp all-even alpha family

Date: 2026-08-15 UTC

## Authority boundary and result

This file is free-form mathematical discovery output.  It is not a Lean
theorem, a ProofGraph evidence or validation receipt, an activation, a closure,
or a claim-status update.  This worker created no ProofGraph records and edited
no core, Lean, test, or campaign-materializer file.

```text
authority=false
proofgraph_records=0
proofgraph_attempts=0
```

The new paper-level result is an exact alpha `TopFivePathCover` base at the
sharp all-even threshold.  The inherited even alpha zipper turns it into a
branching infinite family `E`.  Every member of `E` lies in the exact residual
`R`, and `E` is disjoint from the round-six family `F`.  Consequently this node
strictly narrows its chosen successor to

```text
R7 = R minus (F union E).
```

It does **not** construct a cover on `R7`, prove `TopFivePathCover` on all of
`R`, prove `FiveArmHubZeroPremise`, or prove the universal six-arm root.

## Frozen context and exact target

The following project files were read as frozen mathematical context.  Their
identities were recomputed in this workspace before the new set subtraction.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` |
| `runtime/spider_universal_round6/topfive_recurrence.md` | 15,481 | `a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7` |
| `runtime/spider_universal_round6/topfive_zipper_formalization.md` | 7,695 | `ad6fdd20f42029d5e6127a22258b67b282d6925a572b2595cd8b1005eed2c966` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |
| `runtime/spider_universal_sixth_campaign/campaign.snapshot.json` | 19,931 | `dc01d0b14328b14eb12283b8926c06a02e8acd9d173f0209ae4b5d4bbb0ccca0` |

For a sorted five-arm profile, put

```text
2 <= a0 <= a1 <= a2 <= a3 <= a4,
M = a0+a1+a2+a3+a4.
```

The broad residual and exact residual are

```text
R0 := a2 >= 3 and a4 >= a0+2,
R  := R0 minus A minus B minus C minus D minus E_W,
```

where, for odd `d`, the already formalized Walecki shapes are

```text
A   ((d+1)/2,d,d,d,d),                   d>=5,
B   ((d+1)/2,d,d,2d,3d),                 d>=3,
C   (d,d,(3d+1)/2,2d,3d),                d>=3,
D   ((d+1)/2,d,d,2d,4d),                 d>=3,
E_W (d,(3d+1)/2,2d,3d,3d),               d>=3.
```

The subscript on `E_W` distinguishes the old Walecki shape from the new family
`E` below.

`TopFivePathCover(a)` asks for five ordered blocks of lengths `a_i` that use
the labels `1,...,M` exactly once, have heads exactly `M-4,...,M`, and have
within-block differences exactly `1,...,M-5`.  The frozen Lean module proves
that concrete data of this form gives a hub-zero graceful labeling.  It does
not assert that such data exists.

The inherited round-six family `F` starts from ordered state

```text
a = (2,4,6,8,11),
h = (15,13,12,14,11),
c = 15
```

and closes under the even alpha zipper update recalled below.  Its base has
exactly one odd arm and the update adds an even number to one arm, so every
profile in `F` has exactly one odd arm.

## Why total 30 is the sharp all-even alpha boundary

An alpha cover across cut `c` has every internal edge crossing the cut.  If
`o` is the number of odd arms, alternation and label counting force

```text
c = (M-o)/2.
```

The signed leaf equation from the frozen round-six report then gives the
necessary bound

```text
M >= 30 + o^2.                                           (1)
```

For an all-even profile, `o=0`, so an alpha cover requires `M>=30` and has
`c=M/2`.  At equality `M=30`, the five low leaves are forced to be exactly
`{1,2,3,4,5}`.  Thus the new base below is not merely small solver output: it
meets the exact symbolic lower bound, uses the forced cut, and uses the forced
leaf set.  In particular, no all-even alpha base with `M<30` exists.  This is
only an obstruction to the alpha strengthening, not to arbitrary top-five or
hub-zero certificates.

## Exact all-even threshold base

The following five blocks have ordered length profile `(2,4,6,8,10)`, total
`M=30`, and alpha cut `c=15`:

```text
[28,3]
[30,6,25,5]
[29,7,21,8,24,1]
[26,9,20,10,19,11,23,2]
[27,12,18,13,17,14,16,15,22,4].
```

Their difference rows are

```text
[25]
[24,19,20]
[22,14,13,16,23]
[17,11,10,9,8,12,21]
[15,6,5,4,3,2,1,7,18].
```

Direct inspection, and the independent checker described below, establish all
of the following exact facts:

* the flattened labels are exactly `1,...,30`;
* the heads are `{26,27,28,29,30}`;
* the displayed differences are exactly `1,...,25`;
* every displayed edge has one endpoint at most `15` and one endpoint above
  `15`; and
* the leaves in block order are `(3,5,1,2,4)`, exactly the forced set.

All five block lengths are even, so their leaves are low.  Writing a low seam
as `leaf=c+1-h` gives the exact seam vector

```text
h = (13,11,15,14,12).                                  (2)
```

This is therefore a complete paper certificate for an alpha
`TopFivePathCover(2,4,6,8,10)`.  Solver status is not being substituted for
the displayed certificate.

## Definition of the branching family `E`

For completeness, the inherited even alpha zipper is restated here.  Suppose
an alpha cover has cut `c` and a selected low leaf `c+1-h`.  Shift every old
label above `c` upward by `2h`, leave every old label at most `c` fixed, and
append to the selected block the labels `c+z` in offset order

```text
L_h = [h+1,h,h+2,h-1,...,2h,1].                         (3)
```

From the old leaf through this list the new differences are

```text
[2h,1,2,...,2h-1].                                      (4)
```

Every old edge crossed the cut, so every old difference rises by `2h`.
Consequently the old differences become `2h+1,...,M+2h-5`, while (4) supplies
`1,...,2h`.  The shifted old labels and (3) partition `1,...,M+2h`, all five
heads shift to the new top five labels, and the new cut is `c+h`.  Thus every
field of `TopFivePathCover` and the alpha property is preserved.

All blocks in the new base are even and the recurrence preserves parity, so
only the low case is needed for `E`.  At the level of the ordered arm and seam
state, choosing any index `i` performs

```text
a_i' = a_i + 2h_i,
h_i' = h_i,
h_j' = h_j+h_i       for j != i,
c'   = c+h_i.                                           (5)
```

Define `E` to be the set of sorted profiles obtained from

```text
a = (2,4,6,8,10),
h = (13,11,15,14,12),
c = 15
```

by any finite word in the five updates (5).  Sorting means reordering whole
blocks only; labels within a block are never sorted.  The base certificate and
the zipper proof establish `TopFivePathCover` for every member of `E`.

This is genuinely branching.  Repeating just one generator gives the five
explicit rays

```text
sort(2+26t, 4,      6,      8,      10),
sort(2,     4+22t, 6,      8,      10),
sort(2,     4,      6+30t, 8,      10),
sort(2,     4,      6,      8+28t, 10),
sort(2,     4,      6,      8,      10+24t),             (6)
```

for every `t>=0`, while arbitrary mixed update words produce additional
states.

## Proof that `E` is a new subfamily of `R`

Put

```text
delta_i = a_i+2h_i-2c.
```

Update (5) leaves every `delta_i` unchanged.  At the base the exact vector is

```text
delta = (-2,-4,6,6,4).                                  (7)
```

Seams never decrease.  After a nonempty update whose last selected index is
`i`, comparison with any other index `j` immediately before that update gives

```text
a_i' - a_j = 2h_j + delta_i-delta_j.                    (8)
```

Using the base seams (2) and deltas (7), the minima of the right side of (8)
over `j != i`, for `i=0,...,4`, are respectively

```text
(18,16,26,26,26).
```

Later seams can only make these bounds larger.  Hence after every nonempty
word the last-updated arm is the unique longest arm, ahead of every other arm
by at least `16`.  The base itself has spread `10-2=8`.  Therefore every state
satisfies `a4>=a0+2` after sorting.

Updates never decrease an arm.  Three ordered base arms already have lengths
at least six, so every sorted state has third arm at least six and in
particular satisfies `a2>=3`.  This proves membership in `R0`.

Every arm of every member of `E` is even.  For odd `d`, Walecki family A has
four or five odd arms, B, C, and `E_W` each have three or four, and D has two
or three.  Thus no member of `E` is in any of A--`E_W`, proving

```text
E subset R.                                             (9)
```

Every member of round-six `F` has exactly one odd arm, whereas every member of
`E` has none.  Hence

```text
E intersection F = empty.                              (10)
```

The base belongs to `E`, so (9)--(10) make the subtraction from `R minus F`
strict, rather than merely notational.

## Independent computation and mutation checks

The base was found by the same transient exact alpha-forest solver class used
in round six.  For the selected profile, the command

```text
/tmp/alpha_topfive_search_noterm 2 4 6 8 10 1000000000 30
```

returned

```text
SAT profile=2,4,6,8,10 M=30 cut=15 nodes=2373358
cert=0|28,3|30,6,25,5|29,7,21,8,24,1|
       26,9,20,10,19,11,23,2|
       27,12,18,13,17,14,16,15,22,4
```

Line breaks in the certificate above are for readability only.  An independent
Python checker did not trust the solver status.  It checked the exact base
labels, heads, difference range, alpha crossings, forced cut, leaf seams, delta
vector, residual inequalities, Walecki exclusion, and every recurrence word of
depth zero through six.  For each child it reconstructed the blocks and checked
the full cover again.  Its final output was

```text
PASS depth_counts=1,5,25,125,625,3125,15625
     recurrence_words=19531 min_last_update_spread=16
     mutation_rejections=63
     sha256=ef35e5be6ce6f52789771709cbc22297e3fea4ea3281c161477c91e88c35872e
```

The digest covers ASCII summaries of every word, cut, seam vector, and sorted
profile in deterministic depth/lexicographic order.  It is reproducibility
telemetry, not authority.

The 63 deliberately invalid variants were:

* the base at each adjacent cut;
* every base seam changed independently by `-1` and `+1`;
* the final two labels of the base's last block exchanged; and
* for each of the five one-step generators, both adjacent cuts, each seam
  independently increased by one, the appended zipper truncated, its final
  label duplicated, and its entire appended order reversed.

Every mutation was rejected by the same semantic checks.  These tests target
the common off-by-one errors in (2)--(5); they are not a replacement for the
symbolic recurrence proof.

Exact transient tool facts were

```text
/tmp/alpha_topfive_search.cpp
  4,152 bytes
  sha256 7540c33b72e700a6ba6f1e1d94aad3b27d04fb53cb7318c351b3a3b8c1236fd6

/tmp/alpha_topfive_search_noterm
  48,680 bytes
  sha256 aeb04fd9609dd8aa322808a19732a59cc4274c169e222711dfb8531ce121fd5c

/tmp/check_round7_even_alpha.py
  7,045 bytes
  sha256 33779ea296f574af52fdea898298932731c2f6f758398888a18c62cd524a124e
```

The solver source and binary hashes match the tool provenance frozen in the
round-six recurrence report.  The current host reported Python `3.14.4`, Linux
`7.0.0-15-generic x86_64`, and `g++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0`; the
binary had been built with `-O3 -std=c++20`.

## Threshold-layer sweep and exact status semantics

As falsification context, all 23 sorted all-even profiles in `R` at the sharp
layer `M=30` were passed to the exact solver with cap `1,000,000,000` and a
12-second deadline per profile.  Fourteen runs returned `SAT`:

```text
(2,2,4,4,18)   (2,2,4,6,16)   (2,2,4,8,14)   (2,2,4,10,12)
(2,2,6,6,14)   (2,2,6,8,12)   (2,2,6,10,10)  (2,2,8,8,10)
(2,4,4,4,16)   (2,4,4,6,14)   (2,4,4,8,12)   (2,4,4,10,10)
(2,4,6,6,12)   (2,4,6,8,10)
```

Only the fully displayed `(2,4,6,8,10)` certificate is promoted to the
paper-level construction in this report.  The other solver answers are
discovery telemetry and are not silently added to `E`.

The other nine runs returned `TIMEOUT`, with these exact entered-state counts:

| Profile | Status | Entered states |
|---|---|---:|
| `(2,4,8,8,8)` | `TIMEOUT` | 21,299,200 |
| `(2,6,6,6,10)` | `TIMEOUT` | 21,233,664 |
| `(2,6,6,8,8)` | `TIMEOUT` | 21,168,128 |
| `(4,4,4,4,14)` | `TIMEOUT` | 21,299,200 |
| `(4,4,4,6,12)` | `TIMEOUT` | 21,430,272 |
| `(4,4,4,8,10)` | `TIMEOUT` | 22,347,776 |
| `(4,4,6,6,10)` | `TIMEOUT` | 21,889,024 |
| `(4,4,6,8,8)` | `TIMEOUT` | 22,216,704 |
| `(4,6,6,6,8)` | `TIMEOUT` | 29,163,520 |

The solver polls its wall-clock deadline every 65,536 entered states.  These
counts therefore record scheduling facts, not exhaustive search boundaries.
There were zero `UNSAT` and zero `NODE_CAP` results in this sweep.  In
particular, none of the nine timeouts is evidence that its profile lacks an
alpha cover, a top-five cover, or a hub-zero graceful labeling.

## Hostile scope check and exact successor

The following failure modes were checked explicitly.

1. Bound (1) is alpha-only.  It cannot obstruct a non-alpha top-five cover or
   an arbitrary hub-zero labeling.
2. The base is proof-carrying because every block and difference is displayed;
   the solver's `SAT` line is not treated as proof.
3. The recurrence requires every old internal edge to cross the cut.  Applying
   the label shift to an arbitrary top-five cover does not uniformly shift old
   differences and is invalid.
4. Sorting is applied only to the five whole arm blocks when naming a spider
   profile.  Sorting entries inside a block would destroy the construction.
5. The all-even parity argument excludes the five Walecki shapes and the
   one-odd family `F`; it does not imply disjointness from any other discovery
   family.
6. The 19,531 checks are checks of recurrence words through depth six, not a
   bounded proof standing in for the quantified zipper argument.
7. The nine interrupted searches are `TIMEOUT`, never `UNSAT`.
8. Existing Lean files formalize relevant zipper kernels and one promoted
   round-six ray, but this new base, the full branching definition of `E`, and
   `E subset R` have not been added to Lean here.

The exact discovery frontier after this node is therefore

```text
R7 = R minus (F union E).                               (11)
```

This is a strict symbolic advance consisting of a new, parity-disjoint
branching infinite family.  It leaves `R7` nonempty and makes no claim that the
universal spider problem is solved.  A direct successor is to formalize the
new base and all five generator assemblies in Lean, while searching the
remaining parity layers and non-alpha complement.
