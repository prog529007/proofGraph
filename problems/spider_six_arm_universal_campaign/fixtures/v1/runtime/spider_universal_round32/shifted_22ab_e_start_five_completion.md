# Round 32: the start-five `(2,2,e)` block and five exact rays

Date: 2026-08-15 UTC

## 1. Exact outcome and authority boundary

This checkpoint adds two isolated constructive Lean modules and their direct
audits.  The first proves a graceful-permutation family beginning at label
sixteen for every length at least seventeen.  The second proves

```text
Nonempty (ShiftedThreeArmBlock 2 2 e 4)    for every e >= 5,
```

and combines that block with five explicit start-five alpha carriers.  The
resulting hub-zero five-arm theorems are exactly

```text
S(2,2,3,6,e)   for e >= 6,
S(2,2,3,7,e)   for e >= 7,
S(2,2,4,4,e)   for e >= 5,
S(2,2,4,5,e)   for e >= 5,
S(2,2,5,5,e)   for e >= 5.
```

The reusable endpoint theorem, shifted-block theorem, and generic carrier
splice are formalized; exploratory search intermediates are not promoted to
theorems.  This report and its transient replay scripts are authority-inert.
They create no ProofGraph record and do not revise retained campaign or root
status.

## 2. Boundary-safe endpoint-sixteen recurrence

Define a fixed-head-sixteen graceful permutation of length `n` to be a list
whose head is `16`, whose labels are exactly `0,...,n-1`, and whose consecutive
absolute differences are exactly `1,...,n-1`.  Lean exposes this as

```text
IsEndpointSixteenGracefulPermutation n values
EndpointSixteenGracefulFamily
endpointSixteenGracefulFamily_closed
endpointSixteenReflectedGracefulFamily_closed
```

The recurrence prefix is the thirty-three-label list

```text
[16,n-16,15,n-15,...,1,n-1,0].
```

For every relevant `n`, its labels are the disjoint low/high intervals

```text
0,...,16       and       n-16,...,n-1,
```

and its thirty-two internal differences are

```text
n-32,...,n-1.
```

There are exactly thirty-three literal kernel-checked bases, one for every
length `17..49`.  At the first recursive length `n=50`, put `r=n-33=17`.
Starting from a fixed-head-sixteen graceful permutation of length `r`, reflect
its labels by `x |-> r-1-x`, translate them by seventeen, and append the result
to the prefix.  The translated suffix begins at `r`, so the joining edge from
prefix leaf zero has difference `r`.  Thus the three difference pieces are

```text
1,...,r-1 | r | r+1,...,n-1,
```

while the low, translated-middle, and high label pieces partition
`0,...,n-1`.  Strong induction in steps of thirty-three proves the family for
every `n>=17`.

The equality case `r=17` is intentional.  The older general interior-endpoint
step assumes `17<r` when specialized to endpoint sixteen, so this module gives
the small boundary-safe assembly proof directly instead of silently discarding
`n=50`.  Reflection of the closed fixed-head family also gives a graceful
permutation beginning at `n-17`, exactly the endpoint orientation consumed by
the low-leaf tail.

## 3. The complete shifted start-five family

For each `e=5,...,48`, the module contains literal arms of lengths `(2,2,e)`.
Lean checks that their flattened labels are exactly

```text
5,...,e+8
```

and their three root-path difference lists flatten to exactly

```text
1,...,e+4.
```

The large tail starts from the following literal alpha block at `e=32`, gap
four, and cut twenty-two:

```text
[34,7]
[35,5]
[36,19,28,22,23,21,24,20,25,18,26,16,27,15,29,14,
 30,17,38,13,31,12,32,10,33,9,37,11,40,8,39,6].
```

Every root or internal edge crosses cut `22`; the long leaf is `6`, so its
low-side seam is

```text
22 + 1 - 6 = 17.
```

For `e>=49`, let `m=e-32`, hence `m>=17`.  Take the reflected endpoint-sixteen
path of length `m`, whose head is `m-17`.  Raise every old alpha-block label
above cut twenty-two by `m`, leave every low label fixed, translate the fresh
path labels by twenty-three, and append that path to the raised long arm.  The
old crossing differences all rise by `m`; the fresh path supplies internal
differences `1,...,m-1`; and the leaf-to-head seam supplies difference `m`.
The generic `extendArm2Low` theorem then checks the complete labels and
differences symbolically.  This gives

```text
shiftedTwoTwo_startFive_all
  (e : Nat) (lower : 5 <= e) :
  Nonempty (ShiftedThreeArmBlock 2 2 e 4).
```

The finite/tail split is exact: `e<=48` uses a literal row, and the first tail
value `e=49` uses the endpoint length `17` boundary.

## 4. Generic splice and five carriers

The frozen round-31 dependency

```text
ProofGraphSpiderUniversal.ShiftedTwoTwoThreeFiveCompletion
20,132 bytes
sha256 517f0a768743a02ad76cecfef3b6e54139ce8585e79c3b785ac2793e2ea0bb9b
```

provides the reviewed interleaved bridge.  It orders the output arms as

```text
shifted arm 0 | shifted arm 1 | carrier arm 0 |
carrier arm 1 | shifted long arm.
```

Round 32 packages its use as

```text
twoTwoAlphaCarrier_startFive_hubZero
  {a b e : Nat}
  (2 <= a) (a <= b) (b <= e) (5 <= e)
  (core : RootZeroAlphaTwoArmCarrier a b 5).
```

The five checked carriers are:

| Lean definition | `(a,b)` | arm 0 | arm 1 | ray domain |
|---|---:|---|---|---:|
| `threeSixAlphaCore` | `(3,6)` | `[9,1,8]` | `[6,2,7,4,5,3]` | `e>=6` |
| `threeSevenAlphaCore` | `(3,7)` | `[10,1,9]` | `[7,2,8,4,5,3,6]` | `e>=7` |
| `fourFourAlphaCore` | `(4,4)` | `[8,2,6,1]` | `[7,4,5,3]` | `e>=5` |
| `fourFiveAlphaCore` | `(4,5)` | `[8,1,6,2]` | `[9,3,5,4,7]` | `e>=5` |
| `fiveFiveAlphaCore` | `(5,5)` | `[9,1,6,2,8]` | `[10,3,5,4,7]` | `e>=5` |

For each carrier Lean checks arm lengths, labels `0,...,a+b`, differences
`1,...,a+b`, the exact depth-parity label intervals split at start five, and
alpha crossing at cut four.  The completion module then exposes a named
`Spider`, `armLengths`, `edgeCount`, and `hubZero_all` theorem for every row of
the table.  No duplicate public corollaries are added for the separately found
`(2,6)` and `(2,7)` carriers.

## 5. Direct versus marginal bounded coverage

Coverage telemetry was recomputed against the frozen paper classifier through
round 29, then with the reviewed round-30 and round-31 rays added to the prior
union.  “Direct” counts every profile named by these five new rays in the
bounded universe.  “Marginal” removes profiles already covered by that prior
union.

| Universe | Baseline through r29 | Prior through r31 | r32 direct | r32 marginal | After r32 |
|---|---:|---:|---:|---:|---:|
| maximum arm at most 16 (`11,628` profiles) | 3,052 | 3,077 | 57 | 56 | 3,133 |
| total at most 40 (`5,326` profiles) | 1,411 | 1,460 | 111 | 109 | 1,569 |

The original `(4,4)` target contributes direct/marginal counts `12/12` in the
maximum-arm universe and `24/23` in the total universe.  The extra four rays
contribute `45/44` and `87/86`, respectively.  The exact overlaps are:

```text
(2,2,5,5,5)     already in shifted_equal,
(2,2,4,4,18)    already in K_ray (total<=40 only).
```

After adding round 32, the first remaining total is `18`, with exactly

```text
(2,3,3,5,5) and (2,3,4,4,5).
```

The first remaining profile with prefix `(2,2)` is

```text
(2,2,4,6,6), total 20.
```

These are finite routing diagnostics, not an exhaustion theorem or a frontier
mutation.

## 6. Independent witness and classifier replay

The independent semantic checker reads canonical endpoint and shifted-row
files rather than trusting solver status.  It verifies all thirty-three
endpoint bases, reconstructs and checks every endpoint length `17..1000`,
checks all forty-four finite shifted rows, replays the alpha tail at
`e=49,50,1000`, checks all five carrier parity/crossing semantics, constructs
twenty full five-arm probes, and rejects five independent mutations.

Its output is

```text
PASS endpoint_bases=33 endpoint_range=17..49 endpoint_all=17..1000
recurrence_width=33 shifted_rows=44 shifted_range=5..48
alpha_base=e32/cut22/leaf6/seam17 carriers=5 large_e=1000
composites=20 mutations=5
rows_digest=74ba6731061d17a4b9e387b9d67f8b7448c43352671ec09fd2dcec317efc919a
```

Exact transient identities are:

| Path | Bytes | SHA-256 |
|---|---:|---|
| `/tmp/round32_endpoint16_rows.txt` | 3,036 | `522ea6574da6a65147a44ced8810e92daf4443bc8b27e4d638769e0bcdc98d74` |
| `/tmp/round32_start5_shifted_rows_exact.txt` | 4,109 | `0c40f37a9232427112f6c2d0dcea111d558fa54e272968e8bf677f3e898d57aa` |
| `/tmp/proofgraph_round32_start5_audit.py` | 9,220 | `d563128a7593be4009d64dbe81321520e5d46882b33483a752c8db00827b28d6` |
| `/tmp/shifted_three_graph_search.cpp` | 7,486 | `35e6a4aa16e6300e1aebb01b49557dcb5c21d51d4838e056eb2f07fbf9f84671` |
| `/tmp/shifted_three_graph_search` | 55,184 | `29f91cba50cde2d2cd7bbb37fc35fc75b09c441261c4e2d1185e7a0372322cbb` |

The bounded producer returned a concrete row for every requested `e=5..48`;
the displayed rows, not those status lines, are the proof data checked by Lean
and the independent replay.

The independent delta audit produced

```text
PASS baseline_sha256=d44ccb40c6814e22edf668502249d65aa2314ff794c070c2e313cf3f1ce5e82c
max16={universe:11628, baseline:3052, prior:3077, direct:57,
       marginal:56, intended_direct:12, intended_marginal:12,
       extra_direct:45, extra_marginal:44, after:3133}
total40={universe:5326, baseline:1411, prior:1460, direct:111,
         marginal:109, intended_direct:24, intended_marginal:23,
         extra_direct:87, extra_marginal:86, after:1569}
first_total=18 first_22_total=20
```

Its exact bindings are:

| Path | Bytes | SHA-256 |
|---|---:|---|
| `/tmp/frontier_classifier.py` | 11,113 | `d44ccb40c6814e22edf668502249d65aa2314ff794c070c2e313cf3f1ce5e82c` |
| `/tmp/proofgraph_round32_frontier_delta_audit.py` | 4,377 | `f62a3acbd8427e8683e68691b8ba8a4c22114905959740e0636f1052c42c064c` |

The current host reported Python `3.14.4`, Linux
`7.0.0-15-generic x86_64`, and `g++ 15.2.0`.  None of these transient programs
is a repository dependency or authority source.

## 7. Lean audits and reproducible builds

The endpoint audit covers all bases by the quantified base theorem, unfolds
the exact first recurrence at `n=50`, probes fixed and reflected endpoint
length `1000`, rejects label/difference mutations, and prints the material
axiom surface.

The completion audit checks every carrier literal, finite endpoints `e=5,48`,
the exact reflected endpoint-seventeen path, the exact first tail block
`e=49`, every named ray at its lower boundary and `e=1000`, six mutation
examples, and the material axiom surface.  Lean reports only the project’s
standard foundations `propext`, `Classical.choice`, and `Quot.sound` where
applicable.

The retained workspace passed

```text
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.EndpointSixteenFamily \
  ProofGraphSpiderUniversal.EndpointSixteenFamilyAudit \
  ProofGraphSpiderUniversal.ShiftedTwoTwoStartFiveCompletion \
  ProofGraphSpiderUniversal.ShiftedTwoTwoStartFiveCompletionAudit
```

and each of the four source files passed a direct

```text
lake env lean -DwarningAsError=true <source>
```

run.  A separate source-only copy of `spider_pack` and
`spider_universal_lean_pack`, excluding inherited `.lake` directories, rebuilt
all four targets under warning-as-error and ended with
`Build completed successfully (32 jobs)`.  Its four source hashes match the
retained workspace exactly.  The clean workspace was
`/tmp/proofgraph-round32-clean.d8Ug93`.

| Repository path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamily.lean` | 18,130 | `630d767ebafa30aab6dd7bcc563426b6d884ba969cdb442773c8222146dff084` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSixteenFamilyAudit.lean` | 2,842 | `7950b152f081c9564d8c71bc03a8dfc01ed91d21dbf1e0604e61c60f877c2146` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletion.lean` | 18,487 | `5136bb13638518a8f56542afa509f39f091281d9f055cf4c116e4c6e33974d15` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoStartFiveCompletionAudit.lean` | 8,911 | `5b886aefdb529b7a3147abad42cea55f8e73c1a5d0a1deaa9c08819bfb55d0b3` |

The four modules are isolated and additive.  They are not imported by a
shared umbrella, documentation index, test suite, campaign runner, or
authority layer in this checkpoint.

## 8. Explicit nonclaims

This checkpoint does not claim or formalize:

- minimality of the finite tables, alpha base, carrier list, or recurrence;
- nonexistence of other start-five alpha bases or endpoint seams;
- shifted `(2,2,e)` blocks at starts other than five;
- a shifted theorem for arbitrary three-arm profiles;
- exhaustion of all start-five two-arm carriers;
- hub-zero gracefulness of every five-arm spider;
- gracefulness of every six-arm spider; or
- any ProofGraph root, authority, campaign, attempt, status, closure, or
  frontier mutation.

It proves exactly the endpoint-sixteen family, the shifted start-five
`(2,2,e)` family, the generic start-five carrier splice, and the five named
hub-zero rays stated in Section 1.
