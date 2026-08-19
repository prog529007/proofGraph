# Round 33: shifted start-three (3,5,e) and (4,4,e) completion

Date: 2026-08-15 UTC

## 1. Exact outcome and authority boundary

This checkpoint adds exactly two isolated constructive Lean modules and their
direct audit modules.  They prove

~~~text
Nonempty (ShiftedThreeArmBlock 3 5 e 2)    for every e >= 5,
Nonempty (ShiftedThreeArmBlock 4 4 e 2)    for every e >= 4,
~~~

and, through the frozen round-29 start-three bridge,

~~~text
S(2,3,3,5,e)    for every e >= 5,
S(2,3,4,4,e)    for every e >= 4.
~~~

The requested family and ray theorems are exactly

~~~text
shiftedThreeFive_startThree_all
twoThreeThreeFive_hubZero_all
shiftedFourFour_startThree_all
twoThreeFourFour_hubZero_all
~~~

No new endpoint theorem, generic splice theorem, root result, or exhaustion
result is introduced.  This report and the transient replay scripts are
authority-inert: they create no ProofGraph record and do not change retained
campaign, root, status, or frontier state.

## 2. Exact finite tables

The (3,5,e) module contains ten literal rows, exactly e=5,...,14:

~~~text
 5: [13,3,14] | [9,6,7,5,11] | [12,4,8,15,10]
 6: [13,12,7] | [9,3,15,5,16] | [14,6,10,8,11,4]
 7: [15,9,17] | [14,4,13,8,10] | [12,5,16,3,6,7,11]
 8: [15,5,18] | [16,4,13,6,17] | [14,8,12,7,10,9,11,3]
 9: [17,6,10] | [14,12,7,15,5] | [13,19,3,18,9,8,11,4,16]
10: [15,5,9] | [11,8,10,17,12] | [18,4,16,7,13,14,6,19,3,20]
11: [18,12,11] | [17,13,8,21,9] | [19,5,20,4,7,15,6,16,14,3,10]
12: [20,5,10] | [17,13,4,22,11] | [19,3,16,15,8,18,12,14,6,9,21,7]
13: [14,9,10] | [19,8,15,18,16] | [21,6,23,3,12,22,4,20,7,11,17,5,13]
14: [19,6,11] | [20,14,13,23,7] | [22,5,16,4,18,10,12,15,8,17,21,3,24,9]
~~~

The (4,4,e) module contains seventeen literal rows, exactly e=4,...,20:

~~~text
 4: [11,3,13,4] | [12,5,9,14] | [6,8,7,10]
 5: [8,6,15,5] | [13,7,3,14] | [12,9,4,11,10]
 6: [7,13,5,8] | [14,9,11,12] | [10,6,15,4,16,3]
 7: [13,7,4,6] | [14,3,12,8] | [15,5,17,9,16,11,10]
 8: [14,4,17,13] | [16,8,5,10] | [15,3,12,6,7,18,11,9]
 9: [16,10,8,15] | [17,5,13,9] | [14,4,7,18,3,12,11,6,19]
10: [15,14,3,20] | [16,6,12,8] | [18,9,17,4,11,13,10,5,19,7]
11: [18,6,16,3] | [19,5,20,4] | [17,8,15,7,13,9,14,11,12,10,21]
12: [13,10,22,7] | [19,15,17,6] | [20,3,21,5,14,8,18,4,12,11,16,9]
13: [15,14,9,17] | [21,3,22,8] | [20,4,16,13,23,6,19,10,12,5,11,7,18]
14: [20,8,15,16] | [21,11,7,18] | [22,5,24,6,14,23,9,3,19,4,17,12,10,13]
15: [18,12,5,10] | [21,7,22,13] | [23,6,25,3,14,11,24,4,20,8,16,17,15,19,9]
16: [21,11,19,5] | [24,8,20,3] | [23,12,15,14,16,10,17,13,18,9,22,7,25,6,26,4]
17: [23,6,20,4] | [25,5,27,3] | [21,9,19,10,18,12,17,13,16,14,15,8,26,7,22,11,24]
18: [24,9,28,3] | [26,12,22,6] | [23,5,27,7,19,13,17,14,16,15,20,11,18,10,21,8,25,4]
19: [24,4,29,3] | [27,6,28,5] | [19,10,18,13,20,14,17,15,16,12,23,7,25,8,22,9,21,11,26]
20: [25,12,22,3] | [27,9,26,5] | [28,4,30,10,17,16,18,15,19,14,20,11,23,8,24,13,21,7,29,6]
~~~

For every row, Lean kernel-checks the three arm lengths, the exact label
interval beginning at three, and the exact difference interval beginning at
one.  A separate parser compared the two private Lean tables to the Python
dictionaries and found exact equality for all 27 rows.

## 3. The two alpha tails

### Low-leaf (3,5,e) tail

The literal e=8 row is an alpha block at cut nine:

~~~text
[15,5,18]
[16,4,13,6,17]
[14,8,12,7,10,9,11,3]
~~~

Every root or internal edge crosses the cut.  The long-arm leaf is three, so
the low-side seam is 9+1-3=7.  For e>=15, set m=e-8, so m>=7.  The already
closed endpoint-six theorem supplies a reflected graceful permutation of
length m beginning at m-7.  Raising the old labels above nine by m and
translating the fresh path by ten makes its first label m+3.  The edge from
the unchanged leaf three therefore has difference m.  The new path supplies
differences 1,...,m-1 and the raised alpha block supplies
m+1,...,m+16.

The finite/tail split is exact: e<=14 uses a literal row and e=15 is the first
tail.  At that boundary the constructed arms are

~~~text
[22,5,25]
[23,4,20,6,24]
[21,8,19,7,17,9,18,3,10,16,11,15,12,14,13].
~~~

### High-leaf (4,4,e) tail

The literal e=11 row is an alpha block at cut eleven:

~~~text
[18,6,16,3]
[19,5,20,4]
[17,8,15,7,13,9,14,11,12,10,21]
~~~

Every edge crosses the cut.  The long-arm leaf is twenty-one, so the
high-side seam is 21-11=10.  For e>=21, set m=e-11, hence m>=10.  The already
closed endpoint-nine theorem supplies a graceful permutation of length m
beginning at nine.  Raising the old high labels by m gives long leaf 21+m;
translating the fresh endpoint path by twelve gives first label 21.  Their
joining difference is m.  Again the fresh internal differences and raised
alpha differences partition 1,...,m+19.

The exact first tail value e=21 has arms

~~~text
[28,6,26,3]
[29,5,30,4]
[27,8,25,7,23,9,24,11,22,10,31,21,12,20,13,19,14,18,15,17,16].
~~~

## 4. Frozen carrier bridge

Both modules reuse the frozen round-29 definitions

~~~text
twoThreeAlphaCore : RootZeroAlphaTwoArmCarrier 2 3 3
rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
~~~

without adding a generic theorem.  If the shifted block has N labels, its
labels are 3,...,N+2 and its differences are 1,...,N.  The carrier arms in the
combined certificate are

~~~text
[N+5,1]
[N+3,2,N+4],
~~~

which contribute the missing labels N+3,...,N+5 and differences
N+1,...,N+5.  The output arm orders are therefore exactly

~~~text
[2,3,3,5,e] and [2,3,4,4,e],
~~~

with edge count e+13 and hub label zero.

## 5. Independent semantic replay

The locked semantic checker independently verifies all 27 literal rows,
both alpha cuts, both leaves and seams, the finite/tail boundaries, e=1000,
the endpoint-six and endpoint-nine dependencies, and the resulting five-arm
certificates.  It also rejects cut-minus-one, cut-plus-one, duplicate-label,
and tail-seam mutations.  Its exact output is

~~~text
PASS: 27 literal shifted rows
PASS: alpha cuts/leaves/seams 9/3/7 and 11/21/10
PASS: shifted and full five-arm probes at finite/tail boundaries and e=1000
PASS: alpha-cut +/-1, 20 duplicate-label, and 4 tail-seam mutations rejected
~~~

Transient replay bindings are:

| Path | Bytes | SHA-256 |
|---|---:|---|
| /tmp/proofgraph_shifted_35_44_audit.py | 8,930 | e6decb655db6d76e35775aa2d97a1f006f5204423e5039c2ea7e7fc006bc1c5b |
| /tmp/frontier_classifier.py | 11,113 | d44ccb40c6814e22edf668502249d65aa2314ff794c070c2e313cf3f1ce5e82c |
| /tmp/proofgraph_round33_frontier_delta.py | 3,042 | 841010a3c977403dcf3c9457609bafacbf394e406ba4e384d9f3e7d5e323c8ac |

These transient programs are independent replay tools, not repository
dependencies or authority sources.

## 6. Direct and marginal bounded coverage

The delta replay starts from the exact post-round-32 union.  Each value below
is a marginal count after removing that prior union; the final column is the
union after both new disjoint rays.

| Universe | Semantics | Prior through r32 | (3,5,e) marginal | (4,4,e) marginal | After r33 |
|---|---|---:|---:|---:|---:|
| maximum arm at most 16 | paper | 3,133 | 12 | 12 | 3,157 |
| maximum arm at most 16 | Lean | 341 | 12 | 13 | 366 |
| total at most 40 | paper | 1,569 | 23 | 23 | 1,615 |
| total at most 40 | Lean | 593 | 23 | 24 | 640 |
| total at most 60 | paper | 10,021 | 43 | 43 | 10,107 |
| total at most 60 | Lean | 1,179 | 43 | 44 | 1,266 |

The direct bounded counts are 12/13, 23/24, and 43/44 respectively for the
(3,5,e)/(4,4,e) rays.  Thus every (3,5,e) direct case is marginal under both
semantics; the paper union already covers the single smallest (4,4,e) case,
(2,3,4,4,4), while the prior Lean union does not.

The first five remaining paper residuals, ordered by total and then
lexicographically, are

~~~text
(2,2,4,6,6)
(2,3,3,6,6)
(2,3,4,5,6)
(2,4,4,4,6)
(2,4,4,5,5)
~~~

Each has total twenty.  These numbers are routing telemetry, not an
exhaustion theorem or frontier mutation.

The exact delta replay output is

~~~text
max16 paper (3133, 12, 12, 3157) lean (341, 12, 13, 366)
total40 paper (1569, 23, 23, 1615) lean (593, 23, 24, 640)
total60 paper (10021, 43, 43, 10107) lean (1179, 43, 44, 1266)
PASS: exact post-round32 marginals and next five residuals
~~~

## 7. Lean audits, builds, and exact source bindings

The two direct audits check both finite endpoints, the exact first tail, lower
and tail five-arm boundaries, e=1000, six mutation examples per family, and
the material axiom surface.  Lean reports only the project's standard
foundations propext, Classical.choice, and Quot.sound where applicable.

All four files passed direct warning-as-error Lean runs.  The retained
workspace also passed

~~~text
lake build -KwarningAsError=true
  ProofGraphSpiderUniversal.ShiftedThreeFiveCompletion
  ProofGraphSpiderUniversal.ShiftedThreeFiveCompletionAudit
  ProofGraphSpiderUniversal.ShiftedFourFourCompletion
  ProofGraphSpiderUniversal.ShiftedFourFourCompletionAudit
~~~

A fresh source-only copy of spider_pack and spider_universal_lean_pack,
excluding inherited .lake directories, rebuilt the same four targets with
warning-as-error and ended with

~~~text
Build completed successfully (32 jobs).
~~~

That clean workspace was
/tmp/proofgraph-round33-clean-fresh.pkeuyR.  No build process remained when
the result was bound.

Frozen reused sources are:

| Repository path | Bytes | SHA-256 |
|---|---:|---|
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean | 16,748 | 61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TerminalA0A1A2ThreeComplete.lean | 119,959 | 3d4fba7be379af6f28bc1cf8d3c8b88112a79427ca3c86864b1f530ebe8c3377 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointNineFamily.lean | 14,651 | 2d42e730630e38dac31f52d862e8359cf609ecaff99daca7eb83c88e223e8643 |

Exact new-source bindings are:

| Repository path | Bytes | SHA-256 |
|---|---:|---|
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletion.lean | 6,453 | 401d0cff54a2b70dfbce602ce97e44426d2f7aedc06b37d31970d4adacf89ea0 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFiveCompletionAudit.lean | 4,667 | 60f7bc8ef53d604ccf2e0fd871147bc89dbc9c9cf3e12179bb78237442c7948d |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletion.lean | 7,226 | cae77087792fd9c3baf0b90617e7d814a070869467daca03833208275379a87c |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedFourFourCompletionAudit.lean | 4,574 | 7af9b1c62aa5f8a8b172afb5926b4587341813804db1bf5bb3f00134e20e1b1b |

The modules are isolated and additive: they are not imported by a shared
umbrella, documentation index, test suite, campaign runner, or authority
layer in this checkpoint.

## 8. Explicit nonclaims

This checkpoint does not claim or formalize:

- minimality of either finite table, alpha base, cut, seam, or tail;
- nonexistence of other alpha bases or endpoint constructions;
- a new endpoint-six, endpoint-nine, or generic splice theorem;
- shifted blocks at a start other than three;
- a shifted theorem for arbitrary three-arm profiles;
- hub-zero gracefulness of every five-arm or six-arm spider;
- exhaustion of the paper or Lean bounded universes; or
- any ProofGraph root, campaign, attempt, status, closure, authority, or
  frontier mutation.

It proves exactly the two shifted families and the two hub-zero five-arm rays
stated in Section 1.
