# Round 34: shifted start-three (3,6,e) and (4,5,e) completion

Date: 2026-08-15 UTC

## 1. Exact outcome and authority boundary

This isolated checkpoint adds one constructive Lean module and its direct
audit.  They prove

~~~text
Nonempty (ShiftedThreeArmBlock 3 6 e 2)    for every e >= 6,
Nonempty (ShiftedThreeArmBlock 4 5 e 2)    for every e >= 5,
~~~

and, through already frozen carrier bridges,

~~~text
S(2,3,3,6,e)    for every e >= 6,
S(2,3,4,5,e)    for every e >= 5,
S(3,3,4,5,e)    for every e >= 5.
~~~

The exact family and ray theorem surface is

~~~text
shiftedThreeSix_startThree_all
shiftedFourFive_startThree_all
twoThreeThreeSix_hubZero_all
twoThreeFourFive_hubZero_all
threeThreeFourFive_hubZero_all
~~~

The third ray is a small carrier amplification discovered before freeze:
the existing `diagonalP7Core` composes with the new `(4,5,e)` shifted block.
The analogous `S(3,3,3,6,e)` composition is intentionally not exposed as a
new API because every one of its profiles is already covered by the
unconditional `terminalA0A1A2Three_d3_to_d6_hubZero` bottom surface.

No new endpoint theorem, generic splice theorem, root result, or exhaustion
result is introduced.  This report and the transient replay scripts are
authority-inert: they create no ProofGraph record and do not change retained
campaign, root, status, or durable-frontier state.

## 2. Exact finite tables

The `(3,6,e)` family contains nine literal rows, exactly `e=6,...,14`:

~~~text
 6: [15,7,9] | [13,3,12,11,4,16] | [14,8,5,10,6,17]
 7: [15,18,6] | [14,3,13,8,10,9] | [16,7,11,5,12,4,17]
 8: [17,7,10] | [16,12,5,13,4,18] | [15,3,14,8,9,11,6,19]
 9: [18,7,11] | [17,20,6,12,10,9] | [16,3,15,8,13,5,14,4,19]
10: [19,7,11] | [18,21,6,12,10,9] | [17,3,16,8,13,20,4,15,5,14]
11: [20,7,13] | [19,12,9,14,6,22] | [18,3,17,8,10,11,15,5,16,4,21]
12: [20,12,10] | [21,7,13,9,14,11] | [19,3,18,8,15,6,23,22,4,17,5,16]
13: [21,12,14] | [20,3,19,8,13,10] | [22,7,15,11,17,5,18,4,23,24,6,16,9]
14: [22,12,14] | [21,3,20,8,15,11] | [23,7,16,10,13,18,5,19,4,24,25,6,17,9]
~~~

Its canonical ASCII serialization has SHA-256
`74c2f0e7cc17d7f1e73494b78c79f9c00648ba45328bea9555317ef0030efed1`.

The `(4,5,e)` family contains ten literal rows, exactly `e=5,...,14`:

~~~text
 5: [13,15,4,10] | [12,3,11,6,16] | [14,7,8,5,9]
 6: [14,8,6,17] | [15,7,10,5,9] | [13,3,12,11,4,16]
 7: [15,18,6,10] | [14,3,13,8,9] | [16,7,5,12,4,17,11]
 8: [15,3,14,8] | [17,7,11,6,19] | [16,18,4,13,5,12,9,10]
 9: [17,20,6,12] | [18,7,11,9,10] | [16,3,15,8,13,5,14,4,19]
10: [17,3,16,8] | [18,11,9,13,10] | [19,7,12,6,21,20,4,15,5,14]
11: [20,7,13,9] | [18,3,17,8,11] | [19,12,10,15,5,16,4,21,22,6,14]
12: [21,7,13,11] | [20,12,9,14,10] | [19,3,18,8,15,6,23,22,4,17,5,16]
13: [22,7,15,10] | [20,3,19,8,14] | [21,12,9,16,6,24,23,4,18,5,17,13,11]
14: [23,7,16,11] | [22,12,14,10,13] | [21,3,20,8,15,9,17,6,25,24,4,19,5,18]
~~~

Its canonical serialization digest is
`c67f19fe2040d4144222ee57a4654c3d36df9f72af11f3548ae2faf522314c65`.
Serialization is ascending `e`, ASCII `e:` followed by comma-separated arms
separated by `|`, with LF after every row.

For all nineteen rows, Lean kernel-checks the three arm lengths, the exact
label interval beginning at three, and the exact difference interval
beginning at one.  The independent checker repeats those tests from its own
locked dictionaries and verifies both serialization digests.

## 3. Shared high-leaf alpha tail

The two pinned alpha bases are

~~~text
(3,6,7): [16,4,18] | [15,5,14,7,11,3] | [13,8,10,9,12,6,17]
(4,5,7): [16,4,13,3] | [15,7,12,5,18] | [14,8,11,9,10,6,17]
~~~

Each is a start-three shifted block whose every rooted edge crosses cut nine.
The long-arm leaf is seventeen, so the high-side seam is `17-9=8`.

For the tail, put `m=e-7`.  The literal table handles all `e<=14`, and the
first tail is `e=15`, where `m=8`.  The frozen endpoint-seven family supplies
a graceful permutation of length `m` beginning at seven.  Raising the old
high labels by `m` and translating the fresh endpoint path by ten makes the
joining edge have difference `m`.  Fresh internal differences are
`1,...,m-1`; raised alpha differences are `m+1,...,m+16`.

At the exact first-tail boundary, the constructed blocks are

~~~text
(3,6,15):
[24,4,26]
[23,5,22,7,19,3]
[21,8,18,9,20,6,25,17,10,16,11,15,12,14,13]

(4,5,15):
[24,4,21,3]
[23,7,20,5,26]
[22,8,19,9,18,6,25,17,10,16,11,15,12,14,13]
~~~

## 4. Frozen carrier bridges and the extra ray

The first two rays reuse the frozen `(2,3)` carrier and standard bridge:

~~~text
twoThreeAlphaCore : RootZeroAlphaTwoArmCarrier 2 3 3
rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
~~~

If the shifted block contains `N=e+9` labels, the lifted carrier arms are

~~~text
[N+5,1]
[N+3,2,N+4].
~~~

They contribute the missing labels and differences `N+1,...,N+5`, giving
arm lists `[2,3,3,6,e]` and `[2,3,4,5,e]`, each with edge count `e+14`.

The new marginal ray reuses the same bridge with

~~~text
diagonalP7Core : RootZeroAlphaTwoArmCarrier 3 3 3.
~~~

Its lifted carrier arms are

~~~text
[N+6,1,N+5]
[N+3,2,N+4],
~~~

so the `(4,5,e)` block produces exactly `[3,3,4,5,e]`, with edge count
`e+15`.  This is a named corollary only; no bridge or carrier definition is
duplicated.

## 5. Independent semantic replay

The deterministic checker independently verifies all nineteen finite rows,
both alpha bases, cut nine, high leaf seventeen, seam eight, the exact
endpoint-seven recurrence, the finite/tail boundaries, tail probes
`e=15,16,37,1000`, and all three five-arm constructions.  It rejects
duplicate-label, difference-swap, cut-minus-one, cut-plus-one, tail-seam,
wrong-endpoint, and endpoint-path mutations.  Its exact output is

~~~text
PASS: exact finite tables rows=19 edges=356
PASS: serialization digests 74c2f0e7... and c67f19fe...
PASS: alpha bases cut=9 high_leaf=17 seam=8
PASS: finite/tail composites=41 e1000=3
PASS: mutations rejected=58
~~~

Transient replay bindings are:

| Path | Bytes | SHA-256 |
|---|---:|---|
| /tmp/proofgraph_shifted_36_45_audit.py | 10,132 | 97a542bec295279049978af53a0e9a1edf82f28f24294b8751bfcc496b82618c |
| /tmp/proofgraph_round34_frontier_delta.py | 3,126 | c8b5775591d2421f8c6c2f401851703525cc28666314ce847ef2f6219bf119a7 |
| /tmp/frontier_classifier.py | 11,113 | d44ccb40c6814e22edf668502249d65aa2314ff794c070c2e313cf3f1ce5e82c |
| /tmp/proofgraph_round33_frontier_delta.py | 3,042 | 841010a3c977403dcf3c9457609bafacbf394e406ba4e384d9f3e7d5e323c8ac |

These transient files are independent replay tools, not repository
dependencies or authority sources.

## 6. Bounded classifier telemetry

The replay starts from the exact post-round-33 classifier union.  For each
ray, `direct` is its bounded size and `marginal` removes everything already
covered at that point in the displayed order.

| Universe | Semantics | Prior r33 | (2,3,3,6,e) direct/marginal | (2,3,4,5,e) direct/marginal | (3,3,4,5,e) direct/marginal | After r34 |
|---|---|---:|---:|---:|---:|---:|
| maximum arm at most 16 | Lean | 366 | 11 / 9 | 12 / 12 | 12 / 12 | 399 |
| maximum arm at most 16 | paper | 3,157 | 11 / 9 | 12 / 11 | 12 / 0 | 3,177 |
| total at most 40 | Lean | 640 | 21 / 19 | 22 / 22 | 21 / 21 | 702 |
| total at most 40 | paper | 1,615 | 21 / 19 | 22 / 21 | 21 / 4 | 1,659 |
| total at most 60 | Lean | 1,266 | 41 / 39 | 42 / 42 | 41 / 41 | 1,388 |
| total at most 60 | paper | 10,107 | 41 / 39 | 42 / 41 | 41 / 23 | 10,210 |

The two previously Lean-covered `(2,3,3,6,e)` cases in every displayed
universe are the Walecki points with `e=9,12`.  On the paper side,
`(2,3,4,5,5)` was already covered by the LOW six-block predicate.

The carrier-amplified `(3,3,4,5,e)` ray is wholly new to the Lean classifier:
it contributes exactly 12, 21, and 41 profiles in the three universes.  The
paper classifier already covers all of this ray through `e=21`; its new
paper cases are `e=22,...,25` under total at most forty and `e=22,...,30`
together with `e=32,...,45` under total at most sixty.  The `e=31` profile is
already covered by an older sufficient predicate.

The omitted carrier amplification `(3,3,3,6,e)`, `e>=6`, has exactly zero
Lean marginal in all three universes.  The replay asserts set inclusion in
the reviewed bottom-surface predicate and therefore excludes the redundant
API intentionally.

Exact delta output:

~~~text
max16 lean (366, 11, 9, 12, 12, 12, 12, 399) paper (3157, 11, 9, 12, 11, 12, 0, 3177)
total40 lean (640, 21, 19, 22, 22, 21, 21, 702) paper (1615, 21, 19, 22, 21, 21, 4, 1659)
total60 lean (1266, 41, 39, 42, 42, 41, 41, 1388) paper (10107, 41, 39, 42, 41, 41, 23, 10210)
PASS: exact post-round33 marginals; redundant (3,3,3,6,e) excluded
~~~

These are classifier counts, not an exhaustion result or a revised durable
frontier.

## 7. Lean audits, builds, and exact source bindings

The audit checks both finite endpoints, both exact first-tail blocks, exact
label and difference intervals, lower and `e=1000` ray boundaries, explicit
`e=15` composite certificates for all three rays, independent mutations, and
the material axiom surface.  Lean reports only the project's expected
foundations `propext`, `Classical.choice`, and `Quot.sound` where applicable.

The main file passed direct warning-as-error compilation.  The retained
workspace passed

~~~text
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.ShiftedThreeSixFourFiveCompletionAudit
Build completed successfully (29 jobs).
~~~

A fresh source-only copy of `spider_pack` and
`spider_universal_lean_pack`, excluding inherited `.lake` directories and
manifests, rebuilt the main and audit targets with warning-as-error and ended
with

~~~text
Build completed successfully (29 jobs).
~~~

The clean workspace was
`/tmp/proofgraph-round34-clean-final.T51Grn`.  No build process remained when
the result was bound.

Frozen reused sources are:

| Repository path | Bytes | SHA-256 |
|---|---:|---|
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean | 16,748 | 61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeEqualAmalgamation.lean | 38,589 | 93c8aeb2429e8f63438f4d929af036711f71d034043f1b4e890930a2a52666c5 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointSevenFamily.lean | 15,901 | 5930b0336e09638676b7f0c84cc997c4e917f5c30aadf1fa4cc60410bbfdbd3e |

Exact new-source bindings are:

| Repository path | Bytes | SHA-256 |
|---|---:|---|
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletion.lean | 14,123 | 7e34558a53d55cc28b817ad2088a0141ee76018004ab02c641fa1e00ffc22eb8 |
| spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeSixFourFiveCompletionAudit.lean | 12,021 | 699650d12596d34836115264fb56c0a9ae307536ebe385b9a9a29ebdd739ca3e |

The modules are isolated and additive: they are not imported by a shared
umbrella, documentation index, test suite, campaign runner, or authority
layer in this checkpoint.

## 8. Explicit nonclaims

This checkpoint does not claim or formalize:

- minimality of either finite table, alpha base, cut, seam, or tail;
- nonexistence of other alpha bases, carriers, or endpoint constructions;
- a new endpoint-seven theorem or generic splice theorem;
- shifted blocks at a start other than three;
- a shifted theorem for arbitrary three-arm profiles;
- a duplicate named theorem for the already covered `S(3,3,3,6,e)` ray;
- hub-zero gracefulness of every five-arm or six-arm spider;
- exhaustion of the paper or Lean bounded universes; or
- any ProofGraph root, campaign, attempt, status, closure, authority, or
  frontier mutation.

It proves exactly the two shifted families and three nonredundant hub-zero
five-arm rays stated in Section 1.
