# Authority-inert checkpoint: shifted `(3,4,e)` at start three and `S(2,3,3,4,e)`

Status: frozen mathematical construction, Lean formalization, isolated audit,
and independent replay.  This checkpoint is additive.  It is not a retained
ProofGraph campaign record, authority node, attempt, status, closure witness,
or universal five-/six-arm theorem.

## 1. Exact result

For every integer `e>=4`, there is a shifted three-arm block on arm lengths

```text
(3,4,e)
```

whose nonhub labels are exactly

```text
[3,e+9]
```

and whose edge differences are exactly

```text
[1,e+7].
```

Splicing this block with the frozen root-zero two-arm alpha carrier on
lengths `(2,3)` gives a hub-zero graceful labeling of

```text
S(2,3,3,4,e)
```

for every `e>=4`.  The principal new Lean declarations are

```lean
shiftedThreeFour_startThree_all
    (e : Nat) (lower : 4 <= e) :
    Nonempty (ShiftedThreeArmBlock 3 4 e 2)

twoThreeThreeFour_hubZero_all
    (e : Nat) (lower : 4 <= e) :
    exists certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeFourSpider e lower) certificate
```

and `twoThreeThreeFourSpider` has arm lengths definitionally
`[2,3,3,4,e]` and edge count `e+12`.

The proof partition is exact and disjoint: literal shifted certificates cover
`4<=e<=16`, while one alpha base plus the already kernel-closed endpoint-seven
path family covers every `e>=17`.

## 2. Frozen dependency and exact splice

This module imports the reviewed round-29 module at the following frozen
identity:

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean
16748 bytes
SHA-256 61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a
```

Only its generic alpha-gap API and literal `(2,3)` carrier are reused:

```lean
alphaGapShiftedThreeArmSpider
alphaGapShiftedThreeArmCertificate
rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
twoThreeAlphaCore
```

The carrier arms are `[5,1]` and `[3,2,4]`, its alpha cut is two, and its
start parameter is three.  For a shifted `(3,4,e)` block, put `Q=e+7`.
Lifting only the carrier labels above its alpha cut gives

```text
[e+12,1]
[e+10,2,e+11].
```

The shifted block labels `[3,e+9]` lie between the retained carrier lows
`1,2` and these lifted carrier highs.  Thus the five arms use every nonhub
label in `[1,e+12]`.  The block supplies differences `[1,e+7]`; every
carrier difference is raised by `Q`, so the carrier supplies
`[e+8,e+12]`.  These are disjoint consecutive intervals filling the full
difference range.  The generic imported theorem transports these exact
partitions into the deterministic sorted `FiveArmSpider` semantics.

The sortedness hypotheses are discharged exactly as

```text
2 <= 3 <= 3 <= 4 <= e.
```

## 3. Checked finite shifted table

The finite constructor covers exactly `4<=e<=16`.  Each row lists the three
arms outward from the zero hub.

```text
e=4  :: 6,9,7 | 11,4,5,10 | 8,12,3,13
e=5  :: 11,6,10 | 12,3,5,13 | 7,4,14,8,9
e=6  :: 13,7,5 | 8,9,6,11 | 12,3,10,14,4,15
e=7  :: 14,13,6 | 11,5,15,10 | 8,12,3,16,4,7,9
e=8  :: 13,14,11 | 15,3,17,7 | 9,16,5,10,4,12,8,6
e=9  :: 9,17,6 | 16,12,14,7 | 13,8,11,10,4,18,3,15,5
e=10 :: 16,6,11 | 17,3,12,14 | 13,9,15,8,5,4,19,7,18,10
e=11 :: 17,8,12 | 16,19,11,10 | 18,5,20,6,13,7,9,14,4,15,3
e=12 :: 19,3,21 | 17,4,16,7 | 14,12,6,9,20,5,13,18,8,15,11,10
e=13 :: 17,12,9 | 20,11,18,7 | 19,15,3,16,10,8,22,4,14,13,5,21,6
e=14 :: 21,4,11 | 20,6,18,14 | 15,9,10,8,19,16,3,22,13,5,23,7,17,12
e=15 :: 11,18,10 | 21,7,20,17 | 22,4,16,12,6,23,3,19,9,24,5,14,15,13,8
e=16 :: 22,10,16 | 23,3,18,9 | 21,19,14,17,4,20,6,25,7,24,13,5,15,8,12,11
```

Lean checks every literal row through the existing
`checkExactRange_sound` bridge and publishes

```lean
shiftedThreeFourStartThreeFiniteBlock
    (e : Nat) (lower : 4 <= e) (upper : e <= 16) :
    ShiftedThreeArmBlock 3 4 e 2.
```

The table is certificate data, not a conclusion inferred from a solver
status.  This checkpoint makes no assertion about minimal alpha bases or
nonexistence of other constructions.

## 4. Alpha base and endpoint-seven tail

The reusable alpha base is the shifted `(3,4,9)` block

```text
13,4,18
16,6,14,3
15,8,12,7,10,9,11,5,17.
```

Its labels are exactly `[3,18]`, its differences are exactly `[1,16]`, and
all sixteen hub/internal edges cross cut nine.  The selected long leaf is
seventeen, so its high seam is

```text
17 - 9 = 8.
```

Lean packages the exact payload as

```lean
shiftedThreeFourStartThreeHighAlphaBase :
  ShiftedThreeArmAlphaBlock 3 4 9 2 9.
```

For `e>=17`, put `T=e-9`, so `T>=8`.  The existing kernel theorem

```lean
endpointSevenGracefulFamily_closed T
```

supplies a graceful permutation of `0,...,T-1` beginning at seven.  The
generic `extendArm2High` constructor raises every old label above cut nine by
`T`, translates the new path by ten, and joins it to the raised long leaf.
The new first tail label is `10+7=17`, while the raised old leaf is `17+T`,
so the joining difference is exactly `T`.  The new path supplies differences
`[1,T-1]`; the joining edge completes `[1,T]`, and the raised alpha block
supplies `[T+1,T+16]`.

At the first tail value `e=17`, the endpoint-seven path is

```text
7,0,6,1,5,2,4,3
```

and the extended shifted arms reduce definitionally to

```text
21,4,26
24,6,22,3
23,8,20,7,18,9,19,5,25,17,10,16,11,15,12,14,13.
```

Their labels are `[3,26]` and their differences are `[1,24]` exactly.

## 5. Exact separation and bounded coverage telemetry

The result is set-theoretically distinct from the round-29 ray
`S(2,3,3,3,e)`: its fourth sorted arm is exactly four instead of three.  It
also does not arise from the canonical round-20 outer-cone hypothesis, since
for the `(2,3)` core one has `k=2` and the next arm `c=3` fails `c>2k`.

Substituting `(a,b,c,d)=(2,3,3,4)` into the round-23 fixed LOW/HIGH bands
gives start `S=3`.  With `fe=floor(e/2)` and `E=ceil(e/2)`, the LOW upper
endpoint is

```text
min(4-fe, 3-fe, E) <= 1 < 3          for e>=4,
```

while the HIGH lower endpoint is

```text
e > 3                                for e>=4.
```

Thus no member of this ray is supplied by those two fixed bands.  This is an
exact separation from those named constructions, not a claim that every
individual profile lacked all previous certificates.

A read-only classifier over the project's named symbolic families found that
adding this ray contributes thirteen profiles in the grid with maximum arm
at most sixteen (`e=4..16`) and twenty-five profiles in the grid with total
edge count at most forty (`e=4..28`).  In that same classifier,
`(2,3,3,4,4)` was the unique first residual at total sixteen after adding the
round-29 ray.  These are bounded classifier telemetry, not a durable frontier
mutation or a progress percentage toward the universal theorem.

## 6. Independent replay and mutations

The standalone checker is

```text
/tmp/proofgraph_shifted_34e_audit.py
6369 bytes
SHA-256 053703e5026b66a9466651d1a47b7d9ed222a80e0d1cb6d885a98cc5966b5c83
```

It uses only the Python standard library and does not import project code.
It independently:

1. checks all thirteen finite shifted rows and their exact key interval;
2. builds and checks all thirteen corresponding full five-arm certificates;
3. checks the alpha base, all crossing edges, leaf, and seam;
4. directly reconstructs the endpoint-seven recurrence;
5. constructs and checks shifted and full certificates at
   `e=17,18,31,1000`;
6. rejects a duplicated-label mutation;
7. rejects a label-preserving but difference-breaking swap;
8. rejects a broken alpha crossing;
9. rejects a wrong seam endpoint; and
10. rejects a label-preserving mutation of the endpoint path.

Exact replay output:

```text
PASS finite_rows=13 finite_edges=221 composites=17 alpha_bases=1 crossing_edges=16 tail_examples=4 large_e=1000 mutations=5 row_digest=fc2caa99678180e9108fbe9acafff15fa664fa4836ceb5134493da0f384e127d
```

The large probe is a replay of the quantified construction, not finite
evidence used to justify the theorem.

The literal words were discovered by bounded exact CNF searches.  All
retained rows ended with positive witnesses.  One earlier short `e=15` job
was cut off without a solver conclusion and was not interpreted as negative;
bounded 60-second reruns produced the retained `e=15` and `e=16` witnesses.
For the alpha base, narrowly constrained complete searches rejected the
tested smaller seam-seven/eight candidates before the displayed
`e=9`, seam-eight candidate succeeded.  These discovery statuses are not
proof inputs and establish no minimality or nonexistence theorem.

## 7. Lean audit surface

The isolated audit checks the finite endpoints `e=4,16`, the exact first tail
certificate `e=17`, and full five-arm theorems at `e=4,17,1000`.  It reduces
the `e=17` constructor to the literal arms in Section 4 and checks its exact
label and difference ranges.

Five negative probes mirror the standalone replay:

- duplicate one finite label and remove another;
- swap two finite labels while preserving the label set but breaking the
  difference interval;
- put two consecutive arm labels above cut nine;
- change endpoint seven to six so the seam difference becomes nine instead
  of eight; and
- mutate the endpoint path while preserving its labels but breaking its
  graceful differences.

The audit prints the dependency surface of every material theorem.  Lean
reports only its standard foundations `propext`, `Classical.choice`, and
`Quot.sound`.  A case-insensitive whole-word scan over the two new Lean files
found no occurrence of `sorry`, `admit`, `axiom`, `native_decide`, or
`unsafe`.  Trailing-whitespace and `git diff --check` scans passed.

## 8. Reproducible builds and frozen outputs

The retained workspace passed

```text
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.ShiftedThreeFourCompletion \
  ProofGraphSpiderUniversal.ShiftedThreeFourCompletionAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletion.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletionAudit.lean
```

A separate source-only copy of `spider_pack` and
`spider_universal_lean_pack`, with all inherited `.lake` directories
excluded, rebuilt the required dependency graph and ended with
`Build completed successfully (29 jobs)`.  Its two source hashes matched the
retained workspace exactly.  The temporary clean workspace was
`/tmp/proofgraph-round30-clean-jQMOQn`.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletion.lean` | 8,455 | `198bc50f08726b5946a74939ddf2804e3b174faa23f6d8764957321fa82ad4db` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeFourCompletionAudit.lean` | 5,477 | `0ca683b3d30d10ff12f226a300504581e4d3df1038f173eb7468e495374aaa9b` |

The modules are isolated and additive.  Neither is imported by a shared
umbrella module, documentation index, test suite, campaign runner, or
authority layer in this checkpoint.

## 9. Explicit nonclaims

This checkpoint does not claim or formalize:

- minimality or nonexistence for any alternative alpha base;
- shifted `(3,4,e)` blocks at starts other than three;
- a shifted theorem for arbitrary three-arm profiles;
- hub-zero gracefulness of every five-arm spider;
- gracefulness of every six-arm spider; or
- any ProofGraph authority, campaign, attempt, status, closure, or frontier
  mutation.

It proves exactly the start-three shifted `(3,4,e)` family for `e>=4` and the
resulting hub-zero five-arm family `S(2,3,3,4,e)` for `e>=4`.
