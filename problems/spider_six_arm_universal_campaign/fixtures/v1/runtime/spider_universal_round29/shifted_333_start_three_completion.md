# Authority-inert checkpoint: shifted `(3,3,e)` at start three and `S(2,3,3,3,e)`

Status: frozen paper theorem, Lean formalization, isolated audit, and
independent replay.  This checkpoint is additive.  It is not a retained
ProofGraph campaign record, authority node, attempt, status, closure witness,
or universal five-/six-arm theorem.

## 1. Exact result

For every integer `e >= 3`, there is a shifted three-arm block on arm lengths

```text
(3,3,e)
```

whose nonhub labels are exactly

```text
[3,e+8]
```

and whose edge differences are exactly

```text
[1,e+6].
```

Splicing this block with the explicit root-zero two-arm alpha carrier on
lengths `(2,3)` gives a hub-zero graceful labeling of

```text
S(2,3,3,3,e)
```

for every `e >= 3`.  The principal Lean declarations are

```lean
shiftedThreeThree_startThree_all
    (e : Nat) (lower : 3 <= e) :
    Nonempty (ShiftedThreeArmBlock 3 3 e 2)

twoThreeThreeThree_hubZero_all
    (e : Nat) (lower : 3 <= e) :
    exists certificate : GracefulCertificate,
      IsHubZeroGraceful (twoThreeThreeThreeSpider e lower) certificate
```

and `twoThreeThreeThreeSpider` has arm lengths definitionally
`[2,3,3,3,e]`.

This closes the requested residual ray `e>=5` and also checks its two smaller
sorted boundary values `e=3,4`.  Substitution into the named round-23 fixed
LOW/HIGH bands covers this profile only at `e=3`; consequently the quantified
`e>=5` closure is new relative to that particular construction.  This is not
an exhaustive claim that no other isolated certificate or construction
overlaps any individual row.

## 2. Generic alpha-gap bridge

The formalization first promotes the paper-level splice of round 23 to a
reusable Lean theorem.  Suppose

```text
2 <= a <= b <= n0 <= n1 <= n2,
```

`core` is a `RootZeroAlphaTwoArmCarrier a b s`, and `block` is a

```lean
ShiftedThreeArmBlock n0 n1 n2 (s - 1).
```

Put `Q=n0+n1+n2`.  The certificate retains each core label at most `s-1`,
adds `Q` to every core label above `s-1`, and retains all three shifted-block
arms.  Lean exposes this construction as

```lean
alphaGapShiftedThreeArmSpider
alphaGapShiftedThreeArmCertificate
rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm.
```

The exact vertex partition is

```text
core low:          [0,s-1]
shifted block:     [s,s+Q-1]
core high lifted:  [s+Q,a+b+Q].
```

These intervals fill `[0,a+b+Q]`.  Every core edge crosses the alpha cut, so
lifting only its high endpoint adds `Q` to its difference.  Thus the shifted
block supplies differences `[1,Q]`, while the core supplies
`[Q+1,Q+a+b]`.  The two intervals fill `[1,Q+a+b]`.

The Lean proof checks these exact permutations rather than appealing to a
cardinality shortcut.  Its sortedness hypotheses are only those needed to
construct the deterministic `FiveArmSpider` target.

## 3. Literal `(2,3)` carrier

The carrier is

```text
arm 0: 5,1
arm 1: 3,2,4
```

with hub label zero and alpha cut two.  Its labels are `[0,5]`; its edge
differences are

```text
5,4 | 3,1,2,
```

hence exactly `[1,5]`.  Its even-depth labels together with the hub are
`[0,2]`, its odd-depth labels are `[3,5]`, and every hub-to-leaf edge crosses
the cut.  Lean packages it as

```lean
twoThreeAlphaCore : RootZeroAlphaTwoArmCarrier 2 3 3.
```

For a shifted `(3,3,e)` block, `Q=e+6`.  The lifted carrier arms are therefore

```text
[e+11,1]
[e+9,2,e+10].
```

Together with the block labels `[3,e+8]`, these fill all nonhub labels of the
five-arm spider, while their differences are `[e+7,e+11]`.

## 4. Checked finite shifted table

The finite constructor covers exactly `3<=e<=16`.  Each row lists the three
arms outward from the zero hub.

```text
e=3  :: 5,4,10 | 9,6,8 | 7,3,11
e=4  :: 5,8,9 | 10,4,6 | 7,11,3,12
e=5  :: 9,7,13 | 11,4,12 | 10,6,5,8,3
e=6  :: 5,13,7 | 12,8,11 | 9,10,3,14,4,6
e=7  :: 8,12,10 | 9,6,11 | 13,7,14,3,15,5,4
e=8  :: 9,13,11 | 14,6,12 | 5,15,4,16,3,10,7,8
e=9  :: 14,3,9 | 15,5,10 | 12,4,17,16,7,11,8,6,13
e=10 :: 14,8,5 | 16,6,15 | 12,7,18,3,10,11,13,9,17,4
e=11 :: 15,3,19 | 17,4,10 | 14,9,13,5,12,11,8,6,16,7,18
e=12 :: 14,7,11 | 16,4,15 | 18,10,9,12,6,19,17,8,13,3,20,5
e=13 :: 15,10,14 | 19,12,13 | 8,11,17,4,16,6,20,3,21,5,7,18,9
e=14 :: 19,3,21 | 20,10,11 | 14,6,9,13,8,15,4,17,5,22,7,16,18,12
e=15 :: 9,11,18 | 19,5,15 | 21,8,16,4,22,7,23,3,20,14,10,13,12,17,6
e=16 :: 11,18,6 | 20,16,14 | 22,8,23,7,17,4,21,3,24,5,13,12,9,15,10,19
```

Lean checks each literal row with `checkExactRange_sound` and publishes

```lean
shiftedThreeThreeStartThreeFiniteBlock
    (e : Nat) (lower : 3 <= e) (upper : e <= 16) :
    ShiftedThreeArmBlock 3 3 e 2.
```

The table is finite certificate data only.  No SAT result occurs in the Lean
proof, and this checkpoint makes no assertion about alpha-block nonexistence
or minimality below the tail base.

## 5. Alpha base and tail closure

The reusable alpha base is the shifted `(3,3,10)` block

```text
14,7,18
16,4,17
15,6,12,8,11,9,10,5,13,3.
```

Its start is three, its cut is nine, and all three hub-to-leaf paths cross
that cut.  The long leaf is three, so the low seam is

```text
9 + 1 - 3 = 7.
```

Lean packages this exact payload as

```lean
shiftedThreeThreeStartThreeLowAlphaBase :
  ShiftedThreeArmAlphaBlock 3 3 10 2 9.
```

For `e>=17`, put `T=e-10`, so `T>=7`.  The already kernel-checked theorem

```lean
endpointSixReflectedGracefulFamily_closed T
```

supplies a graceful permutation of length `T` beginning at `T-7`.  The
generic `extendArm2Low` constructor raises all old high-side labels by `T`,
translates the new path into the interval above the cut, and verifies the
single seam difference `T`.  It returns a shifted block on `(3,3,10+T)`,
which is `(3,3,e)`.

At the first tail value `e=17`, the reflected path is

```text
0,6,1,5,2,4,3
```

and the extended shifted arms are

```text
21,7,25
23,4,24
22,6,19,8,18,9,17,5,20,3,10,16,11,15,12,14,13.
```

They have labels `[3,25]` and differences `[1,23]` exactly.

## 6. Independent replay and mutations

The standalone checker is

```text
/tmp/proofgraph_shifted_333_audit.py
5817 bytes
SHA-256 0bf1d34d3b8ddabcf92954a9553c93485b5d7eafd9e42fd2662016194e18e86d
```

It uses only the Python standard library and does not import project code.  It
independently:

1. checks the `(2,3)` carrier labels, differences, and alpha crossing;
2. checks all fourteen finite shifted rows;
3. builds and checks all fourteen corresponding full five-arm certificates;
4. checks the alpha base, cut, leaf, and seam;
5. reconstructs the endpoint-six recurrence directly;
6. constructs and checks both tail/full certificates at `e=17` and `e=1000`;
7. rejects a duplicated-label mutation;
8. rejects a label-preserving but difference-breaking swap;
9. rejects a broken alpha crossing; and
10. rejects a wrong seam endpoint.

Exact replay output:

```text
PASS finite_rows=14 finite_full=14 alpha_base=1 tail_boundaries=2 endpoint_six_lengths=2 mutations=4 large_e=1000
```

The large probe is a replay of the quantified construction, not finite
evidence used to justify the theorem.

## 7. Lean audit surface

The isolated audit checks the public generic bridge, carrier, finite
constructor, alpha base, shifted family, target spider, and final hub-zero
theorem.  It probes shifted values `e=3,16,17,1000` and full five-arm values
`e=3,17,1000`.  The first tail certificate is reduced definitionally to the
literal arms in Section 5.

Four negative probes mirror the standalone checker:

- duplicate one finite label and remove another;
- swap two finite labels while preserving the label set but breaking the
  difference interval;
- put two consecutive arm labels above cut nine; and
- change the translated endpoint so the seam difference becomes eight
  instead of seven.

The audit prints the axiom surface of every main public constructor and
theorem.  Lean reports only its standard foundations `propext`,
`Classical.choice`, and `Quot.sound`; the concrete certificate constructor
itself needs none.

A case-insensitive whole-word source scan over the two new Lean modules found
no occurrence of `sorry`, `admit`, `axiom`, `native_decide`, or `unsafe`.
Trailing-whitespace and `git diff --check` scans passed.

## 8. Reproducible builds

The retained workspace passed:

```text
cd spider_universal_lean_pack

lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.ShiftedThreeThreeCompletion \
  ProofGraphSpiderUniversal.ShiftedThreeThreeCompletionAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletionAudit.lean
```

A separate source-only copy of `spider_pack` and
`spider_universal_lean_pack` excluded all inherited `.lake` directories.  Its
warning-as-error build rebuilt the required dependency graph and ended with
`Build completed successfully (28 jobs)`.  The two source hashes in that copy
matched the retained sources exactly.

## 9. Frozen outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletion.lean` | 16,748 | `61ddd91581f04c69b1a6a6e1c47edf6f1e78858fc8fedd63c384e11e52f5bb0a` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedThreeThreeCompletionAudit.lean` | 5,658 | `d7d90eaf164d5e028fa31e9c6711ba80cd84dd1f7a10610ad324122e3a9e54de` |

The modules are isolated and additive.  Neither is imported by a shared
umbrella module, documentation index, test suite, campaign runner, or
authority layer in this checkpoint.

## 10. Explicit nonclaims

This checkpoint does not claim or formalize:

- alpha-block nonexistence or minimality for any smaller `(3,3,e)` row;
- a shifted `(3,3,e)` theorem at starts other than three;
- a shifted theorem for arbitrary first two arms or arbitrary triples;
- hub-zero gracefulness of every five-arm spider;
- gracefulness of every six-arm spider; or
- any ProofGraph authority, campaign, attempt, status, closure, or frontier
  mutation.

It proves exactly the generic alpha-gap splice stated in Section 2, the
start-three shifted `(3,3,e)` family for `e>=3`, and the resulting hub-zero
five-arm family `S(2,3,3,3,e)` for `e>=3`.
