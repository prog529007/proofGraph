# Authority-inert checkpoint: shifted `(2,2,e)` at start four and `S(2,2,3,5,e)`

Status: frozen mathematical construction, Lean formalization, isolated audit,
and independent replay. This checkpoint is additive. It is not a retained
ProofGraph campaign record, authority node, attempt, status, closure witness,
or universal five-/six-arm theorem.

## 1. Exact result and API boundary

For every integer `e>=5`, there is a shifted three-arm block on arm lengths

```text
(2,2,e)
```

whose nonhub labels are exactly `[4,e+7]` and whose edge differences are
exactly `[1,e+4]`. Splicing it with a root-zero alpha carrier on lengths
`(3,5)` gives a hub-zero graceful labeling of

```text
S(2,2,3,5,e)
```

for every `e>=5`. The exact public surface added by this module is:

```lean
alphaGapInterleavedFiveArmSpider
alphaGapInterleavedCertificate
rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm_interleaved

threeFiveAlphaCore : RootZeroAlphaTwoArmCarrier 3 5 4

shiftedTwoTwoStartFourFiniteBlock
    (e : Nat) (lower : 5 <= e) (upper : e <= 33) :
    ShiftedThreeArmBlock 2 2 e 3

shiftedTwoTwoStartFourHighAlphaBase :
    ShiftedThreeArmAlphaBlock 2 2 21 3 15

shiftedTwoTwo_startFour_all (e : Nat) (lower : 5 <= e) :
    Nonempty (ShiftedThreeArmBlock 2 2 e 3)

twoTwoThreeFiveSpider (e : Nat) (lower : 5 <= e) : FiveArmSpider

twoTwoThreeFiveSpider_armLengths
twoTwoThreeFiveSpider_edgeCount

twoTwoThreeFive_hubZero_all (e : Nat) (lower : 5 <= e) :
    exists certificate : GracefulCertificate,
      IsHubZeroGraceful (twoTwoThreeFiveSpider e lower) certificate
```

The proof partition is exact and disjoint: literal shifted certificates cover
`5<=e<=33`, while the alpha base and the already kernel-closed endpoint-twelve
path family cover every `e>=34`.

## 2. New interleaved alpha-gap bridge

The earlier alpha-gap bridge orders both carrier arms before all three shifted
arms. That order cannot represent this sorted profile because the shifted
length-two arms precede the carrier lengths three and five. The new generic
bridge accepts

```text
2 <= n0 <= n1 <= a <= b <= n2
```

and lays out the five certificate blocks in the order

```text
shifted arm0 | shifted arm1 | lifted carrier arm0 |
lifted carrier arm1 | shifted arm2.
```

For `Q=n0+n1+n2`, the shifted block contributes labels
`[s,s+Q-1]` and differences `[1,Q]`. The carrier labels below `s` are retained,
while its labels at least `s` are raised by `Q`. Since every carrier edge
crosses the alpha cut `s-1`, all carrier differences rise by exactly `Q`,
giving `[Q+1,Q+a+b]`. The proof separately permutes the interleaved label and
difference blocks into these consecutive intervals before applying the
numeric five-arm certificate theorem.

The literal carrier is

```text
6,2,7
8,1,4,3,5.
```

Together with the zero hub it uses labels `[0,8]`; every edge crosses cut
three; its two arms have lengths three and five; and its differences are
exactly `[1,8]`. For `e=5`, the audit reduces the complete interleaved
certificate to

```text
0,8,12,7,5,15,2,16,17,1,13,3,14,9,6,11,10,4.
```

This provides a direct check that the sorted certificate order is the intended
`[2,2,3,5,e]`, not the older carrier-first order.

## 3. Checked finite shifted table

The finite constructor covers exactly `5<=e<=33`. Each row lists its three
arms outward from the zero hub.

```text
e=5  :: 8,12 | 7,5 | 9,6,11,10,4
e=6  :: 10,5 | 9,13 | 8,6,12,11,4,7
e=7  :: 11,7 | 10,5 | 9,12,4,6,13,14,8
e=8  :: 12,7 | 11,5 | 10,8,15,14,6,9,13,4
e=9  :: 12,5 | 11,7 | 13,8,16,14,4,10,9,6,15
e=10 :: 13,5 | 12,7 | 14,16,6,10,9,15,4,11,8,17
e=11 :: 15,11 | 13,7 | 14,5,10,8,18,17,6,9,16,4,12
e=12 :: 15,5 | 14,7 | 16,19,8,13,4,17,9,11,10,6,18,12
e=13 :: 17,12 | 15,11 | 16,5,13,7,14,4,18,9,6,19,20,8,10
e=14 :: 18,11 | 16,13 | 17,5,14,10,8,21,20,6,12,7,15,4,19,9
e=15 :: 19,13 | 17,10 | 18,5,15,11,8,22,21,6,14,12,7,16,4,20,9
e=16 :: 20,13 | 18,10 | 19,5,16,12,7,17,4,21,9,11,14,8,23,22,6,15
e=17 :: 21,13 | 19,10 | 20,5,17,15,9,22,4,18,7,14,11,16,6,23,24,8,12
e=18 :: 22,14 | 20,10 | 21,5,18,12,17,6,24,25,8,15,11,9,23,4,19,7,16,13
e=19 :: 23,14 | 21,10 | 22,5,19,25,6,18,11,13,9,24,4,20,7,17,12,15,16,8,26
e=20 :: 24,14 | 22,10 | 23,5,20,13,17,8,27,26,6,19,11,16,18,7,21,4,25,9,15,12
e=21 :: 25,14 | 23,10 | 24,5,21,17,9,26,4,22,7,19,12,18,8,28,27,6,20,11,16,13,15
e=22 :: 26,14 | 24,10 | 25,5,22,13,16,12,18,11,21,6,28,29,8,19,17,9,27,4,23,7,20,15
e=23 :: 27,14 | 25,10 | 26,5,23,15,17,12,21,7,24,4,28,9,19,13,16,20,8,30,29,6,22,11,18
e=24 :: 28,14 | 26,10 | 27,5,24,13,17,19,9,29,4,25,7,22,15,18,12,20,11,23,6,30,31,8,21,16
e=25 :: 29,14 | 27,10 | 28,5,25,15,19,12,23,7,26,4,30,9,21,13,18,16,22,8,32,31,6,24,11,20,17
e=26 :: 30,14 | 28,10 | 29,5,26,15,18,22,9,31,4,27,7,24,12,20,13,19,17,16,21,11,25,6,32,23,8,33
e=27 :: 31,14 | 29,10 | 30,5,27,15,20,18,17,21,13,23,9,32,4,28,7,25,12,19,16,22,11,26,6,33,24,8,34
e=28 :: 32,14 | 30,10 | 31,5,28,15,20,18,17,21,13,22,12,26,7,29,4,33,9,24,35,8,25,19,16,23,11,27,6,34
e=29 :: 33,14 | 31,10 | 32,5,29,15,18,16,23,35,6,28,11,24,19,20,26,8,36,25,9,34,4,30,7,27,12,22,13,21,17
e=30 :: 34,14 | 32,10 | 33,5,30,15,21,16,24,36,6,29,11,25,18,19,23,12,28,7,31,4,35,9,26,13,22,20,17,27,8,37
e=31 :: 35,14 | 33,10 | 34,5,31,15,23,18,21,17,24,13,27,9,36,4,32,7,29,12,25,37,6,30,11,26,16,22,20,19,28,8,38
e=32 :: 36,14 | 34,10 | 35,5,32,15,23,21,16,26,12,30,7,33,4,37,9,28,13,24,17,20,29,8,39,27,11,31,6,38,25,19,18,22
e=33 :: 37,14 | 35,10 | 36,5,33,15,25,22,17,26,39,6,32,11,28,40,8,30,16,23,19,27,12,31,7,34,4,38,9,29,13,24,18,20,21
```

Lean checks each literal row through `checkExactRange_sound`: its arm lengths
are `(2,2,e)`, its labels are `[4,e+7]`, and its differences are `[1,e+4]`.
The table consists of positive certificates and carries no solver-status or
nonexistence conclusion.

## 4. Seam-thirteen alpha tail

The reusable shifted `(2,2,21)` alpha base is

```text
23,4
25,5
24,12,21,13,16,15,17,11,18,14,19,9,20,7,22,8,26,10,27,6,28.
```

It uses labels `[4,28]`, has differences `[1,25]`, and every hub/internal
edge crosses cut fifteen. Its long leaf is `28=15+13`, giving high seam
thirteen.

For `e>=34`, put `T=e-21`, so `T>=13`. The existing theorem

```lean
endpointTwelveGracefulFamily_closed T
```

supplies a graceful permutation of `0,...,T-1` beginning at twelve. The
generic `extendArm2High` constructor raises every old label above cut fifteen
by `T`, translates the new path by sixteen, and joins it to the raised long
leaf. The translated head is `16+12=28`; the raised leaf is `28+T`; hence the
joining difference is exactly `T`. The new path supplies `[1,T-1]`, while
the raised alpha base supplies `[T+1,T+25]`.

At the first tail value `e=34`, the endpoint path is

```text
12,0,11,1,10,2,9,3,8,4,7,5,6
```

and the extended arms reduce definitionally to

```text
36,4
38,5
37,12,34,13,29,15,30,11,31,14,32,9,33,7,35,8,39,10,40,6,41,
28,16,27,17,26,18,25,19,24,20,23,21,22.
```

Their labels are exactly `[4,41]` and differences exactly `[1,38]`.

There is one narrowly scoped arithmetic observation behind the selected seam.
For the start-four `(2,2,e)` alpha ansatz with odd long length, high long leaf
at seam `h`, and the two length-two leaves on the low side, the signed leaf
identity says that the two distinct short leaves sum to `h-4`. Since those
leaves are distinct members of the interval beginning at four, `h>=13`.
Among the already closed endpoint families with endpoints
`6,7,9,10,12`, whose high seams are `7,8,10,11,13`, endpoint twelve is
therefore the first compatible route. If `e=2m+1` and `h=13`, the alpha-side
cardinalities force cut `m+5`; requiring the high leaf `m+18` to lie below
the top label `2m+8` gives `m>=10`, or `e>=21`. Thus `e=21` is the first
parameter permitted by this fixed odd/high/seam-thirteen ansatz. This is not
a claim that the alpha base is globally minimal, nor a nonexistence claim for
other seams, orientations, starts, or constructions.

## 5. Independent replay and mutations

The standalone checker is

```text
/tmp/proofgraph_shifted_2235e_audit.py
8831 bytes
SHA-256 2235bebb2d026faf3c32f9e2ce86c97f56b5046af8b9b6b65f7d45ef974b9326
```

It uses only the Python standard library and does not import project code. It
independently:

1. checks all twenty-nine finite shifted rows and their exact intervals;
2. builds and checks all twenty-nine corresponding full interleaved five-arm
   certificates;
3. checks the alpha base, all twenty-five crossing edges, leaf, and seam;
4. reconstructs the endpoint-twelve block formula at extension 979;
5. constructs and checks shifted and full certificates at `e=34,1000`; and
6. rejects five independent label, difference, alpha, seam, and endpoint
   mutations.

Exact replay output:

```text
PASS finite_rows=29 finite_edges=667 composites=31 alpha_bases=1 crossing_edges=25 tail_examples=2 large_e=1000 mutations=5 row_digest=baf4170ac12754f73dca5e23b7b2c208cb93c914c3456245e5becfb8270a6736
```

The row digest uses one newline after every canonical `e:arm0|arm1|arm2`
record, including the last. The large probe is a replay of the quantified
construction, not finite evidence used to justify the theorem.

## 6. Lean audit surface

The isolated audit checks the carrier parity lists, the exact interleaved
`e=5` label order, finite endpoints `e=5,33`, the endpoint-twelve length-13
path, the exact first tail certificate `e=34`, and full five-arm theorems at
`e=5,34,1000`. It also verifies arm lengths and edge counts at the small and
large probes.

Five negative probes mirror the standalone replay:

- duplicate one finite label and remove another;
- swap two finite labels while preserving the label set but breaking the
  difference interval;
- put two consecutive arm labels above cut fifteen;
- change endpoint twelve to eleven so the seam is fourteen, not thirteen;
- swap two endpoint-path values while preserving its labels but breaking its
  graceful differences.

The audit prints the dependency surface of every material theorem. Lean
reports only its standard foundations `propext`, `Classical.choice`, and
`Quot.sound`; `alphaGapInterleavedCertificate` itself is axiom-free.

## 7. Reproducible builds and frozen outputs

The retained workspace passed

```text
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.ShiftedTwoTwoThreeFiveCompletion \
  ProofGraphSpiderUniversal.ShiftedTwoTwoThreeFiveCompletionAudit

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletion.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletionAudit.lean
```

A separate source-only copy of `spider_pack` and
`spider_universal_lean_pack`, with inherited `.lake` directories excluded,
rebuilt both targets under `-KwarningAsError=true` and ended with
`Build completed successfully (29 jobs)`. Its two source hashes matched the
retained workspace exactly. The clean workspace was
`/tmp/proofgraph-round31-clean.nwO7KS`.

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletion.lean` | 20,132 | `517f0a768743a02ad76cecfef3b6e54139ce8585e79c3b785ac2793e2ea0bb9b` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/ShiftedTwoTwoThreeFiveCompletionAudit.lean` | 6,672 | `0354e22c765a412c367c6044aab7190b46b2f430acadd09bc8e7ddf47a42a00b` |

The modules are isolated and additive. Neither is imported by a shared
umbrella module, documentation index, test suite, campaign runner, or
authority layer in this checkpoint.

## 8. Explicit nonclaims

This checkpoint does not claim or formalize:

- global minimality or nonexistence for any alternative alpha base;
- shifted `(2,2,e)` blocks at starts other than four;
- a shifted theorem for arbitrary three-arm profiles;
- hub-zero gracefulness of every five-arm spider;
- gracefulness of every six-arm spider; or
- any ProofGraph root, authority, campaign, attempt, status, closure, or
  frontier mutation.

It proves exactly the start-four shifted `(2,2,e)` family for `e>=5` and the
resulting hub-zero five-arm family `S(2,2,3,5,e)` for `e>=5`.
