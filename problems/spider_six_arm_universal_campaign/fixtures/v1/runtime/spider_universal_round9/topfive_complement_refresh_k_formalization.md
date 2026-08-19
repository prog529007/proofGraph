# Round-9 authority-inert Lean formalization: the second even-threshold refresh family

Date: 2026-08-15 UTC

## Authority boundary and result

This node formalizes the independently reviewed round-nine `K` family using
the already kernel-checked generic complement-refresh construction.  It
creates source, audit, and report artifacts only.  It is not a ProofGraph
evidence receipt, validation, activation, closure, or claim-status
transition.

```text
authority=false
proofgraph_records=0
proofgraph_attempts=0
claim_status=null
root_status_unchanged=true
```

The positive result is kernel-checked.  Starting with the exact TopFive base
at profile `(2,2,4,4,18)`, iterating the generic nine-vertex complement
refresh yields raw lengths

```text
(2+2t, 2+2t, 4+2t, 4+2t, 18+t).
```

An explicit three-regime whole-block interpretation sorts those lengths.
Consequently, for every natural number `t`, the profile

```text
K_t = sort(2+2t, 2+2t, 4+2t, 4+2t, 18+t)
```

has an exact `TopFivePathCover` and hence a hub-zero graceful certificate.

Nothing here formalizes containment in the residual `R`, separation from
`F`, `E`, `G`, or `H`, the claimed successor frontier, exhaustion of any
residual, `FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen inputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round9/topfive_successor_discovery.md` | 22,880 | `bc1bf5a79da54be30d72efa798a1481635f21359ca8b2763bdd4388059ed1e84` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean` | 54,088 | `9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean` | 4,423 | `a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256` |

The reviewed discovery report supplies the exact base certificate and the
paper-level definition of `K`.  The generic Lean module supplies
`ComplementRefreshData`, `complementRefreshIterate`, the explicit sorted
whole-block interpretation, and the TopFive-to-hub-zero bridge.  This node
does not widen that generic theorem.

## Frozen outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshK.lean` | 10,009 | `26d07951ae9be189c50eaca7824f6c710db9226632649c4faf9b612421647086` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshKAudit.lean` | 5,586 | `00d84bf3f620edc97cad981a9c996f9963f0e65b25c522df3acd0331b6eda719` |

The report hash is intentionally omitted from its own contents.

## Exact base admission

The reviewed base certificate is admitted in raw order as

```text
raw block 0, length 2,  leaf 3:
  [27,3]
raw block 1, length 2,  leaf 1:
  [26,1]
raw block 2, length 4,  leaf 2:
  [29,6,24,2]
raw block 3, length 4,  leaf 4:
  [28,7,23,4]
raw block 4, length 18, plain leaf 5:
  [30,15,16,14,17,13,18,12,19,11,20,10,21,9,22,8,25,5].
```

`complementRefreshKBaseData` checks by kernel reduction that the flattened
labels are exactly `1,...,30`, the heads are exactly `26,...,30`, the
internal differences are exactly `1,...,25`, every displayed length is
correct, and the four retained leaves are exactly `(3,1,2,4)` at the final
positions of raw blocks zero through three.  Raw block four ends in `5` and
is deliberately the unique unextended block.

## Raw iteration and the first three exact certificates

The public raw family is

```text
complementRefreshKData (t : Nat) :
  ComplementRefreshData
    (2+2t) (2+2t) (4+2t) (4+2t) (18+t).
```

It is definitionally an application of the reviewed
`complementRefreshIterate`.  The audit checks all five blocks of the complete
sorted TopFive certificates at `t=0`, `t=1`, and `t=2`.  The latter two are:

```text
t=1, profile (4,4,6,6,19):
[36,8,32,3]
[35,9,34,1]
[38,6,29,11,33,2]
[37,7,28,12,31,4]
[39,5,20,19,21,18,22,17,23,16,24,15,25,14,26,13,27,10,30]

t=2, profile (6,6,8,8,20):
[45,8,36,12,41,3]
[44,9,35,10,43,1]
[47,6,38,15,33,11,42,2]
[46,7,37,16,32,13,40,4]
[48,5,39,24,25,23,26,22,27,21,28,20,29,19,30,18,31,17,34,14].
```

For these early values, raw order is already sorted.  Later certificates are
not recomputed by a solver: they follow from the same kernel-checked
recurrence and an explicit whole-block permutation.

## Honest sorting interpretation

Write `p=2+2t`, `q=4+2t`, and `r=18+t`.  The repeated lengths always satisfy
`p <= q`; only `r` crosses them.  The exact regimes are:

| Steps | Sorted block identities | Sorted lengths |
|---|---|---|
| `t <= 14` | `0,1,2,3,4` | `p,p,q,q,r` |
| `15 <= t <= 16` | `0,1,4,2,3` | `p,p,r,q,q` |
| `t >= 17` | `4,0,1,2,3` | `r,p,p,q,q` |

At `t=14`, `q=r=32`.  The early interpretation keeps raw blocks two and
three before the tied raw block four.  At `t=16`, `p=r=34`.  The middle
interpretation keeps raw blocks zero and one before the tied raw block four.
No theorem relies on a sorting implementation or an unstated stability
convention.

The audit checks the exact arm lengths and chosen block identities at all
four boundary values:

```text
t=14: (30,30,32,32,32)
t=15: (32,32,33,34,34)
t=16: (34,34,34,36,36)
t=17: (35,36,36,38,38).
```

## Exact public theorem boundary

The family-specific public objects are exactly:

```text
complementRefreshKBaseData : ComplementRefreshData 2 2 4 4 18

complementRefreshKData (t : Nat) :
  ComplementRefreshData
    (2+2t) (2+2t) (4+2t) (4+2t) (18+t)

complementRefreshKSpider (t : Nat) : FiveArmSpider

complementRefreshKSpider_armLengths (t : Nat) :
  (complementRefreshKSpider t).armLengths = <the exact three-regime list>

complementRefreshKInterpretation (t : Nat) :
  ComplementRefreshSortedInterpretation (complementRefreshKData t)

complementRefreshKInterpretation_spider (t : Nat) :
  (complementRefreshKInterpretation t).spider = complementRefreshKSpider t

complementRefreshKCover (t : Nat) :
  TopFivePathCoverData (complementRefreshKSpider t).
```

The promoted results are unconditional in `t`:

```text
topFivePathCover_complementRefreshK (t : Nat) :
  TopFivePathCover (complementRefreshKSpider t)

complementRefreshK_hubZeroGraceful (t : Nat) :
  exists certificate,
    IsHubZeroGraceful (complementRefreshKSpider t) certificate.
```

They quantify over the single `K` family, not arbitrary sorted five-arm
profiles.  No theorem in the two files mentions `R`, `F`, `E`, `G`, `H`, a
successor frontier, the full five-arm premise, or a six-arm universal
conclusion.

## Build and axiom audit

Both files passed direct compilation with warnings promoted to errors:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshK.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshKAudit.lean
```

They also passed a clean isolated 19-job build from a copy containing no
preexisting `.lake` directories:

```text
lake build -KwarningAsError=true \
  ProofGraphSpiderUniversal.TopFiveComplementRefreshK \
  ProofGraphSpiderUniversal.TopFiveComplementRefreshKAudit
```

The audit printed these dependencies:

```text
complementRefreshKBaseData:
  [propext, Classical.choice, Quot.sound]
complementRefreshKData:
  [propext, Classical.choice, Quot.sound]
complementRefreshKSpider_armLengths:
  [propext, Quot.sound]
complementRefreshKInterpretation:
  [propext, Classical.choice, Quot.sound]
complementRefreshKCover:
  [propext, Classical.choice, Quot.sound]
topFivePathCover_complementRefreshK:
  [propext, Classical.choice, Quot.sound]
complementRefreshK_hubZeroGraceful:
  [propext, Classical.choice, Quot.sound]
```

These are the standard logical dependencies already present in the
permutation-based TopFive development.  The two new Lean files contain no
`sorry`, `admit`, declared axiom, `native_decide`, or `unsafe` declaration.

## Remaining boundary

This formalization closes the positive TopFive/hub-zero proof for `K` itself.
The discovery report's claims that `K` lies in `R` and is disjoint from
`F`, `E`, `G`, and `H` remain paper-level unless promoted elsewhere.  Even
accepting those separations, the proposed successor is still
`R minus (F union E union G union H union K)`, and no cover is supplied here
for an arbitrary profile in that set.  The five-arm premise and universal
six-arm spider problem therefore remain open after this node.
