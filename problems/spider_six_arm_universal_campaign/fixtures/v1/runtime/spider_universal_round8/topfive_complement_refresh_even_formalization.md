# Round-8 authority-inert Lean formalization: complement refresh from the all-even base

Date: 2026-08-15 UTC

## Authority boundary and result

This node formalizes the reviewed round-eight `H` family against the already
kernel-checked generic complement-refresh construction.  It creates source,
audit, and report artifacts only.  It is not a ProofGraph evidence receipt,
validation, activation, closure, or claim-status transition.

```text
authority=false
proofgraph_records=0
root_status_unchanged=true
```

The positive result is kernel-checked.  Starting with the exact all-even
TopFive base at sorted profile `(2,4,6,8,10)`, whole blocks are reordered so
that its unique leaf-five block is the unextended fifth raw block.  Iterating
the generic nine-vertex complement refresh yields the raw lengths

```text
(2+2t, 6+2t, 8+2t, 10+2t, 4+t).
```

An explicit two-regime whole-block interpretation sorts these lengths.
Consequently, for every natural number `t`, the profile

```text
H_t = sort(2+2t, 4+t, 6+2t, 8+2t, 10+2t)
```

has an exact `TopFivePathCover` and hence a hub-zero graceful certificate.

Nothing here formalizes containment in the residual `R`, separation from
`F`, `E`, or `G`, all of the remaining TopFive frontier,
`FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen inputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round7/topfive_successor_search.md` | 14,990 | `56240e2d3e9e347332ea637459d35880af6268f5ca20c0f12bd5d643429238c2` |
| `runtime/spider_universal_round8/topfive_successor_discovery.md` | 23,147 | `8f95e04e2837adb30e042e1c4d1bb86042ede2b060da82ee05ee6edddb185d42` |
| `runtime/spider_universal_round8/topfive_complement_refresh_formalization.md` | 8,431 | `da177afc9d8355274b7270d5a63f001d504a441ae61b893bab0e3dadc446fa38` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean` | 54,088 | `9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean` | 4,423 | `a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256` |

The round-seven report supplies the displayed all-even base.  The round-eight
discovery report supplies the `H` family and its paper-level frontier
separation.  The frozen generic Lean module supplies
`ComplementRefreshData`, `complementRefreshIterate`, the explicit sorted
whole-block interpretation, and the TopFive-to-hub-zero bridge.  This node
does not re-prove or widen that generic theorem.

## Frozen outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEven.lean` | 8,454 | `745c82355db93297c6884db64cfa59c24c82e91a2e5d34c4d426e022cc9b561e` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEvenAudit.lean` | 3,919 | `be9df8f3655145411b9b0dd4a5ecae7adadc339d5e2d249ca822fc14075a64ed` |

The report hash is intentionally omitted from its own contents.

## Exact base admission

The all-even certificate from the frozen report is

```text
[28,3]
[30,6,25,5]
[29,7,21,8,24,1]
[26,9,20,10,19,11,23,2]
[27,12,18,13,17,14,16,15,22,4].
```

The associated leaves in this displayed order are `(3,5,1,2,4)`.  The
generic recurrence extends exactly four blocks by two entries and its fifth
block by one entry, so it requires the four literal retained leaves to be a
permutation of `[1,2,3,4]`.  The formalized raw order is therefore

```text
raw block 0, length 2,  leaf 3:
  [28,3]
raw block 1, length 6,  leaf 1:
  [29,7,21,8,24,1]
raw block 2, length 8,  leaf 2:
  [26,9,20,10,19,11,23,2]
raw block 3, length 10, leaf 4:
  [27,12,18,13,17,14,16,15,22,4]
raw block 4, length 4,  plain leaf 5:
  [30,6,25,5].
```

`complementRefreshEvenBaseData` checks by kernel reduction that the flattened
labels are exactly `1,...,30`, the heads are exactly `26,...,30`, the internal
differences are exactly `1,...,25`, every displayed length is correct, the
associated leaves are exactly `(3,1,2,4)`, and their final-position equations
hold.  The leaf-five block is deliberately not associated with a retained low
leaf and is the fifth raw block.

## Raw iteration and the exact first refresh

The public raw family is

```text
complementRefreshHData (t : Nat) :
  ComplementRefreshData
    (2+2t) (6+2t) (8+2t) (10+2t) (4+t).
```

It is definitionally an application of the already reviewed
`complementRefreshIterate`.  At `t=1`, its total is `39`, and the audit checks
every raw block:

```text
[37,7,32,3]
[38,6,28,14,27,11,34,1]
[35,9,26,15,25,16,24,12,33,2]
[36,8,23,17,22,18,21,19,20,13,31,4]
[39,5,29,10,30].
```

The exact sorted certificate at `t=1` is checked separately in whole-block
order `0,4,1,2,3`:

```text
[37,7,32,3]
[39,5,29,10,30]
[38,6,28,14,27,11,34,1]
[35,9,26,15,25,16,24,12,33,2]
[36,8,23,17,22,18,21,19,20,13,31,4].
```

Thus the concrete new profile `H_1=(4,5,8,10,12)` is exposed directly on the
Lean audit surface, while all later certificates follow from the same
kernel-checked recurrence.

## Honest sorting interpretation

Only the raw blocks of lengths `2+2t` and `4+t` can cross.  Their difference
is `t-2`, so the exact regimes are:

| Steps | Sorted block identities | Sorted lengths |
|---|---|---|
| `t <= 2` | `0,4,1,2,3` | `2+2t,4+t,6+2t,8+2t,10+2t` |
| `t >= 3` | `4,0,1,2,3` | `4+t,2+2t,6+2t,8+2t,10+2t` |

At `t=2`, raw blocks zero and four both have length `6`.  The interpretation
explicitly selects block order `0,4,1,2,3`; it does not appeal to a sort
implementation or assume stability.  Both choices would produce the same
sorted length tuple, but the proof carries the chosen whole-block permutation
and all five matching length equations literally.

The audit checks profiles `t=0,1,2,3`.  It also checks that at `t=2` the first
two interpretation blocks are raw blocks zero and four, and that at `t=3`
they are raw blocks four and zero.  These probes cover both sides of the only
order transition and the tie itself.

## Exact public theorem boundary

The family-specific public objects are

```text
complementRefreshEvenBaseData : ComplementRefreshData 2 6 8 10 4

complementRefreshHData (t : Nat) :
  ComplementRefreshData
    (2+2t) (6+2t) (8+2t) (10+2t) (4+t)

complementRefreshHSpider (t : Nat) : FiveArmSpider

complementRefreshHInterpretation (t : Nat) :
  ComplementRefreshSortedInterpretation (complementRefreshHData t)

complementRefreshHCover (t : Nat) :
  TopFivePathCoverData (complementRefreshHSpider t).
```

The promoted results are unconditional in `t`:

```text
topFivePathCover_complementRefreshH (t : Nat) :
  TopFivePathCover (complementRefreshHSpider t)

complementRefreshH_hubZeroGraceful (t : Nat) :
  exists certificate,
    IsHubZeroGraceful (complementRefreshHSpider t) certificate.
```

They quantify over the single `H` family, not arbitrary sorted five-arm
profiles.  In particular, no theorem in these files mentions `R`, `F`, `E`,
`G`, the full five-arm premise, or a six-arm universal conclusion.

## Build and axiom audit

Both files passed direct compilation with warnings promoted to errors:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEven.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshEvenAudit.lean
```

The audit printed these dependencies:

```text
complementRefreshEvenBaseData:
  [propext, Classical.choice, Quot.sound]
complementRefreshHData:
  [propext, Classical.choice, Quot.sound]
complementRefreshHSpider_armLengths:
  [propext, Quot.sound]
complementRefreshHInterpretation:
  [propext, Classical.choice, Quot.sound]
topFivePathCover_complementRefreshH:
  [propext, Classical.choice, Quot.sound]
complementRefreshH_hubZeroGraceful:
  [propext, Classical.choice, Quot.sound]
```

These are the standard logical dependencies already present in the
permutation-based TopFive development.  The two new Lean files contain no
`sorry`, `admit`, declared axiom, `native_decide`, or `unsafe` declaration.

## Remaining boundary

This formalization closes the proof gap for the positive family `H` itself.
The round-eight discovery report's set-theoretic claims that `H` lies in `R`
and has exact intersections with `F`, `E`, and `G` remain paper-level unless
promoted elsewhere.  Even with those separations, the chosen successor is
still `R minus (F union E union G union H)`, and no cover is supplied here for
an arbitrary profile in that set.  The five-arm premise and universal spider
problem therefore remain open after this node.
