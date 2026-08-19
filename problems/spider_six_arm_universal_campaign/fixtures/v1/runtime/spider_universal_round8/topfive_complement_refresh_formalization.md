# Round-8 authority-inert Lean formalization: complement refresh and `G`

Date: 2026-08-15 UTC

## Authority boundary and result

This node formalizes the round-seven complement-refresh discovery against the
exact project definition of `TopFivePathCoverData`.  It creates source and
audit artifacts only.  It is not a ProofGraph evidence receipt, validation,
activation, closure, or claim-status transition.

```text
authority=false
proofgraph_records=0
root_status_unchanged=true
```

The positive result is kernel-checked:

1. a generic nine-vertex complement refresh accepts raw exact TopFive data
   only when four block-associated leaves are supplied and proved to be a
   permutation of `[1,2,3,4]`;
2. the operation adds `(2,2,2,2,1)` to the five raw block lengths, retains the
   same associated leaves literally, and therefore iterates for every natural
   number of steps;
3. an explicit whole-block sorting witness handles all five order regimes of
   `G_t = sort(2+2t,4+2t,6+2t,8+2t,11+t)`; and
4. every `G_t` has `TopFivePathCover` and hence a hub-zero graceful
   certificate.

Nothing here proves alpha preservation, containment in residual `R`,
separation from the older family `F`, all of the remaining TopFive frontier,
`FiveArmHubZeroPremise`, or the universal six-arm theorem.

## Frozen mathematical inputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round7/topfive_structural_attack.md` | 18,206 | `803b6e0f071b4ac1127f8be0a47924f147f561d615b7bceaa7cbbd40bd0f06f3` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |

The discovery report supplies the mathematical recurrence.  The two Lean
modules supply the exact TopFive semantics, canonical ranges, raw five-arm
edge count, sorted spider constructor, and hub-zero bridge.

## Frozen outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean` | 54,088 | `9a4bb9afdfb7b922c3b7c94c41b444a2001fd755cb5348961235191ee24831c6` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean` | 4,423 | `a1403d83c1bb83e60f8e95a49a4c604f07c1c5d949a0d2f607e9284800945256` |

The report hash is intentionally omitted from its own contents.

## Exact public theorem boundary

The generic raw carrier is

```text
ComplementRefreshData a0 a1 a2 a3 a4
```

It contains the same length, label-permutation, top-five-head-permutation, and
internal-difference-permutation fields as the TopFive normal form, plus:

```text
leaf0 leaf1 leaf2 leaf3 : Nat
[leaf0,leaf1,leaf2,leaf3].Perm [1,2,3,4]
blocki.getLast? = some leafi, i=0,1,2,3.
```

The premise is never inferred from a failed search or from label
bijectivity.  `ComplementRefreshData.ofTopFive` requires callers to supply
all four leaf equations and the four-leaf permutation explicitly.

The recurrence surface is

```text
complementRefreshStep :
  ComplementRefreshData a0 a1 a2 a3 a4 ->
  ComplementRefreshData (a0+2) (a1+2) (a2+2) (a3+2) (a4+1)

complementRefreshIterate t :
  ComplementRefreshData a0 a1 a2 a3 a4 ->
  ComplementRefreshData
    (a0+2t) (a1+2t) (a2+2t) (a3+2t) (a4+t)
```

The exact construction uses

```text
phi_M(x) = M+5-x

extended block = [head+9] ++ map(phi_M, old block) ++ [old leaf]
plain block    = [head+9] ++ map(phi_M, old block).
```

`ComplementRefreshSortedInterpretation` is the explicit bridge from raw data
to `TopFivePathCoverData`: it requires a sorted `FiveArmSpider`, a permutation
of whole blocks, the matching five length equations, and the exact edge-count
equation.  It never sorts labels within a block.

The promoted family theorems are

```text
topFivePathCover_complementRefreshG (t : Nat) :
  TopFivePathCover (complementRefreshGSpider t)

complementRefreshG_hubZeroGraceful (t : Nat) :
  exists certificate,
    IsHubZeroGraceful (complementRefreshGSpider t) certificate
```

These quantify over every natural `t`; they do not quantify over arbitrary
five-arm profiles.

## Kernel proof decomposition

### Labels and heads

For an old total `M`, complemented old labels are proved to permute
`{5,...,M+4}`.  The proof establishes injectivity only on the proved old-label
range `1<=x<=M`, avoiding an invalid global injectivity claim for natural
subtraction.  The stored leaves permute `{1,2,3,4}`.  Mapping `head -> head+9`
over the old top-five head permutation gives `{M+5,...,M+9}`.  A structural
list-permutation proof reorders the per-block interleaving and joins these
three disjoint ranges into `{1,...,M+9}`.

### Old and fresh differences

For old labels bounded by `M`, the file proves recursively that

```text
absDiff(phi_M(x),phi_M(y)) = absDiff(x,y)
```

and hence complementing a block preserves every old internal difference.
Both new seam edges are exposed by append lemmas.  Mapping the head
permutation gives

```text
M-4, M-2, M, M+2, M+4,
```

while mapping the four-leaf permutation gives

```text
M+3, M+1, M-1, M-3.
```

A structural nine-term permutation proves their union is exactly
`{M-4,...,M+4}`.  Joining it to the old `{1,...,M-5}` range proves the new
internal-difference field through `(M+9)-5`.

### Literal repeatability

Each extended block ends in the same stored integer that ended its old block,
and the stored list remains a permutation of `[1,2,3,4]`.  Thus the output is
again `ComplementRefreshData`; iteration has no renewed existence premise.

## Exact base and sorting regimes

The checked base is the report certificate

```text
[27,1]
[31,7,25,3]
[29,6,21,8,24,4]
[28,9,20,10,19,11,23,2]
[30,5,22,15,16,14,17,13,18,12,26]
```

with associated leaves `(1,3,4,2)`.  Iteration has raw lengths

```text
(2+2t,4+2t,6+2t,8+2t,11+t).
```

The sorted-spider definition and theorem retain exactly five regimes:

| Steps | Sorted block identities | Sorted lengths |
|---|---|---|
| `t<=3` | `0,1,2,3,4` | `2+2t,4+2t,6+2t,8+2t,11+t` |
| `4<=t<=5` | `0,1,2,4,3` | `2+2t,4+2t,6+2t,11+t,8+2t` |
| `6<=t<=7` | `0,1,4,2,3` | `2+2t,4+2t,11+t,6+2t,8+2t` |
| `8<=t<=9` | `0,4,1,2,3` | `2+2t,11+t,4+2t,6+2t,8+2t` |
| `10<=t` | `4,0,1,2,3` | `11+t,2+2t,4+2t,6+2t,8+2t` |

The audit checks both sides of every transition: `t=3/4`, `5/6`, `7/8`, and
`9/10`, as well as the exact `t=0` profile.  This prevents a false global raw
order from being smuggled through the dependent sorted-spider type.

## Concrete certificate audit

`TopFiveComplementRefreshAudit.lean` kernel-checks every block of the report's
certificates for `t=0`, `t=1`, and `t=2`.  It also checks the retained leaf
fields and block association after a generic step, and probes the quantified
TopFive and hub-zero conclusions.

No undisplayed certificate corpus is imported.  Later certificates reduce
from the generic recursive construction.

## Build and axiom audit

The final source and audit both passed with warnings promoted to errors:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveComplementRefresh.lean

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveComplementRefreshAudit.lean
```

The audit printed these dependencies:

```text
complementRefreshStep:
  [propext, Classical.choice, Quot.sound]
complementRefreshIterate:
  [propext, Classical.choice, Quot.sound]
complementRefreshGSpider_armLengths:
  [propext, Quot.sound]
topFivePathCover_complementRefreshG:
  [propext, Classical.choice, Quot.sound]
complementRefreshG_hubZeroGraceful:
  [propext, Classical.choice, Quot.sound]
```

These are the same standard logical dependencies used by the existing
permutation-based TopFive development.  The two new files contain no `sorry`,
`admit`, declared axiom, `native_decide`, or `unsafe` declaration.

## Remaining boundary

The construction proves one infinite sufficient family only.  It does not
show that the complement refresh applies to an arbitrary TopFive cover:
the four associated leaves are a real, explicit hypothesis.  It also does not
characterize arbitrary mixed words with the alpha zipper, prove that all
profiles in `R` have this leaf normal form, or close any successor frontier.
The universal spider problem therefore remains open after this node.
