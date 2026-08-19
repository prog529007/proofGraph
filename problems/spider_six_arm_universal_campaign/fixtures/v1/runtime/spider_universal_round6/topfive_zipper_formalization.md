# Round-6 authority-inert formalization: the reviewed alpha zipper

Date: 2026-08-14 UTC

## Authority boundary

This is an isolated Lean promotion report.  It is not a ProofGraph evidence
receipt, activation, claim-status change, or root closure.  The Lean files are
not imported by an umbrella module.  No shared tests, documentation, campaign
records, or authority-bearing artifacts were edited.

```text
authority=false
proofgraph_records=0
```

The promoted result is deliberately narrower than the paper family `F`.  The
symbolic low and high zipper kernels are both checked, but only the high seam
on block four is packaged as a five-block recurrence.  This yields the one
sorted infinite ray

```text
(2,4,6,8,11+22t),  t >= 0.
```

No theorem in these files asserts the other four rays, all of `F`, `F subset
R`, existence on `R`, existence on `R minus F`, `FiveArmHubZeroPremise`, or
the universal six-arm root.

## Frozen outputs

| Path | Bytes | SHA-256 |
|---|---:|---|
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipper.lean` | 58,294 | `8e5fc0b217b32122fc8e7cbad58f1330004521fa06e75eb2024cc62737126067` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperAudit.lean` | 2,685 | `3cd2f186c0934ea8be8e8e9d4733127f9ee3b83c9330899f673ef7dea4a87ef3` |

The report identity itself is intentionally supplied only after this file is
frozen, avoiding a self-referential digest.

## Exact read context and dependencies

The following are the mathematical reports and reviewed predecessor artifacts
read by this node.  This table is intended to make dependency materialization
literal rather than inferred.

| Direct read | Bytes | SHA-256 | Role |
|---|---:|---|---|
| `runtime/spider_universal_round6/topfive_recurrence.md` | 15,481 | `a7a281f2f7ff94538049cdf2bfecc241e9545e334515c907a0be49eb3bc740c7` | N1 paper recurrence, exact base, seams, and scope boundary |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCover.lean` | 16,044 | `6351f068b77dd4daa7b808862c50103268fa4ee717e9f4e024bd582d53bac224` | N0 imported normal form and soundness bridge |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFivePathCoverAudit.lean` | 2,075 | `cb9200178f2d34b882b436fa2a0d9a273f54012294fd694856b4eb6c11f37e20` | N0 reviewed audit surface |
| `runtime/spider_universal_round5/top_five_path_cover_formalization.md` | 6,876 | `2f19042913f2ffc9c81f20f502c7f900aa4f10a1f7452031fc6d8afa80e4e82e` | reviewed N0 promotion report |
| `runtime/spider_universal_round5/five_arm_core_frontier.md` | 21,094 | `f4c50273b8ef125fcadb39002a312a94cdfdf482d35d5a09d1608e7fae49d50e` | exact residual context read during the immediately preceding N1 research node |

Only `TopFivePathCover.lean` is a direct Lean import of the new main module.
For proof engineering, the node also directly inspected the following existing
Lean sources; they are implementation references, not additional mathematical
premises.

| Inspected Lean source | Bytes | SHA-256 |
|---|---:|---|
| `ProofGraphSpiderUniversal/OneOutlierQ.lean` | 34,513 | `959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203` |
| `ProofGraphSpiderUniversal/SafeZoneArithmetic.lean` | 7,409 | `398a0a48101de98d0902f273e06e363d120ffdd2bb1dc4ff6ff33d55f405189a` |
| `ProofGraphSpiderUniversal/ResidualCPQAll.lean` | 55,650 | `0575304dfd4047b71428ead848c35c64960a62b6b5118a0a0bf8f7b92ad71074` |
| `ProofGraphSpiderUniversal/HubZeroReduction.lean` | 7,937 | `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1` |
| `ProofGraphSpiderUniversal/WaleckiCuts.lean` | 59,527 | `8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084` |
| `ProofGraphSpiderUniversal/SafeZoneAssembly.lean` | 16,577 | `eff2ba41541d6a82f74fa3b2953ac881296d93650506aaea2fefe99396274526` |

All paths in the second table are relative to
`spider_universal_lean_pack/lean/`.

## Exact promoted API

The symbolic kernel defines

```text
alphaShiftValue(c,h,x) = x       if x <= c
                         x + 2h  otherwise,

alphaLowOffsets(h)  = [h+1,h,h+2,h-1,...,2h,1],
alphaHighOffsets(h) = [h,h+1,h-1,h+2,...,1,2h].
```

Lean proves, for arbitrary natural `h`, that each offset list permutes
`1,...,2h`, and after translation each zipper permutes the missing labels
`c+1,...,c+2h`.  Under exactly the seam bounds needed for natural-number
subtraction, the bridge plus zipper differences are

```text
[2h,1,2,...,2h-1],
```

hence a permutation of `1,...,2h`.  `AlphaAcrossCut` records precisely that
every consecutive edge crosses the inclusive-low cut.  The file proves that
shifting raises every old internal difference by `2h`, transports crossing
from `c` to `c+h`, and that both zippers alternate across the new cut.

`AlphaTopFivePathCoverData` then records the reviewed five-block hypotheses:
the exact label, head, and internal-difference permutations; cut bounds;
alpha crossing on all five blocks; four low leaves `c+1-h_i`; and the high
leaf `c+h_4`.  It contains no existence field beyond the supplied concrete
blocks.

The fully assembled constructor and proposition wrapper are

```text
alphaTopFive_step4
alphaTopFive_step4_exists
```

They extend arm four by `2h_4`, move the cut by `h_4`, preserve `h_4`, and
replace every other seam `h_i` by `h_i+h_4`.  All `TopFivePathCoverData`
fields and all alpha/seam invariants are rebuilt in the result.

The exact base is checked at

```text
profile = (2,4,6,8,11)
cut = 15
seams = (15,13,12,14,11)
```

using the five blocks frozen in N1.  Iteration gives
`alphaTopFiveRay4Data`; forgetting the strengthened invariants gives
`alphaTopFiveRay4Cover`; and the public theorem schemas are

```text
topFivePathCover_alphaRay4 (t)
alphaRay4_hubZeroGraceful (t).
```

Thus this formalization proves a genuine unbounded family, not a bounded
enumeration.

## Verification and audit

The package used Lean `v4.32.2`.  The isolated checks were

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveZipper.lean

lake build ProofGraphSpiderUniversal.TopFiveZipper

lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveZipperAudit.lean
```

All exited zero.  The audit checks the public API, reduces both offset patterns
at `h=4`, reduces the ray profiles at `t=0` and `t=1`, checks arbitrary `t`
shape, and instantiates the cover theorem at two values.

`#print axioms` reports only Lean foundations already used by the predecessor
package:

```text
propext
Classical.choice
Quot.sound
```

The hostile token scan found no occurrence of any forbidden proof bypass in
the main or audit source.  In particular, finite base fields use kernel
reduction through `by decide`; no native evaluator is used.  A separate scope
scan found no declaration of the universal root, residual closure, or `F`
containment.

## Sharp remaining formal frontier

The following parts of the paper recurrence remain unformalized here:

1. packaging the low zipper as full five-block generators for blocks zero
   through three;
2. iterating those four generators and permuting whole blocks into sorted
   `FiveArmSpider` order;
3. the five-ray union, arbitrary branching words, and the invariant proof
   that the full generated family lies in the exact residual `R`;
4. the signed-sum obstruction and seam lower bounds from N1; and
5. every statement about the complement of the generated family.

The exact formal successor is therefore to reuse the already checked low
zipper kernel in four five-block assembly constructors, then prove the four
whole-block sorting bridges.  That promotion would recover the remaining
paper rays without changing the still-open discovery frontier.
