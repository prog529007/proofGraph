# Round-4 Lean promotion: invariant Walecki cuts

Date: 2026-08-14 UTC

## Authority boundary

This is a kernel-checked mathematical promotion of the construction in the
round-four five-arm complement research node.  It is not a ProofGraph evidence
receipt, validation, activation, closure, or claim-status record.  In
particular it does not prove `FiveArmHubZeroPremise` and does not close the
universal six-arm root.  The five families below are sparse subfamilies of the
open five-arm complement.

The retained paper report, rather than any transient verifier, supplied the
mathematical construction.  Lean checks the definitions, arithmetic,
permutations, exact ranges, graph/list bridge, and family instances directly.

## Outcome

The sound direction of the invariant-cut construction is now formalized all
the way to the repository's exact `IsHubZeroGraceful` semantics.

The main source is

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCuts.lean
  59,527 bytes
  sha256 8aeb16b82ffc411baaef3e66a0ce60f7c82f0ea8d8045fc25bdc4a8efb7df084
```

The independent audit entry point is

```text
spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/WaleckiCutsAudit.lean
  1,245 bytes
  sha256 adcc01055b0f1a36cd07e4b95ab90a51fab8b5e4fd5b98c8e102fe7e4fc58797
```

There is no `axiom`, `sorry`, `admit`, `native_decide`, or `unsafe` in either
source.  Ordinary `by decide` occurs only to discharge closed small natural
inequalities in generic arithmetic lemmas, the five named ground
representatives, and the audit's five exact-profile examples.

## Exact input context

| Path | Bytes | SHA-256 |
|---|---:|---|
| `runtime/spider_universal_round4/five_arm_complement.md` | 18,326 | `2007e20aa48f83a7e32750acc6ecd7dc7c7842a52582249c3c3940cf21a4f928` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/HubZeroReduction.lean` | 7,937 | `6e310ff58011759017aae450d97c9679c821724c151d74e708295311935350d1` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/OneOutlierQ.lean` | 34,513 | `959ec5a66247253da1456eb2ab8b5d817c429b6198d36d3777e76c30a02de203` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean` | 47,721 | `f3c9d3f8c2d028926897e1403f6020646346dade10dcf441b5009f57599133ab` |
| `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/SafeZoneParityCompletion.lean` | 26,333 | `eba6b58b9c9dcea80b0fb7d81c7fe167ce66c58a8be600a485af90522c052c33` |

The module imports `EndpointTenFamily` to reuse its proved finite-list
infrastructure, notably the descending sampled-sequence identity.  No
endpoint-ten existence premise is consumed by a Walecki theorem.

## Formal API and proof surface

### Bounded path arithmetic

- `waleckiLabel M j` defines the alternating-extremes label.
- `waleckiPath M` and `waleckiTail M` define the full path and its non-hub
  tail.
- `waleckiLabel_le` explicitly assumes `j <= M`.
- `waleckiLabel_adjacent` explicitly assumes `0 < j` and `j <= M`, and proves
  `absDiff (w (j-1)) (w j) = M-j+1`.
- `waleckiPath_perm` and `waleckiPath_exact` prove that the full path realizes
  exactly `0,...,M`.

All public theorems about an individual Walecki label carry the relevant
upper bound.  This prevents natural-number subtraction from silently
validating an out-of-range branch.

### Cuts, blocks, and invariance

`WaleckiFourCuts M` stores four strict positions

```text
0 < c1 < c2 < c3 < c4 < M.
```

It exposes the four-index list, five positive gaps, five sampled blocks, and
five individual block projections.  The map is defined literally as

```text
waleckiCutMap M c = M - waleckiLabel M (c+1).
```

`WaleckiFourCuts.Invariant` is the multiset-safe statement

```text
(indices.map (waleckiCutMap M)).Perm indices.
```

The source also proves the parity formula for the map, block lengths, gap
sum, block flattening, and the label permutation of all five blocks.

### Removed-versus-added difference proof

The formal bookkeeping separates each reset block into its new hub-edge
difference and its unchanged internal differences.  The following exported
theorems are the central soundness chain:

```text
WaleckiFourCuts.added_perm_removed
WaleckiFourCuts.resetDifferences_perm
WaleckiFourCuts.resetDifferences_exact
```

The invariant permutation is mapped by `c |-> M-c`; bounded subtraction then
identifies the mapped values with the new hub differences.  The unchanged
internal lists are interleaved again, and the resulting descending Walecki
differences are proved to permute `1,...,M`.

This promotion deliberately proves the sound direction needed by the spider
campaign.  It does not yet export the converse saying that exact reset
differences imply cut invariance.  Consequently it makes no necessity claim
about this template, much less about arbitrary hub-zero labelings.

### Exact five-arm bridge

`fiveBlockCertificate_edgeDifferences` proves that the deterministic numeric
`FiveArmSpider.edges` list is exactly the concatenation of the five reset path
difference lists when the block lengths match the five arms.

`fiveBlockCertificate_hubZero` lifts exact label and difference permutations
to the complete `IsHubZeroGraceful` predicate, including:

- hub-first label `0`;
- exact vertex range `0,...,M`; and
- exact edge-difference range `1,...,M`.

The main exported theorem is

```text
waleckiInvariantCuts_hubZeroGraceful
```

It accepts an invariant cut structure, a concrete sorted `FiveArmSpider`, a
whole-block permutation, the total-edge identity, and the five block-length
identities.  It returns `IsHubZeroGraceful` for the constructed hub-first
certificate.  Thus whole-block reordering is connected to the actual numeric
graph representation rather than left as a paper convention.

## Five parametric families

Lean parameterizes every odd number as `d = 2*k+1`, avoiding hidden division
side conditions.  This is exactly equivalent to the paper's odd-`d`
quantification.  Family A assumes `2 <= k`, hence `d >= 5`; Families B--E
assume `1 <= k`, hence `d >= 3`.

| Family | Lean spider profile | Lean total | Exported theorem |
|---|---|---:|---|
| A | `(k+1, 2k+1, 2k+1, 2k+1, 2k+1)` | `9k+5` | `waleckiFamilyA_hubZero` |
| B | `(k+1, 2k+1, 2k+1, 2(2k+1), 3(2k+1))` | `15k+8` | `waleckiFamilyB_hubZero` |
| C | `(2k+1, 2k+1, 3k+2, 2(2k+1), 3(2k+1))` | `17k+9` | `waleckiFamilyC_hubZero` |
| D | `(k+1, 2k+1, 2k+1, 2(2k+1), 4(2k+1))` | `17k+9` | `waleckiFamilyD_hubZero` |
| E | `(2k+1, 3k+2, 2(2k+1), 3(2k+1), 3(2k+1))` | `21k+11` | `waleckiFamilyE_hubZero` |

These simplify respectively to the five paper profiles involving
`(d+1)/2` or `(3d+1)/2`.  For each family Lean proves:

- the exact cut-map cycle and `Invariant` permutation;
- sorted arms, all at least two;
- the correct whole-block permutation;
- the exact total and each block length;
- exact `IsHubZeroGraceful`; and
- complement membership `l0+2 <= l4` and `3 <= l3`.

The five named ground theorems instantiate profiles

```text
(3,5,5,5,5)
(2,3,3,6,9)
(3,3,5,6,9)
(2,3,3,6,12)
(3,5,6,9,9).
```

## Kernel validation

The direct source check passed:

```text
cd spider_universal_lean_pack
lake env lean lean/ProofGraphSpiderUniversal/WaleckiCuts.lean
```

The compiled module and direct audit both passed:

```text
lake build ProofGraphSpiderUniversal.WaleckiCuts
lake env lean lean/ProofGraphSpiderUniversal/WaleckiCutsAudit.lean
```

The audit checks the theorem surfaces and the exact five ground profiles.  Its
`#print axioms` output is:

```text
waleckiLabel_adjacent:
  [propext, Quot.sound]

WaleckiFourCuts.resetDifferences_perm:
waleckiInvariantCuts_hubZeroGraceful:
waleckiFamilyA_hubZero ... waleckiFamilyE_hubZero:
named ground representatives:
  [propext, Classical.choice, Quot.sound]
```

These are Lean/library quotient and classical principles, not project axioms.
No theorem depends on an unproved endpoint-family proposition, on a project
axiom, or on transient computation.

## Remaining boundary

This module proves five infinite subfamilies and a reusable sufficient
construction.  It does not prove the full open complement, the universal
`FiveArmHubZeroPremise`, or the universal six-arm root.  The cut-invariance
converse and classification of further invariant orbits are also left open.
Any later ProofGraph promotion must route these results only to their exact
subfamily claims after independent review.
