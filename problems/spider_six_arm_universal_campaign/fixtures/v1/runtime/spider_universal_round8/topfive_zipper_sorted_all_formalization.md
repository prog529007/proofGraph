# Round-eight alpha-word sorting formalization

## Result

The generic whole-block sorting gap left by round seven is closed in Lean.
Every `AlphaZipperState` can now be sorted by arm length while carrying each
arm's exact label block with it.  The sorted blocks instantiate the existing
`AlphaZipperSortedInterpretation`, hence give an exact `TopFivePathCover` and a
hub-zero graceful certificate.  In particular, both conclusions hold for the
state produced by every finite word over the five alpha generators.

This is a proof about the generated alpha states.  It does not prove that the
generated states exhaust the residual, does not identify them with any larger
informally named family, and does not prove the universal six-arm spider
statement.

## Files

- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean`
  - 9,392 bytes, 230 lines
  - SHA-256 `c5fef57b4cac9b86c85b6a6737e16831203a398706c9c6e8b0036d1715a02200`
- `spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAllAudit.lean`
  - 3,303 bytes, 84 lines
  - SHA-256 `f4ce2c4a3658b696065b8badfcb9ebfe157b951fffc739ffc2fd3b4e9ab73a5a`

## Construction

`AlphaZipperArm` is the dependent sorting record.  It contains an arm length,
its label block, the equality between the block length and arm length, and the
lower bound `2 ≤ length`.  `AlphaZipperState.arms` packages the five raw slots
into five such records.

`AlphaZipperState.sortedArms` applies core Lean's `List.mergeSort` using the
boolean comparison `decide (left.length ≤ right.length)`.  Two public theorems
retain exactly the information needed downstream:

- `AlphaZipperState.sortedArms_perm`: the sorted list is a permutation of the
  original five decorated arms;
- `AlphaZipperState.sortedArms_pairwise`: all sorted arm lengths are pairwise
  nondecreasing.

No tie-order assumption is made.  The proof uses only the permutation and the
nondecreasing relation supplied by merge sort.

The sorted list has length five by permutation.  The definition
`AlphaZipperState.sortedInterpretation` eliminates all list shapes except five
cons cells, extracts the four adjacent inequalities from pairwise ordering,
and constructs a sorted `FiveArmSpider`.  Mapping the merge-sort permutation
through `AlphaZipperArm.block` supplies the exact whole-block permutation.
The spider edge-count equality is proved by flattening that block permutation,
comparing lengths, and using the five stored block-length equalities.  Thus no
labels or within-block differences are rebuilt or recomputed by the sorting
layer.

The existing round-seven whole-block bridge then yields:

- `AlphaZipperState.sortedCover`;
- `AlphaZipperState.topFivePathCover_sorted`;
- `AlphaZipperState.hubZeroGraceful_sorted`.

Specializing an arbitrary state to `alphaTopFiveWordState word` yields the two
requested word-level theorems:

```lean
theorem topFivePathCover_alphaWord (word : List AlphaZipperGenerator) :
    TopFivePathCover (alphaTopFiveWordState word).sortedSpider

theorem alphaWord_hubZeroGraceful (word : List AlphaZipperGenerator) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (alphaTopFiveWordState word).sortedSpider certificate
```

If the round-six name `F` is used specifically for the external closure under
all finite words in these five generators, these theorems provide its formerly
missing generic sorted-cover bridge.  There is not yet a separate Lean theorem
equating an independently defined family predicate `F` with these word states.

## Audit probes

The audit checks two genuinely mixed words, not just the five simple rays.

- `[arm0, arm1]` has raw slot lengths `[32,60,6,8,11]` and sorted decorated-arm
  lengths `[6,8,11,32,60]`.
- `[arm4, arm0, arm2]` has raw slot lengths `[54,4,104,8,33]` and sorted
  decorated-arm lengths `[4,8,33,54,104]`.

Both exact words are instantiated through `topFivePathCover_alphaWord` in the
audit file.

The warning-as-error source checks both succeeded:

```text
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAll.lean
lake env lean -DwarningAsError=true \
  lean/ProofGraphSpiderUniversal/TopFiveZipperSortedAllAudit.lean
```

The named Lake build of both modules also succeeded in 19 jobs.

The audit's `#print axioms` output is limited to the project-accepted kernel
dependencies:

- sorting, interpretation, and state-level top-five cover: `propext`,
  `Quot.sound`;
- word specialization and hub-zero consequences: `propext`,
  `Classical.choice`, `Quot.sound`.

There is no `sorry`, `admit`, declared `axiom`, `unsafe`, or `native_decide` in
either new source file.

## Exact boundary

This node closes the dependent whole-block sorting obligation for every finite
alpha word.  The open mathematical work lies outside this bridge: proving
additional successor families, relating generated families to a larger
residual partition, and ultimately closing the universal five-arm premise.
This report is descriptive evidence only and carries no authority, activation,
validation, execution, or campaign-closure status.
