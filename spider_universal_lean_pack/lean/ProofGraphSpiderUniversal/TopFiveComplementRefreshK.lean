import ProofGraphSpiderUniversal.TopFiveComplementRefresh

/-!
# A second even-threshold complement-refresh family

This module applies the generic repeatable complement refresh to the exact
TopFive base at profile `(2,2,4,4,18)`.  The first four raw blocks have
distinguished leaves `(3,1,2,4)` and are extended at every step; the fifth
raw block ends at `5` and is the unique unextended block.

The resulting raw lengths are
`(2+2t,2+2t,4+2t,4+2t,18+t)`.  An explicit three-regime whole-block
interpretation proves that the sorted family

`K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t)`

has a TopFive path cover, hence a hub-zero graceful labeling, for every
natural number `t`.  The definition makes the ties at `t=14` and `t=16`
explicit and does not rely on a stability convention for sorting.

No statement here places `K` in a residual frontier, separates it from any
other family, exhausts a residual, or proves the five-arm premise or the
universal six-arm theorem.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact threshold base and raw recurrence -/

/--
The exact `(2,2,4,4,18)` threshold certificate.  The four extended blocks
have leaves `(3,1,2,4)`; the unique leaf-five block is fifth and is therefore
unextended by the recurrence.
-/
def complementRefreshKBaseData : ComplementRefreshData 2 2 4 4 18 where
  block0 := [27, 3]
  block1 := [26, 1]
  block2 := [29, 6, 24, 2]
  block3 := [28, 7, 23, 4]
  block4 :=
    [30, 15, 16, 14, 17, 13, 18, 12, 19, 11, 20, 10, 21, 9, 22, 8, 25, 5]
  length0 := by decide
  length1 := by decide
  length2 := by decide
  length3 := by decide
  length4 := by decide
  nontrivial0 := by decide
  nontrivial1 := by decide
  nontrivial2 := by decide
  nontrivial3 := by decide
  nontrivial4 := by decide
  labelsPerm := by decide
  headsPerm := by decide
  internalDifferencesPerm := by decide
  leaf0 := 3
  leaf1 := 1
  leaf2 := 2
  leaf3 := 4
  leavesPerm := by decide
  leafAt0 := by decide
  leafAt1 := by decide
  leafAt2 := by decide
  leafAt3 := by decide

/-- Raw ordered complement-refresh data after `steps` repetitions. -/
def complementRefreshKData (steps : Nat) :
    ComplementRefreshData
      (2 + 2 * steps) (2 + 2 * steps) (4 + 2 * steps)
      (4 + 2 * steps) (18 + steps) :=
  complementRefreshIterate steps complementRefreshKBaseData

/-! ## Exact sorted family -/

/--
The sorted profile
`K_t = sort(2+2t,2+2t,4+2t,4+2t,18+t)`.

For `t ≤ 14`, the fifth raw arm follows the four even arms.  For
`15 ≤ t ≤ 16`, it lies between the repeated `2+2t` and `4+2t` arms.  For
`t ≥ 17`, it precedes all four even arms.  The fifth arm ties `4+2t` at
`t=14` and ties `2+2t` at `t=16`.
-/
def complementRefreshKSpider (steps : Nat) : FiveArmSpider :=
  if early : steps ≤ 14 then
    alphaProfileSpider
      (2 + 2 * steps) (2 + 2 * steps) (4 + 2 * steps)
      (4 + 2 * steps) (18 + steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)
  else if middle : steps ≤ 16 then
    alphaProfileSpider
      (2 + 2 * steps) (2 + 2 * steps) (18 + steps)
      (4 + 2 * steps) (4 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)
  else
    alphaProfileSpider
      (18 + steps) (2 + 2 * steps) (2 + 2 * steps)
      (4 + 2 * steps) (4 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)

/-- Exact three-regime statement of the sorted arm order. -/
theorem complementRefreshKSpider_armLengths (steps : Nat) :
    (complementRefreshKSpider steps).armLengths =
      if steps ≤ 14 then
        [2 + 2 * steps, 2 + 2 * steps, 4 + 2 * steps,
          4 + 2 * steps, 18 + steps]
      else if steps ≤ 16 then
        [2 + 2 * steps, 2 + 2 * steps, 18 + steps,
          4 + 2 * steps, 4 + 2 * steps]
      else
        [18 + steps, 2 + 2 * steps, 2 + 2 * steps,
          4 + 2 * steps, 4 + 2 * steps] := by
  by_cases early : steps ≤ 14
  · simp [complementRefreshKSpider, early, alphaProfileSpider,
      FiveArmSpider.armLengths]
  · by_cases middle : steps ≤ 16
    · simp [complementRefreshKSpider, early, middle, alphaProfileSpider,
        FiveArmSpider.armLengths]
    · simp [complementRefreshKSpider, early, middle, alphaProfileSpider,
        FiveArmSpider.armLengths]

private theorem complementRefreshKOrder01423
    (b0 b1 b2 b3 b4 : List Nat) :
    [b0, b1, b4, b2, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

private theorem complementRefreshKOrder40123
    (b0 b1 b2 b3 b4 : List Nat) :
    [b4, b0, b1, b2, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

/--
The exact whole-block sorting witness for every member of `K`.

At `t=14`, the early branch keeps both `4+2t` blocks before the tied fifth
block.  At `t=16`, the middle branch keeps both `2+2t` blocks before the tied
fifth block.  Only these explicit permutations are used.
-/
def complementRefreshKInterpretation (steps : Nat) :
    ComplementRefreshSortedInterpretation (complementRefreshKData steps) := by
  let data := complementRefreshKData steps
  by_cases early : steps ≤ 14
  · refine {
      spider := complementRefreshKSpider steps
      block0 := data.block0
      block1 := data.block1
      block2 := data.block2
      block3 := data.block3
      block4 := data.block4
      blockOrder := List.Perm.refl _
      edgeCount := ?_
      length0 := ?_
      length1 := ?_
      length2 := ?_
      length3 := ?_
      length4 := ?_
    }
    · simp [complementRefreshKSpider, early, alphaProfileSpider,
        FiveArmSpider.edgeCount, FiveArmSpider.armLengths, rawFiveEdgeCount]
    · simpa [data, complementRefreshKSpider, early,
        alphaProfileSpider] using data.length0
    · simpa [data, complementRefreshKSpider, early,
        alphaProfileSpider] using data.length1
    · simpa [data, complementRefreshKSpider, early,
        alphaProfileSpider] using data.length2
    · simpa [data, complementRefreshKSpider, early,
        alphaProfileSpider] using data.length3
    · simpa [data, complementRefreshKSpider, early,
        alphaProfileSpider] using data.length4
  · by_cases middle : steps ≤ 16
    · refine {
        spider := complementRefreshKSpider steps
        block0 := data.block0
        block1 := data.block1
        block2 := data.block4
        block3 := data.block2
        block4 := data.block3
        blockOrder := complementRefreshKOrder01423 _ _ _ _ _
        edgeCount := ?_
        length0 := ?_
        length1 := ?_
        length2 := ?_
        length3 := ?_
        length4 := ?_
      }
      · simp [complementRefreshKSpider, early, middle,
          alphaProfileSpider, FiveArmSpider.edgeCount,
          FiveArmSpider.armLengths, rawFiveEdgeCount]
        omega
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length0
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length1
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length4
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length2
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length3
    · refine {
        spider := complementRefreshKSpider steps
        block0 := data.block4
        block1 := data.block0
        block2 := data.block1
        block3 := data.block2
        block4 := data.block3
        blockOrder := complementRefreshKOrder40123 _ _ _ _ _
        edgeCount := ?_
        length0 := ?_
        length1 := ?_
        length2 := ?_
        length3 := ?_
        length4 := ?_
      }
      · simp [complementRefreshKSpider, early, middle,
          alphaProfileSpider, FiveArmSpider.edgeCount,
          FiveArmSpider.armLengths, rawFiveEdgeCount]
        omega
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length4
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length0
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length1
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length2
      · simpa [data, complementRefreshKSpider, early, middle,
          alphaProfileSpider] using data.length3

/-- The sorting interpretation targets the named `K_t` spider literally. -/
@[simp] theorem complementRefreshKInterpretation_spider (steps : Nat) :
    (complementRefreshKInterpretation steps).spider =
      complementRefreshKSpider steps := by
  by_cases early : steps ≤ 14
  · simp [complementRefreshKInterpretation, early]
  · by_cases middle : steps ≤ 16
    · simp [complementRefreshKInterpretation, early, middle]
    · simp [complementRefreshKInterpretation, early, middle]

/-- Concrete exact TopFive cover for the sorted `K_t` profile. -/
def complementRefreshKCover (steps : Nat) :
    TopFivePathCoverData (complementRefreshKSpider steps) := by
  simpa using (complementRefreshKInterpretation steps).cover

/-- Every member of `K` has an exact TopFive path cover. -/
theorem topFivePathCover_complementRefreshK (steps : Nat) :
    TopFivePathCover (complementRefreshKSpider steps) :=
  ⟨complementRefreshKCover steps⟩

/-- Consequently every member of `K` has a hub-zero graceful labeling. -/
theorem complementRefreshK_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (complementRefreshKSpider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful
    (topFivePathCover_complementRefreshK steps)

end ProofGraphSpiderUniversal
