import ProofGraphSpiderUniversal.TopFiveComplementRefresh

/-!
# Complement refresh from the all-even threshold base

This module applies the generic repeatable complement refresh to the exact
all-even alpha base at profile `(2,4,6,8,10)`.  The blocks are reordered only
at the whole-block level so that the unique leaf-five block is the fifth raw
block, which is precisely the unextended block required by the recurrence.

The resulting raw lengths are
`(2+2t,6+2t,8+2t,10+2t,4+t)`.  An explicit two-regime interpretation sorts
those lengths and proves the family

`H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t)`

has a TopFive path cover, hence a hub-zero graceful labeling, for every
natural number `t`.  At `t=2` the first two sorted lengths tie; the chosen
interpretation records an explicit whole-block order and does not rely on a
stability convention for sorting.

No statement here identifies `H` with a residual frontier or proves the
five-arm premise or the universal six-arm theorem.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

/-! ## Exact reordered all-even base and raw recurrence -/

/--
The exact `(2,4,6,8,10)` all-even threshold certificate, reordered as raw
lengths `(2,6,8,10,4)`.  The four extended blocks retain leaves `(3,1,2,4)`;
the unique leaf-five block is placed last and is therefore unextended.
-/
def complementRefreshEvenBaseData : ComplementRefreshData 2 6 8 10 4 where
  block0 := [28, 3]
  block1 := [29, 7, 21, 8, 24, 1]
  block2 := [26, 9, 20, 10, 19, 11, 23, 2]
  block3 := [27, 12, 18, 13, 17, 14, 16, 15, 22, 4]
  block4 := [30, 6, 25, 5]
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
def complementRefreshHData (steps : Nat) :
    ComplementRefreshData
      (2 + 2 * steps) (6 + 2 * steps) (8 + 2 * steps)
      (10 + 2 * steps) (4 + steps) :=
  complementRefreshIterate steps complementRefreshEvenBaseData

/-! ## Exact sorted family -/

/--
The sorted profile
`H_t = sort(2+2t,4+t,6+2t,8+2t,10+2t)`.

For `t ≤ 2`, the `2+2t` block precedes the `4+t` block.  For `t ≥ 3`, their
order reverses.  The two lengths are equal at `t=2`.
-/
def complementRefreshHSpider (steps : Nat) : FiveArmSpider :=
  if early : steps ≤ 2 then
    alphaProfileSpider
      (2 + 2 * steps) (4 + steps) (6 + 2 * steps)
      (8 + 2 * steps) (10 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)
  else
    alphaProfileSpider
      (4 + steps) (2 + 2 * steps) (6 + 2 * steps)
      (8 + 2 * steps) (10 + 2 * steps)
      (by omega) (by omega) (by omega) (by omega) (by omega)
      (by omega) (by omega) (by omega) (by omega)

/-- Exact two-regime statement of the sorted arm order. -/
theorem complementRefreshHSpider_armLengths (steps : Nat) :
    (complementRefreshHSpider steps).armLengths =
      if steps ≤ 2 then
        [2 + 2 * steps, 4 + steps, 6 + 2 * steps,
          8 + 2 * steps, 10 + 2 * steps]
      else
        [4 + steps, 2 + 2 * steps, 6 + 2 * steps,
          8 + 2 * steps, 10 + 2 * steps] := by
  by_cases early : steps ≤ 2
  · simp [complementRefreshHSpider, early, alphaProfileSpider,
      FiveArmSpider.armLengths]
  · simp [complementRefreshHSpider, early, alphaProfileSpider,
      FiveArmSpider.armLengths]

/-- The base sorted profile is exactly `(2,4,6,8,10)`. -/
@[simp] theorem complementRefreshHSpider_zero_lengths :
    (complementRefreshHSpider 0).armLengths = [2, 4, 6, 8, 10] := by
  simpa using complementRefreshHSpider_armLengths 0

/-- At the sorting boundary, the first two arm lengths are genuinely tied. -/
@[simp] theorem complementRefreshHSpider_two_lengths :
    (complementRefreshHSpider 2).armLengths = [6, 6, 10, 12, 14] := by
  simpa using complementRefreshHSpider_armLengths 2

private theorem complementRefreshEvenOrder04123
    (b0 b1 b2 b3 b4 : List Nat) :
    [b0, b4, b1, b2, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

private theorem complementRefreshEvenOrder40123
    (b0 b1 b2 b3 b4 : List Nat) :
    [b4, b0, b1, b2, b3].Perm [b0, b1, b2, b3, b4] := by
  rw [List.perm_iff_count]
  intro value
  simp only [List.count_cons, List.count_nil]
  omega

/--
The exact whole-block sorting witness for every member of `H`.

The `t=2` tie is deliberately assigned the early order
`[raw0,raw4,raw1,raw2,raw3]`; only the displayed permutation is used.
-/
def complementRefreshHInterpretation (steps : Nat) :
    ComplementRefreshSortedInterpretation (complementRefreshHData steps) := by
  let data := complementRefreshHData steps
  by_cases early : steps ≤ 2
  · refine {
      spider := complementRefreshHSpider steps
      block0 := data.block0
      block1 := data.block4
      block2 := data.block1
      block3 := data.block2
      block4 := data.block3
      blockOrder := complementRefreshEvenOrder04123 _ _ _ _ _
      edgeCount := ?_
      length0 := ?_
      length1 := ?_
      length2 := ?_
      length3 := ?_
      length4 := ?_
    }
    · simp [complementRefreshHSpider, early, alphaProfileSpider,
        FiveArmSpider.edgeCount, FiveArmSpider.armLengths, rawFiveEdgeCount]
      omega
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length0
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length4
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length1
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length2
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length3
  · refine {
      spider := complementRefreshHSpider steps
      block0 := data.block4
      block1 := data.block0
      block2 := data.block1
      block3 := data.block2
      block4 := data.block3
      blockOrder := complementRefreshEvenOrder40123 _ _ _ _ _
      edgeCount := ?_
      length0 := ?_
      length1 := ?_
      length2 := ?_
      length3 := ?_
      length4 := ?_
    }
    · simp [complementRefreshHSpider, early, alphaProfileSpider,
        FiveArmSpider.edgeCount, FiveArmSpider.armLengths, rawFiveEdgeCount]
      omega
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length4
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length0
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length1
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length2
    · simpa [data, complementRefreshHSpider, early,
        alphaProfileSpider] using data.length3

/-- The sorting interpretation targets the named `H_t` spider literally. -/
@[simp] theorem complementRefreshHInterpretation_spider (steps : Nat) :
    (complementRefreshHInterpretation steps).spider =
      complementRefreshHSpider steps := by
  by_cases early : steps ≤ 2
  · simp [complementRefreshHInterpretation, early]
  · simp [complementRefreshHInterpretation, early]

/-- Concrete exact TopFive cover for the sorted `H_t` profile. -/
def complementRefreshHCover (steps : Nat) :
    TopFivePathCoverData (complementRefreshHSpider steps) := by
  simpa using (complementRefreshHInterpretation steps).cover

/-- Every member of `H` has an exact TopFive path cover. -/
theorem topFivePathCover_complementRefreshH (steps : Nat) :
    TopFivePathCover (complementRefreshHSpider steps) :=
  ⟨complementRefreshHCover steps⟩

/-- Consequently every member of `H` has a hub-zero graceful labeling. -/
theorem complementRefreshH_hubZeroGraceful (steps : Nat) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (complementRefreshHSpider steps) certificate :=
  topFivePathCover_implies_hubZeroGraceful
    (topFivePathCover_complementRefreshH steps)

end ProofGraphSpiderUniversal
