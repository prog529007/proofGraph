import ProofGraphSpiderUniversal.TopFiveTerminalJAlphaForest

/-!
# Audit surface for the mixed-orientation terminal-J alpha forest

The probes below expose the literal LLHHL base, all four one-step generators,
two mixed words, canonical sorting, mutation rejection, and the quantified
cover and hub-zero theorems.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

set_option maxRecDepth 10000

#check AlphaLeafOrientation
#check MixedAlphaPathCoverState
#check MixedAlphaPathCoverState.stepAt
#check MixedAlphaPathCoverState.stepAt_cut
#check MixedAlphaPathCoverState.stepAt_length_selected
#check MixedAlphaPathCoverState.stepAt_length_other
#check MixedAlphaPathCoverState.stepAt_seam_selected
#check MixedAlphaPathCoverState.stepAt_seam_other
#check MixedAlphaPathCoverState.stepAt_orientationAt
#check terminalJAlphaBaseState
#check terminalJAlphaWordState
#check MixedAlphaPathCoverState.sortedInterpretation
#check topFivePathCover_terminalJAlphaWord
#check terminalJAlphaWord_hubZeroGraceful

/-! ## Literal base and all five mixed seams -/

example : terminalJAlphaBaseState.armLengths = [2, 2, 3, 3, 24] := by
  rfl

example : terminalJAlphaBaseState.seams = [15, 14, 13, 12, 16] := by
  rfl

example : terminalJAlphaBaseState.orientations =
    [.low, .low, .high, .high, .low] :=
  terminalJAlphaBaseState_orientations

example :
    [terminalJAlphaBaseState.block0, terminalJAlphaBaseState.block1,
      terminalJAlphaBaseState.block2, terminalJAlphaBaseState.block3,
      terminalJAlphaBaseState.block4] =
    [[31, 2], [30, 3], [33, 5, 29], [32, 6, 28],
      [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
        22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1]] := by
  rfl

/-! ## Every singleton generator and its exact metadata -/

example : (terminalJAlphaWordState [.arm1]).armLengths =
    [2, 30, 3, 3, 24] := by rfl
example : (terminalJAlphaWordState [.arm2]).armLengths =
    [2, 2, 29, 3, 24] := by rfl
example : (terminalJAlphaWordState [.arm3]).armLengths =
    [2, 2, 3, 27, 24] := by rfl
example : (terminalJAlphaWordState [.arm4]).armLengths =
    [2, 2, 3, 3, 56] := by rfl

example : (terminalJAlphaWordState [.arm1]).seams =
    [29, 14, 27, 26, 30] := by rfl
example : (terminalJAlphaWordState [.arm2]).seams =
    [28, 27, 13, 25, 29] := by rfl
example : (terminalJAlphaWordState [.arm3]).seams =
    [27, 26, 25, 12, 28] := by rfl
example : (terminalJAlphaWordState [.arm4]).seams =
    [31, 30, 29, 28, 16] := by rfl

example : (terminalJAlphaWordState [.arm1]).cut = 30 := by rfl
example : (terminalJAlphaWordState [.arm2]).cut = 29 := by rfl
example : (terminalJAlphaWordState [.arm3]).cut = 28 := by rfl
example : (terminalJAlphaWordState [.arm4]).cut = 32 := by rfl

example (state : MixedAlphaPathCoverState) :
    (state.stepAt ⟨2, by decide⟩).orientationAt ⟨4, by decide⟩ =
      state.orientationAt ⟨4, by decide⟩ :=
  state.stepAt_orientationAt ⟨2, by decide⟩ ⟨4, by decide⟩

/-! ## Mixed words and canonical sorting -/

example : (terminalJAlphaWordState [.arm1, .arm2]).armLengths =
    [2, 30, 57, 3, 24] := by rfl

example :
    ((terminalJAlphaWordState [.arm1, .arm2]).sortedArms.map
      MixedAlphaArm.length) = [2, 3, 24, 30, 57] := by
  let state := terminalJAlphaWordState [.arm1, .arm2]
  have raw : state.armLengths = [2, 30, 57, 3, 24] := by rfl
  have permutation :
      (state.sortedArms.map MixedAlphaArm.length).Perm state.armLengths := by
    simpa [MixedAlphaPathCoverState.arms,
      MixedAlphaPathCoverState.armLengths] using
        state.sortedArms_perm.map MixedAlphaArm.length
  rw [raw] at permutation
  have reordered : [2, 30, 57, 3, 24].Perm [2, 3, 24, 30, 57] := by
    decide
  have sorted : (state.sortedArms.map MixedAlphaArm.length).Pairwise
      (fun left right => left ≤ right) := by
    simpa only [List.pairwise_map] using state.sortedArms_pairwise
  exact List.Perm.eq_of_pairwise
    (fun left right _ _ leftRight rightLeft =>
      Nat.le_antisymm leftRight rightLeft)
    sorted (by decide) (permutation.trans reordered)

example :
    (terminalJAlphaWordState [.arm4, .arm2, .arm1, .arm3]).armLengths =
      [2, 120, 61, 235, 56] := by rfl

example :
    ((terminalJAlphaWordState [.arm4, .arm2, .arm1, .arm3]).sortedArms.map
      MixedAlphaArm.length) = [2, 56, 61, 120, 235] := by
  let state := terminalJAlphaWordState [.arm4, .arm2, .arm1, .arm3]
  have raw : state.armLengths = [2, 120, 61, 235, 56] := by rfl
  have permutation :
      (state.sortedArms.map MixedAlphaArm.length).Perm state.armLengths := by
    simpa [MixedAlphaPathCoverState.arms,
      MixedAlphaPathCoverState.armLengths] using
        state.sortedArms_perm.map MixedAlphaArm.length
  rw [raw] at permutation
  have reordered : [2, 120, 61, 235, 56].Perm
      [2, 56, 61, 120, 235] := by
    decide
  have sorted : (state.sortedArms.map MixedAlphaArm.length).Pairwise
      (fun left right => left ≤ right) := by
    simpa only [List.pairwise_map] using state.sortedArms_pairwise
  exact List.Perm.eq_of_pairwise
    (fun left right _ _ leftRight rightLeft =>
      Nat.le_antisymm leftRight rightLeft)
    sorted (by decide) (permutation.trans reordered)

example : TopFivePathCover
    (terminalJAlphaWordState [.arm1, .arm2]).sortedSpider :=
  topFivePathCover_terminalJAlphaWord [.arm1, .arm2]

example : TopFivePathCover
    (terminalJAlphaWordState [.arm4, .arm2, .arm1, .arm3]).sortedSpider :=
  topFivePathCover_terminalJAlphaWord [.arm4, .arm2, .arm1, .arm3]

example (word : List TerminalJAlphaGenerator) :
    TopFivePathCover (terminalJAlphaWordState word).sortedSpider :=
  topFivePathCover_terminalJAlphaWord word

example (word : List TerminalJAlphaGenerator) :
    ∃ certificate : GracefulCertificate,
      IsHubZeroGraceful (terminalJAlphaWordState word).sortedSpider certificate :=
  terminalJAlphaWord_hubZeroGraceful word

example (steps : Nat) :
    (terminalJAlphaWordState
      (List.replicate steps TerminalJAlphaGenerator.arm4)).armLengths =
        [2, 2, 3, 3, 24 + 32 * steps] :=
  terminalJAlphaWordState_pureJ_metadata steps

example (word : List TerminalJAlphaGenerator) :
    (terminalJAlphaWordState word).a0 = 2 :=
  terminalJAlphaWordState_arm0 word

/-! ## Rejected base mutations -/

private abbrev terminalJForestBaseExactEdges
    (block0 block1 block2 block3 block4 : List Nat) : Prop :=
  (fiveBlockHeads block0 block1 block2 block3 block4).Perm
      (canonicalRange 30 5) ∧
    (fiveBlockInternalDifferences block0 block1 block2 block3 block4).flatten.Perm
      (canonicalRange 1 29)

example : ¬ terminalJForestBaseExactEdges
    [2, 31] [30, 3] [33, 5, 29] [32, 6, 28]
    [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
      22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1] := by decide

example : ¬ terminalJForestBaseExactEdges
    [31, 2] [3, 30] [33, 5, 29] [32, 6, 28]
    [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
      22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1] := by decide

example : ¬ terminalJForestBaseExactEdges
    [31, 2] [30, 3] [33, 29, 5] [32, 6, 28]
    [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
      22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1] := by decide

example : ¬ terminalJForestBaseExactEdges
    [31, 2] [30, 3] [33, 5, 29] [32, 28, 6]
    [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
      22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 26, 1] := by decide

example : ¬ terminalJForestBaseExactEdges
    [31, 2] [30, 3] [33, 5, 29] [32, 6, 28]
    [34, 16, 17, 15, 18, 14, 19, 13, 20, 12, 21, 11,
      22, 10, 23, 9, 24, 8, 25, 4, 27, 7, 1, 26] := by decide

/-- The two representative wrong-orientation mutations contradict the exact
leaf equations before any recurrence is attempted. -/
example : ¬ ([30, 3].getLast? =
    some (AlphaLeafOrientation.high.leafValue 16 14)) := by decide

example : ¬ ([33, 5, 29].getLast? =
    some (AlphaLeafOrientation.low.leafValue 16 13)) := by decide

#print axioms MixedAlphaPathCoverState.stepAt
#print axioms MixedAlphaPathCoverState.stepAt_armLengthAt
#print axioms MixedAlphaPathCoverState.stepAt_seamAt
#print axioms terminalJAlphaBaseState
#print axioms terminalJAlphaWordState_closed
#print axioms terminalJAlphaWordState_arm0
#print axioms terminalJAlphaWordState_pureJ_metadata
#print axioms MixedAlphaPathCoverState.sortedInterpretation
#print axioms MixedAlphaPathCoverState.topFivePathCover_sorted
#print axioms MixedAlphaPathCoverState.hubZeroGraceful_sorted
#print axioms topFivePathCover_terminalJAlphaWord
#print axioms terminalJAlphaWord_hubZeroGraceful

end ProofGraphSpiderUniversal
