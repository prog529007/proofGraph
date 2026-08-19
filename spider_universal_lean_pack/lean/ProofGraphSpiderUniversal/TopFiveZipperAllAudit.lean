import ProofGraphSpiderUniversal.TopFiveZipperAll

/-!
# Direct audit for all alpha-zipper generators

This audit exposes the four new low-seam generators, their exact iterates,
the full raw finite-word transition system, the explicit whole-block sorting
bridge, and the four new promoted simple rays.  It deliberately contains no
claim about the residual `R`, containment in `R`, or the universal root.
-/

namespace ProofGraphSpiderUniversal

#check alphaTopFive_step0
#check alphaTopFive_step1
#check alphaTopFive_step2
#check alphaTopFive_step3
#check alphaTopFive_step4
#check alphaTopFive_step0_exists
#check alphaTopFive_step1_exists
#check alphaTopFive_step2_exists
#check alphaTopFive_step3_exists
#check alphaTopFive_step4_exists

#check alphaTopFive_step0_iterate
#check alphaTopFive_step1_iterate
#check alphaTopFive_step2_iterate
#check alphaTopFive_step3_iterate
#check alphaTopFive_step4_iterate
#check alphaTopFiveRay0Data
#check alphaTopFiveRay1Data
#check alphaTopFiveRay2Data
#check alphaTopFiveRay3Data
#check alphaTopFiveRay4Data

#check AlphaZipperGenerator
#check AlphaZipperState
#check AlphaZipperState.armLengths
#check AlphaZipperState.seams
#check AlphaZipperState.step
#check alphaTopFiveBaseState
#check alphaTopFive_run
#check alphaTopFiveWordState
#check alphaTopFive_run_nil
#check alphaTopFive_run_cons
#check alphaTopFiveWordState_closed

#check AlphaZipperSortedInterpretation
#check AlphaZipperSortedInterpretation.cover
#check AlphaZipperSortedInterpretation.topFivePathCover
#check AlphaZipperSortedInterpretation.hubZeroGraceful

#check alphaTopFiveRay0Spider
#check alphaTopFiveRay1Spider
#check alphaTopFiveRay2Spider
#check alphaTopFiveRay3Spider
#check alphaTopFiveRay4Spider
#check alphaTopFiveRay0Cover
#check alphaTopFiveRay1Cover
#check alphaTopFiveRay2Cover
#check alphaTopFiveRay3Cover
#check alphaTopFiveRay4Cover
#check topFivePathCover_alphaRay0
#check topFivePathCover_alphaRay1
#check topFivePathCover_alphaRay2
#check topFivePathCover_alphaRay3
#check topFivePathCover_alphaRay4
#check alphaRay0_hubZeroGraceful
#check alphaRay1_hubZeroGraceful
#check alphaRay2_hubZeroGraceful
#check alphaRay3_hubZeroGraceful
#check alphaRay4_hubZeroGraceful

example : alphaTopFiveBaseState.armLengths = [2, 4, 6, 8, 11] := by
  rfl

example : alphaTopFiveBaseState.seams = [15, 13, 12, 14, 11] := by
  rfl

example :
    (alphaTopFiveWordState [.arm0]).armLengths = [32, 4, 6, 8, 11] := by
  rfl

example :
    (alphaTopFiveWordState [.arm0]).seams = [15, 28, 27, 29, 26] := by
  rfl

example : (alphaTopFiveWordState [.arm0]).cut = 30 := by
  rfl

example :
    (alphaTopFiveWordState [.arm1]).armLengths = [2, 30, 6, 8, 11] := by
  rfl

example :
    (alphaTopFiveWordState [.arm0, .arm4]).armLengths =
      [32, 4, 6, 8, 63] := by
  rfl

example :
    (alphaTopFiveWordState [.arm0, .arm4]).seams =
      [41, 54, 53, 55, 26] := by
  rfl

example : (alphaTopFiveWordState [.arm0, .arm4]).cut = 56 := by
  rfl

example :
    (alphaTopFiveWordState [.arm4, .arm0]).armLengths =
      [54, 4, 6, 8, 33] := by
  rfl

example :
    Nonempty (AlphaTopFivePathCoverData 32 4 6 8 63 56
      41 54 53 55 26) :=
  alphaTopFiveWordState_closed [.arm0, .arm4]

example : (alphaTopFiveRay0Spider 1).armLengths = [4, 6, 8, 11, 32] := by
  rfl

example : (alphaTopFiveRay1Spider 1).armLengths = [2, 6, 8, 11, 30] := by
  rfl

example : (alphaTopFiveRay2Spider 1).armLengths = [2, 4, 8, 11, 30] := by
  rfl

example : (alphaTopFiveRay3Spider 1).armLengths = [2, 4, 6, 11, 36] := by
  rfl

example : (alphaTopFiveRay4Spider 1).armLengths = [2, 4, 6, 8, 33] := by
  rfl

example (steps : Nat) :
    (alphaTopFiveRay0Spider (steps + 1)).armLengths =
      [4, 6, 8, 11, 2 + 30 * (steps + 1)] := by
  rfl

example (steps : Nat) :
    (alphaTopFiveRay1Spider (steps + 1)).armLengths =
      [2, 6, 8, 11, 4 + 26 * (steps + 1)] := by
  rfl

example (steps : Nat) :
    (alphaTopFiveRay2Spider (steps + 1)).armLengths =
      [2, 4, 8, 11, 6 + 24 * (steps + 1)] := by
  rfl

example (steps : Nat) :
    (alphaTopFiveRay3Spider (steps + 1)).armLengths =
      [2, 4, 6, 11, 8 + 28 * (steps + 1)] := by
  rfl

example : TopFivePathCover (alphaTopFiveRay0Spider 7) :=
  topFivePathCover_alphaRay0 7

example : TopFivePathCover (alphaTopFiveRay1Spider 7) :=
  topFivePathCover_alphaRay1 7

example : TopFivePathCover (alphaTopFiveRay2Spider 7) :=
  topFivePathCover_alphaRay2 7

example : TopFivePathCover (alphaTopFiveRay3Spider 7) :=
  topFivePathCover_alphaRay3 7

example : TopFivePathCover (alphaTopFiveRay4Spider 7) :=
  topFivePathCover_alphaRay4 7

#print axioms alphaTopFive_step0
#print axioms alphaTopFive_step1
#print axioms alphaTopFive_step2
#print axioms alphaTopFive_step3
#print axioms alphaTopFive_step0_exists
#print axioms alphaTopFive_step1_exists
#print axioms alphaTopFive_step2_exists
#print axioms alphaTopFive_step3_exists
#print axioms alphaTopFive_step0_iterate
#print axioms alphaTopFive_step1_iterate
#print axioms alphaTopFive_step2_iterate
#print axioms alphaTopFive_step3_iterate
#print axioms alphaTopFiveWordState_closed
#print axioms AlphaZipperSortedInterpretation.cover
#print axioms AlphaZipperSortedInterpretation.topFivePathCover
#print axioms AlphaZipperSortedInterpretation.hubZeroGraceful
#print axioms alphaTopFiveRay0Cover
#print axioms alphaTopFiveRay1Cover
#print axioms alphaTopFiveRay2Cover
#print axioms alphaTopFiveRay3Cover
#print axioms topFivePathCover_alphaRay0
#print axioms topFivePathCover_alphaRay1
#print axioms topFivePathCover_alphaRay2
#print axioms topFivePathCover_alphaRay3
#print axioms alphaRay0_hubZeroGraceful
#print axioms alphaRay1_hubZeroGraceful
#print axioms alphaRay2_hubZeroGraceful
#print axioms alphaRay3_hubZeroGraceful

end ProofGraphSpiderUniversal
