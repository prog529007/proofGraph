import ProofGraphSpiderUniversal.TopFiveZipperSortedAll

/-!
# Audit surface for generic alpha-word sorting

This file checks the generic state-level bridge and two genuinely mixed
generator words.  The numeric probes expose both the raw slot order and the
sorted decorated-arm order; the cover probes instantiate the promoted theorem
on those same words.
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

set_option maxRecDepth 10000

#check AlphaZipperArm
#check AlphaZipperState.arms
#check AlphaZipperState.sortedArms
#check AlphaZipperState.sortedArms_perm
#check AlphaZipperState.sortedArms_pairwise
#check AlphaZipperState.sortedInterpretation
#check AlphaZipperState.sortedSpider
#check AlphaZipperState.sortedCover
#check AlphaZipperState.topFivePathCover_sorted
#check AlphaZipperState.hubZeroGraceful_sorted
#check topFivePathCover_alphaWord
#check alphaWord_hubZeroGraceful

/-- The first mixed probe is deliberately unsorted in its raw arm slots. -/
theorem alphaSortedAllAudit_mixed01_raw :
    (alphaTopFiveWordState [.arm0, .arm1]).armLengths =
      [32, 60, 6, 8, 11] := by
  rfl

/-- Sorting the decorated arms of the first mixed probe gives its exact
nondecreasing profile. -/
theorem alphaSortedAllAudit_mixed01_sorted :
    ((alphaTopFiveWordState [.arm0, .arm1]).sortedArms.map
        AlphaZipperArm.length) = [6, 8, 11, 32, 60] := by
  simp [AlphaZipperState.sortedArms, AlphaZipperState.arms,
    alphaTopFiveWordState, alphaTopFive_run, AlphaZipperState.step,
    alphaTopFiveBaseState, List.mergeSort, alphaZipperArmLE]

/-- A three-generator mixed probe, again with a non-sorted raw slot order. -/
theorem alphaSortedAllAudit_mixed402_raw :
    (alphaTopFiveWordState [.arm4, .arm0, .arm2]).armLengths =
      [54, 4, 104, 8, 33] := by
  rfl

/-- Exact sorted decorated-arm profile of the three-generator probe. -/
theorem alphaSortedAllAudit_mixed402_sorted :
    ((alphaTopFiveWordState [.arm4, .arm0, .arm2]).sortedArms.map
        AlphaZipperArm.length) = [4, 8, 33, 54, 104] := by
  simp [AlphaZipperState.sortedArms, AlphaZipperState.arms,
    alphaTopFiveWordState, alphaTopFive_run, AlphaZipperState.step,
    alphaTopFiveBaseState, List.mergeSort, alphaZipperArmLE]

/-- The first exact mixed word is covered by the generic promotion theorem. -/
theorem alphaSortedAllAudit_mixed01_cover :
    TopFivePathCover
      (alphaTopFiveWordState [.arm0, .arm1]).sortedSpider :=
  topFivePathCover_alphaWord [.arm0, .arm1]

/-- The second exact mixed word is covered by the generic promotion theorem. -/
theorem alphaSortedAllAudit_mixed402_cover :
    TopFivePathCover
      (alphaTopFiveWordState [.arm4, .arm0, .arm2]).sortedSpider :=
  topFivePathCover_alphaWord [.arm4, .arm0, .arm2]

#print axioms AlphaZipperState.sortedArms_perm
#print axioms AlphaZipperState.sortedArms_pairwise
#print axioms AlphaZipperState.sortedInterpretation
#print axioms AlphaZipperState.topFivePathCover_sorted
#print axioms AlphaZipperState.hubZeroGraceful_sorted
#print axioms topFivePathCover_alphaWord
#print axioms alphaWord_hubZeroGraceful
#print axioms alphaSortedAllAudit_mixed01_sorted
#print axioms alphaSortedAllAudit_mixed402_sorted
#print axioms alphaSortedAllAudit_mixed01_cover
#print axioms alphaSortedAllAudit_mixed402_cover

end ProofGraphSpiderUniversal
