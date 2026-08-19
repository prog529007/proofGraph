import ProofGraphSpiderUniversal.TopFiveZipper

/-!
# Direct audit for the alpha top-five zipper

This audit exposes the symbolic low/high zipper arithmetic, the checked
threshold base, the fully assembled high-seam generator, and its one promoted
infinite ray.  It deliberately contains no theorem about all residual
profiles, the branching family as a whole, or the universal campaign root.
-/

namespace ProofGraphSpiderUniversal

#check rawFiveEdgeCount
#check CrossesAlphaCut
#check AlphaAcrossCut
#check alphaShiftValue
#check alphaLowOffsets
#check alphaHighOffsets
#check alphaLowZipper
#check alphaHighZipper
#check alphaLowOffsets_perm
#check alphaHighOffsets_perm
#check alphaLowZipper_perm
#check alphaHighZipper_perm
#check alphaLowOffsets_differences
#check alphaHighOffsets_differences
#check alphaLowZipper_differences
#check alphaHighZipper_differences
#check alphaLowZipper_differences_perm
#check alphaHighZipper_differences_perm
#check alphaShift_preserves_crossing
#check alphaShift_differences
#check alphaLowZipper_crossing
#check alphaHighZipper_crossing
#check AlphaTopFivePathCoverData
#check alphaTopFive_step4
#check alphaTopFive_step4_exists
#check alphaTopFiveBaseData
#check alphaTopFive_step4_iterate
#check alphaTopFiveRay4Data
#check alphaProfileSpider
#check AlphaTopFivePathCoverData.toTopFivePathCoverData
#check alphaTopFiveRay4Spider
#check alphaTopFiveRay4Cover
#check topFivePathCover_alphaRay4
#check alphaRay4_hubZeroGraceful

example : alphaLowOffsets 4 = [5, 4, 6, 3, 7, 2, 8, 1] := by
  rfl

example : alphaHighOffsets 4 = [4, 5, 3, 6, 2, 7, 1, 8] := by
  rfl

example : (alphaTopFiveRay4Spider 0).armLengths = [2, 4, 6, 8, 11] := by
  rfl

example : (alphaTopFiveRay4Spider 1).armLengths = [2, 4, 6, 8, 33] := by
  rfl

example (steps : Nat) :
    (alphaTopFiveRay4Spider steps).armLengths =
      [2, 4, 6, 8, 11 + 22 * steps] := by
  rfl

example : TopFivePathCover (alphaTopFiveRay4Spider 0) :=
  topFivePathCover_alphaRay4 0

example : TopFivePathCover (alphaTopFiveRay4Spider 7) :=
  topFivePathCover_alphaRay4 7

#print axioms alphaLowOffsets_perm
#print axioms alphaHighOffsets_perm
#print axioms alphaLowZipper_differences_perm
#print axioms alphaHighZipper_differences_perm
#print axioms alphaShift_preserves_crossing
#print axioms alphaShift_differences
#print axioms alphaLowZipper_crossing
#print axioms alphaHighZipper_crossing
#print axioms alphaTopFive_step4
#print axioms alphaTopFive_step4_exists
#print axioms alphaTopFiveBaseData
#print axioms alphaTopFive_step4_iterate
#print axioms alphaTopFiveRay4Cover
#print axioms topFivePathCover_alphaRay4
#print axioms alphaRay4_hubZeroGraceful

end ProofGraphSpiderUniversal
