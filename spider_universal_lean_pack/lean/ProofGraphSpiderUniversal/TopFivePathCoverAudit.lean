import ProofGraphSpiderUniversal.TopFivePathCover

/-!
# Direct audit for the top-five rooted path-cover reduction

This file exposes the exact normal-form predicate, the deterministic
certificate bridge, its converse inside the five-block representation, and
the three finite representation probes.  It creates no ProofGraph authority.
-/

namespace ProofGraphSpiderUniversal

#check TopFivePathCoverData
#check TopFivePathCover
#check fiveBlockHeads
#check fiveBlockInternalDifferences
#check TopFivePathCoverData.certificate
#check fiveArm_edgeCount_atLeastTen
#check TopFivePathCoverData.pathDifferencesPerm
#check TopFivePathCoverData.isHubZeroGraceful
#check topFivePathCover_implies_hubZeroGraceful
#check fiveBlock_internalDifferences_perm_iff_hubZeroGraceful
#check topFiveCoreSpider14
#check topFiveCoreCover14
#check topFiveCoreCover14_hubZeroGraceful
#check topFiveCoreSpider25
#check topFiveCoreCover25
#check topFiveCoreCover25_hubZeroGraceful
#check topFiveCoreSpider30
#check topFiveCoreCover30
#check topFiveCoreCover30_hubZeroGraceful

example : topFiveCoreSpider14.armLengths = [2, 2, 3, 3, 4] := by
  rfl

example : topFiveCoreCover14.certificate.labels =
    [0, 12, 8, 10, 1, 14, 9, 2, 11, 3, 6, 13, 7, 5, 4] := by
  rfl

example : topFiveCoreSpider25.armLengths = [3, 4, 5, 6, 7] := by
  rfl

example : topFiveCoreSpider30.armLengths = [5, 6, 6, 6, 7] := by
  rfl

example : TopFivePathCover topFiveCoreSpider14 :=
  ⟨topFiveCoreCover14⟩

example : TopFivePathCover topFiveCoreSpider25 :=
  ⟨topFiveCoreCover25⟩

example : TopFivePathCover topFiveCoreSpider30 :=
  ⟨topFiveCoreCover30⟩

#print axioms fiveArm_edgeCount_atLeastTen
#print axioms TopFivePathCoverData.pathDifferencesPerm
#print axioms TopFivePathCoverData.isHubZeroGraceful
#print axioms topFivePathCover_implies_hubZeroGraceful
#print axioms fiveBlock_internalDifferences_perm_iff_hubZeroGraceful
#print axioms topFiveCoreCover14_hubZeroGraceful
#print axioms topFiveCoreCover25_hubZeroGraceful
#print axioms topFiveCoreCover30_hubZeroGraceful

end ProofGraphSpiderUniversal
