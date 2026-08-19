import ProofGraphSpiderUniversal.WaleckiCuts

namespace ProofGraphSpiderUniversal

#check waleckiLabel_adjacent
#check WaleckiFourCuts.resetDifferences_perm
#check waleckiInvariantCuts_hubZeroGraceful
#check waleckiFamilyA_hubZero
#check waleckiFamilyB_hubZero
#check waleckiFamilyC_hubZero
#check waleckiFamilyD_hubZero
#check waleckiFamilyE_hubZero

example : (waleckiFamilyASpider 2 (by decide)).armLengths = [3, 5, 5, 5, 5] := by
  rfl

example : (waleckiFamilyBSpider 1 (by decide)).armLengths = [2, 3, 3, 6, 9] := by
  rfl

example : (waleckiFamilyCSpider 1 (by decide)).armLengths = [3, 3, 5, 6, 9] := by
  rfl

example : (waleckiFamilyDSpider 1 (by decide)).armLengths = [2, 3, 3, 6, 12] := by
  rfl

example : (waleckiFamilyESpider 1 (by decide)).armLengths = [3, 5, 6, 9, 9] := by
  rfl

#print axioms waleckiLabel_adjacent
#print axioms WaleckiFourCuts.resetDifferences_perm
#print axioms waleckiInvariantCuts_hubZeroGraceful
#print axioms waleckiFamilyA_hubZero
#print axioms waleckiFamilyB_hubZero
#print axioms waleckiFamilyC_hubZero
#print axioms waleckiFamilyD_hubZero
#print axioms waleckiFamilyE_hubZero
#print axioms waleckiFamilyA_ground_3_5_5_5_5
#print axioms waleckiFamilyE_ground_3_5_6_9_9

end ProofGraphSpiderUniversal
