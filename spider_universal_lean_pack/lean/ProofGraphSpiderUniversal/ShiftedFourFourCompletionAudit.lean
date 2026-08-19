import ProofGraphSpiderUniversal.ShiftedFourFourCompletion

/-!
# Audit surface for shifted `(4,4,e)` completion
-/

namespace ProofGraphSpiderUniversal

open ProofGraphSpiders

#check shiftedFourFourStartThreeFiniteBlock
#check shiftedFourFourStartThreeHighAlphaBase
#check shiftedFourFour_startThree_all
#check twoThreeFourFourSpider
#check twoThreeFourFourSpider_armLengths
#check twoThreeFourFourSpider_edgeCount
#check twoThreeFourFour_hubZero_all
#check alphaGapShiftedThreeArmCertificate
#check rootZeroAlphaTwoArm_amalgamate_shiftedThreeArm
#check twoThreeAlphaCore

/-! ## Finite boundaries -/

example : Nonempty (ShiftedThreeArmBlock 4 4 4 2) :=
  shiftedFourFour_startThree_all 4 (by decide)

example : Nonempty (ShiftedThreeArmBlock 4 4 20 2) :=
  shiftedFourFour_startThree_all 20 (by decide)

example :
    (shiftedFourFourStartThreeFiniteBlock 4 (by decide) (by decide)).arm0 =
      [11,3,13,4] := rfl

example :
    (shiftedFourFourStartThreeFiniteBlock 20 (by decide) (by decide)).arm2 =
      [28,4,30,10,17,16,18,15,19,14,20,11,23,8,24,13,21,7,29,6] :=
  rfl

/-! ## Exact first tail value `e=21` -/

def shiftedFourFourAuditEndpointNineTen : List Nat :=
  endpointNineBaseCertificate 10

theorem shiftedFourFourAuditEndpointNineTen_isInterior :
    IsInteriorEndpointGracefulPermutation 10 9
      shiftedFourFourAuditEndpointNineTen := by
  exact endpointNineBaseCertificate_isGraceful 10 (by decide) (by decide)

def shiftedFourFourAuditTwentyOne : ShiftedThreeArmBlock 4 4 21 2 :=
  shiftedFourFourStartThreeHighAlphaBase.extendArm2High
    (seam := 10) (extension := 10) (by decide) (by decide)
    shiftedFourFourAuditEndpointNineTen
    shiftedFourFourAuditEndpointNineTen_isInterior (by rfl)

example : shiftedFourFourAuditEndpointNineTen =
    [9,0,8,1,7,2,6,3,5,4] := rfl

example : shiftedFourFourAuditTwentyOne.arm0 = [28,6,26,3] := rfl

example : shiftedFourFourAuditTwentyOne.arm1 = [29,5,30,4] := rfl

example : shiftedFourFourAuditTwentyOne.arm2 =
    [27,8,25,7,23,9,24,11,22,10,31,
     21,12,20,13,19,14,18,15,17,16] := rfl

example :
    ExactRange
      ([shiftedFourFourAuditTwentyOne.arm0,
        shiftedFourFourAuditTwentyOne.arm1,
        shiftedFourFourAuditTwentyOne.arm2].flatten) 3 29 :=
  shiftedFourFourAuditTwentyOne.labelsExact

example :
    ExactRange
      ([pathDifferences 0 shiftedFourFourAuditTwentyOne.arm0,
        pathDifferences 0 shiftedFourFourAuditTwentyOne.arm1,
        pathDifferences 0 shiftedFourFourAuditTwentyOne.arm2].flatten) 1 29 :=
  shiftedFourFourAuditTwentyOne.differencesExact

/-! ## Full five-arm boundaries and large probe -/

example : (twoThreeFourFourSpider 4 (by decide)).armLengths =
    [2,3,4,4,4] := rfl

example : (twoThreeFourFourSpider 1000 (by decide)).armLengths =
    [2,3,4,4,1000] := rfl

example : (twoThreeFourFourSpider 4 (by decide)).edgeCount = 17 := by
  exact twoThreeFourFourSpider_edgeCount 4 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoThreeFourFourSpider 4 (by decide)) certificate :=
  twoThreeFourFour_hubZero_all 4 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful (twoThreeFourFourSpider 21 (by decide)) certificate :=
  twoThreeFourFour_hubZero_all 21 (by decide)

example : ∃ certificate : GracefulCertificate,
    IsHubZeroGraceful
      (twoThreeFourFourSpider 1000 (by decide)) certificate :=
  twoThreeFourFour_hubZero_all 1000 (by decide)

/-! ## Mutation probes -/

example :
    checkExactRange
      ([[11,3,13,4], [12,5,9,14], [6,8,7,10]].flatten ++ [10])
        3 13 = false := rfl

example :
    checkExactRange
      ([pathDifferences 0 [3,11,13,4],
        pathDifferences 0 [12,5,9,14],
        pathDifferences 0 [6,8,7,10]].flatten) 1 12 = false := rfl

example : ¬ AlphaAcrossCut 10
    (0 :: [17,8,15,7,13,9,14,11,12,10,21]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example : ¬ AlphaAcrossCut 12
    (0 :: [17,8,15,7,13,9,14,11,12,10,21]) := by
  simp [AlphaAcrossCut, CrossesAlphaCut]

example :
    absDiff (shiftedAlphaRaiseValue 11 10 21) (11 + 1 + 8) ≠ 10 := by
  decide

example :
    checkExactRange
      (consecutiveAbsDifferences [9,0,8,1,7,2,6,3,4,5]) 1 9 = false := rfl

#print axioms shiftedFourFourStartThreeFiniteBlock
#print axioms shiftedFourFourStartThreeHighAlphaBase
#print axioms shiftedFourFour_startThree_all
#print axioms twoThreeFourFourSpider_armLengths
#print axioms twoThreeFourFourSpider_edgeCount
#print axioms twoThreeFourFour_hubZero_all
#print axioms shiftedFourFourAuditTwentyOne

end ProofGraphSpiderUniversal
